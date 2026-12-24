package net.aptist.loft.ui

import kotlin.coroutines.resume
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import net.aptist.loft.core.generated.MailBodyDescriptor
import net.aptist.loft.core.generated.MailBodyKind
import net.aptist.loft.foundation.MailAssembly
import net.aptist.loft.foundation.MailDocument
import net.aptist.loft.foundation.MailRow
import net.aptist.loft.service.CoreServiceClient
import org.json.JSONObject

class MailReading(val rows: List<MailRow>, val sourceTruncated: Boolean)

internal class MailReader(private val client: CoreServiceClient, private val scope: CoroutineScope,
    private val requestId: () -> Long, private val current: (String, MailAccountScope) -> Boolean,
    private val display: (MailReading?) -> Unit) {
    private val worker = Dispatchers.Default.limitedParallelism(1)
    private var reading: Job? = null
    private var descriptor: MailBodyDescriptor? = null

    private fun MailBodyDescriptor.args() = JSONObject().put("id", messageId).put("revision", revision)
        .put("instance", instanceId.toString())

    fun close() {
        reading?.cancel()
        reading = null
        descriptor?.let(::release)
        descriptor = null
    }

    fun release(body: MailBodyDescriptor) {
        client.hubCall(requestId(), "MAIL_CLEAR", body.args().toString()) { _, _ -> }
    }

    fun open(body: MailBodyDescriptor, account: MailAccountScope) {
        if (descriptor != body) close()
        reading?.cancel()
        descriptor = body
        reading = scope.launch {
            val assembly = MailAssembly(body.totalBytes.toInt(), body.revision, body.instanceId)
            try {
                var offset = 0
                var chunks = 0
                do {
                    ensureActive()
                    check(++chunks <= 128 && descriptor == body && current(body.messageId, account))
                    val received = suspendCancellableCoroutine<Int> { continuation ->
                        val input = body.args().put("offset", offset.toString()).toString()
                        if (!client.hubCall(requestId(), "MAIL_CHUNK", input) { code, result ->
                                val chunk = result?.mailChunk
                                try {
                                    if (!continuation.isActive) return@hubCall
                                    if (code != "ok" || chunk == null || result?.snapshot.mailAccountScope() != account ||
                                        descriptor != body || !current(body.messageId, account) || chunk.messageId != body.messageId ||
                                        chunk.revision != body.revision || chunk.instanceId != body.instanceId ||
                                        chunk.totalBytes != body.totalBytes || chunk.offset.toInt() != offset) {
                                        continuation.resume(-1)
                                    } else {
                                        val accepted = runCatching { assembly.append(chunk.instanceId, offset, chunk.data) }.isSuccess
                                        continuation.resume(if (accepted) chunk.data.size else -1)
                                    }
                                } finally { chunk?.data?.fill(0) }
                            }) continuation.resume(-1)
                    }
                    check(received >= 0)
                    offset += received
                } while (offset < body.totalBytes.toInt())
                val rows = withContext(worker) {
                    val text = assembly.decode()
                    if (body.kind == MailBodyKind.HTML) MailDocument.html(text) { ensureActive() }
                    else MailDocument.plain(text)
                }
                if (descriptor == body && current(body.messageId, account)) display(MailReading(rows, body.sourceTruncated))
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { if (descriptor == body && current(body.messageId, account)) display(null) }
            finally { assembly.close() }
        }
    }
}
