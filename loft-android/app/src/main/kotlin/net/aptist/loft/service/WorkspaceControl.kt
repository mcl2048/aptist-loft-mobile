package net.aptist.loft.service

import android.os.ParcelFileDescriptor
import android.util.Base64
import net.aptist.loft.core.generated.AppCore
import net.aptist.loft.core.generated.HubException
import net.aptist.loft.core.generated.WorkspaceRequest
import net.aptist.loft.ipc.ILoftHubEvents
import org.json.JSONObject
import java.io.IOException
import java.net.Proxy
import java.net.URI
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

/** Transport and FD ownership only; provider credentials never cross the UI Binder boundary. */
internal class WorkspaceControl(private val route: () -> NotesSyncRoute?, private val hub: HubControl,
    private val onMessages: (AppCore) -> Unit, private val refreshed: (Boolean) -> Unit) {
    class Work(val id: Long, val input: String, val source: ParcelFileDescriptor?, val destination: ParcelFileDescriptor?,
        val observer: ILoftHubEvents, val current: () -> Boolean) {
        val cancelled = AtomicBoolean(false)
        val connection = AtomicReference<HttpsURLConnection?>()
        fun valid() = !cancelled.get() && current()
        fun close() { runCatching { source?.close() }; runCatching { destination?.close() } }
    }
    private class Transfer(val work: Work, val data: ByteArray, var offset: Int = 0, val started: Long = System.nanoTime())
    private val active = AtomicReference<Work?>()
    private var transfer: Transfer? = null
    private val worker = ThreadPoolExecutor(1, 1, 30, TimeUnit.SECONDS, ArrayBlockingQueue(1)).apply { allowCoreThreadTimeOut(true) }
    private val cleanup = ThreadPoolExecutor(1, 1, 30, TimeUnit.SECONDS, ArrayBlockingQueue(1)).apply { allowCoreThreadTimeOut(true) }
    fun reserve(work: Work): Boolean = active.compareAndSet(null, work)
    fun cancel(id: Long? = null) {
        active.get()?.takeIf { id == null || id == it.id }?.let {
            if (it.cancelled.compareAndSet(false, true)) {
                val connection = it.connection.getAndSet(null)
                // Cancellation ingress never joins TLS or content-provider I/O.
                runCatching { cleanup.execute { connection?.disconnect(); it.close() } }
            }
        }
        synchronized(this) { transfer?.takeIf { id == null || id == it.work.id }?.let { it.data.fill(0); transfer = null } }
    }
    fun reject(work: Work, code: String) { active.compareAndSet(work, null); work.close(); if (work.valid()) send(work, code, byteArrayOf()) }
    fun execute(core: AppCore, work: Work, release: () -> Unit) {
        try {
            worker.execute {
                var result: ByteArray? = null
                var code = "ok"
                try {
                    if (!work.valid()) throw IOException()
                    val attachment = work.source?.let { fd -> ParcelFileDescriptor.AutoCloseInputStream(fd).use { readWorkspaceFile(it, 32 * 1024 * 1024) { if (!work.valid()) throw IOException() } } } ?: byteArrayOf()
                    var step = try { core.workspaceBegin(work.input, attachment) } finally { attachment.fill(0) }
                    val destination = work.destination
                    val command = JSONObject(work.input)
                    val output = destination?.let { ParcelFileDescriptor.AutoCloseOutputStream(it) }
                    try {
                        var downloaded = 0L
                        var expectedTotal: Long? = null
                        var offset = 0L
                        do {
                            step.request?.let { request ->
                                step.data.fill(0)
                                step = exchange(core, work, request)
                            }
                            if (output == null) {
                                if (command.optString("action") == "refresh") refreshed(true)
                                if (command.optString("action") == "ping_messages" && !command.has("before_id") && work.valid()) {
                                    runCatching { onMessages(core) }
                                }
                                result = step.data; break
                            }
                            val value = try { JSONObject(step.data.toString(Charsets.UTF_8)) } finally { step.data.fill(0) }
                            val data = if (command.getString("action") == "image") value else value.getJSONObject("value")
                            val total = if (command.getString("action") == "image") data.getLong("total") else data.getJSONObject("attachment").getLong("size")
                            if (total !in 1..(32L * 1024 * 1024) || (expectedTotal != null && expectedTotal != total) || data.getLong("offset") != offset) throw IOException()
                            expectedTotal = total
                            val bytes = Base64.decode(data.getString(if (command.getString("action") == "image") "data" else "data_base64"), Base64.NO_WRAP)
                            try {
                                if (!work.valid() || bytes.isEmpty() || bytes.size > 65536 || downloaded + bytes.size > total) throw IOException()
                                output.write(bytes); downloaded += bytes.size
                            } finally { bytes.fill(0) }
                            if (data.isNull("next_offset")) {
                                if (downloaded != total) throw IOException()
                                output.flush(); result = "{\"kind\":\"saved\"}".toByteArray(); break
                            }
                            val nextOffset = data.getLong("next_offset")
                            if (nextOffset != downloaded || nextOffset <= offset) throw IOException()
                            offset = nextOffset
                            command.put("offset", offset)
                            step = core.workspaceBegin(command.toString(), byteArrayOf())
                        } while (work.valid())
                    } finally { runCatching { output?.close() } }
                } catch (e: HubException) {
                    if (e is HubException.AccessDenied && JSONObject(work.input).optString("action") == "refresh") refreshed(false)
                    code = hub.problem(e)
                }
                catch (_: IOException) { code = "network_unavailable" }
                catch (_: Exception) { code = "unavailable" }
                catch (_: LinkageError) { code = "unavailable" }
                finally {
                    runCatching { core.workspaceCancel() }; work.close(); active.compareAndSet(work, null); release()
                }
                // Retire native pending ownership before a callback can start the
                // next Ping page/upload or image chunk. Never cancel its successor.
                if (code == "ok" && result != null) deliver(work, result)
                else { result?.fill(0); send(work, code, byteArrayOf()) }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) { release(); reject(work, "busy") }
    }
    fun local(core: AppCore, work: Work) {
        try {
            if (!work.valid()) return
            val step = core.workspaceBegin(work.input, byteArrayOf())
            if (step.request != null) throw IOException()
            deliver(work, step.data)
        } catch (e: HubException) { send(work, hub.problem(e), byteArrayOf()) }
        catch (_: Exception) { send(work, "unavailable", byteArrayOf()) }
        finally { work.close() }
    }
    private fun exchange(core: AppCore, work: Work, request: WorkspaceRequest): net.aptist.loft.core.generated.WorkspaceStep {
        try { return exchangeRequest(core, work, request) } finally { request.body.fill(0) }
    }
    private fun exchangeRequest(core: AppCore, work: Work, request: WorkspaceRequest): net.aptist.loft.core.generated.WorkspaceStep {
        val path = route() ?: throw IOException()
        val started = System.nanoTime()
        val valid = { work.valid() && path.stillCurrent() && System.nanoTime() - started < TimeUnit.MINUTES.toNanos(30) }
        val uri = URI(request.url)
        if (uri.scheme != "https" || uri.host == null || uri.rawUserInfo != null || uri.rawFragment != null) throw IOException()
        val connection = path.network.openConnection(uri.toURL(), Proxy.NO_PROXY) as HttpsURLConnection
        work.connection.set(connection)
        try {
            configureWordPressTls(connection, uri, (request.requestId shr 63) == 1uL, request.trustUnverifiedCertificate, request.certificatePin)
            connection.instanceFollowRedirects = false; connection.useCaches = false
            connection.connectTimeout = 15_000; connection.readTimeout = if (request.stream) 90_000 else 60_000
            connection.requestMethod = request.method
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.setRequestProperty("Cache-Control", "no-store")
            connection.setRequestProperty("Accept", if (request.stream) "text/event-stream, application/json" else "application/json")
            request.bearer?.let { connection.setRequestProperty("Authorization", "Bearer $it") }
            if (request.body.isNotEmpty()) {
                connection.doOutput = true; connection.setRequestProperty("Content-Type", request.contentType)
                connection.setFixedLengthStreamingMode(request.body.size)
                connection.outputStream.use { output ->
                    for (offset in request.body.indices step 16384) {
                        if (!valid()) throw IOException()
                        output.write(request.body, offset, minOf(16384, request.body.size - offset))
                    }
                }
            }
            if (!valid()) throw IOException()
            val status = connection.responseCode
            val media = connection.contentType.orEmpty()
            if (status !in 200..299) return core.workspaceFeed(request.requestId, status.toUInt(), media, byteArrayOf(), true)
            if (connection.contentLengthLong > request.maxResponseBytes.toLong()) throw IOException()
            val buffer = ByteArray(8192)
            var received = 0L
            var lastProgress = System.nanoTime()
            val progress = StringBuilder()
            var needsRefresh = false
            try {
                connection.inputStream.use { input ->
                    while (true) {
                        if (!valid()) throw IOException()
                        val size = input.read(buffer)
                        if (!valid()) throw IOException()
                        if (size == -1) break
                        received += size
                        if (received > request.maxResponseBytes.toLong()) throw IOException()
                        val chunk = buffer.copyOf(size)
                        val part = try { core.workspaceFeed(request.requestId, status.toUInt(), media, chunk, false) } finally { chunk.fill(0) }
                        try {
                            if (request.stream) {
                                val event = JSONObject(part.data.toString(Charsets.UTF_8))
                                if (event.optBoolean("terminal")) return core.workspaceFeed(request.requestId, status.toUInt(), media, byteArrayOf(), true)
                                if (progress.length < 12000) progress.append(event.optString("delta")) else needsRefresh = true
                                needsRefresh = needsRefresh || event.optBoolean("refresh")
                                if (System.nanoTime() - lastProgress >= TimeUnit.MILLISECONDS.toNanos(125)) {
                                    val update = JSONObject().put("kind", "progress").put("id", event.optLong("id")).put("delta", progress.toString()).put("refresh", needsRefresh)
                                    send(work, "progress", update.toString().toByteArray(Charsets.UTF_8))
                                    progress.clear(); needsRefresh = false; lastProgress = System.nanoTime()
                                }
                            }
                        } finally { part.data.fill(0) }
                    }
                }
                return core.workspaceFeed(request.requestId, status.toUInt(), media, byteArrayOf(), true)
            } finally { buffer.fill(0); progress.clear() }
        } finally {
            request.body.fill(0); work.connection.compareAndSet(connection, null); connection.disconnect()
        }
    }
    @Synchronized private fun deliver(work: Work, data: ByteArray) {
        if (!work.valid()) { data.fill(0); return }
        if (data.size <= FRAME) send(work, "ok", data)
        else {
            transfer?.data?.fill(0)
            transfer = Transfer(work, data)
            send(work, "transfer", JSONObject().put("size", data.size).toString().toByteArray())
        }
    }
    @Synchronized fun read(id: Long, offset: Int, observer: ILoftHubEvents) {
        val item = transfer
        if (item == null || item.work.id != id || item.offset != offset || !item.work.valid() || System.nanoTime() - item.started > TimeUnit.SECONDS.toNanos(60)) {
            if (item != null && (!item.work.valid() || System.nanoTime() - item.started > TimeUnit.SECONDS.toNanos(60))) { item.data.fill(0); transfer = null }
            runCatching { observer.onResult(id, "stale_request", byteArrayOf()) }; return
        }
        val end = minOf(item.data.size, offset + FRAME)
        val bytes = item.data.copyOfRange(offset, end)
        try { observer.onResult(id, if (end == item.data.size) "ok" else "more", bytes) }
        finally { bytes.fill(0); item.offset = end; if (end == item.data.size) { item.data.fill(0); transfer = null } }
    }
    private fun send(work: Work, code: String, data: ByteArray) {
        try { if (work.valid()) work.observer.onResult(work.id, code, data) } catch (_: android.os.RemoteException) {
            work.cancelled.set(true)
            synchronized(this) { transfer?.takeIf { it.work === work }?.let { it.data.fill(0); transfer = null } }
        }
        finally { data.fill(0) }
    }
    companion object { const val FRAME = 48 * 1024 }
}

/** FD-only input, separately bounded from the small Hub HTTP body reader. */
private fun readWorkspaceFile(input: java.io.InputStream, limit: Int, valid: () -> Unit): ByteArray {
    val buffer = ByteArray(65536)
    val out = object : java.io.ByteArrayOutputStream(65536) { fun clearSecret() { buf.fill(0); reset() } }
    try {
        while (true) {
            valid()
            val count = input.read(buffer, 0, minOf(buffer.size, limit - out.size() + 1))
            valid()
            if (count < 0) return out.toByteArray()
            if (count > limit - out.size()) throw IOException()
            out.write(buffer, 0, count)
        }
    } finally { buffer.fill(0); out.clearSecret() }
}
