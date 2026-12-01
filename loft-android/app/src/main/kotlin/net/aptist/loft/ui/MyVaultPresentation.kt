package net.aptist.loft.ui

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import net.aptist.loft.core.generated.HubAction
import net.aptist.loft.core.generated.HubSnapshot
import net.aptist.loft.core.generated.WpVaultPage
import net.aptist.loft.service.CoreServiceClient
import net.aptist.loft.service.HubResult
import org.json.JSONObject
import java.io.IOException

internal data class MyVaultDisplay(
    val page: WpVaultPage? = null,
    val document: MyVaultDocument? = null,
    val title: String? = null,
    val busy: Boolean = false,
    val received: Int = 0,
    val total: Int = 0,
    val problem: String? = null,
) { override fun toString() = "MyVaultDisplay(<redacted>)" }

/** Presentation-only reader. Rust pins source/revision and authorizes every network receipt. */
internal class MyVaultPresentation(
    private val client: CoreServiceClient,
    private val scope: CoroutineScope,
    private val snapshot: (HubSnapshot) -> Unit,
) {
    private val mutable = MutableStateFlow(MyVaultDisplay())
    val state: StateFlow<MyVaultDisplay> = mutable
    private var activation: Pair<Long, String>? = null
    private var generation = 0L
    private var request = 1L shl 60
    private var pending: Long? = null
    private var buffer: ByteArray? = null

    fun activate(epoch: Long?, owner: String?) {
        val next = if (epoch != null && owner != null) epoch to owner else null
        if (activation == next) return
        clear()
        activation = next
        if (next != null) refresh()
    }

    fun clear() {
        pending?.let(client::cancelHub)
        pending = null
        generation++
        buffer?.fill(0); buffer = null
        mutable.value.document?.clear()
        mutable.value = MyVaultDisplay()
        activation = null
    }

    fun refresh(cursor: String? = null) {
        if (activation == null || pending != null) return
        mutable.value.document?.clear()
        mutable.value = MyVaultDisplay(page = mutable.value.page, busy = true)
        val input = JSONObject().also { if (cursor != null) it.put("cursor", cursor) }
        submit(HubAction.WP_VAULT_LIST, input) { result ->
            val page = result?.vaultPage ?: throw IOException()
            mutable.value = MyVaultDisplay(page = page)
        }
    }

    fun closeRecord() {
        pending?.let(client::cancelHub); pending = null; generation++
        buffer?.fill(0); buffer = null
        mutable.value.document?.clear()
        mutable.value = MyVaultDisplay(page = mutable.value.page)
    }

    fun open(id: String?, title: String) {
        if (activation == null || pending != null || mutable.value.page == null) return
        closeRecord()
        mutable.value = mutable.value.copy(title = title, busy = true)
        chunk(id, 0)
    }

    private fun chunk(id: String?, offset: Int) {
        val action = if (id == null) HubAction.WP_VAULT_METADATA else HubAction.WP_VAULT_ITEM
        val input = JSONObject().put("offset", offset).also { if (id != null) it.put("id", id) }
        submit(action, input) { result ->
            val chunk = result?.vaultChunk ?: throw IOException()
            try {
                val total = chunk.totalBytes.toLong()
                if (total !in 1..(32L * 1024 * 1024) || chunk.offset.toLong() != offset.toLong() ||
                    chunk.id != id || chunk.revision != mutable.value.page?.revision ||
                    offset.toLong() + chunk.data.size > total) throw IOException()
                val target = if (offset == 0) ByteArray(total.toInt()).also { buffer = it }
                    else buffer?.takeIf { it.size == total.toInt() } ?: throw IOException()
                chunk.data.copyInto(target, offset)
                val end = offset + chunk.data.size
                mutable.value = mutable.value.copy(received = end, total = total.toInt())
                if (chunk.nextOffset != null) {
                    if (chunk.nextOffset.toLong() != end.toLong() || end >= total || chunk.data.isEmpty()) throw IOException()
                    chunk(id, end)
                } else {
                    if (end.toLong() != total) throw IOException()
                    buffer = null
                    val epoch = generation
                    // Parsing a large note stays off the main thread. Cancellation still clears owned bytes.
                    buffer = target
                    scope.launch {
                        val document = try { withContext(Dispatchers.Default) { MyVaultDocument(target) } }
                        catch (_: Exception) { null }
                        if (generation != epoch || activation == null) { document?.clear(); target.fill(0); return@launch }
                        buffer = null
                        if (document == null) { target.fill(0); fail("invalid_response") }
                        else mutable.value = mutable.value.copy(document = document, busy = false)
                    }
                }
            } finally { chunk.data.fill(0) }
        }
    }

    private fun submit(action: HubAction, input: JSONObject, attempt: Int = 0, receive: (HubResult?) -> Unit) {
        val epoch = generation
        val id = ++request
        pending = id
        val accepted = client.executeHub(id, action, input.toString(), false, null) { code, result ->
            if (pending != id || generation != epoch || activation == null) {
                result?.vaultChunk?.data?.fill(0)
                return@executeHub
            }
            pending = null
            if (code == "busy" && attempt < 4) {
                pending = id
                scope.launch {
                    delay(300)
                    if (pending == id && generation == epoch && activation != null) {
                        pending = null
                        submit(action, input, attempt + 1, receive)
                    }
                }
                return@executeHub
            }
            result?.snapshot?.let(snapshot)
            if (code != "ok") { result?.vaultChunk?.data?.fill(0); fail(code); return@executeHub }
            try { receive(result) } catch (_: Exception) { fail("invalid_response") }
        }
        if (!accepted && pending == id) { pending = null; fail("unavailable") }
    }

    private fun fail(code: String) {
        buffer?.fill(0); buffer = null
        mutable.value.document?.clear()
        mutable.value = if (code in setOf("session_expired", "not_signed_in", "access_denied", "stale_request")) {
            MyVaultDisplay(problem = code)
        } else mutable.value.copy(document = null, busy = false, problem = code)
    }
}
