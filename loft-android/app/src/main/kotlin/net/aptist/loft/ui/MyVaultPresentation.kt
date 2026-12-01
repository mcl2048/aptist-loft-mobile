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
    val metadata: Boolean = false,
    val recordId: String? = null,
    val creating: Boolean = false,
    val writeEnabled: Boolean = false,
    val savedGeneration: Long = 0,
    val writeBlocked: Boolean = false,
    val busy: Boolean = false,
    val received: Int = 0,
    val total: Int = 0,
    val problem: String? = null,
) { override fun toString() = "MyVaultDisplay(<redacted>)" }

/** Presentation-only reader. Rust pins source/revision and authorizes every network receipt. */
internal interface MyVaultTransport {
    fun execute(id: Long, action: HubAction, input: String, receive: (String, HubResult?) -> Unit): Boolean
    fun cancel(id: Long)
}

internal class MyVaultPresentation(
    private val transport: MyVaultTransport,
    private val scope: CoroutineScope,
    private val snapshot: (HubSnapshot) -> Unit,
) {
    constructor(client: CoreServiceClient, scope: CoroutineScope, snapshot: (HubSnapshot) -> Unit) : this(
        object : MyVaultTransport {
            override fun execute(id: Long, action: HubAction, input: String, receive: (String, HubResult?) -> Unit) =
                client.executeHub(id, action, input, false, null, receive)
            override fun cancel(id: Long) = client.cancelHub(id)
        }, scope, snapshot,
    )
    private val mutable = MutableStateFlow(MyVaultDisplay())
    val state: StateFlow<MyVaultDisplay> = mutable
    private var activation: Pair<Long, String>? = null
    private var generation = 0L
    private var request = 1L shl 60
    private var pending: Long? = null
    private var buffer: ByteArray? = null
    var editorOpen: Boolean = false
        private set
    fun setEditorOpen(value: Boolean) { editorOpen = value }

    fun isActive(epoch: Long, owner: String?): Boolean = owner != null && activation == (epoch to owner)

    fun activate(epoch: Long?, owner: String?) {
        val next = if (epoch != null && owner != null) epoch to owner else null
        if (activation == next) return
        clear()
        activation = next
        if (next != null) refresh()
    }

    fun clear() {
        editorOpen = false
        pending?.let(transport::cancel)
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
        mutable.value = mutable.value.copy(document = null, title = null, metadata = false, recordId = null, creating = false, busy = true, problem = null, writeBlocked = false)
        val input = JSONObject().also { if (cursor != null) it.put("cursor", cursor) }
        submit(HubAction.WP_VAULT_LIST, input) { result ->
            val page = result?.vaultPage ?: throw IOException()
            mutable.value = mutable.value.copy(page = page, busy = false, problem = null)
        }
    }

    fun closeRecord() {
        pending?.let(transport::cancel); pending = null; generation++
        buffer?.fill(0); buffer = null
        mutable.value.document?.clear()
        mutable.value = mutable.value.copy(document = null, title = null, metadata = false, recordId = null, creating = false, busy = false, problem = null, writeBlocked = false)
    }

    fun open(id: String?, title: String) {
        if (activation == null || pending != null || mutable.value.page == null) return
        closeRecord()
        mutable.value = mutable.value.copy(title = title, metadata = id == null, recordId = id, creating = false, busy = true)
        chunk(id, 0)
    }

    fun setReadOnly(readOnly: Boolean) {
        if (activation == null) return
        if (!readOnly && (pending != null || mutable.value.busy)) return
        if (readOnly) {
            pending?.let(transport::cancel)
            pending = null
            generation++
            mutable.value = mutable.value.copy(writeEnabled = false)
        }
        mutable.value = mutable.value.copy(busy = true, problem = null)
        submit(HubAction.WP_VAULT_ACCESS, JSONObject().put("write_enabled", !readOnly), preserveDocument = true) { result ->
            val enabled = result?.snapshot?.wpAccount?.vaultWriteEnabled == true
            if (enabled == readOnly) throw IOException()
            mutable.value = mutable.value.copy(writeEnabled = enabled, busy = false)
        }
    }

    fun startCreate() {
        if (activation == null || pending != null || !mutable.value.writeEnabled || mutable.value.page == null) return
        closeRecord()
        mutable.value = mutable.value.copy(creating = true, title = "", recordId = null)
    }

    fun save(operationId: String, changesJson: String, creating: Boolean) {
        val current = mutable.value
        if (activation == null || pending != null || current.busy || !current.writeEnabled || current.writeBlocked ||
            creating != current.creating || current.metadata) return
        val revision = current.page?.revision ?: return
        val id = current.recordId
        if (!creating && id == null) return
        val input = try {
            require(operationId.matches(Regex("[0-9a-f]{32}")))
            val changes = changesJson.trim()
            require(changes.startsWith('[') && changes.endsWith(']'))
            require(org.json.JSONArray(changes).length() in 1..64)
            // Keep numeric literals in changed values exact across the managed boundary.
            "{\"operation_id\":" + JSONObject.quote(operationId) + ",\"revision\":" + JSONObject.quote(revision) +
                ",\"id\":" + (id?.let(JSONObject::quote) ?: "null") + ",\"changes\":" + changes + "}"
        } catch (_: Exception) { mutable.value = current.copy(problem = "invalid_request"); return }
        if (!net.aptist.loft.service.HubInputAdmission.valid("WP_VAULT_UPDATE", input)) {
            mutable.value = current.copy(problem = "too_large"); return
        }
        mutable.value = current.copy(busy = true, problem = null)
        submit(HubAction.WP_VAULT_UPDATE, JSONObject(), preserveDocument = true, rawInput = input) { result ->
            val saved = result?.vaultSaved ?: throw IOException()
            if (!saved.applied || saved.operationId != operationId) throw IOException()
            val savedGeneration = Math.incrementExact(mutable.value.savedGeneration)
            closeRecord()
            mutable.value = mutable.value.copy(savedGeneration = savedGeneration)
            refresh()
        }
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

    private fun submit(action: HubAction, input: JSONObject, attempt: Int = 0, preserveDocument: Boolean = false, rawInput: String? = null, receive: (HubResult?) -> Unit) {
        val epoch = generation
        val id = ++request
        pending = id
        val accepted = transport.execute(id, action, rawInput ?: input.toString()) { code, result ->
            if (pending != id || generation != epoch || activation == null) {
                result?.vaultChunk?.data?.fill(0)
                return@execute
            }
            pending = null
            if (code == "busy" && attempt < 4) {
                pending = id
                scope.launch {
                    delay(300)
                    if (pending == id && generation == epoch && activation != null) {
                        pending = null
                        submit(action, input, attempt + 1, preserveDocument, rawInput, receive)
                    }
                }
                return@execute
            }
            result?.snapshot?.let {
                val account = it.wpAccount
                val receiptOwner = account?.takeIf { value -> value.username != null }?.let { value ->
                    "${value.baseUrl}\n${value.username}\n${value.generation}"
                }
                snapshot(it)
                if (receiptOwner != activation?.second) {
                    result.vaultChunk?.data?.fill(0)
                    clear()
                    return@execute
                }
                mutable.value = mutable.value.copy(writeEnabled = account?.vaultWriteEnabled == true)
            }
            if (code != "ok") { result?.vaultChunk?.data?.fill(0); fail(code, preserveDocument); return@execute }
            try { receive(result) } catch (_: Exception) { fail("invalid_response", preserveDocument) }
        }
        if (!accepted && pending == id) { pending = null; fail("unavailable", preserveDocument) }
    }

    private fun fail(code: String, preserveDocument: Boolean = false) {
        if (preserveDocument && code !in setOf("session_expired", "not_signed_in")) {
            mutable.value = mutable.value.copy(busy = false, problem = code,
                writeEnabled = mutable.value.writeEnabled && code != "access_denied",
                writeBlocked = mutable.value.writeBlocked || code == "stale_request")
            return
        }
        buffer?.fill(0); buffer = null
        mutable.value.document?.clear()
        mutable.value = if (code in setOf("session_expired", "not_signed_in", "access_denied", "stale_request")) {
            MyVaultDisplay(problem = code)
        } else mutable.value.copy(document = null, busy = false, problem = code)
    }
}
