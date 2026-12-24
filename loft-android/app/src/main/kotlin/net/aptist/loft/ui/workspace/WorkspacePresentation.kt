package net.aptist.loft.ui.workspace

import android.content.Context
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.util.Base64
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.aptist.loft.service.CoreServiceClient
import org.json.JSONObject
import java.util.UUID

internal data class WorkspaceAttachment(val uri: Uri, val name: String, val mime: String, val size: Long)
internal data class WorkspaceMessage(val id: Long, val role: String, val parts: List<String> = emptyList(),
    val complete: Boolean = true, val image: ImageBitmap? = null, val hasImage: Boolean = false)
internal data class PingContact(val id: Long, val name: String)
internal data class PingFile(val id: Long, val name: String, val mime: String, val size: Long, val downloadable: Boolean)
internal data class PingMessage(val id: Long, val parts: List<String>, val textBytes: Int, val mine: Boolean, val attachment: PingFile?, val pending: Boolean, val image: ImageBitmap? = null)
internal data class WorkspaceUiState(
    val signedIn: Boolean = false, val assistant: Boolean = true, val busy: Boolean = false,
    val streaming: Boolean = false, val configured: Boolean = false, val provider: String = "", val model: String = "",
    val messages: List<WorkspaceMessage> = emptyList(), val contacts: List<PingContact> = emptyList(),
    val partner: PingContact? = null, val pingMessages: List<PingMessage> = emptyList(),
    val previousMessages: Long? = null, val previousContacts: Long? = null,
    val attachment: WorkspaceAttachment? = null, val draft: String = "", val editImage: Boolean = false,
    val problem: String? = null, val saved: Boolean = false, val uncertainSend: Boolean = false,
)

/** Presentation-only projection. Rust owns credentials, transcript and all admission. */
internal class WorkspacePresentation(private val client: CoreServiceClient, private val onMessages: () -> Unit) {
    private val coroutine = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val mutable = MutableStateFlow(WorkspaceUiState())
    val ui: StateFlow<WorkspaceUiState> = mutable
    private var owner: String? = null
    private var visible = false
    private var epoch = 0L
    private var sequence = 1_000_000_000L
    private val requests = mutableSetOf<Long>()
    private val textReads = mutableMapOf<Long, Pair<Int, Boolean>>()
    private val imageBuffers = mutableMapOf<Long, ByteArray>()
    private var pendingSend: PendingSend? = null
    private data class PendingSend(val recipient: Long, val text: String, val file: WorkspaceAttachment?, val uuid: String)
    private data class PickerHold(val ticket: Long, val owner: String, val state: WorkspaceUiState, val pending: PendingSend?)
    private var pickerHold: PickerHold? = null
    private var pickerSequence = 0L
    private var pickerResultInFlight = false

    fun bindScope(scope: String?): Boolean {
        if (owner == scope) return false
        pickerHold = null
        pickerResultInFlight = false
        invalidate()
        owner = scope
        mutable.value = WorkspaceUiState(signedIn = scope != null, assistant = mutable.value.assistant)
        if (visible && scope != null) show(mutable.value.assistant)
        return true
    }

    fun show(assistant: Boolean) {
        visible = true
        val returningFromPicker = pickerHold?.owner == owner && pickerHold != null
        pickerHold?.takeIf { it.owner == owner }?.let { hold ->
            mutable.value = mutable.value.copy(partner = hold.state.partner, draft = hold.state.draft,
                attachment = hold.state.attachment, editImage = hold.state.editImage, uncertainSend = hold.state.uncertainSend)
            pendingSend = hold.pending
        }
        mutable.value = mutable.value.copy(assistant = assistant, signedIn = owner != null)
        if (owner == null) return
        // Do not race a returned destination FD with an automatic Ping refresh.
        if (returningFromPicker || pickerResultInFlight || mutable.value.busy) return
        if (assistant) status(refreshIfDue = true) else if (mutable.value.partner != null) loadMessages() else loadContacts()
    }

    fun hide(discardPicker: Boolean = false) {
        visible = false
        if (discardPicker) pickerHold = null
        if (pickerHold == null) pickerResultInFlight = false
        invalidate()
        // Keep no readable transcript, picked URI or draft in a hidden UI.
        mutable.value = WorkspaceUiState(signedIn = owner != null, assistant = mutable.value.assistant)
    }

    fun close() { hide(discardPicker = true); owner = null; coroutine.cancel() }

    /** Explicit native picker lease retains only scoped draft data in memory. */
    fun beginPicker(): Long {
        val ticket = ++pickerSequence
        val scopedOwner = owner ?: return ticket
        val draftOnly = WorkspaceUiState(assistant = mutable.value.assistant, partner = mutable.value.partner,
            draft = mutable.value.draft, attachment = mutable.value.attachment, editImage = mutable.value.editImage,
            uncertainSend = mutable.value.uncertainSend)
        pickerHold = PickerHold(ticket, scopedOwner, draftOnly, pendingSend)
        pickerResultInFlight = true
        return ticket
    }

    fun finishPicker(ticket: Long): Boolean {
        val hold = pickerHold?.takeIf { it.ticket == ticket && it.owner == owner } ?: return false
        mutable.value = mutable.value.copy(partner = hold.state.partner, draft = hold.state.draft,
            attachment = hold.state.attachment, editImage = hold.state.editImage, uncertainSend = hold.state.uncertainSend)
        pendingSend = hold.pending
        pickerHold = null
        return true
    }

    fun resumeAfterPicker() {
        pickerResultInFlight = false
        if (!visible || owner == null) return
        if (mutable.value.assistant) status() else if (mutable.value.partner != null) loadMessages() else loadContacts()
    }
    private fun invalidate() {
        epoch++
        coroutine.coroutineContext.cancelChildren()
        requests.toList().forEach(client::cancelWorkspace)
        requests.clear()
        textReads.clear()
        imageBuffers.values.forEach { it.fill(0) }; imageBuffers.clear()
        pendingSend = null
    }

    private fun command(input: JSONObject, source: ParcelFileDescriptor? = null, destination: ParcelFileDescriptor? = null,
        foreground: Boolean = true, onFailure: (() -> Unit)? = null, result: (JSONObject) -> Unit = {}) {
        if (!visible || owner == null) { runCatching { source?.close() }; runCatching { destination?.close() }; return }
        val request = ++sequence
        val expected = epoch
        requests += request
        if (foreground) mutable.value = mutable.value.copy(busy = true, problem = null, saved = false)
        val admitted = try {
            client.executeWorkspace(request, input.toString(), source, destination) { code, value ->
                if (!visible || expected != epoch || request !in requests) return@executeWorkspace
                if (code == "progress") { value?.let(::progress); return@executeWorkspace }
                requests -= request
                if (foreground) mutable.value = mutable.value.copy(busy = false, streaming = false)
                if (code == "ok" && value != null) result(value) else {
                    mutable.value = mutable.value.copy(problem = code, streaming = false,
                        uncertainSend = pendingSend != null && input.optString("action") == "ping_send"
                            && code in setOf("network_unavailable", "unavailable", "cancelled"))
                    onFailure?.invoke()
                    if (code in setOf("not_signed_in", "access_denied")) {
                        mutable.value = mutable.value.copy(messages = emptyList(), pingMessages = emptyList(), contacts = emptyList())
                    }
                    if (input.optString("action") in setOf("chat", "edit_image")) {
                        // A transport failure can follow many successful deltas.
                        // Recover their complete authoritative text, not just the
                        // truncated Binder progress preview, without resending.
                        command(JSONObject().put("action", "status"), foreground = false) { status ->
                            acceptStatus(status)
                            loadTranscript(status)
                            mutable.value = mutable.value.copy(problem = code)
                        }
                    }
                }
            }
        } finally { runCatching { source?.close() }; runCatching { destination?.close() } }
        if (!admitted) {
            requests -= request
            mutable.value = mutable.value.copy(busy = false, streaming = false, problem = "unavailable")
            onFailure?.invoke()
        }
    }

    private fun status(refreshIfDue: Boolean = false) {
        command(JSONObject().put("action", "status")) { value ->
            acceptStatus(value)
            // Restore the cached, complete transcript first. Refresh is best effort
            // and must not make an unreachable WordPress server block direct AI.
            loadTranscript(value) { if (refreshIfDue && value.optBoolean("refresh_due")) refresh() }
        }
    }

    fun refresh() {
        command(JSONObject().put("action", if (mutable.value.assistant) "refresh" else "ping_contacts")) { value ->
            if (mutable.value.assistant) { acceptStatus(value); loadTranscript(value) } else acceptContacts(value, false)
        }
    }

    fun clearConversation() {
        command(JSONObject().put("action", "clear")) { acceptStatus(it); mutable.value = mutable.value.copy(messages = emptyList()) }
    }

    fun draft(value: String) {
        if (pendingSend != null && (value != pendingSend?.text)) pendingSend = null
        mutable.value = mutable.value.copy(draft = value.take(32768), uncertainSend = false)
    }
    fun editImage(value: Boolean) { mutable.value = mutable.value.copy(editImage = value) }
    fun removeAttachment() { pendingSend = null; mutable.value = mutable.value.copy(attachment = null, editImage = false, uncertainSend = false) }

    fun chooseAttachment(context: Context, uri: Uri) {
        val expected = epoch
        coroutine.launch {
            val file = withContext(Dispatchers.IO) {
                runCatching {
                    val resolver = context.applicationContext.contentResolver
                    var name = "attachment"
                    var size = -1L
                    resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                        if (c.moveToFirst()) {
                            c.getColumnIndex(OpenableColumns.DISPLAY_NAME).takeIf { it >= 0 }?.let { name = c.getString(it) ?: name }
                            c.getColumnIndex(OpenableColumns.SIZE).takeIf { it >= 0 }?.let { if (!c.isNull(it)) size = c.getLong(it) }
                        }
                    }
                    WorkspaceAttachment(uri, WorkspaceBounds.utf8Prefix(name, 180), resolver.getType(uri) ?: "application/octet-stream", size)
                }.getOrNull()
            }
            if (!visible || expected != epoch) return@launch
            val max = if (mutable.value.assistant) 32L * 1024 * 1024 else 16L * 1024 * 1024
            if (file == null || file.size > max || (mutable.value.assistant && file.mime !in setOf("image/png", "image/jpeg", "image/webp", "application/pdf"))) {
                resumeAfterPicker()
                mutable.value = mutable.value.copy(problem = "invalid_file"); return@launch
            }
            pendingSend = null
            mutable.value = mutable.value.copy(attachment = file, problem = null, uncertainSend = false)
            resumeAfterPicker()
        }
    }

    fun submit(context: Context) {
        val state = mutable.value
        if (state.busy || (state.draft.isBlank() && state.attachment == null) || (!state.assistant && state.partner == null)) return
        val text = state.draft
        val file = state.attachment
        val assistant = state.assistant
        val editing = state.editImage
        val send = if (!assistant) pendingSend?.takeIf { it.recipient == state.partner?.id && it.text == text && it.file == file }
            ?: PendingSend(state.partner!!.id, text, file, UUID.randomUUID().toString()).also { pendingSend = it } else null
        val expected = epoch
        mutable.value = state.copy(busy = true, problem = null, saved = false)
        coroutine.launch {
            withDescriptor(context, file?.uri, "r") { fd ->
                if (!visible || expected != epoch) { return@withDescriptor }
                if (file != null && fd == null) { mutable.value = mutable.value.copy(busy = false, problem = "invalid_file"); return@withDescriptor }
                val input = JSONObject().put("action", if (assistant) { if (editing) "edit_image" else "chat" } else "ping_send")
                if (assistant) input.put("text", text) else input.put("message", text).put("recipient_id", send!!.recipient).put("request_id", send.uuid)
                file?.let { input.put("name", it.name).put("mime", it.mime) }
                if (input.toString().toByteArray(Charsets.UTF_8).size > 32768) {
                    mutable.value = mutable.value.copy(busy = false, problem = "too_large"); return@withDescriptor
                }
                mutable.value = mutable.value.copy(streaming = assistant)
                command(input, source = fd) { result ->
                    if (assistant) {
                        mutable.value = mutable.value.copy(draft = "", attachment = null, editImage = false)
                        if (!result.optBoolean("complete", true)) mutable.value = mutable.value.copy(problem = "incomplete_response")
                        status()
                    } else {
                        pendingSend = null
                        mutable.value = mutable.value.copy(draft = "", attachment = null, uncertainSend = false)
                        loadMessages()
                    }
                }
            }
        }
    }

    fun stop() {
        coroutine.coroutineContext.cancelChildren()
        requests.toList().forEach(client::cancelWorkspace)
        requests.clear()
        imageBuffers.values.forEach { it.fill(0) }; imageBuffers.clear()
        mutable.value = mutable.value.copy(busy = false, streaming = false, problem = "cancelled", uncertainSend = pendingSend != null && !mutable.value.assistant)
        if (mutable.value.assistant) status()
    }

    private fun progress(value: JSONObject) {
        when (value.optString("kind")) {
            "status" -> acceptStatus(value)
            "progress" -> {
                val id = value.optLong("id")
                val delta = value.optString("delta")
                if (id > 0 && delta.isNotEmpty()) {
                    val old = mutable.value.messages.firstOrNull { it.id == id } ?: WorkspaceMessage(id, "assistant", complete = false)
                    val parts = old.parts.toMutableList()
                    if (parts.isNotEmpty() && parts.last().length + delta.length <= 12000) parts[parts.lastIndex] = parts.last() + delta else parts += delta
                    val rows = mutable.value.messages.filterNot { it.id == id } + old.copy(parts = parts, complete = false)
                    mutable.value = mutable.value.copy(messages = rows.takeLast(32), streaming = true)
                }
            }
        }
    }

    private fun acceptStatus(value: JSONObject) {
        val rows = value.optJSONArray("messages")
        val current = mutable.value.messages.associateBy { it.id }
        val messages = if (rows == null) mutable.value.messages else (0 until rows.length()).mapNotNull { i ->
            rows.optJSONObject(i)?.let { row ->
                val id = row.optLong("id")
                (current[id] ?: WorkspaceMessage(id, row.optString("role"))).copy(complete = row.optBoolean("complete"), hasImage = row.optBoolean("image"))
            }
        }
        mutable.value = mutable.value.copy(configured = value.optBoolean("configured"), provider = value.optString("provider").takeUnless { it == "null" }.orEmpty(),
            model = value.optString("model").takeUnless { it == "null" }.orEmpty(), messages = messages)
    }

    private fun loadTranscript(value: JSONObject, done: () -> Unit = {}) {
        val array = value.optJSONArray("messages") ?: run { done(); return }
        val rows = (0 until array.length()).mapNotNull { array.optJSONObject(it) }
        val live = rows.map { it.optLong("id") }.toSet()
        textReads.keys.retainAll(live)
        val previews = rows.filter { it.optBoolean("image") }.takeLast(2).map { it.optLong("id") }.toSet()
        val changed = rows.filter { row -> textReads[row.optLong("id")] != (row.optInt("bytes") to row.optBoolean("complete")) }
        fun next(index: Int) {
            if (index < changed.size) {
                val id = changed[index].optLong("id")
                readMessage(id, id in previews) { next(index + 1) }
            } else done()
        }
        next(0)
    }

    /** Always collect every native UTF-8 slice; streaming deltas are only a preview. */
    private fun readMessage(id: Long, preview: Boolean = false, done: () -> Unit = {}) {
        val parts = mutableListOf<String>()
        var total = 0
        fun part(offset: Long) {
            command(JSONObject().put("action", "read").put("id", id).put("offset", offset), foreground = false) { value ->
                val text = value.optString("text")
                total += text.toByteArray(Charsets.UTF_8).size
                if (value.optLong("id") != id || value.optLong("offset") != offset || total > 2 * 1024 * 1024) {
                    mutable.value = mutable.value.copy(problem = "invalid_response"); return@command
                }
                parts += text
                if (!value.isNull("next_offset")) {
                    val next = value.optLong("next_offset")
                    if (next <= offset) { mutable.value = mutable.value.copy(problem = "invalid_response"); return@command }
                    part(next)
                } else {
                    mutable.value = mutable.value.copy(messages = mutable.value.messages.map { if (it.id == id) it.copy(parts = parts.toList(), complete = value.optBoolean("complete")) else it })
                    textReads[id] = total to value.optBoolean("complete")
                    if (preview && mutable.value.messages.any { it.id == id && it.hasImage && it.image == null }) collectPreview(id, false, done) else done()
                }
            }
        }
        part(0)
    }


    fun loadContacts(older: Boolean = false) {
        val input = JSONObject().put("action", "ping_contacts")
        if (older) mutable.value.previousContacts?.let { input.put("before_id", it) }
        command(input) { acceptContacts(it, older) }
    }

    private fun acceptContacts(result: JSONObject, append: Boolean) {
        val value = result.optJSONObject("value") ?: return
        val array = value.optJSONArray("data") ?: return
        val contacts = (0 until array.length()).mapNotNull { i -> array.optJSONObject(i)?.let { PingContact(it.optLong("id"), it.optString("name")) } }
        mutable.value = mutable.value.copy(contacts = ((if (append) mutable.value.contacts else emptyList()) + contacts).distinctBy { it.id }.takeLast(200),
            previousContacts = value.optLong("next_before_id").takeIf { it > 0 })
    }

    fun search(term: String) {
        if (term.isBlank()) { loadContacts(); return }
        command(JSONObject().put("action", "ping_search").put("term", term.take(128))) { acceptContacts(it, false) }
    }

    fun selectPartner(contact: PingContact) {
        stop()
        pendingSend = null
        mutable.value = mutable.value.copy(partner = contact, pingMessages = emptyList(), previousMessages = null, draft = "", attachment = null, problem = null)
        loadMessages()
    }
    fun backContacts() { stop(); pendingSend = null; mutable.value = mutable.value.copy(partner = null, pingMessages = emptyList(), draft = "", attachment = null, problem = null); loadContacts() }

    fun loadMessages(older: Boolean = false) {
        val partner = mutable.value.partner ?: return
        val input = JSONObject().put("action", "ping_messages").put("partner_id", partner.id)
        if (older) mutable.value.previousMessages?.let { input.put("before_id", it) }
        command(input) { result ->
            val value = result.optJSONObject("value") ?: return@command
            val data = value.optJSONArray("data") ?: return@command
            if (!older) onMessages()
            val old = mutable.value.pingMessages
            val expected = epoch
            mutable.value = mutable.value.copy(busy = true)
            coroutine.launch {
                val rows = withContext(Dispatchers.Default) {
                    val existingImages = old.associate { it.id to it.image }
                    val incoming = (0 until data.length()).mapNotNull { i -> data.optJSONObject(i)?.let { message ->
                        val file = message.optJSONObject("attachment")?.let { a -> PingFile(a.optLong("id"), a.optString("name"), a.optString("mime"), a.optLong("size"), a.has("download_path")) }
                        val text = message.optString("content")
                        PingMessage(message.optLong("id"), WorkspaceBounds.textBlocks(text), text.toByteArray(Charsets.UTF_8).size,
                            message.optBoolean("is_mine"), file, message.optString("ai_status") in setOf("queued", "pending"), existingImages[message.optLong("id")])
                    } }
                    WorkspaceBounds.boundedRows((incoming + if (older) old else emptyList()).distinctBy { it.id }) { it.textBytes }
                }
                if (!visible || epoch != expected || mutable.value.partner?.id != partner.id) return@launch
                mutable.value = mutable.value.copy(busy = false, pingMessages = rows,
                    previousMessages = value.optLong("next_before_id").takeIf { it > 0 })
                val previews = rows.filter { it.attachment?.downloadable == true && it.attachment.mime.startsWith("image/") && it.image == null }.takeLast(2)
                fun preview(index: Int) { if (index < previews.size && !mutable.value.busy) collectPreview(previews[index].id, true) { preview(index + 1) } }
                preview(0)
            }
        }
    }

    private fun decodePreview(encoded: ByteArray): ImageBitmap? {
        val dimensions = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(encoded, 0, encoded.size, dimensions)
        val sample = WorkspaceBounds.imageSample(dimensions.outWidth, dimensions.outHeight) ?: return null
        val options = BitmapFactory.Options().apply { inSampleSize = sample }
        return BitmapFactory.decodeByteArray(encoded, 0, encoded.size, options)?.asImageBitmap()
    }

    /** One exact-sized binary buffer; no growing buffers or second full-size copy. */
    private fun collectPreview(id: Long, ping: Boolean, done: () -> Unit) {
        var target: ByteArray? = null
        val expected = epoch
        fun wipe() { target?.fill(0); target = null; imageBuffers.remove(id)?.fill(0) }
        fun reject() { wipe(); mutable.value = mutable.value.copy(problem = "invalid_response") }
        fun part(offset: Long) {
            val action = if (ping) "ping_attachment" else "image"
            command(JSONObject().put("action", action).put("id", id).put("offset", offset), foreground = ping, onFailure = ::wipe) { result ->
                val value = if (ping) result.optJSONObject("value") else result
                if (value == null) { reject(); return@command }
                val total = if (ping) value.optJSONObject("attachment")?.optLong("size") ?: -1 else value.optLong("total")
                val limit = if (ping) 16L * 1024 * 1024 else 32L * 1024 * 1024
                if (total !in 1..limit || value.optLong("offset") != offset || offset !in 0 until total) { reject(); return@command }
                if (target == null) target = ByteArray(total.toInt()).also { imageBuffers[id] = it }
                val output = target ?: return@command
                val bytes = runCatching { Base64.decode(value.getString(if (ping) "data_base64" else "data"), Base64.NO_WRAP) }.getOrNull()
                if (output.size.toLong() != total || bytes == null || bytes.isEmpty() || bytes.size > 65536 || offset + bytes.size > total) {
                    bytes?.fill(0); reject(); return@command
                }
                bytes.copyInto(output, offset.toInt())
                val end = offset + bytes.size
                bytes.fill(0)
                val eof = if (ping) value.optBoolean("eof") else value.isNull("next_offset")
                if (!eof) {
                    if (value.optLong("next_offset") != end || end >= total) { reject(); return@command }
                    part(end)
                } else {
                    if (end != total) { reject(); return@command }
                    imageBuffers.remove(id); target = null
                    coroutine.launch {
                        val image = try { withContext(Dispatchers.Default) { decodePreview(output) } } finally { output.fill(0) }
                        if (visible && expected == epoch) {
                            if (ping) {
                                val keep = mutable.value.pingMessages.lastOrNull { it.id != id && it.image != null }?.id
                                mutable.value = mutable.value.copy(pingMessages = mutable.value.pingMessages.map { if (it.id == id) it.copy(image = image) else if (it.id == keep) it else it.copy(image = null) })
                            } else {
                                val keep = mutable.value.messages.lastOrNull { it.id != id && it.image != null }?.id
                                mutable.value = mutable.value.copy(messages = mutable.value.messages.map { if (it.id == id) it.copy(image = image) else if (it.id == keep) it else it.copy(image = null) })
                            }
                            done()
                        }
                    }
                }
            }
        }
        part(0)
    }

    /** Own the descriptor outside withContext: cancellation during a provider open
     * must close a returned FD even if its value never reaches the Main caller. */
    private suspend fun withDescriptor(context: Context, uri: Uri?, mode: String, block: (ParcelFileDescriptor?) -> Unit) {
        var opened: ParcelFileDescriptor? = null
        try {
            if (uri != null) withContext(Dispatchers.IO) {
                opened = runCatching { context.applicationContext.contentResolver.openFileDescriptor(uri, mode) }.getOrNull()
            }
            block(opened)
        } finally { runCatching { opened?.close() } }
    }

    fun save(context: Context, uri: Uri, id: Long, generatedImage: Boolean) {
        val expected = epoch
        coroutine.launch {
            withDescriptor(context, uri, "wt") { fd ->
                if (!visible || expected != epoch) return@withDescriptor
                if (fd == null) { resumeAfterPicker(); mutable.value = mutable.value.copy(problem = "invalid_file"); return@withDescriptor }
                command(JSONObject().put("action", if (generatedImage) "image" else "ping_attachment").put("id", id).put("offset", 0), destination = fd,
                    onFailure = { val problem = mutable.value.problem; resumeAfterPicker(); mutable.value = mutable.value.copy(problem = problem) }) {
                    resumeAfterPicker()
                    mutable.value = mutable.value.copy(saved = it.optString("kind") == "saved")
                }
            }
        }
    }
}
