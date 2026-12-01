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
import net.aptist.loft.core.generated.WpVaultSummary
import net.aptist.loft.core.generated.WpVaultFolder
import net.aptist.loft.core.generated.WpVaultFolderPage
import net.aptist.loft.core.generated.WpVaultCacheStatus
import net.aptist.loft.core.generated.WpVaultTotp
import net.aptist.loft.service.CoreServiceClient
import net.aptist.loft.service.HubResult
import org.json.JSONObject
import java.io.IOException

internal data class MyVaultDisplay(
    val page: WpVaultPage? = null,
    val cache: WpVaultCacheStatus? = null,
    val offline: Boolean = false,
    val syncBusy: Boolean = false,
    val syncProblem: String? = null,
    val records: List<WpVaultSummary> = emptyList(),
    val recordOffset: ULong = 0uL,
    val previousCursor: String? = null,
    val nextCursor: String? = null,
    val loadingNext: Boolean = false,
    val loadingPrevious: Boolean = false,
    val feedProblem: String? = null,
    val feedProblemPrevious: Boolean = false,
    val folders: List<WpVaultFolder> = emptyList(),
    val folderOffset: ULong = 0uL,
    val folderRevision: String? = null,
    val folderPreviousCursor: String? = null,
    val folderNextCursor: String? = null,
    val foldersBusy: Boolean = false,
    val foldersProblem: String? = null,
    val foldersProblemPrevious: Boolean = false,
    val selectedFolder: String = "all",
    val selectedFolderName: String? = null,
    val itemFolders: List<WpVaultFolder> = emptyList(),
    val itemFolderPreviousCursor: String? = null,
    val itemFolderNextCursor: String? = null,
    val itemFoldersBusy: Boolean = false,
    val itemFoldersProblem: String? = null,
    val itemFoldersProblemPrevious: Boolean = false,
    val itemUnfiled: Boolean = false,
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
    fun local(id: Long, input: String, receive: (String, HubResult?) -> Unit): Boolean = false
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
            override fun local(id: Long, input: String, receive: (String, HubResult?) -> Unit) =
                client.executeMyVault(id, input, receive)
            override fun cancel(id: Long) = client.cancelHub(id)
        }, scope, snapshot,
    )
    private val mutable = MutableStateFlow(MyVaultDisplay())
    val state: StateFlow<MyVaultDisplay> = mutable
    private var activation: Pair<Long, String>? = null
    private var generation = 0L
    private var request = 1L shl 60
    private var pending: Long? = null
    private var pendingAction: HubAction? = null
    private var buffer: ByteArray? = null
    private var cacheRequest: Long? = null
    private var totpRequest: Long? = null
    private var syncAfterRefresh = false
    private var lastReconnect = 0L
    private val recordWindow = MyVaultPageWindow<WpVaultSummary> { it.id }
    private val folderWindow = MyVaultPageWindow<WpVaultFolder> { it.key }
    private var folderFailureDirection = VaultPageDirection.FIRST
    private var itemFolderFailureDirection = VaultPageDirection.FIRST
    var editorOpen: Boolean = false
        private set
    fun setEditorOpen(value: Boolean) { editorOpen = value }

    fun isActive(epoch: Long, owner: String?): Boolean = owner != null && activation == (epoch to owner)

    fun activate(epoch: Long?, owner: String?) {
        val next = if (epoch != null && owner != null) epoch to owner else null
        if (activation == next) return
        clear()
        activation = next
        if (next != null) loadCacheStatus()
    }

    fun clear() {
        editorOpen = false
        pending?.let(transport::cancel)
        pending = null
        cacheRequest?.let(transport::cancel); cacheRequest = null
        totpRequest?.let(transport::cancel); totpRequest = null
        syncAfterRefresh = false
        generation++
        buffer?.fill(0); buffer = null
        mutable.value.document?.clear()
        recordWindow.clear(); folderWindow.clear()
        mutable.value = MyVaultDisplay()
        activation = null
    }

    fun refresh() {
        if (activation == null || pending != null) return
        clearVisibleRecord()
        recordWindow.clear(); folderWindow.clear()
        val old = mutable.value
        val offline = old.cache?.offline == true
        mutable.value = MyVaultDisplay(writeEnabled = old.writeEnabled && !offline, savedGeneration = old.savedGeneration,
            cache = old.cache, offline = offline, syncProblem = old.syncProblem,
            busy = true, foldersBusy = true)
        loadFolderPage(null, VaultPageDirection.FIRST, loadInitialRecords = true)
    }

    fun selectFolder(key: String) {
        val current = mutable.value
        if (activation == null || editorOpen || current.creating || key == current.selectedFolder || folderWindow.revision == null) return
        val row = current.folders.find { it.key == key }
        if (key !in setOf("all", "unfiled", "archived") && row?.filterable != true) return
        if (pending != null) {
            // A deliberate filter selection replaces only outstanding reads. Edits/toggles
            // disable their navigation controls; they cannot be retargeted to another folder.
            if (current.document != null || current.title != null || pendingAction != HubAction.WP_VAULT_LIST) return
            pending?.let(transport::cancel); pending = null; generation++
        }
        clearVisibleRecord()
        recordWindow.clear()
        mutable.value = mutable.value.copy(page = null, document = null, title = null, metadata = false,
            recordId = null, itemFolders = emptyList(), itemUnfiled = false,
            itemFolderPreviousCursor = null, itemFolderNextCursor = null, itemFoldersProblem = null,
            records = emptyList(), recordOffset = 0uL,
            previousCursor = null, nextCursor = null, selectedFolder = key, selectedFolderName = row?.name,
            busy = true, loadingNext = false, loadingPrevious = false, foldersBusy = false,
            itemFoldersBusy = false, feedProblem = null, problem = null)
        loadRecordPage(null, VaultPageDirection.FIRST)
    }

    fun loadNextPage() = loadRecordEdge(VaultPageDirection.NEXT)
    fun loadPreviousPage() = loadRecordEdge(VaultPageDirection.PREVIOUS)
    fun retryNextPage() = loadRecordEdge(VaultPageDirection.NEXT, retry = true)
    fun retryPreviousPage() = loadRecordEdge(VaultPageDirection.PREVIOUS, retry = true)

    private fun loadRecordEdge(direction: VaultPageDirection, retry: Boolean = false) {
        val current = mutable.value
        if (activation == null || pending != null || current.busy || current.title != null || current.creating ||
            (!retry && current.feedProblem != null)) return
        val cursor = if (direction == VaultPageDirection.NEXT) current.nextCursor else current.previousCursor
        if (cursor == null) return
        mutable.value = current.copy(busy = true, loadingNext = direction == VaultPageDirection.NEXT,
            loadingPrevious = direction == VaultPageDirection.PREVIOUS, feedProblem = null)
        loadRecordPage(cursor, direction)
    }

    private fun loadRecordPage(cursor: String?, direction: VaultPageDirection) {
        val folder = mutable.value.selectedFolder
        val input = JSONObject().put("folder", folder).also { if (cursor != null) it.put("cursor", cursor) }
        submit(HubAction.WP_VAULT_LIST, input, onFailure = { code ->
            if (!failSource(code)) mutable.value = mutable.value.copy(busy = false, loadingNext = false,
                loadingPrevious = false, feedProblem = code, feedProblemPrevious = direction == VaultPageDirection.PREVIOUS)
        }) { result ->
            val page = result?.vaultPage ?: throw IOException()
            val projected = if (mutable.value.offline && folder == "archived") page.copy(folder = folder) else page
            if (projected.folder != folder) throw IOException()
            recordWindow.accept(page.revision, page.offset, page.items, page.total, page.previousCursor, page.cursor, direction)
            mutable.value = mutable.value.copy(page = projected, records = recordWindow.rows, recordOffset = recordWindow.offset,
                previousCursor = recordWindow.previous, nextCursor = recordWindow.next, busy = false,
                loadingNext = false, loadingPrevious = false, feedProblem = null, problem = null)
            if (syncAfterRefresh && !mutable.value.offline) { syncAfterRefresh = false; syncOffline() }
        }
    }

    fun loadNextFolders() = loadFolderEdge(VaultPageDirection.NEXT)
    fun loadPreviousFolders() = loadFolderEdge(VaultPageDirection.PREVIOUS)
    fun retryFolders() {
        if (folderFailureDirection == VaultPageDirection.FIRST) refresh()
        else loadFolderEdge(folderFailureDirection, retry = true)
    }

    private fun loadFolderEdge(direction: VaultPageDirection, retry: Boolean = false) {
        val current = mutable.value
        if (activation == null || pending != null || current.busy || (!retry && current.foldersProblem != null)) return
        val cursor = if (direction == VaultPageDirection.NEXT) current.folderNextCursor else current.folderPreviousCursor
        if (cursor == null) return
        mutable.value = current.copy(busy = true, foldersBusy = true, foldersProblem = null)
        loadFolderPage(cursor, direction)
    }

    private fun loadFolderPage(cursor: String?, direction: VaultPageDirection, loadInitialRecords: Boolean = false) {
        val input = JSONObject().also { if (cursor != null) it.put("cursor", cursor) }
        submit(HubAction.WP_VAULT_FOLDERS, input, onFailure = { code ->
            folderFailureDirection = direction
            if (loadInitialRecords && tryOffline(code)) return@submit
            if (!failSource(code)) {
                mutable.value = mutable.value.copy(busy = false, foldersBusy = false, foldersProblem = code,
                    foldersProblemPrevious = direction == VaultPageDirection.PREVIOUS)
                // An older server can still serve its complete All records reader. Folder
                // capability is shown as unavailable; no names or filtered success is invented.
                if (loadInitialRecords && code in setOf("not_found", "unsupported")) {
                    mutable.value = mutable.value.copy(busy = true)
                    loadRecordPage(null, VaultPageDirection.FIRST)
                }
            }
        }) { result ->
            val page = result?.vaultFolders ?: throw IOException()
            if (page.id != null) throw IOException()
            folderWindow.accept(page.revision, page.offset, page.folders, page.total, page.previousCursor, page.cursor, direction)
            mutable.value = mutable.value.copy(folders = folderWindow.rows, folderOffset = folderWindow.offset,
                folderRevision = page.revision,
                folderPreviousCursor = folderWindow.previous, folderNextCursor = folderWindow.next,
                busy = false, foldersBusy = false, foldersProblem = null)
            if (loadInitialRecords) {
                mutable.value = mutable.value.copy(busy = true)
                loadRecordPage(null, VaultPageDirection.FIRST)
            }
        }
    }

    fun loadNextItemFolders() = loadItemFolderEdge(VaultPageDirection.NEXT)
    fun loadPreviousItemFolders() = loadItemFolderEdge(VaultPageDirection.PREVIOUS)
    fun retryItemFolders() = loadItemFolderEdge(itemFolderFailureDirection, retry = true)

    private fun loadItemFolderEdge(direction: VaultPageDirection, retry: Boolean = false) {
        val current = mutable.value
        if (activation == null || pending != null || current.busy || (!retry && current.itemFoldersProblem != null)) return
        val cursor = when (direction) {
            VaultPageDirection.FIRST -> null
            VaultPageDirection.NEXT -> current.itemFolderNextCursor ?: return
            VaultPageDirection.PREVIOUS -> current.itemFolderPreviousCursor ?: return
        }
        loadItemFolderPage(cursor, direction)
    }

    private fun loadItemFolderPage(cursor: String?, direction: VaultPageDirection) {
        val id = mutable.value.recordId ?: return
        val input = JSONObject().put("id", id).also { if (cursor != null) it.put("cursor", cursor) }
        mutable.value = mutable.value.copy(busy = true, itemFoldersBusy = true, itemFoldersProblem = null)
        submit(HubAction.WP_VAULT_ITEM_FOLDERS, input, preserveDocument = true, onFailure = { code ->
            itemFolderFailureDirection = direction
            if (!failSource(code)) mutable.value = mutable.value.copy(busy = false, itemFoldersBusy = false,
                itemFoldersProblem = code, itemFoldersProblemPrevious = direction == VaultPageDirection.PREVIOUS)
        }) { result ->
            val page = result?.vaultFolders ?: throw IOException()
            if (page.id != id || page.revision != mutable.value.page?.revision) throw IOException()
            mutable.value = mutable.value.copy(itemFolders = page.folders, itemUnfiled = page.unfiled,
                itemFolderPreviousCursor = page.previousCursor, itemFolderNextCursor = page.cursor,
                busy = false, itemFoldersBusy = false, itemFoldersProblem = null)
        }
    }

    private fun clearVisibleRecord() {
        totpRequest?.let(transport::cancel); totpRequest = null
        buffer?.fill(0); buffer = null
        mutable.value.document?.clear()
    }

    private fun failSource(code: String): Boolean {
        if (code !in setOf("session_expired", "not_signed_in", "access_denied", "stale_request")) return false
        recordWindow.clear(); folderWindow.clear(); clearVisibleRecord()
        val current = mutable.value
        mutable.value = MyVaultDisplay(writeEnabled = current.writeEnabled && code == "stale_request",
            savedGeneration = current.savedGeneration, problem = code, feedProblem = code)
        return true
    }

    fun closeRecord() {
        pending?.let(transport::cancel); pending = null; generation++
        clearVisibleRecord()
        mutable.value = mutable.value.copy(document = null, title = null, metadata = false, recordId = null,
            creating = false, busy = false, problem = null, writeBlocked = false, itemFolders = emptyList(),
            itemFolderPreviousCursor = null, itemFolderNextCursor = null, itemFoldersBusy = false,
            itemFoldersProblem = null, itemUnfiled = false)
    }

    fun open(id: String?, title: String) {
        if (activation == null || pending != null || mutable.value.page == null) return
        closeRecord()
        mutable.value = mutable.value.copy(title = title, metadata = id == null, recordId = id, creating = false, busy = true)
        chunk(id, 0)
    }

    fun setReadOnly(readOnly: Boolean) {
        if (activation == null || mutable.value.offline) return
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
        if (activation == null || pending != null || mutable.value.offline || !mutable.value.writeEnabled || mutable.value.page == null) return
        closeRecord()
        mutable.value = mutable.value.copy(creating = true, title = "", recordId = null)
    }

    fun save(operationId: String, changesJson: String, creating: Boolean) {
        val current = mutable.value
        if (activation == null || pending != null || current.offline || current.busy || !current.writeEnabled || current.writeBlocked ||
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
            syncAfterRefresh = mutable.value.cache?.available == true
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
                        else {
                            mutable.value = mutable.value.copy(document = document, busy = false)
                            if (id != null) loadItemFolderPage(null, VaultPageDirection.FIRST)
                        }
                    }
                }
            } finally { chunk.data.fill(0) }
        }
    }

    private fun loadCacheStatus() {
        val epoch = generation
        val id = ++request
        cacheRequest = id
        val accepted = transport.local(id, "{\"action\":\"status\"}") reply@{ code, result ->
            if (cacheRequest != id || generation != epoch || activation == null) return@reply
            cacheRequest = null
            result?.snapshot?.let(snapshot)
            if (code == "ok") mutable.value = mutable.value.copy(cache = result?.vaultCache)
            refresh()
        }
        if (!accepted && cacheRequest == id) { cacheRequest = null; refresh() }
    }

    private fun tryOffline(code: String): Boolean {
        val current = mutable.value
        if (current.offline || current.cache?.available != true || code !in setOf("network_unavailable", "unavailable", "session_expired")) return false
        clearVisibleRecord(); recordWindow.clear(); folderWindow.clear()
        mutable.value = MyVaultDisplay(cache = current.cache, offline = true,
            savedGeneration = current.savedGeneration, busy = true, foldersBusy = true)
        loadFolderPage(null, VaultPageDirection.FIRST, loadInitialRecords = true)
        return true
    }

    private fun localInput(action: HubAction, input: JSONObject): JSONObject? {
        val result = JSONObject()
        when (action) {
            HubAction.WP_VAULT_LIST -> {
                val archived = input.optString("folder", "all") == "archived"
                result.put("action", "list").put("folder", if (archived) "all" else input.optString("folder", "all"))
                    .put("status", if (archived) "archived" else "active")
            }
            HubAction.WP_VAULT_FOLDERS, HubAction.WP_VAULT_ITEM_FOLDERS -> result.put("action", "folders")
            HubAction.WP_VAULT_ITEM -> result.put("action", "item")
            HubAction.WP_VAULT_METADATA -> result.put("action", "metadata")
            else -> return null
        }
        if (input.has("id")) result.put("id", input.getString("id"))
        val cursor = input.optString("cursor", "")
        if (cursor.isNotEmpty()) {
            if (!cursor.startsWith("offline:")) throw IOException()
            result.put("offset", cursor.removePrefix("offline:").toLong())
        } else if (input.has("offset")) result.put("offset", input.getLong("offset"))
        mutable.value.cache?.revision?.let { result.put("revision", it) }
        return result
    }

    /** Called only for visible page connectivity recovery, never an autonomous background poll. */
    fun onReconnect() {
        val current = mutable.value
        if (activation == null || pending != null || current.busy || editorOpen || current.title != null || current.cache?.available != true || current.cache.offline) return
        val time = System.nanoTime()
        if (lastReconnect != 0L && time - lastReconnect < 30_000_000_000L) return
        lastReconnect = time
        syncOffline()
    }

    fun syncOffline(attempt: Int = 0) {
        val current = mutable.value
        if (activation == null || pending != null || editorOpen || current.title != null || (current.busy && !current.syncBusy)) return
        val epoch = generation
        mutable.value = current.copy(busy = true, syncBusy = true, syncProblem = null)
        submit(HubAction.WP_VAULT_SYNC, JSONObject(), preserveDocument = true, onFailure = { code ->
            if (code in setOf("network_unavailable", "unavailable") && attempt < 2) {
                scope.launch {
                    delay(1000L shl attempt)
                    if (generation == epoch && activation != null && mutable.value.syncBusy) syncOffline(attempt + 1)
                }
            } else mutable.value = mutable.value.copy(busy = false, syncBusy = false, syncProblem = code)
        }) { result ->
            val cache = result?.vaultCache?.takeIf { it.available && !it.syncing } ?: throw IOException()
            mutable.value = mutable.value.copy(cache = cache, busy = false, syncBusy = false, syncProblem = null)
            refresh()
        }
    }

    fun cancelTotp() { totpRequest?.let(transport::cancel); totpRequest = null }

    fun generateTotp(specification: String?, unixSeconds: Long, receive: (WpVaultTotp?) -> Unit): Boolean {
        val current = mutable.value
        val owner = activation ?: return false
        val document = current.document ?: return false
        val record = current.recordId ?: return false
        val revision = current.page?.revision ?: return false
        if (totpRequest != null || current.metadata || current.creating || editorOpen) return false
        val input = JSONObject().put("action", "totp").put("id", record).put("revision", revision).put("unix_seconds", unixSeconds).toString()
        if (specification == null || specification.toByteArray(Charsets.UTF_8).size > 4096) { receive(null); return false }
        val raw = input.dropLast(1) + ",\"specification\":" + specification + "}"
        val id = ++request
        val epoch = generation
        totpRequest = id
        val accepted = transport.local(id, raw) reply@{ code, result ->
            val value = result?.vaultTotp
            if (totpRequest != id || activation != owner || generation != epoch || mutable.value.document !== document) {
                value?.code?.fill(0); return@reply
            }
            totpRequest = null
            if (code == "ok") receive(value) else { value?.code?.fill(0); receive(null) }
        }
        if (!accepted && totpRequest == id) { totpRequest = null; receive(null) }
        return accepted
    }

    private fun submit(action: HubAction, input: JSONObject, attempt: Int = 0, preserveDocument: Boolean = false, rawInput: String? = null, onFailure: ((String) -> Unit)? = null, receive: (HubResult?) -> Unit) {
        val epoch = generation
        val id = ++request
        pending = id
        pendingAction = action
        val reply: (String, HubResult?) -> Unit = reply@{ code, result ->
            if (pending != id || generation != epoch || activation == null) {
                result?.vaultChunk?.data?.fill(0)
                result?.vaultTotp?.code?.fill(0)
                return@reply
            }
            pending = null
            pendingAction = null
            if (code == "busy" && attempt < 4) {
                pending = id
                pendingAction = action
                scope.launch {
                    delay(300)
                    if (pending == id && generation == epoch && activation != null) {
                        pending = null
                        submit(action, input, attempt + 1, preserveDocument, rawInput, onFailure, receive)
                    }
                }
                return@reply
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
                    return@reply
                }
                mutable.value = mutable.value.copy(writeEnabled = account?.vaultWriteEnabled == true && !mutable.value.offline)
            }
            result?.vaultCache?.let { mutable.value = mutable.value.copy(cache = it) }
            if (code != "ok") {
                result?.vaultChunk?.data?.fill(0)
                if (onFailure != null) onFailure(code) else fail(code, preserveDocument)
                return@reply
            }
            try { receive(result) } catch (_: Exception) {
                if (onFailure != null) onFailure("invalid_response") else fail("invalid_response", preserveDocument)
            }
        }
        val local = if (mutable.value.offline) localInput(action, input) else null
        val accepted = if (mutable.value.offline && local != null) transport.local(id, local.toString(), reply)
            else transport.execute(id, action, rawInput ?: input.toString(), reply)
        if (!accepted && pending == id) {
            pending = null
            if (onFailure != null) onFailure("unavailable") else fail("unavailable", preserveDocument)
        }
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
