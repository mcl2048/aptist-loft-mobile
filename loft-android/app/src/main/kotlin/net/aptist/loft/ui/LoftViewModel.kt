package net.aptist.loft.ui

import android.app.Application
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.Settings
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.aptist.loft.foundation.*
import net.aptist.loft.service.*
import net.aptist.loft.core.generated.CoreSnapshot
import net.aptist.loft.core.generated.RoutingMode
import net.aptist.loft.core.generated.ConnectionState
import net.aptist.loft.core.generated.HubAction
import net.aptist.loft.core.generated.HubMailMessage
import net.aptist.loft.core.generated.HubMailPage
import net.aptist.loft.core.generated.HubSnapshot
import net.aptist.loft.core.generated.NodePage
import net.aptist.loft.core.generated.NodeSummary

data class PhysicalFold(val left: Int, val top: Int, val right: Int, val bottom: Int,
    val vertical: Boolean, val separating: Boolean, val occluding: Boolean, val halfOpened: Boolean)
data class UiReceipt(val requestId: Long, val operation: OperationKind, val code: ReceiptCode, val receivedAt: Long)
enum class ServiceAvailability { OPENING, AVAILABLE, UNAVAILABLE }

data class LoftUiState(
    val presentation: PresentationState = PresentationState(),
    val native: SnapshotFrame? = null,
    val availability: ServiceAvailability = ServiceAvailability.OPENING,
    val storageOpenFailure: ReceiptCode? = null,
    val importText: String = "",
    val importConfirmation: Boolean = false,
    val deleteConfirmation: Boolean = false,
    val serverText: String = "",
    val pendingRequest: Long? = null,
    val stopRequest: Long? = null,
    val vpnPermissionPending: Boolean = false,
    val vpnStartPending: Boolean = false,
    val nodePage: NodePage? = null,
    val nodePageOffset: UInt = 0u,
    val nodePageLoading: Boolean = false,
    val nodePageError: ReceiptCode? = null,
    val selectedNodeMetadata: NodeSummary? = null,
    val notice: ReceiptCode? = null,
    val receipts: List<UiReceipt> = emptyList(),
    val apps: List<VisibleApp> = emptyList(),
    val appsLoaded: Boolean = false,
    val appsLoading: Boolean = false,
    val appsError: ReceiptCode? = null,
    val appQuery: String = "",
    val selectedOnly: Boolean = false,
    val appPage: Int = 0,
    val folds: List<PhysicalFold> = emptyList(),
    val theme: ThemeChoice = ThemeChoice.SYSTEM,
    val locale: String = "en",
    val notifications: AppNotificationAccess = AppNotificationAccess(),
    val hub: HubSnapshot? = null,
    val hubBusy: Boolean = false,
    val hubStatus: String? = null,
    val wpLoginStatus: String? = null,
    val wpPvsRequired: Boolean = false,
    val hubBrowserReady: Boolean = false,
    val hubMail: HubMailPage? = null,
    val hubMessage: HubMailMessage? = null,
    val mailReading: MailReading? = null,
    val readingPending: Boolean = false,
    val readingFailed: Boolean = false,
    val mailPageNumber: Int = 1,
    val mailLoadingFolder: MailFolder? = null,
) {
    val canChangeConfiguration: Boolean
        get() = availability == ServiceAvailability.AVAILABLE && storageOpenFailure == null
    override fun toString() = "LoftUiState(<redacted>)"
}

private fun CoreSnapshot.exclusionDraft() = if (routingMode == RoutingMode.EXCLUDE) {
    RoutingDraft.from(true, selectedApps.toSet())
} else RoutingDraft.from(false, emptySet())

class AppearancePreferences(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences("appearance", Context.MODE_PRIVATE)
    fun theme(): ThemeChoice = ThemeChoice.entries.find { it.name == preferences.getString("theme", "SYSTEM") } ?: ThemeChoice.SYSTEM
    fun locale(): String = preferences.getString("locale", "en").takeIf { it in setOf("en", "zh", "ja", "de") } ?: "en"
    fun setTheme(value: ThemeChoice) { preferences.edit().putString("theme", value.name).apply() }
    fun setLocale(value: String) { if (value in setOf("en", "zh", "ja", "de")) preferences.edit().putString("locale", value).apply() }
}

/** All mutable state here is presentation state. Native is a generated Rust receipt. */
class LoftViewModel(application: Application) : AndroidViewModel(application) {
    private val preferences = AppearancePreferences(application)
    private val mutable = MutableStateFlow(LoftUiState(theme = preferences.theme(), locale = preferences.locale()))
    val ui: StateFlow<LoftUiState> = mutable
    private var nextRequest = 0L
    private var pendingOperation: OperationKind? = null
    private val vpnPermission = VpnPermissionDraft()
    private var nextNodeQuery = 0L
    private val hubSnapshotPages = setOf(Page.WELCOME, Page.ACCOUNT, Page.MAIL, Page.TOTP, Page.MY_VAULT, Page.ASSISTANT, Page.PING, Page.NOTES, Page.SETTINGS)
    private var nodeQuery: Long? = null
    private var nodeQueryGeneration: ULong? = null
    private var nodeQueryOffset: UInt? = null
    private var removingNode: String? = null
    private var visible = false
    private var appsJob: Job? = null
    private var appsEpoch = 0L
    private var hubRequest: Long? = null
    private var hubAction: HubAction? = null
    private data class HubIdentity(val origin: String, val issuer: String, val subject: String)
    private var notesDiscoveryAttempt: HubIdentity? = null
    private var browserUrl: String? = null
    private var hubExpiry: Job? = null
    private var wordpressExpiry: Job? = null
    private var pendingExport: HubExport? = null
    private var inboxRefresh: Job? = null
    private var inboxRefreshAccount: MailAccountScope? = null
    private val client = CoreServiceClient(application, ::receivedFrame, ::receivedReceipt, ::serviceLost, ::receivedNodePage, ::receiveNotesSync)
    internal val workspace = net.aptist.loft.ui.workspace.WorkspacePresentation(client, ::refreshHub)
    private val mailReader = MailReader(client, viewModelScope, ::localRequestId, { id, scope ->
        activeMailAccount() == scope && mutable.value.hubMessage?.summary?.id == id
    }) { reading ->
        mutable.value = mutable.value.copy(mailReading = reading, readingPending = false, readingFailed = reading == null)
    }
    private fun localRequestId(): Long = Math.addExact(nextRequest, 1L).also { nextRequest = it }
    private var awaitingEntry: Page? = null

    private fun acknowledgeEntry(page: Page) {
        awaitingEntry = null
        if (page !in setOf(Page.MAIL, Page.PING) || mutable.value.presentation.navigation.page != page) return
        val snapshot = mutable.value.hub
        if (!visible || snapshot == null) { awaitingEntry = page; return }
        val item = snapshot.messageIndicators.singleOrNull { it.moduleId == page.module.stableId && it.pendingCount > 0u } ?: return
        val input = org.json.JSONObject().put("module", item.moduleId).put("scope", item.scopeId)
            .put("revision", item.revision.toString()).toString()
        client.hubCall(localRequestId(), "MESSAGE_ACK", input) { code, result ->
            val state = mutable.value
            val current = state.hub ?: return@hubCall
            if (current.messageIndicators.none { it.moduleId == item.moduleId && it.scopeId == item.scopeId && it.revision == item.revision }) return@hubCall
            if (code == "ok" && result != null && result.snapshot.generation == current.generation &&
                result.snapshot.wpAccount?.generation == current.wpAccount?.generation) {
                if (current.messageIndicators == snapshot.messageIndicators) {
                    mutable.value = state.copy(hub = current.copy(messageIndicators = result.snapshot.messageIndicators))
                }
            }
            refreshHub()
        }
    }
    internal val vault = VaultPresentation(client, viewModelScope)
    internal val myVault = MyVaultPresentation(client, viewModelScope) { snapshot ->
        val current = mutable.value
        if (snapshot.generation >= (current.hub?.generation ?: 0uL) &&
            (snapshot.wpAccount?.generation ?: 0uL) >= (current.hub?.wpAccount?.generation ?: 0uL)) {
            mutable.value = current.copy(hub = snapshot)
            scheduleHubExpiry(snapshot)
            bindWorkspaceScope(snapshot)
        }
    }
    private val mutableNotesRefresh = MutableStateFlow(0L)
    internal val notesRefresh: StateFlow<Long> = mutableNotesRefresh
    private var displayedNotesGeneration: ULong? = null
    private var notesResetRecoveredEpoch: Long? = null

    private fun receiveNotesSync(generation: Long, status: String) {
        if (status == "session_changed") {
            // The authoritative receipt may already belong to a newer signed-in account.
            refreshHub()
            return
        }
        val statusChanged = status == "reset_completed" || status == "needs_recovery" || status == "conflict"
        if (visible && mutable.value.presentation.navigation.page == Page.NOTES &&
            (statusChanged || displayedNotesGeneration != generation.toULong())) {
            advanceNotesRefresh()
        }
    }

    private fun advanceNotesRefresh() {
        mutableNotesRefresh.value = Math.incrementExact(mutableNotesRefresh.value)
    }

    private var notesSyncScheduled = false
    internal val notesDraft = PageDraftGuard()
    internal val protection = ProtectionPresentation(client, vault, onNotesRevoked = {
        notesDraft.clear()
        val navigation = mutable.value.presentation.navigation
        if (navigation.page == Page.NOTES && navigation.pendingPage != null) keepEditing()
    }) { command ->
        when (command) {
            is NotesCommand.SyncConfigure -> updateNotesSchedule(true, edited = true)
            NotesCommand.SyncDisable -> updateNotesSchedule(false)
            is NotesCommand.SyncReset, NotesCommand.SyncRetry -> scheduleNotesReset()
            is NotesCommand.Save, is NotesCommand.Archive, is NotesCommand.Delete ->
                if (notesSyncScheduled) NotesSyncSchedule.edited(getApplication<Application>())
            else -> Unit
        }
    }

    internal fun executeNotes(command: NotesCommand, receive: (String, NotesResult?) -> Unit): Boolean =
        protection.notes(command) { code, result ->
            if (result is NotesResult.Page) displayedNotesGeneration = result.value.generation
            if (result is NotesResult.SyncStatus && result.value.resetPending &&
                notesResetRecoveredEpoch != protection.state.value.epoch) scheduleNotesReset()
            receive(code, result)
        }

    private fun scheduleNotesReset() {
        notesResetRecoveredEpoch = protection.state.value.epoch
        NotesSyncSchedule.reset(getApplication<Application>())
    }

    private fun updateNotesSchedule(eligible: Boolean, edited: Boolean = false) {
        val app = getApplication<Application>()
        if (notesSyncScheduled != eligible) {
            notesSyncScheduled = eligible
            NotesSyncSchedule.configure(app, eligible)
        }
        if (eligible && edited) NotesSyncSchedule.edited(app)
    }

    private fun refreshProtection(force: Boolean = false) {
        val current = mutable.value
        val area = if (visible && current.canChangeConfiguration) when (current.presentation.navigation.page) {
            Page.APP_PROTECTION -> ProtectedArea.SETTINGS
            Page.TOTP -> ProtectedArea.VAULT
            Page.MY_VAULT -> ProtectedArea.MY_VAULT
            Page.NOTES -> ProtectedArea.NOTES
            else -> null
        } else null
        protection.select(area, force)
        if (area != ProtectedArea.MY_VAULT) myVault.clear()
    }

    init { client.setPresentationLocale(mutable.value.locale); client.bind() }

    private var recoveryNetwork: android.net.ConnectivityManager.NetworkCallback? = null
    private fun observeRecoveryNetwork(enabled: Boolean) {
        val manager = getApplication<Application>().getSystemService(android.net.ConnectivityManager::class.java) ?: return
        if (!enabled) {
            recoveryNetwork?.let { runCatching { manager.unregisterNetworkCallback(it) } }
            recoveryNetwork = null
        } else if (recoveryNetwork == null) {
            val callback = object : android.net.ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: android.net.Network, capabilities: android.net.NetworkCapabilities) {
                    viewModelScope.launch {
                        if (visible && mutable.value.presentation.navigation.page == Page.MY_VAULT) myVault.onReconnect()
                    }
                }
            }
            runCatching { manager.registerDefaultNetworkCallback(callback); recoveryNetwork = callback }
        }
    }
    private fun bindWorkspaceScope(snapshot: HubSnapshot?) {
        val account = snapshot?.wpAccount?.takeIf { it.username != null }
        if (workspace.bindScope(account?.let { "${it.baseUrl}|${it.username}|${it.generation}" })) clearWorkspaceDiscard()
    }
    private fun clearWorkspaceDiscard() {
        val navigation = mutable.value.presentation.navigation
        if (navigation.pendingPage != null && (navigation.page == Page.ASSISTANT || navigation.page == Page.PING)) keepEditing()
    }
    fun setVisible(value: Boolean) {
        visible = value
        observeRecoveryNetwork(value)
        client.setVisible(value)
        refreshProtection()
        if (!value) {
            clearWorkspaceDiscard()
            cancelApps(); cancelNodePage()
            if (mutable.value.presentation.navigation.page == Page.MAIL) leaveMail()
        }
        else if (mutable.value.presentation.navigation.page == Page.ROUTING) loadApps()
        else if (nodePageVisible()) loadNodePage()
        else if (mutable.value.presentation.navigation.page in hubSnapshotPages) {
            refreshHub()
        }
        updateInboxRefresh()
    }
    fun setFolds(folds: List<PhysicalFold>) { mutable.value = mutable.value.copy(folds = folds.take(2).toList()) }
    fun resize(viewport: Viewport) {
        val old = mutable.value
        val resized = old.presentation.resize(viewport)
        if (old.presentation != resized) mutable.value = old.copy(presentation = resized)
    }
    fun navigate(target: Page) {
        val state = mutable.value
        if (state.presentation.navigation.pendingPage != null || state.pendingRequest != null) return
        if (target == state.presentation.navigation.page) acknowledgeEntry(target)
        changeNavigation(state.presentation.navigation.navigate(target, dirty(state)))
    }
    fun toggleMenu() {
        val state = mutable.value
        if (state.presentation.navigation.pendingPage != null) return
        mutable.value = state.copy(presentation = state.presentation.copy(navigation = state.presentation.navigation.copy(menuOpen = !state.presentation.navigation.menuOpen)))
    }
    fun back(): Boolean {
        val state = mutable.value
        if (state.pendingRequest != null) return true
        if (state.presentation.navigation.page == Page.MAIL && state.hubMessage != null && !state.presentation.navigation.menuOpen) {
            closeMailMessage()
            return true
        }
        if (state.importConfirmation) { mutable.value = state.copy(importConfirmation = false); return true }
        if (state.deleteConfirmation) { mutable.value = state.copy(deleteConfirmation = false); return true }
        if (state.presentation.navigation.pendingPage != null) { keepEditing(); return true }
        if (state.presentation.navigation.page == Page.WELCOME && !state.presentation.navigation.menuOpen) return false
        changeNavigation(state.presentation.navigation.back(dirty(state)))
        return true
    }
    fun discardEdits() {
        val state = mutable.value
        if (state.presentation.navigation.pendingPage == null) return
        val clean = state.copy(importText = "", importConfirmation = false, serverText = state.native?.core?.serverAddress.orEmpty(),
            presentation = state.presentation.copy(routingDraft = state.native?.core?.let { it.exclusionDraft() }))
        mutable.value = clean
        changeNavigation(clean.presentation.navigation.discardAndNavigate())
    }
    fun keepEditing() {
        val state = mutable.value
        mutable.value = state.copy(presentation = state.presentation.copy(navigation = state.presentation.navigation.keepEditing()))
    }
    private fun dirty(state: LoftUiState): Boolean = when (state.presentation.navigation.page) {
        Page.NOTES -> notesDraft.dirty(protection.state.value.epoch)
        Page.ASSISTANT, Page.PING -> workspace.ui.value.let { draft ->
            workspaceDraftPending(draft.draft.isNotEmpty(), draft.attachment != null, draft.uncertainSend)
        }
        Page.MY_VAULT -> myVault.editorOpen
        Page.IMPORT_NODE -> state.importText.isNotBlank()
        Page.ROUTING -> state.presentation.routingDraft?.dirty == true
        Page.ACCOUNT -> state.serverText != state.native?.core?.serverAddress.orEmpty()
        else -> false
    }
    private fun changeNavigation(navigation: NavigationState) {
        val old = mutable.value
        if (old.presentation.navigation.page != navigation.page && navigation.pendingPage == null) {
            if (old.presentation.navigation.page == Page.ROUTING) cancelApps()
            if (old.presentation.navigation.page in setOf(Page.NODES, Page.NODE_DETAILS) && navigation.page !in setOf(Page.NODES, Page.NODE_DETAILS)) cancelNodePage()
            if (old.presentation.navigation.page == Page.MAIL) leaveMail()
            if (old.presentation.navigation.page == Page.SETTINGS) cancelWordPressLogin()
            val current = mutable.value
            mutable.value = current.copy(importConfirmation = false, deleteConfirmation = false,
                presentation = current.presentation.copy(navigation = navigation,
                    routingDraft = if (navigation.page == Page.ROUTING) current.native?.core?.let { it.exclusionDraft() } else current.presentation.routingDraft))
            acknowledgeEntry(navigation.page)
            if (navigation.page == Page.ROUTING && visible) loadApps()
            if (navigation.page in setOf(Page.NODES, Page.NODE_DETAILS) && visible) loadNodePage()
            refreshProtection()
            if (visible && navigation.page in hubSnapshotPages) refreshHub()
            updateInboxRefresh()
        } else mutable.value = old.copy(presentation = old.presentation.copy(navigation = navigation))
    }

    fun setImportText(value: String) {
        if (value.length > ControlCodec.MAX_CONTROL_BYTES || value.toByteArray(Charsets.UTF_8).size > ControlCodec.MAX_CONTROL_BYTES - 9) {
            showNotice(ReceiptCode.CONTROL_TOO_LARGE); return
        }
        mutable.value = mutable.value.copy(importText = value, importConfirmation = false, notice = null)
    }
    fun readClipboard() {
        val clipboard = getApplication<Application>().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val text = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        if (text == null) showNotice(ReceiptCode.CLIPBOARD_EMPTY) else setImportText(text)
    }
    fun reviewImport() { if (mutable.value.importText.isNotBlank()) mutable.value = mutable.value.copy(importConfirmation = true) }
    fun cancelImportConfirmation() { mutable.value = mutable.value.copy(importConfirmation = false) }
    fun confirmImport() { submit(CoreCommand.ImportNode(mutable.value.importText)) }
    fun setServerText(value: String) {
        if (value.length > 2048 || value.toByteArray(Charsets.UTF_8).size > 2048) { showNotice(ReceiptCode.INPUT_TOO_LARGE); return }
        mutable.value = mutable.value.copy(serverText = value, notice = null)
    }
    fun stageServer() { submit(CoreCommand.StageServer(mutable.value.serverText)) }
    fun resetServer() { submit(CoreCommand.ResetServer) }

    internal fun signInWordPress(baseUrl: String, trustUnverified: Boolean, token: String, username: String,
        password: String, mfa: String? = null) {
        val input = org.json.JSONObject().apply {
            put("base_url", baseUrl)
            put("trust_unverified_certificate", trustUnverified)
            put("token", token)
            put("username", username)
            put("password", password)
            put("mfa_code", mfa)
        }
        submitHub(HubAction.WP_SIGN_IN, input.toString())
    }

    internal fun cancelWordPressLogin() {
        if (hubAction == HubAction.WP_SIGN_IN) cancelHubUiWork()
        mutable.value = mutable.value.copy(wpLoginStatus = null, wpPvsRequired = false)
    }

    internal fun logoutWordPress() {
        clearMail()
        submitHub(HubAction.WP_LOGOUT)
    }

    fun checkHub() = submitHub(HubAction.DISCOVER)
    fun signIn(mailAccess: Boolean) = submitHub(HubAction.SIGN_IN, mailAccess = mailAccess)
    fun completeHubLogin() = submitHub(HubAction.COMPLETE)
    fun cancelHubLogin() = submitHub(HubAction.CANCEL)
    fun logoutHub() {
        clearMail()
        submitHub(HubAction.LOGOUT)
    }
    fun openHubBrowser(launch: (String) -> Boolean) {
        val url = browserUrl ?: return
        if (launch(url)) {
            browserUrl = null
            mutable.value = mutable.value.copy(hubBrowserReady = false, hubStatus = "browser_opened")
        } else mutable.value = mutable.value.copy(hubStatus = "browser_unavailable")
    }
    fun loadHubMail(folder: MailFolder, next: Boolean = false) {
        val state = mutable.value
        val scope = activeMailAccount() ?: return
        val cursor = if (next) state.hubMail?.takeIf { it.folder == folder.folder }?.cursor ?: return else null
        val number = if (next) state.mailPageNumber + 1 else 1
        submitHub(folder.action(scope), cursor, mailScope = scope, mailPage = MailPageRequest(folder, number))
    }
    fun readHubMail(id: String) {
        val scope = activeMailAccount() ?: return
        val action = if (scope.wordpressGeneration == null) HubAction.MAIL_MESSAGE else HubAction.WP_MAIL_MESSAGE
        submitHub(action, id, mailScope = scope)
    }
    fun closeMailMessage() {
        mailReader.close()
        if (hubAction in setOf(HubAction.MAIL_MESSAGE, HubAction.WP_MAIL_MESSAGE, HubAction.MAIL_BODY)) cancelHubUiWork()
        mutable.value = mutable.value.copy(hubMessage = null, mailReading = null, readingFailed = false, readingPending = false)
        updateInboxRefresh()
    }

    private fun activeMailAccount(): MailAccountScope? = mutable.value.takeIf {
        visible && it.presentation.navigation.page == Page.MAIL
    }?.hub.mailAccountScope()

    private fun stopInboxRefresh() {
        inboxRefresh?.cancel()
        inboxRefresh = null
        inboxRefreshAccount = null
    }

    private fun updateInboxRefresh() {
        val state = mutable.value
        val scope = state.inboxRefreshScope(visible).takeUnless { hubExportInProgress() }
        if (inboxRefreshAccount != scope) stopInboxRefresh()
        if (scope == null || inboxRefresh?.isActive == true || hubRequest != null || state.pendingRequest != null) return
        inboxRefreshAccount = scope
        inboxRefresh = viewModelScope.launch {
            if (mutable.value.hubMail == null) refreshInbox(scope)
            while (isActive) {
                delay(MAIL_REFRESH_INTERVAL_MS)
                refreshInbox(scope)
            }
        }
    }

    private fun canRefreshInbox(scope: MailAccountScope): Boolean =
        mutable.value.inboxRefreshScope(visible) == scope && mutable.value.pendingRequest == null &&
            hubRequest == null && !hubExportInProgress()

    private suspend fun refreshInbox(scope: MailAccountScope) {
        if (!canRefreshInbox(scope)) return
        loadHubMail(MailFolder.INBOX)
        val receipt = mutable.first { !it.hubBusy }
        // Rapid navigation can leave one canceled operation finishing in the shared worker.
        if (receipt.hubStatus == "busy") {
            delay(400L)
            if (canRefreshInbox(scope)) loadHubMail(MailFolder.INBOX)
        }
    }
    fun startHubExport(attachmentId: String?, launch: (String, String) -> Boolean) {
        val state = mutable.value
        val message = state.hubMessage ?: return
        val scope = activeMailAccount() ?: return
        if (scope.wordpressGeneration != null || pendingExport != null || state.hubBusy) return
        val attachment = attachmentId?.let { id -> message.attachments.firstOrNull { it.id == id } ?: return }
        val input = if (attachment != null) "${message.summary.id}:${attachment.id}" else message.summary.id
        pendingExport = HubExport(if (attachment != null) HubAction.MAIL_ATTACHMENT else HubAction.MAIL_CONTENT, input, scope)
        val name = attachment?.filename ?: "message.txt"
        if (!launch(if (attachment == null) "text/plain" else "application/octet-stream", name)) {
            pendingExport = null
            mutable.value = mutable.value.copy(hubStatus = "destination_failed")
        }
    }
    fun finishHubExport(uri: Uri?) {
        val request = pendingExport ?: return
        pendingExport = null
        if (uri == null || uri.scheme != "content" || mutable.value.hub.mailAccountScope() != request.scope) return
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                val destination = runCatching { getApplication<Application>().contentResolver.openFileDescriptor(uri, "wt") }.getOrNull()
                destination.use { file ->
                    withContext(Dispatchers.Main.immediate) {
                        if (mutable.value.hub.mailAccountScope() == request.scope) {
                            if (file == null) mutable.value = mutable.value.copy(hubStatus = "destination_failed")
                            else submitHub(request.action, request.input, destination = file, mailScope = request.scope)
                        }
                    }
                }
            }
        }
    }

    private data class HubExport(val action: HubAction, val input: String, val scope: MailAccountScope)
    private fun hubExportInProgress() = pendingExport != null || hubAction in setOf(HubAction.MAIL_ATTACHMENT, HubAction.MAIL_CONTENT)
    private fun refreshHub() {
        if (!visible || !mutable.value.canChangeConfiguration || hubRequest != null) return
        submitHub(null)
    }
    private fun submitHub(action: HubAction?, input: String? = null, mailAccess: Boolean = false,
        destination: ParcelFileDescriptor? = null, mailScope: MailAccountScope? = null,
        mailPage: MailPageRequest? = null) {
        val current = mutable.value
        if (hubRequest != null || !current.canChangeConfiguration || current.pendingRequest != null) return
        val request = runCatching { Math.addExact(nextRequest, 1L) }.getOrNull() ?: return
        nextRequest = request
        hubRequest = request
        hubAction = action
        if (action == HubAction.WP_SIGN_IN) {
            mutable.value = current.copy(hubBusy = true, wpLoginStatus = null)
        } else if (action != null) {
            mutable.value = current.copy(hubBusy = true, hubStatus = null, mailLoadingFolder = mailPage?.folder)
        }
        if (!client.executeHub(request, action, input, mailAccess, destination) { code, result ->
                if (hubRequest == request) receiveHub(action, code, result, mailScope, mailPage)
                else result?.mailBody?.let(mailReader::release)
            }) {
            hubRequest = null
            hubAction = null
            mutable.value = if (action == HubAction.WP_SIGN_IN) {
                mutable.value.copy(hubBusy = false, wpLoginStatus = "unavailable")
            } else {
                mutable.value.copy(hubBusy = false, hubStatus = "unavailable", mailLoadingFolder = null)
            }
        }
    }
    private fun receiveHub(action: HubAction?, code: String, result: HubResult?, mailScope: MailAccountScope?,
        mailPage: MailPageRequest?) {
        hubRequest = null
        hubAction = null
        val state = mutable.value
        val latest = result?.snapshot ?: state.hub
        val scopeChanged = latest?.generation != state.hub?.generation
        val latestMailAccount = latest.mailAccountScope()
        val mailScopeChanged = state.hub.mailAccountScope() != latestMailAccount
        if (scopeChanged || latest?.transactionPending != true) browserUrl = null
        if (result?.browserUrl != null && latest?.transactionPending == true) browserUrl = result.browserUrl
        if (mailScopeChanged) pendingExport = null
        val canShowMail = latestMailAccount != null && state.presentation.navigation.page == Page.MAIL && visible
        val currentMailResult = mailScope != null && mailScope == latestMailAccount && code == "ok" && canShowMail
        val nextMailPage = result?.page?.takeIf { currentMailResult && it.folder == mailPage?.folder?.folder }
        val nextMailMessage = result?.message?.takeIf { currentMailResult &&
            (action == HubAction.MAIL_MESSAGE || action == HubAction.WP_MAIL_MESSAGE) }
        val retainMail = canShowMail && !mailScopeChanged && !(mailScope != null && code == "access_denied")
        val status = when {
            action == HubAction.WP_SIGN_IN -> state.hubStatus
            action == null && code == "ok" -> state.hubStatus
            code != "ok" -> code
            action == HubAction.COMPLETE && latest?.transactionPending == true -> "login_pending"
            action == HubAction.MAIL_ATTACHMENT || action == HubAction.MAIL_CONTENT -> "export_saved"
            else -> null
        }
        val keepReading = retainMail && nextMailMessage == null && nextMailPage == null
        val descriptor = result?.mailBody?.takeIf {
            currentMailResult && it.messageId == (nextMailMessage ?: state.hubMessage)?.summary?.id
        }
        if (!keepReading && descriptor == null) mailReader.close()
        val fetchBody = action == HubAction.MAIL_MESSAGE && nextMailMessage != null
        if (descriptor == null) result?.mailBody?.let(mailReader::release)
        val wpLogin = action == HubAction.WP_SIGN_IN
        val wpLoginStatus = if (wpLogin) code.takeUnless { it == "ok" } else state.wpLoginStatus
        val wpPvsRequired = if (wpLogin) {
            code != "ok" && (state.wpPvsRequired || code == "wp_mfa" || code == "wp_mfa_invalid")
        } else state.wpPvsRequired
        mutable.value = state.copy(hub = latest, hubBusy = false, hubStatus = status, wpLoginStatus = wpLoginStatus,
            wpPvsRequired = wpPvsRequired, hubBrowserReady = browserUrl != null,
            hubMail = nextMailPage ?: state.hubMail.takeIf { retainMail },
            hubMessage = nextMailMessage ?: state.hubMessage.takeIf { keepReading },
            mailReading = state.mailReading.takeIf { keepReading },
            readingPending = descriptor != null || fetchBody || (keepReading && state.readingPending && action != HubAction.MAIL_BODY),
            readingFailed = descriptor == null && (action == HubAction.MAIL_BODY || nextMailMessage != null && !fetchBody || keepReading && state.readingFailed),
            mailPageNumber = if (nextMailPage != null) checkNotNull(mailPage).number else if (retainMail) state.mailPageNumber else 1,
            mailLoadingFolder = null)
        if (descriptor != null && mailScope != null) mailReader.open(descriptor, mailScope)
        if (fetchBody && nextMailMessage != null) {
            submitHub(HubAction.MAIL_BODY, nextMailMessage.summary.id, mailScope = mailScope)
            if (hubAction != HubAction.MAIL_BODY) mutable.value = mutable.value.copy(readingPending = false, readingFailed = true)
        }
        if (action == null && result != null && visible) awaitingEntry?.let(::acknowledgeEntry)
        if (result != null) {
            updateNotesSchedule(result.notesSyncEligible)
            val oldHub = state.hub
            val identityChanged = oldHub?.session?.subject != latest?.session?.subject ||
                (oldHub?.session != null && (oldHub.origin != latest?.origin || oldHub.issuer != latest?.issuer)) ||
                oldHub?.session?.durable != latest?.session?.durable
            if (state.presentation.navigation.page == Page.NOTES) {
                val discoveryChangedScope = action == HubAction.DISCOVER && scopeChanged
                if ((identityChanged && oldHub != null) || discoveryChangedScope) {
                    refreshProtection(force = true)
                } else if (identityChanged || oldHub?.notesDiscoveryRequired != latest?.notesDiscoveryRequired) {
                    advanceNotesRefresh()
                }
            }
            scheduleHubExpiry(latest)
            refreshNotesCapability(latest)
        }
        bindWorkspaceScope(latest)
        updateInboxRefresh()
    }

    private fun refreshNotesCapability(snapshot: HubSnapshot?) {
        val session = snapshot?.session
        if (session == null) {
            notesDiscoveryAttempt = null
            return
        }
        val origin = snapshot.origin ?: return
        val issuer = snapshot.issuer ?: return
        val state = mutable.value
        if (!snapshot.notesDiscoveryRequired || !session.durable || snapshot.transactionPending ||
            !visible || !state.canChangeConfiguration || state.pendingRequest != null ||
            state.native?.core?.serverAddress != origin || state.presentation.navigation.page !in hubSnapshotPages) return
        val identity = HubIdentity(origin, issuer, session.subject)
        if (notesDiscoveryAttempt == identity || hubRequest != null) return
        notesDiscoveryAttempt = identity
        submitHub(HubAction.DISCOVER)
    }

    private fun scheduleHubExpiry(snapshot: HubSnapshot?) {
        hubExpiry?.cancel()
        wordpressExpiry?.cancel()
        val wordpress = snapshot?.wpAccount?.takeIf { it.username != null }
        if (wordpress != null && wordpress.expiresInSeconds > 0u) {
            wordpressExpiry = viewModelScope.launch {
                delay(wordpress.expiresInSeconds.toLong() * 1_000)
                val state = mutable.value
                if (state.hub?.wpAccount?.generation == wordpress.generation) {
                    pendingExport = null
                    clearMail()
                    mutable.value = mutable.value.copy(
                        hub = state.hub.copy(messageIndicators = emptyList(), wpAccount = wordpress.copy(expiresInSeconds = 0u, vaultWriteEnabled = false)),
                        hubStatus = "session_expired",
                    )
                    updateInboxRefresh()
                }
            }
        }
        val session = snapshot?.session?.takeIf { it.mailAvailable } ?: return
        val remaining = session.expiresInSeconds.toLong()
        hubExpiry = viewModelScope.launch {
            // A single local expiry only removes private presentation data.
            delay(remaining * 1_000)
            val state = mutable.value
            if (state.hub?.generation == snapshot.generation) {
                val directMail = state.hub.wpAccount?.username != null
                if (!directMail) {
                    pendingExport = null
                    clearMail()
                }
                mutable.value = mutable.value.copy(
                    hub = state.hub.copy(messageIndicators = state.hub.messageIndicators.filter { directMail || it.moduleId != "mail" }, session = session.copy(mailAvailable = false, expiresInSeconds = 0u)),
                    hubStatus = if (directMail) state.hubStatus else "mail_expired",
                )
                updateInboxRefresh()
            }
        }
    }
    private fun leaveMail() {
        if (!hubExportInProgress()) return clearMail()
        mailReader.close()
        mutable.value = mutable.value.copy(mailReading = null, readingPending = false, readingFailed = true)
    }
    private fun clearMail() {
        mailReader.close()
        stopInboxRefresh()
        if (hubAction in setOf(HubAction.MAIL_INBOX, HubAction.MAIL_TRASH, HubAction.MAIL_MESSAGE, HubAction.MAIL_BODY,
                HubAction.WP_MAIL_INBOX, HubAction.WP_MAIL_TRASH, HubAction.WP_MAIL_MESSAGE,
                HubAction.MAIL_CONTENT, HubAction.MAIL_ATTACHMENT)) cancelHubUiWork()
        mutable.value = mutable.value.copy(hubMail = null, hubMessage = null, mailReading = null, readingPending = false, readingFailed = false, mailPageNumber = 1, mailLoadingFolder = null)
    }
    private fun cancelHubUiWork() {
        hubRequest?.let(client::cancelHub)
        hubRequest = null
        hubAction = null
        mutable.value = mutable.value.copy(hubBusy = false, mailLoadingFolder = null)
    }
    private fun clearHub() {
        bindWorkspaceScope(null)
        notesDiscoveryAttempt = null
        clearMail()
        cancelHubUiWork()
        hubExpiry?.cancel()
        hubExpiry = null
        wordpressExpiry?.cancel()
        wordpressExpiry = null
        browserUrl = null
        pendingExport = null
        mutable.value = mutable.value.copy(hub = null, hubStatus = null, wpLoginStatus = null, wpPvsRequired = false,
            hubBrowserReady = false)
        if (mutable.value.presentation.navigation.page == Page.NOTES) protection.select(null)
    }
    private var detailAfterSelect: String? = null
    fun selectNode(id: String, showDetails: Boolean) {
        val state = mutable.value
        val node = state.nodePage?.nodes?.find { it.id == id } ?: state.native?.core?.nodes?.find { it.id == id } ?: return
        if (state.pendingRequest != null) return
        detailAfterSelect = node.id.takeIf { showDetails }
        submit(CoreCommand.SelectNode(node.id))
    }
    fun deleteConfirmation(value: Boolean) { mutable.value = mutable.value.copy(deleteConfirmation = value) }
    fun removeNode() { mutable.value.presentation.selectedNodeId?.let { removingNode = it; submit(CoreCommand.RemoveNode(it)) } }
    fun prepareVpnPermission(): Boolean {
        val state = mutable.value
        val native = state.native
        val node = state.presentation.selectedNodeId
        if (state.pendingRequest != null || state.stopRequest != null || state.vpnPermissionPending) return false
        if (!state.canChangeConfiguration) { showNotice(state.storageOpenFailure ?: ReceiptCode.STATE_UNAVAILABLE); return false }
        if (native == null || node == null) { showNotice(ReceiptCode.STATE_UNAVAILABLE); return false }
        if (native.core.connectionState != ConnectionState.DISCONNECTED) { showNotice(ReceiptCode.CONNECTION_BUSY); return false }
        if (!vpnPermission.request(node, native.core.generation)) return false
        mutable.value = state.copy(vpnPermissionPending = true, notice = null)
        return true
    }
    fun completeVpnPermission(granted: Boolean) {
        val command = vpnPermission.finish(granted)
        mutable.value = mutable.value.copy(vpnPermissionPending = false)
        if (command != null) submit(command)
        else showNotice(if (granted) ReceiptCode.TICKET_EXPIRED else ReceiptCode.VPN_PERMISSION_DENIED)
    }
    fun stopControl() {
        vpnPermission.cancel()
        val state = mutable.value
        if (state.stopRequest != null) return
        val request = runCatching { Math.addExact(nextRequest, 1L) }.getOrNull()
        if (request == null) { stopViaOs(); showNotice(ReceiptCode.GENERATION_EXHAUSTED); return }
        nextRequest = request
        mutable.value = state.copy(stopRequest = request, notice = null)
        if (!client.execute(request, CoreCommand.Stop)) {
            stopViaOs()
            serviceLost(ReceiptCode.STATE_UNAVAILABLE)
        }
    }
    private fun stopViaOs() {
        runCatching { getApplication<Application>().startService(Intent(getApplication(), LoftVpnService::class.java).setAction(LoftVpnService.ACTION_STOP)) }
    }
    fun setRoutingEnabled(value: Boolean) {
        val state = mutable.value
        val draft = state.presentation.routingDraft ?: return
        mutable.value = state.copy(notice = null, presentation = state.presentation.copy(routingDraft = draft.withEnabled(value)))
    }
    fun toggleApp(packageName: String) {
        val state = mutable.value
        val draft = state.presentation.routingDraft ?: return
        mutable.value = state.copy(notice = null, presentation = state.presentation.copy(
            routingDraft = draft.toggle(state.apps, packageName), selectedAppPackage = packageName))
    }
    fun setAppQuery(value: String) { mutable.value = mutable.value.copy(appQuery = value.take(128), appPage = 0) }
    fun setSelectedOnly(value: Boolean) { mutable.value = mutable.value.copy(selectedOnly = value, appPage = 0) }
    fun setAppPage(value: Int) { mutable.value = mutable.value.copy(appPage = value.coerceAtLeast(0)) }
    fun saveRoutingDraft() {
        if (!mutable.value.appsLoaded) { showNotice(ReceiptCode.APP_QUERY_FAILED); return }
        // Re-read the actual installation scope immediately before submitting a
        // draft; the Rust core independently validates all domain/config limits.
        loadApps(saveAfterRead = true)
    }
    private fun loadApps(saveAfterRead: Boolean = false) {
        if (appsJob?.isActive == true) return
        val ticket = ++appsEpoch
        mutable.value = mutable.value.copy(appsLoading = true, appsError = null)
        appsJob = viewModelScope.launch {
            try {
                val rows = withContext(Dispatchers.IO) {
                    ensureActive()
                    AndroidPackageScope(getApplication<Application>()).visibleCatalog().also { ensureActive() }
                }
                if (ticket != appsEpoch || !visible || mutable.value.presentation.navigation.page != Page.ROUTING) return@launch
                mutable.value = mutable.value.copy(apps = rows, appsLoaded = true, appsLoading = false)
                if (saveAfterRead) when (val result = mutable.value.presentation.routingDraft?.submission(rows, android.os.Process.myUid())) {
                    is RoutingSubmission.Ready -> submit(result.command)
                    is RoutingSubmission.Invalid -> showNotice(when (result.problem) {
                        DraftProblem.OWNER_UID -> ReceiptCode.OWNER_EXCLUDED
                        DraftProblem.APP_UNAVAILABLE -> ReceiptCode.APP_UNAVAILABLE
                        DraftProblem.TOO_MANY_APPS -> ReceiptCode.ROUTING_SELECTION_TOO_LARGE
                    })
                    else -> Unit
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (failure: AppScopeException) {
                if (ticket == appsEpoch) mutable.value = mutable.value.copy(appsLoading = false, appsLoaded = false,
                    appsError = if (failure.problem == ScopeProblem.CATALOG_TOO_LARGE) ReceiptCode.APP_CATALOG_LIMIT else ReceiptCode.APP_UNAVAILABLE)
            }
            catch (_: Exception) {
                if (ticket == appsEpoch) mutable.value = mutable.value.copy(appsLoading = false, appsLoaded = false, appsError = ReceiptCode.APP_QUERY_FAILED)
            }
        }
    }
    private fun cancelApps() {
        appsEpoch++; appsJob?.cancel(); appsJob = null
        mutable.value = mutable.value.copy(apps = emptyList(), appsLoaded = false, appsLoading = false)
    }
    private fun nodePageVisible() = mutable.value.presentation.navigation.page in setOf(Page.NODES, Page.NODE_DETAILS)
    fun refreshNodes() = loadNodePage(force = true)
    fun previousNodePage() {
        val state = mutable.value
        if (state.nodePageLoading || state.nodePageOffset == 0u) return
        mutable.value = state.copy(nodePageOffset = state.nodePageOffset - 50u, nodePage = null)
        loadNodePage()
    }
    fun nextNodePage() {
        val state = mutable.value
        if (state.nodePageLoading) return
        val next = state.nodePage?.nextOffset ?: return
        mutable.value = state.copy(nodePageOffset = next, nodePage = null)
        loadNodePage()
    }
    private fun cancelNodePage() {
        client.cancelNodePages()
        nodeQuery = null; nodeQueryGeneration = null; nodeQueryOffset = null
        mutable.value = mutable.value.copy(nodePageLoading = false)
    }
    private fun loadNodePage(force: Boolean = false) {
        if (!visible || !nodePageVisible()) return
        val state = mutable.value
        val core = state.native?.core ?: return
        val maxOffset = if (core.nodeCount == 0u) 0u else (core.nodeCount - 1u) / 50u * 50u
        val offset = minOf(state.nodePageOffset, maxOffset)
        if (!force && state.nodePage?.let { it.generation == core.generation && it.offset == offset } == true) return
        if (!force && state.nodePageLoading && nodeQueryGeneration == core.generation && nodeQueryOffset == offset) return
        client.cancelNodePages()
        val request = runCatching { Math.addExact(nextNodeQuery, 1L) }.getOrNull()
        if (request == null) { mutable.value = state.copy(nodePageError = ReceiptCode.GENERATION_EXHAUSTED, nodePageLoading = false); return }
        nextNodeQuery = request; nodeQuery = request; nodeQueryGeneration = core.generation; nodeQueryOffset = offset
        mutable.value = state.copy(nodePage = null, nodePageOffset = offset, nodePageLoading = true, nodePageError = null)
        if (!client.queryNodePage(request, offset, core.generation)) {
            nodeQuery = null
            mutable.value = mutable.value.copy(nodePageLoading = false, nodePageError = ReceiptCode.STATE_UNAVAILABLE)
        }
    }
    private fun receivedNodePage(requestId: Long, page: NodePage?, error: ReceiptCode?) {
        if (!visible || !nodePageVisible() || requestId != nodeQuery) return
        val state = mutable.value
        nodeQuery = null
        if (page == null || error != null) {
            mutable.value = state.copy(nodePageLoading = false, nodePageError = error ?: ReceiptCode.INVALID_NODE_PAGE)
            return
        }
        val core = state.native?.core
        if (core == null || page.generation != core.generation || page.offset != state.nodePageOffset || page.nodeCount != core.nodeCount) {
            mutable.value = state.copy(nodePageLoading = false, nodePageError = ReceiptCode.STALE_GENERATION)
            return
        }
        val choice = NodeChoice(state.presentation.selectedNodeId, state.selectedNodeMetadata).receive(page)
        mutable.value = state.copy(nodePage = page, nodePageLoading = false, nodePageError = null, selectedNodeMetadata = choice.summary)
    }
    fun showNotice(code: ReceiptCode) { mutable.value = mutable.value.copy(notice = code) }
    fun setTheme(value: ThemeChoice) { preferences.setTheme(value); mutable.value = mutable.value.copy(theme = value) }
    fun setLocale(value: String) {
        if (value !in setOf("en", "zh", "ja", "de")) return
        preferences.setLocale(value); mutable.value = mutable.value.copy(locale = value)
        client.setPresentationLocale(value)
    }
    fun refreshNotificationAccess() {
        mutable.value = mutable.value.copy(notifications = LoftNotificationChannels.access(getApplication()))
    }
    fun openNotificationSettings() {
        val context = getApplication<Application>()
        context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
            .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
    fun reopenService() {
        val state = mutable.value
        if (state.pendingRequest != null || state.stopRequest != null) return
        cancelNodePage()
        if (state.storageOpenFailure != null) {
            val request = Math.addExact(nextRequest, 1L)
            if (client.reopenStorage(request)) {
                nextRequest = request
                pendingOperation = OperationKind.STORAGE_REOPEN
                mutable.value = mutable.value.copy(pendingRequest = request, notice = null)
                return
            }
        }
        mutable.value = mutable.value.copy(availability = ServiceAvailability.OPENING, native = null, nodePage = null,
            pendingRequest = null, notice = null, storageOpenFailure = null)
        client.reopen()
    }
    private fun submit(command: CoreCommand) {
        if (command == CoreCommand.Stop) { stopControl(); return }
        val state = mutable.value
        if (state.pendingRequest != null) return
        if (!state.canChangeConfiguration) { showNotice(state.storageOpenFailure ?: ReceiptCode.STATE_UNAVAILABLE); return }
        val request = Math.addExact(nextRequest, 1L)
        nextRequest = request; pendingOperation = OperationKind.of(command)
        mutable.value = state.copy(pendingRequest = request, vpnStartPending = command is CoreCommand.Connect, notice = null)
        try {
            if (!client.execute(request, command)) serviceLost(ReceiptCode.STATE_UNAVAILABLE)
        } catch (failure: ControlMessageException) {
            mutable.value = mutable.value.copy(pendingRequest = null, vpnStartPending = false,
                notice = if (failure.problem == ControlProblem.TOO_LARGE) ReceiptCode.CONTROL_TOO_LARGE else ReceiptCode.INVALID_COMMAND)
            pendingOperation = null
        }
    }
    private fun receivedFrame(frame: SnapshotFrame) {
        if (mutable.value.native?.core?.serverAddress != frame.core.serverAddress) {
            if (mutable.value.native != null) updateNotesSchedule(false)
            clearHub()
        }
        val state = mutable.value
        val existingDraft = state.presentation.routingDraft
        val draft = if (existingDraft == null || !existingDraft.dirty) frame.core.exclusionDraft() else existingDraft
        val choice = NodeChoice(state.presentation.selectedNodeId, state.selectedNodeMetadata).receive(frame.core)
        val server = if (state.serverText == state.native?.core?.serverAddress.orEmpty()) frame.core.serverAddress.orEmpty() else state.serverText
        mutable.value = state.copy(native = frame, availability = ServiceAvailability.AVAILABLE, serverText = server, selectedNodeMetadata = choice.summary,
            presentation = state.presentation.copy(routingDraft = draft, selectedNodeId = choice.id))
        if (visible && nodePageVisible()) loadNodePage()
        refreshProtection()
        if (state.hub == null && state.presentation.navigation.page in hubSnapshotPages) refreshHub()
        updateInboxRefresh()
    }
    private fun receivedReceipt(requestId: Long, code: ReceiptCode) {
        val state = mutable.value
        val stopping = requestId == state.stopRequest
        val operation = if (stopping) OperationKind.STOP else pendingOperation ?: return
        if (!stopping && requestId != state.pendingRequest) return
        if (!stopping) pendingOperation = null
        val receipt = UiReceipt(requestId, operation, code, System.currentTimeMillis())
        var updated = state.copy(pendingRequest = if (stopping) state.pendingRequest else null,
            stopRequest = if (stopping) null else state.stopRequest, vpnStartPending = stopping && state.vpnStartPending,
            notice = code, receipts = (listOf(receipt) + state.receipts).take(20))
        if (code == ReceiptCode.NODE_IMPORTED) updated = updated.copy(importText = "", importConfirmation = false,
            presentation = updated.presentation.copy(navigation = NavigationState(Page.NODES)))
        if (code == ReceiptCode.NODE_REMOVED) {
            val choice = NodeChoice(updated.presentation.selectedNodeId, updated.selectedNodeMetadata).removed(removingNode.orEmpty())
            updated = updated.copy(deleteConfirmation = false, selectedNodeMetadata = choice.summary,
                presentation = updated.presentation.copy(selectedNodeId = choice.id))
        }
        if (operation == OperationKind.SELECT) {
            if (code == ReceiptCode.NODE_SELECTED && detailAfterSelect != null &&
                updated.native?.core?.selectedNode?.id == detailAfterSelect && updated.presentation.navigation.page == Page.NODES) {
                updated = updated.copy(presentation = updated.presentation.copy(navigation = NavigationState(Page.NODE_DETAILS)))
            }
            detailAfterSelect = null
        }
        if (operation == OperationKind.REMOVE) removingNode = null
        if (code == ReceiptCode.SERVER_STAGED || code == ReceiptCode.SERVER_RESET) updated = updated.copy(serverText = updated.native?.core?.serverAddress.orEmpty())
        if (code == ReceiptCode.ROUTING_STAGED) updated = updated.copy(presentation = updated.presentation.copy(
            routingDraft = updated.native?.core?.let { it.exclusionDraft() }))
        if (code in setOf(ReceiptCode.NATIVE_UNAVAILABLE, ReceiptCode.STATE_UNAVAILABLE, ReceiptCode.PUBLICATION_EXHAUSTED, ReceiptCode.TUN_CLOSED_CORE_UNAVAILABLE)) {
            updated = updated.copy(native = updated.native.takeIf { it?.core?.connectionState == ConnectionState.UNAVAILABLE }, availability = ServiceAvailability.UNAVAILABLE)
        }
        if (operation == OperationKind.STORAGE_REOPEN && isStorageOpenFailure(code)) {
            updated = updated.copy(native = null, availability = ServiceAvailability.UNAVAILABLE, storageOpenFailure = code)
        } else if (code == ReceiptCode.STORAGE_RECOVERY_REQUIRED || (updated.native == null && isStorageOpenFailure(code))) {
            updated = updated.copy(availability = if (updated.native == null) ServiceAvailability.UNAVAILABLE else updated.availability,
                storageOpenFailure = code)
        }
        if (code == ReceiptCode.STORAGE_REOPENED) {
            updated = updated.copy(storageOpenFailure = null)
        }
        mutable.value = updated
        refreshProtection()
        if (visible && nodePageVisible()) loadNodePage()
        if (code in setOf(ReceiptCode.SERVER_STAGED, ReceiptCode.SERVER_RESET, ReceiptCode.STORAGE_REOPENED)) refreshHub()
        updateInboxRefresh()
    }
    private fun serviceLost(code: ReceiptCode) {
        protection.select(null)
        myVault.clear()
        pendingOperation = null
        vpnPermission.cancel()
        cancelNodePage()
        clearHub()
        val state = mutable.value
        mutable.value = state.copy(native = null, nodePage = null, availability = ServiceAvailability.UNAVAILABLE,
            pendingRequest = null, stopRequest = null, vpnPermissionPending = false, vpnStartPending = false, notice = code,
            storageOpenFailure = if (isStorageOpenFailure(code)) code else state.storageOpenFailure)
    }

    private fun isStorageOpenFailure(code: ReceiptCode): Boolean =
        code == ReceiptCode.STORAGE_UNAVAILABLE || code == ReceiptCode.STORAGE_RECOVERY_REQUIRED
    override fun onCleared() {
        observeRecoveryNetwork(false)
        workspace.close()
        protection.select(null)
        myVault.clear()
        clearHub(); client.close(); cancelApps(); cancelNodePage()
        mutable.value = mutable.value.copy(importText = "", serverText = "", native = null,
            presentation = mutable.value.presentation.copy(routingDraft = null))
        super.onCleared()
    }
}
