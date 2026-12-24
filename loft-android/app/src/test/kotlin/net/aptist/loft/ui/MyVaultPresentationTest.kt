package net.aptist.loft.ui

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import net.aptist.loft.core.generated.*
import net.aptist.loft.service.HubResult
import org.junit.Assert.*
import org.junit.Test

class MyVaultPresentationTest {
    private class Call(val action: HubAction, val input: String, val reply: (String, HubResult?) -> Unit)
    private class Transport(val localEnabled: Boolean = false) : MyVaultTransport {
        val localCalls = mutableListOf<Call>()
        val calls = mutableListOf<Call>()
        val cancelled = mutableListOf<Long>()
        override fun execute(id: Long, action: HubAction, input: String, receive: (String, HubResult?) -> Unit): Boolean {
            calls += Call(action, input, receive)
            return true
        }
        override fun local(id: Long, input: String, receive: (String, HubResult?) -> Unit): Boolean {
            if (!localEnabled) return false
            localCalls += Call(HubAction.WP_VAULT_LIST, input, receive)
            return true
        }
        override fun cancel(id: Long) { cancelled += id }
    }
    private val revision = "a".repeat(64)
    private fun snapshot(write: Boolean = false, user: String? = "reader", generation: ULong = 7uL) = HubSnapshot(
        messageIndicators = emptyList(),
        generation = 3uL, origin = null, issuer = null, mailSupported = false, transactionPending = false,
        session = null, notesDiscoveryRequired = false,
        wpAccount = WpAccount("https://wp.invalid", false, user, generation, 3600u, write),
    )
    private fun page() = WpVaultPage(revision, emptyList(), 0uL, null, "all", 0uL, null)
    private fun folders() = WpVaultFolderPage(revision,
        listOf(WpVaultFolder("folder:0", "work", "工作资料", "#123abc", true)), 1uL, 0uL, null, null, null, false)
    private fun finishInitial(transport: Transport) {
        assertEquals(HubAction.WP_VAULT_FOLDERS, transport.calls.last().action)
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultFolders = folders()))
        assertEquals(HubAction.WP_VAULT_LIST, transport.calls.last().action)
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = page()))
    }
    private fun feedPage(offset: Int, folder: String = "all") = WpVaultPage(revision,
        (offset until offset + 20).map { WpVaultSummary("record:$it", "Record $it", "password", "123", false, false) },
        260uL, if (offset < 240) "next:${offset + 20}" else null, folder, offset.toULong(),
        if (offset > 0) "previous:${offset - 20}" else null)
    private fun fixture(): Pair<MyVaultPresentation, Transport> {
        val transport = Transport()
        val model = MyVaultPresentation(transport, CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)) { }
        model.activate(1, "https://wp.invalid\nreader\n7")
        finishInitial(transport)
        return model to transport
    }

    @Test fun defaultReadOnlyRequiresMatchingServerGrantAndExplicitSave() {
        val (model, transport) = fixture()
        assertFalse(model.state.value.writeEnabled)
        model.startCreate()
        assertFalse(model.state.value.creating)
        model.setReadOnly(false)
        assertFalse(model.state.value.writeEnabled)
        transport.calls.last().reply("access_denied", HubResult(snapshot()))
        assertFalse(model.state.value.writeEnabled)
        // Reopen after terminal authorization failure, then accept a real grant receipt.
        model.clear(); model.activate(1, "https://wp.invalid\nreader\n7")
        finishInitial(transport)
        model.setReadOnly(false)
        transport.calls.last().reply("ok", HubResult(snapshot(true)))
        assertTrue(model.state.value.writeEnabled)
        val count = transport.calls.size
        model.startCreate()
        assertTrue(model.state.value.creating)
        assertEquals(count, transport.calls.size) // Draft opening performs no server write.
        model.save("b".repeat(32), """[{"path":"/label","value":"New"}]""", true)
        assertEquals(HubAction.WP_VAULT_UPDATE, transport.calls.last().action)
    }

    @Test fun staleSaveRetainsDraftScopeAndBlocksAutomaticRetargetOrOverwrite() {
        val (model, transport) = fixture()
        model.setReadOnly(false); transport.calls.last().reply("ok", HubResult(snapshot(true)))
        model.startCreate()
        val changes = """[{"path":"/label","value":"New"},{"path":"/custom_fields/0/value","value":123456789012345678901234}]"""
        model.save("b".repeat(32), changes, true)
        assertTrue(transport.calls.last().input.contains("123456789012345678901234"))
        transport.calls.last().reply("stale_request", HubResult(snapshot(true)))
        assertTrue(model.state.value.creating)
        assertTrue(model.state.value.writeBlocked)
        val count = transport.calls.size
        model.save("c".repeat(32), changes, true)
        assertEquals(count, transport.calls.size)
    }

    @Test fun pageCloseAndReadOnlyRevokeFenceLateGrantReceipts() {
        val (model, transport) = fixture()
        model.setReadOnly(false)
        val grant = transport.calls.last()
        model.setReadOnly(true)
        assertFalse(model.state.value.writeEnabled)
        grant.reply("ok", HubResult(snapshot(true)))
        assertFalse(model.state.value.writeEnabled)
        val revoke = transport.calls.last()
        model.clear()
        revoke.reply("ok", HubResult(snapshot()))
        assertFalse(model.state.value.writeEnabled)
        assertFalse(model.isActive(1, "https://wp.invalid\nreader\n7"))
    }

    @Test fun receiptForAnotherOwnerCannotPublishOldScopeDataOrWriteAuthority() {
        val (model, transport) = fixture()
        model.setReadOnly(false)
        transport.calls.last().reply("ok", HubResult(snapshot(true, "another", 8uL), vaultPage = page()))
        assertNull(model.state.value.page)
        assertFalse(model.state.value.writeEnabled)
        assertFalse(model.isActive(1, "https://wp.invalid\nreader\n7"))
    }
    @Test fun incrementalRecordsStayBoundedAndLoadEarlierPagesAgain() {
        val (model, transport) = fixture()
        model.refresh()
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultFolders = folders()))
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = feedPage(0)))
        for (offset in 20..240 step 20) {
            model.loadNextPage()
            transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = feedPage(offset)))
        }
        assertEquals(200, model.state.value.records.size)
        assertEquals(60uL, model.state.value.recordOffset)
        assertEquals("record:259", model.state.value.records.last().id)
        model.loadPreviousPage()
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = feedPage(40)))
        assertEquals(40uL, model.state.value.recordOffset)
        assertEquals(200, model.state.value.records.size)
        assertEquals("record:40", model.state.value.records.first().id)
    }

    @Test fun folderSelectionFencesLatePagesAndUsesTheAuthoritativeName() {
        val (model, transport) = fixture()
        model.refresh()
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultFolders = folders()))
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = feedPage(0)))
        model.loadNextPage()
        val older = transport.calls.last()
        model.selectFolder("folder:0")
        assertEquals("工作资料", model.state.value.selectedFolderName)
        assertTrue(model.state.value.records.isEmpty())
        older.reply("ok", HubResult(snapshot(), vaultPage = feedPage(20)))
        assertTrue(model.state.value.records.isEmpty())
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = feedPage(0, "folder:0")))
        assertEquals("folder:0", model.state.value.selectedFolder)
        model.refresh()
        assertEquals("all", model.state.value.selectedFolder)
        assertTrue(model.state.value.records.isEmpty())
    }

    @Test fun continuationFailureNeedsExplicitRetryAndCannotEraseAcceptedRecords() {
        val (model, transport) = fixture()
        model.refresh()
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultFolders = folders()))
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = feedPage(0)))
        model.loadNextPage()
        transport.calls.last().reply("network_unavailable", HubResult(snapshot()))
        assertEquals(20, model.state.value.records.size)
        val count = transport.calls.size
        model.loadNextPage()
        assertEquals(count, transport.calls.size)
        model.retryNextPage()
        assertEquals(count + 1, transport.calls.size)
        transport.calls.last().reply("stale_request", HubResult(snapshot()))
        assertTrue(model.state.value.records.isEmpty())
        assertTrue(model.state.value.folders.isEmpty())
        assertEquals("stale_request", model.state.value.problem)
    }

    @Test fun archivedSelectionFencesAnActiveContinuationAndRestoresTheActiveList() {
        val (model, transport) = fixture()
        model.refresh()
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultFolders = folders()))
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = feedPage(0)))
        model.loadNextPage()
        val activeContinuation = transport.calls.last()
        model.selectFolder("archived")
        val archive = transport.calls.last()
        assertEquals("archived", org.json.JSONObject(archive.input).getString("folder"))
        assertFalse(org.json.JSONObject(archive.input).has("cursor"))
        assertTrue(model.state.value.records.isEmpty())
        activeContinuation.reply("ok", HubResult(snapshot(), vaultPage = feedPage(20)))
        assertTrue(model.state.value.records.isEmpty())
        val page = page().copy(folder = "archived", total = 1uL,
            items = listOf(WpVaultSummary("record:2", "Archived record", "password", "123", false, true)))
        archive.reply("ok", HubResult(snapshot(), vaultPage = page))
        assertEquals(page.items, model.state.value.records)
        model.selectFolder("all")
        val active = transport.calls.last()
        assertEquals("all", org.json.JSONObject(active.input).getString("folder"))
        active.reply("ok", HubResult(snapshot(), vaultPage = feedPage(0)))
        assertTrue(model.state.value.records.none { it.archived })
    }

    @Test fun folderSelectionCannotCancelAnInFlightWriteAuthorityChange() {
        val (model, transport) = fixture()
        model.setReadOnly(false)
        val grant = transport.calls.last()
        val count = transport.calls.size
        model.selectFolder("folder:0")
        assertEquals("all", model.state.value.selectedFolder)
        assertEquals(count, transport.calls.size)
        grant.reply("ok", HubResult(snapshot(true)))
        assertTrue(model.state.value.writeEnabled)
        model.selectFolder("folder:0")
        assertEquals("folder:0", model.state.value.selectedFolder)
    }

    @Test fun selectingWhileDirectoryReceiptIsPendingCannotDesynchronizeFolderCursors() {
        val (model, transport) = fixture()
        model.refresh()
        val initialFolders = folders().copy(folders = List(20) { i -> WpVaultFolder("folder:$i", "source-$i", "Folder $i", null, true) },
            total = 21uL, cursor = "folders:20")
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultFolders = initialFolders))
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = page()))
        model.loadNextFolders()
        val directory = transport.calls.last()
        val count = transport.calls.size
        model.selectFolder("folder:0")
        assertEquals(count, transport.calls.size)
        assertEquals("all", model.state.value.selectedFolder)
        val last = folders().copy(folders = listOf(WpVaultFolder("folder:20", "last", "Last", null, true)),
            total = 21uL, offset = 20uL, previousCursor = "folders:0", cursor = null)
        directory.reply("ok", HubResult(snapshot(), vaultFolders = last))
        assertEquals(21, model.state.value.folders.size)
        model.selectFolder("folder:0")
        assertEquals("folder:0", model.state.value.selectedFolder)
        assertEquals(count + 1, transport.calls.size)
    }

    private fun cache(offline: Boolean = false) = WpVaultCacheStatus(true, revision, 1uL, 3uL, 65536uL, false, 0uL, offline)

    @Test fun networkLossFallsBackToCompleteCacheAndNeverEnablesOfflineWrites() {
        val transport = Transport(localEnabled = true)
        val model = MyVaultPresentation(transport, CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)) { }
        model.activate(1, "https://wp.invalid\nreader\n7")
        transport.localCalls.last().reply("ok", HubResult(snapshot(), vaultCache = cache()))
        transport.calls.last().reply("network_unavailable", HubResult(snapshot()))
        assertTrue(model.state.value.offline)
        assertEquals("folders", org.json.JSONObject(transport.localCalls.last().input).getString("action"))
        transport.localCalls.last().reply("ok", HubResult(snapshot(true), vaultFolders = folders(), vaultCache = cache()))
        val localList = transport.localCalls.last()
        assertEquals("list", org.json.JSONObject(localList.input).getString("action"))
        localList.reply("ok", HubResult(snapshot(true), vaultPage = page(), vaultCache = cache()))
        assertFalse(model.state.value.writeEnabled)
        val count = transport.calls.size
        model.setReadOnly(false); model.startCreate()
        assertEquals(count, transport.calls.size)
        assertFalse(model.state.value.creating)
        model.selectFolder("archived")
        val archived = org.json.JSONObject(transport.localCalls.last().input)
        assertEquals("archived", archived.getString("status"))
        assertEquals("all", archived.getString("folder"))
        transport.localCalls.last().reply("ok", HubResult(snapshot(), vaultPage = page(), vaultCache = cache()))
        assertEquals("archived", model.state.value.page?.folder)
    }

    @Test fun cacheFromExpiredSessionUsesOnlyLocalReadsAndLateStatusCannotRestoreAnotherOwner() {
        val transport = Transport(localEnabled = true)
        val model = MyVaultPresentation(transport, CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)) { }
        model.activate(1, "https://wp.invalid\nreader\n7")
        val old = transport.localCalls.last()
        model.clear()
        old.reply("ok", HubResult(snapshot(), vaultCache = cache(true)))
        assertNull(model.state.value.cache)
        model.activate(2, "https://wp.invalid\nreader\n7")
        transport.localCalls.last().reply("ok", HubResult(snapshot(), vaultCache = cache(true)))
        assertTrue(model.state.value.offline)
        assertTrue(transport.calls.isEmpty())
        transport.localCalls.last().reply("ok", HubResult(snapshot(), vaultFolders = folders(), vaultCache = cache(true)))
        transport.localCalls.last().reply("ok", HubResult(snapshot(), vaultPage = page(), vaultCache = cache(true)))
        model.syncOffline()
        assertEquals(HubAction.WP_VAULT_SYNC, transport.calls.last().action)
        transport.calls.last().reply("stale_request", HubResult(snapshot()))
        assertTrue(model.state.value.cache?.available == true)
        assertFalse(model.state.value.syncBusy)
        assertEquals("stale_request", model.state.value.syncProblem)
    }

}
