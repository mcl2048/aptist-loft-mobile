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
    private class Transport : MyVaultTransport {
        val calls = mutableListOf<Call>()
        val cancelled = mutableListOf<Long>()
        override fun execute(id: Long, action: HubAction, input: String, receive: (String, HubResult?) -> Unit): Boolean {
            calls += Call(action, input, receive)
            return true
        }
        override fun cancel(id: Long) { cancelled += id }
    }
    private val revision = "a".repeat(64)
    private fun snapshot(write: Boolean = false, user: String? = "reader", generation: ULong = 7uL) = HubSnapshot(
        generation = 3uL, origin = null, issuer = null, mailSupported = false, transactionPending = false,
        session = null, notesDiscoveryRequired = false,
        wpAccount = WpAccount("https://wp.invalid", false, user, generation, 3600u, write),
    )
    private fun page() = WpVaultPage(revision, emptyList(), 0uL, null)
    private fun fixture(): Pair<MyVaultPresentation, Transport> {
        val transport = Transport()
        val model = MyVaultPresentation(transport, CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)) { }
        model.activate(1, "https://wp.invalid\nreader\n7")
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = page()))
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
        transport.calls.last().reply("ok", HubResult(snapshot(), vaultPage = page()))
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
}
