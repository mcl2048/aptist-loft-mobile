package net.aptist.loft.foundation

import org.junit.Assert.*
import org.junit.Test

class NavigationTest {
    @Test fun restoredRailKeepsPingBelowMailAndOmitsRetiredPage() {
        for (saved in listOf(emptyList(), listOf("ping", "vpn", "mail", "notes", "audit"))) {
            val rail = ModuleCatalog.rail(true, saved)
            assertEquals(rail.indexOf(ModuleId.MAIL) + 1, rail.indexOf(ModuleId.PING))
        }
        assertNull(ModuleCatalog.resolve("audit", "home"))
        assertEquals(Page.DIAGNOSTICS, ModuleCatalog.resolve("vpn", "diagnostics"))
        assertNotEquals(ModuleCatalog.registrations.first { it.id == ModuleId.TOTP }.iconKey,
            ModuleCatalog.registrations.first { it.id == ModuleId.MY_VAULT }.iconKey)
    }

    @Test fun vpnEntryOpensDirectoryAndPreservesExistingStableRoutes() {
        assertEquals(Page.NODES, ModuleCatalog.entry(ModuleId.VPN))
        assertEquals(Page.VPN_HOME, ModuleCatalog.resolve("vpn", "home"))
        assertEquals(Page.NODES, ModuleCatalog.resolve("vpn", "nodes"))
    }

    @Test fun backReturnsFromNetworkChildrenToDirectoryThenOverview() {
        val child = NavigationState(page = Page.IMPORT_NODE)
        val pending = child.back(dirty = true)
        assertEquals(Page.IMPORT_NODE, pending.page)
        assertEquals(Page.NODES, pending.pendingPage)
        val directory = pending.discardAndNavigate()
        assertEquals(Page.NODES, directory.page)
        assertEquals(Page.WELCOME, directory.back(dirty = false).page)
        assertEquals(Page.NODES, NavigationState(page = Page.VPN_HOME).back(dirty = false).page)
        assertEquals(Page.NODES, NavigationState(page = Page.NODE_DETAILS).back(dirty = false).page)
    }

    // Catches secondary navigation losing its persistent parent-module selection.
    @Test fun routingPageKeepsNetworkSelected() {
        val state = NavigationState().navigate(Page.ROUTING, dirty = false)
        assertEquals(ModuleId.VPN, state.module)
        assertEquals(Page.ROUTING, state.page)
    }

    // Catches a menu close incorrectly popping the page or discarding a draft.
    @Test fun backClosesSecondaryMenuBeforeLeavingDraft() {
        val state = NavigationState(page = Page.ROUTING, menuOpen = true).back(dirty = true)
        assertEquals(Page.ROUTING, state.page)
        assertFalse(state.menuOpen)
        assertNull(state.pendingPage)
    }

    // Catches rail navigation silently losing a user's in-memory edits.
    @Test fun editedDraftRequiresExplicitDiscardBeforeSwitchingModules() {
        val proposed = NavigationState(page = Page.IMPORT_NODE).navigate(Page.SHIELD, dirty = true)
        assertEquals(Page.IMPORT_NODE, proposed.page)
        assertEquals(Page.SHIELD, proposed.pendingPage)
        assertEquals(Page.SHIELD, proposed.discardAndNavigate().page)
    }

    @Test fun cancelDiscardKeepsTheOriginalPage() {
        val proposed = NavigationState(page = Page.ROUTING).navigate(Page.WELCOME, dirty = true)
        assertEquals(Page.WELCOME, proposed.pendingPage)
        assertEquals(Page.ROUTING, proposed.keepEditing().page)
        assertNull(proposed.keepEditing().pendingPage)
    }

    // Catches a removed capability leaving an invalid route active.
    @Test fun unavailableModuleFallsBackToWelcome() {
        val state = NavigationState(page = Page.MAIL).withAvailableModules(setOf(ModuleId.WELCOME, ModuleId.VPN))
        assertEquals(Page.WELCOME, state.page)
    }

    // Catches index-based preferences reordering the wrong compiled module.
    @Test fun moduleOrderUsesStableIdsAndIgnoresUnknownDuplicates() {
        assertEquals(
            listOf("shield", "vpn", "welcome", "ping", "totp", "my_vault", "assistant", "notes", "setting"),
            ModuleCatalog.rail(mailAvailable = false, savedOrder = listOf("shield", "vpn", "shield", "remote")).map { it.stableId },
        )
    }

    // Catches displaying a private inbox entry before its server capability exists.
    @Test fun mailRailRequiresAnActualCapability() {
        assertFalse(ModuleCatalog.rail(mailAvailable = false).contains(ModuleId.MAIL))
        assertTrue(ModuleCatalog.rail(mailAvailable = true).contains(ModuleId.MAIL))
        assertNull(ModuleCatalog.resolve("vpn", "remote-code"))
        assertEquals(Page.NODES, ModuleCatalog.resolve("vpn", "nodes"))
    }

    @Test fun authenticatorHasAStableOfflineEntry() {
        assertEquals(Page.TOTP, ModuleCatalog.resolve("totp", "home"))
        assertTrue(ModuleCatalog.rail(mailAvailable = false).contains(ModuleId.TOTP))
        assertEquals(EntryPolicy.LOCAL_ENTRY, ModuleCatalog.registrations.single { it.id == ModuleId.TOTP }.policy)
    }

    @Test fun notesHasAStableOfflineEntryAndReturnsToOverview() {
        val notes = requireNotNull(ModuleCatalog.resolve("notes", "home"))
        assertEquals(EntryPolicy.LOCAL_ENTRY, ModuleCatalog.registrations.single { it.entry == notes }.policy)
        assertTrue(ModuleCatalog.rail(mailAvailable = false).contains(notes.module))
        assertEquals(Page.WELCOME, NavigationState(page = notes).back(dirty = false).page)
    }
    @Test fun wordpressVaultIsIndependentOfOfflineAuthenticatorAndMailCapability() {
        assertEquals(Page.MY_VAULT, ModuleCatalog.resolve("my_vault", "home"))
        assertNotEquals(ModuleId.TOTP, Page.MY_VAULT.module)
        assertTrue(ModuleId.MY_VAULT in ModuleCatalog.rail(mailAvailable = false))
    }

    @Test fun workspaceShortcutsOpenStablePagesRegardlessOfMailCapability() {
        for (available in listOf(false, true)) {
            val shortcuts = ModuleCatalog.homeShortcuts(available)
            for ((module, page) in listOf(ModuleId.MY_VAULT to Page.MY_VAULT,
                ModuleId.ASSISTANT to Page.ASSISTANT, ModuleId.PING to Page.PING)) {
                assertTrue(module in shortcuts)
                assertEquals(page, ModuleCatalog.entry(module))
                assertEquals(page, ModuleCatalog.resolve(module.stableId, "home"))
            }
            assertEquals(shortcuts.size, shortcuts.distinct().size)
            assertEquals(available, ModuleId.MAIL in shortcuts)
        }
    }
}
