package net.aptist.loft.foundation

import org.junit.Assert.*
import org.junit.Test

class PageLeaveTest {
    @Test fun noteFieldChangesAreReadAtNavigationAndKeepPreservesTheEditor() {
        val guard = PageDraftGuard()
        var edited = false
        val close = guard.attach(12L) { edited }
        val notes = NavigationState(Page.NOTES)
        val target = requireNotNull(notes.adjacentPage(PageTurn.NEXT, ModuleCatalog.rail(false)))
        assertEquals(target, notes.navigate(target, guard.dirty(12L)).page)
        edited = true
        val pending = notes.navigate(target, guard.dirty(12L))
        assertEquals(Page.NOTES, pending.page)
        assertEquals(target, pending.pendingPage)
        assertEquals(notes, pending.keepEditing())
        assertTrue(guard.dirty(12L))
        assertEquals(target, pending.discardAndNavigate().page)
        edited = false
        assertEquals(target, notes.navigate(target, guard.dirty(12L)).page)
        close()
        edited = true
        assertFalse(guard.dirty(12L))
    }

    @Test fun pageAndProtectionLifetimeChangesFenceStaleReaders() {
        val guard = PageDraftGuard()
        val disposeOld = guard.attach(3L) { error("revoked editor read") }
        assertFalse(guard.dirty(4L))
        guard.attach(4L) { true }
        disposeOld()
        assertTrue(guard.dirty(4L))
        guard.clear()
        assertFalse(guard.dirty(4L))
    }

    @Test fun workspaceTextAttachmentAndUnknownSendEachRequireConfirmation() {
        assertFalse(workspaceDraftPending(false, false, false))
        assertTrue(workspaceDraftPending(true, false, false))
        assertTrue(workspaceDraftPending(false, true, false))
        assertTrue(workspaceDraftPending(false, false, true))
    }

    @Test fun measuredContentExcludesVariableHeaderAndShieldAndNeverCrossesTheHinge() {
        val primary = PaneBounds(72f, 0f, 398f, 782f)
        val secondary = PaneBounds(432f, 0f, 800f, 782f)
        val measured = PaneBounds(70f, 78f, 402f, 609f)
        assertEquals(PaneBounds(72f, 78f, 398f, 609f), primary.turnArea(measured))
        assertNull(secondary.turnArea(measured))
        val tabletop = PaneBounds(72f, 427f, 800f, 782f)
        assertEquals(PaneBounds(72f, 427f, 402f, 609f), tabletop.turnArea(measured))
        assertNull(primary.turnArea(null))
        assertNull(primary.turnArea(measured.copy(bottom = 78f)))
        assertNull(primary.turnArea(measured.copy(top = Float.NaN)))
    }
}
