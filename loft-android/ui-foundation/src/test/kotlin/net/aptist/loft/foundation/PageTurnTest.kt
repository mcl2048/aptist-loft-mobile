package net.aptist.loft.foundation

import org.junit.Assert.*
import org.junit.Test

class PageTurnTest {
    private val rail = ModuleCatalog.rail(mailAvailable = false)

    @Test fun turnsUseCurrentRailNotRegistrationOrPageOrdinals() {
        val custom = ModuleCatalog.rail(true, listOf("mail", "vpn", "audit"))
        val navigation = NavigationState(page = Page.NODE_DETAILS)
        assertEquals(Page.WELCOME, navigation.adjacentPage(PageTurn.NEXT, custom))
        assertEquals(Page.PING, navigation.adjacentPage(PageTurn.PREVIOUS, custom))
        assertEquals(Page.NODES, NavigationState().adjacentPage(PageTurn.NEXT, rail))
        assertEquals(Page.PING, NavigationState(Page.SHIELD).adjacentPage(PageTurn.NEXT, rail))
        assertEquals(Page.SETTINGS, NavigationState(Page.NOTES).adjacentPage(PageTurn.NEXT, rail))
    }

    @Test fun endsOverlaysAndAbsentModulesCannotTurn() {
        assertNull(NavigationState().adjacentPage(PageTurn.PREVIOUS, rail))
        assertNull(NavigationState(Page.APP_PROTECTION).adjacentPage(PageTurn.NEXT, rail))
        for (state in listOf(NavigationState(Page.ACCOUNT), NavigationState(Page.MAIL),
            NavigationState(menuOpen = true), NavigationState(pendingPage = Page.NODES))) {
            PageTurn.entries.forEach { assertNull(state.adjacentPage(it, rail)) }
        }
    }

    @Test fun turningFromDirtyChildKeepsDraftUntilDiscardIsConfirmed() {
        val original = NavigationState(page = Page.IMPORT_NODE)
        val target = requireNotNull(original.adjacentPage(PageTurn.NEXT, rail))
        val pending = original.navigate(target, dirty = true)
        assertEquals(Page.IMPORT_NODE, pending.page)
        assertEquals(Page.SHIELD, pending.pendingPage)
        assertEquals(original, pending.keepEditing())
        assertEquals(Page.SHIELD, pending.discardAndNavigate().page)
    }

    @Test fun singleHorizontalDragHasOneDirectionAndBoundedProgress() {
        val drag = PageTurnDrag(360f, 8f, 1f)
        drag.update(-4f, 3f)
        assertNull(drag.direction)
        drag.update(-18f, 3f)
        assertEquals(PageTurn.NEXT, drag.direction)
        assertFalse(drag.committed)
        drag.update(-120f, 9f)
        assertTrue(drag.committed)
        assertTrue(drag.progress in 0.3f..0.4f)
        drag.update(-500f, 10f)
        assertEquals(1f, drag.progress, 0f)
    }

    @Test fun commitScalesWithDensityAndCapsTravelOnWidePanes() {
        val drag = PageTurnDrag(2200f, 16f, 2f)
        drag.update(150f, 4f)
        assertFalse(drag.committed)
        drag.update(300f, 4f)
        assertTrue(drag.committed)
        assertEquals(PageTurn.PREVIOUS, drag.direction)
    }

    @Test fun verticalDiagonalAndReversedDragsNeverCommitEvenAfterFurtherMovement() {
        for ((horizontal, vertical) in listOf(4f to 23f, 22f to 20f, 20f to Float.NaN)) {
            val drag = PageTurnDrag(300f, 8f, 1f)
            drag.update(horizontal, vertical)
            drag.update(240f, 0f)
            assertTrue(drag.cancelled)
            assertFalse(drag.committed)
        }
        val drag = PageTurnDrag(300f, 8f, 1f)
        drag.update(-200f, 3f)
        drag.update(-65f, 8f)
        drag.update(220f, 5f)
        assertTrue(drag.cancelled)
        assertFalse(drag.committed)
    }
}
