package net.aptist.loft.ui

import net.aptist.loft.core.generated.WpVaultFolder
import net.aptist.loft.foundation.FoldAxis
import net.aptist.loft.foundation.FoldRegion
import net.aptist.loft.foundation.PaneBounds
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MyVaultPagingTest {
    @Test fun loadsNextOnlyNearLastVisibleRecord() {
        assertNull(vaultPageDirection(5, 12, 20, scrollBack = false, allowPrevious = false, allowNext = true))
        assertEquals(VaultPageDirection.NEXT,
            vaultPageDirection(10, 16, 20, scrollBack = false, allowPrevious = false, allowNext = true))
        assertNull(vaultPageDirection(10, 16, 20, scrollBack = false, allowPrevious = false, allowNext = false))
    }

    @Test fun loadsPreviousOnlyAfterUpwardScrollAndNearFirstRecord() {
        assertNull(vaultPageDirection(0, 6, 200, scrollBack = false, allowPrevious = true, allowNext = true))
        assertEquals(VaultPageDirection.PREVIOUS,
            vaultPageDirection(3, 9, 200, scrollBack = true, allowPrevious = true, allowNext = true))
        assertNull(vaultPageDirection(5, 11, 200, scrollBack = true, allowPrevious = true, allowNext = true))
    }

    @Test fun transientLayoutOrEmptyWindowDoesNotRequestAnotherPage() {
        assertNull(vaultPageDirection(-1, -1, 0, scrollBack = false, allowPrevious = true, allowNext = true))
        assertNull(vaultPageDirection(80, 85, 20, scrollBack = false, allowPrevious = true, allowNext = true))
        assertNull(vaultPageDirection(16, 15, 20, scrollBack = false, allowPrevious = true, allowNext = true))
    }

    @Test fun directoryLabelsUseServerNameAndLocalizedFallback() {
        val row = WpVaultFolder(key = "folder:4", sourceId = "[4]", name = "  企业共享／技術  ", color = null, filterable = true)
        assertEquals("企业共享／技術", vaultFolderName(row, "未命名文件夹"))
        assertEquals("未命名文件夹", vaultFolderName(row.copy(name = "  "), "未命名文件夹"))
    }

    @Test fun continuousTabletCanReuseFolderWidthWhenCollapsed() {
        val primary = PaneBounds(72f, 0f, 420f, 700f)
        val secondary = PaneBounds(436f, 0f, 800f, 700f)
        val unrelatedVerticalFold = FoldRegion(52f, 64f, FoldAxis.VERTICAL)
        assertFalse(vaultHasVerticalFold(primary, secondary, emptyList()))
        assertFalse(vaultHasVerticalFold(primary, secondary, listOf(unrelatedVerticalFold)))
        val vault = myVaultPaneLayout(primary, secondary, separatingPanes = false)
        assertEquals(PaneBounds(72f, 0f, 800f, 700f), vault.contentPane)
        assertNull(vault.folderPane)
        assertFalse(vault.drawer)
    }

    @Test fun aPhysicalHingeKeepsBothPanesSeparateOnCollapse() {
        val primary = PaneBounds(56f, 0f, 390f, 700f)
        val secondary = PaneBounds(410f, 0f, 750f, 700f)
        val separatingFold = FoldRegion(390f, 410f, FoldAxis.VERTICAL)
        val thinFold = FoldRegion(400f, 400f, FoldAxis.VERTICAL)
        assertTrue(vaultHasVerticalFold(primary, secondary, listOf(separatingFold)))
        assertTrue(vaultHasVerticalFold(primary, secondary, listOf(thinFold)))
        val vault = myVaultPaneLayout(primary, secondary, separatingPanes = true)
        assertEquals(primary, vault.folderPane)
        assertEquals(secondary, vault.contentPane)
        assertFalse(vault.drawer)
    }

    @Test fun tabletopUsesDrawerInsideOneHingeSafePane() {
        val primary = PaneBounds(72f, 0f, 900f, 360f)
        val secondary = PaneBounds(72f, 378f, 900f, 730f)
        val horizontalFold = FoldRegion(360f, 378f, FoldAxis.HORIZONTAL)
        assertFalse(vaultHasVerticalFold(primary, secondary, listOf(horizontalFold)))
        val vault = myVaultPaneLayout(primary, secondary, separatingPanes = false)
        assertEquals(primary, vault.contentPane)
        assertNull(vault.folderPane)
        assertTrue(vault.drawer)
    }
}
