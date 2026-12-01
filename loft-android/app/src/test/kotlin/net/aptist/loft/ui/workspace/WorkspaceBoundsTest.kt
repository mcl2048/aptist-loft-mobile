package net.aptist.loft.ui.workspace

import org.junit.Assert.*
import org.junit.Test

class WorkspaceBoundsTest {
    @Test fun workspaceUsesContinuousWidthAndKeepsPhysicalFoldAreasSeparate() {
        val first = net.aptist.loft.foundation.PaneBounds(72f, 0f, 592f, 900f)
        val second = net.aptist.loft.foundation.PaneBounds(608f, 0f, 1200f, 900f)
        assertEquals(first.copy(right = 1200f), WorkspaceBounds.pane(first, second, emptyList()))
        val hinge = net.aptist.loft.foundation.FoldRegion(592f, 608f, net.aptist.loft.foundation.FoldAxis.VERTICAL)
        assertEquals(first, WorkspaceBounds.pane(first, second, listOf(hinge)))
        assertEquals(first, WorkspaceBounds.pane(first, first.copy(top = 460f, bottom = 900f), emptyList()))
    }
    @Test fun longTextBlocksReassembleWithoutSplittingSurrogates() {
        val value = "中文 🐱 word\n".repeat(2000)
        val blocks = WorkspaceBounds.textBlocks(value, 127)
        assertEquals(value, blocks.joinToString(""))
        assertTrue(blocks.all { it.length <= 128 && !it.last().isHighSurrogate() && !it.first().isLowSurrogate() })
    }

    @Test fun fileNameLimitIsUtf8BytesAndKeepsCompleteCharacters() {
        val name = WorkspaceBounds.utf8Prefix("项目🐱".repeat(80), 180)
        assertTrue(name.toByteArray(Charsets.UTF_8).size <= 180)
        assertFalse(name.contains('\uFFFD'))
        assertFalse(name.last().isHighSurrogate())
    }

    @Test fun bitmapBoundsAreCheckedBeforeAllocatingPixels() {
        assertNull(WorkspaceBounds.imageSample(0, 100))
        assertNull(WorkspaceBounds.imageSample(20_000, 20_000))
        val sample = WorkspaceBounds.imageSample(8000, 6000)!!
        assertTrue(8000 / sample <= 1024 && 6000 / sample <= 1024)
        assertEquals(1, WorkspaceBounds.imageSample(320, 240))
    }

    @Test fun pingRowsRespectBothByteAndCountWindowsWithoutReordering() {
        assertEquals(listOf(2_000_000, 2_000_000), WorkspaceBounds.boundedRows(listOf(2_000_000, 2_000_000, 1_000_000)) { it })
        assertEquals(200, WorkspaceBounds.boundedRows(List(250) { 1 }) { it }.size)
        assertTrue(WorkspaceBounds.boundedRows(listOf(WorkspaceBounds.PING_TEXT_BYTES + 1)) { it }.isEmpty())
    }
}
