package net.aptist.loft.ui

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class MyVaultPageWindowTest {
    private val revision = "a".repeat(64)
    private fun append(window: MyVaultPageWindow<String>, offset: Int, direction: VaultPageDirection) =
        window.accept(revision, offset.toULong(), (offset until offset + 20).map { "record:$it" }, 10020uL,
            if (offset == 0) null else "before:$offset", "after:$offset", direction)

    @Test fun scrollingThroughTenThousandRecordsUsesTwoHundredRowsAndCanReturn() {
        val window = MyVaultPageWindow<String> { it }
        append(window, 0, VaultPageDirection.FIRST)
        for (offset in 20..10000 step 20) append(window, offset, VaultPageDirection.NEXT)
        assertEquals(200, window.rows.size)
        assertEquals("record:10019", window.rows.last())
        assertEquals(9820uL, window.offset)
        assertEquals("before:9820", window.previous)
        for (offset in 9800 downTo 0 step 20) append(window, offset, VaultPageDirection.PREVIOUS)
        assertEquals(200, window.rows.size)
        assertEquals("record:0", window.rows.first())
        assertEquals("record:199", window.rows.last())
        assertNull(window.previous)
    }

    @Test fun failuresDoNotReplaceTheAcceptedVisibleWindow() {
        val window = MyVaultPageWindow<String> { it }
        append(window, 0, VaultPageDirection.FIRST)
        val original = window.rows
        assertThrows(IOException::class.java) { append(window, 40, VaultPageDirection.NEXT) }
        assertThrows(IOException::class.java) {
            window.accept("b".repeat(64), 20uL, (20..39).map { "record:$it" }, 10020uL, "p", "n", VaultPageDirection.NEXT)
        }
        assertThrows(IOException::class.java) {
            window.accept(revision, 20uL, List(20) { "duplicate" }, 10020uL, "p", "n", VaultPageDirection.NEXT)
        }
        assertEquals(original, window.rows)
    }
}
