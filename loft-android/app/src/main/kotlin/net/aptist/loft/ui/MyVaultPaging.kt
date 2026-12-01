package net.aptist.loft.ui

import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState

internal fun vaultPageDirection(firstVisibleRow: Int, lastVisibleRow: Int, rows: Int, scrollBack: Boolean,
    allowPrevious: Boolean, allowNext: Boolean): VaultPageDirection? {
    if (rows <= 0 || firstVisibleRow !in 0 until rows || lastVisibleRow !in firstVisibleRow until rows) return null
    return when {
        scrollBack && allowPrevious && firstVisibleRow <= PREFETCH_ROWS -> VaultPageDirection.PREVIOUS
        !scrollBack && allowNext && rows - 1 - lastVisibleRow <= PREFETCH_ROWS -> VaultPageDirection.NEXT
        else -> null
    }
}

private const val PREFETCH_ROWS = 3

/** List indices include headers and status rows. Only actual, visible records reach the edge check. */
@Composable
internal fun MyVaultScrollPaging(scroll: LazyListState, firstContentIndex: Int, rows: Int, previousCursor: String?, nextCursor: String?,
    enabled: Boolean, loadPrevious: () -> Unit, loadNext: () -> Unit) {
    val requestPrevious by rememberUpdatedState(loadPrevious)
    val requestNext by rememberUpdatedState(loadNext)
    val direction by remember(scroll, firstContentIndex, rows, previousCursor, nextCursor) {
        derivedStateOf {
            val visibleItems = scroll.layoutInfo.visibleItemsInfo
            val first = visibleItems.firstOrNull { it.index - firstContentIndex in 0 until rows }
            val last = visibleItems.lastOrNull { it.index - firstContentIndex in 0 until rows }
            vaultPageDirection(first?.let { it.index - firstContentIndex } ?: -1,
                last?.let { it.index - firstContentIndex } ?: -1, rows,
                scrollBack = scroll.lastScrolledBackward, allowPrevious = previousCursor != null, allowNext = nextCursor != null)
        }
    }
    LaunchedEffect(direction, previousCursor, nextCursor, enabled) {
        if (enabled) when (direction) {
            VaultPageDirection.PREVIOUS -> requestPrevious()
            VaultPageDirection.NEXT -> requestNext()
            VaultPageDirection.FIRST, null -> Unit
        }
    }
}
