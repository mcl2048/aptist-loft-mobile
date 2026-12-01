package net.aptist.loft.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import net.aptist.loft.R
import net.aptist.loft.core.generated.WpVaultFolder
import net.aptist.loft.foundation.FoldAxis
import net.aptist.loft.foundation.FoldRegion
import net.aptist.loft.foundation.PaneBounds
import kotlin.math.roundToInt

@Composable
internal fun MyVaultWorkspace(layout: MyVaultPaneLayout, foldersOpen: Boolean,
    closeFolders: () -> Unit, folder: @Composable (Modifier) -> Unit, content: @Composable (Modifier) -> Unit) {
    if (layout.folderPane != null) {
        if (foldersOpen) MyVaultPane(layout.folderPane) { folder(Modifier.fillMaxSize()) }
        MyVaultPane(layout.contentPane) { content(Modifier.fillMaxSize()) }
        return
    }
    MyVaultPane(layout.contentPane) {
        BoxWithConstraints(Modifier.fillMaxSize()) {
            if (!layout.drawer) {
                Row(Modifier.fillMaxSize()) {
                    if (foldersOpen) {
                        folder(Modifier.width(228.dp).fillMaxHeight())
                        VerticalDivider(color = LocalLoftColors.current.divider)
                    }
                    content(Modifier.weight(1f).fillMaxHeight())
                }
            } else {
                content(Modifier.fillMaxSize().then(if (foldersOpen) Modifier.clearAndSetSemantics {} else Modifier))
                if (foldersOpen) {
                    Box(Modifier.matchParentSize().background(MaterialTheme.colorScheme.scrim.copy(alpha = 0.36f))
                        .clickable(onClickLabel = stringResource(R.string.my_vault_hide_folders), onClick = closeFolders))
                    folder(Modifier.width((maxWidth * 0.86f).coerceAtMost(292.dp)).fillMaxHeight().align(Alignment.CenterStart))
                }
            }
        }
    }
}

private fun horizontalVaultPanes(primary: PaneBounds, secondary: PaneBounds?): Boolean =
    secondary != null && secondary.left >= primary.right && secondary.top == primary.top

internal fun vaultHasVerticalFold(primary: PaneBounds, secondary: PaneBounds?, folds: List<FoldRegion>): Boolean {
    if (secondary == null || !horizontalVaultPanes(primary, secondary)) return false
    return folds.any { fold ->
        fold.axis == FoldAxis.VERTICAL && (fold.separating || fold.occluding) &&
            minOf(fold.start, fold.end) <= secondary.left && maxOf(fold.start, fold.end) >= primary.right
    }
}

internal data class MyVaultPaneLayout(val contentPane: PaneBounds, val folderPane: PaneBounds? = null, val drawer: Boolean = false)

internal fun myVaultPaneLayout(primary: PaneBounds, secondary: PaneBounds?, separatingPanes: Boolean): MyVaultPaneLayout {
    if (secondary != null && horizontalVaultPanes(primary, secondary)) {
        if (separatingPanes) return MyVaultPaneLayout(secondary, folderPane = primary)
        // The standard adaptive gap is available to the full-width vault workspace.
        return MyVaultPaneLayout(primary.copy(right = secondary.right))
    }
    return MyVaultPaneLayout(primary, drawer = secondary != null || primary.width < 640f)
}

@Composable
internal fun MyVaultPane(bounds: PaneBounds, content: @Composable () -> Unit) {
    val density = LocalDensity.current
    Box(Modifier.absoluteOffset { IntOffset((bounds.left * density.density).roundToInt(), (bounds.top * density.density).roundToInt()) }
        .size(bounds.width.dp, bounds.height.dp).clipToBounds()) { content() }
}

@Composable
internal fun MyVaultFolderPane(state: MyVaultDisplay, model: MyVaultPresentation, scroll: LazyListState,
    compact: Boolean, onClose: () -> Unit, onSelect: (String) -> Unit, modifier: Modifier) {
    Surface(modifier, color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.fillMaxSize().padding(horizontal = 10.dp)) {
            Row(Modifier.fillMaxWidth().padding(start = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) { MyVaultHeading(R.string.my_vault_folders) }
                if (compact) IconButton(onClick = onClose) {
                    Icon(painterResource(R.drawable.ic_notes_close), stringResource(R.string.my_vault_hide_folders))
                }
            }
            Spacer(Modifier.height(6.dp))
            val canSelect = !state.foldersBusy && (!state.busy || state.loadingNext || state.loadingPrevious || state.page == null)
            Column(Modifier.selectableGroup()) {
                FolderRow(stringResource(R.string.my_vault_all_records), state.selectedFolder == "all", canSelect) { onSelect("all") }
                FolderRow(stringResource(R.string.my_vault_unfiled), state.selectedFolder == "unfiled", canSelect) { onSelect("unfiled") }
                FolderRow(stringResource(R.string.my_vault_archived), state.selectedFolder == "archived", canSelect,
                    icon = R.drawable.ic_notes_archive) { onSelect("archived") }
            }
            HorizontalDivider(Modifier.padding(vertical = 8.dp), color = LocalLoftColors.current.divider)
            MyVaultScrollPaging(scroll, firstContentIndex = 1, rows = state.folders.size,
                previousCursor = state.folderPreviousCursor, nextCursor = state.folderNextCursor,
                enabled = !state.busy && state.foldersProblem == null, loadPrevious = model::loadPreviousFolders, loadNext = model::loadNextFolders)
            LazyColumn(Modifier.fillMaxSize().selectableGroup(), state = scroll, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                item("folder_head") {
                    if (state.foldersProblemPrevious && state.foldersProblem != null) {
                        VaultPageError(R.string.my_vault_folder_error, onRetry = model::retryFolders)
                    } else if (state.foldersBusy && state.folderPreviousCursor != null && scroll.lastScrolledBackward) {
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                    }
                }
                items(state.folders, key = { it.key }) { row ->
                    val unknown = stringResource(R.string.my_vault_folder_untitled)
                    FolderRow(vaultFolderName(row, unknown), state.selectedFolder == row.key, row.filterable && canSelect, vaultFolderColor(row.color)) {
                        onSelect(row.key)
                    }
                }
                item("folder_tail") {
                    when {
                        state.foldersProblem != null && !state.foldersProblemPrevious -> {
                            VaultPageError(R.string.my_vault_folder_error, onRetry = model::retryFolders)
                        }
                        state.foldersBusy && !(state.folderPreviousCursor != null && scroll.lastScrolledBackward) ->
                            LinearProgressIndicator(Modifier.fillMaxWidth())
                        state.folders.isEmpty() && state.foldersProblem == null && !state.busy ->
                            Text(stringResource(R.string.my_vault_no_folders), Modifier.padding(10.dp), style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
    }
}

@Composable
private fun FolderRow(title: String, selected: Boolean, enabled: Boolean = true, color: Color? = null,
    icon: Int = R.drawable.ic_vault_folder, onClick: () -> Unit) {
    val shape = MaterialTheme.shapes.medium
    val background = if (selected) MaterialTheme.colorScheme.secondaryContainer else Color.Transparent
    val tint = when {
        !enabled -> LocalLoftColors.current.secondaryText
        selected -> MaterialTheme.colorScheme.onSecondaryContainer
        else -> MaterialTheme.colorScheme.onSurface
    }
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clip(shape).background(background)
        .selectable(selected, enabled = enabled, role = Role.Tab, onClick = onClick).padding(horizontal = 12.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(painterResource(icon), null, Modifier.size(18.dp), tint = color ?: tint)
        Text(title, style = MaterialTheme.typography.bodyMedium, color = tint, maxLines = 2, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f))
    }
}

@Composable
internal fun VaultPageError(message: Int, onRetry: () -> Unit) {
    Column(Modifier.fillMaxWidth().padding(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(stringResource(message), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
        TextButton(onClick = onRetry) { Text(stringResource(R.string.my_vault_retry)) }
    }
}

internal fun vaultFolderName(folder: WpVaultFolder, untitled: String): String = folder.name.trim().ifBlank { untitled }

@Composable
internal fun vaultFolderColor(raw: String?): Color? = remember(raw) {
    raw?.takeIf { it.length == 7 && it.startsWith('#') }?.substring(1)?.toLongOrNull(16)
        ?.takeIf { it in 0..0xffffffL }?.let { Color(it or 0xff000000L) }
}
