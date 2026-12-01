package net.aptist.loft.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import net.aptist.loft.R
import net.aptist.loft.core.generated.WpVaultSummary

@Composable
internal fun MyVaultListPane(state: MyVaultDisplay, model: MyVaultPresentation, locale: String,
    account: String, scroll: LazyListState, foldersOpen: Boolean, listCovered: Boolean,
    toggleFolders: () -> Unit, modifier: Modifier) {
    val selectedTitle = when (state.selectedFolder) {
        "all" -> stringResource(R.string.my_vault_all_records)
        "unfiled" -> stringResource(R.string.my_vault_unfiled)
        "archived" -> stringResource(R.string.my_vault_archived)
        else -> state.selectedFolderName?.takeIf(String::isNotBlank) ?: stringResource(R.string.my_vault_folder_untitled)
    }
    val metadataTitle = stringResource(R.string.my_vault_metadata)
    val loadingInitial = state.page == null && state.busy
    var menuOpen by remember { mutableStateOf(false) }
    Column(modifier) {
        Row(Modifier.fillMaxWidth().padding(start = 4.dp, end = 4.dp, top = 8.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = toggleFolders) {
                Icon(painterResource(R.drawable.ic_menu), stringResource(
                    if (foldersOpen) R.string.my_vault_hide_folders else R.string.my_vault_show_folders))
            }
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.my_vault_title), style = MaterialTheme.typography.headlineSmall,
                    modifier = Modifier.semantics { heading() })
                Text(account, style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(painterResource(R.drawable.ic_notes_more), stringResource(R.string.my_vault_options))
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    DropdownMenuItem(text = { Text(stringResource(R.string.my_vault_refresh)) }, enabled = !state.busy, onClick = {
                        menuOpen = false
                        model.refresh()
                    }, leadingIcon = { Icon(painterResource(R.drawable.ic_refresh), null) })
                    DropdownMenuItem(text = { Text(stringResource(R.string.my_vault_sync_offline)) }, enabled = !state.busy, onClick = {
                        menuOpen = false
                        model.syncOffline()
                    })
                    DropdownMenuItem(text = { Text(metadataTitle) }, enabled = state.page != null && !state.busy, onClick = {
                        menuOpen = false
                        model.open(null, metadataTitle)
                    })
                }
            }
        }
        Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
            MyVaultReadOnlySwitch(state, model::setReadOnly, showHelp = false)
            MyVaultCacheInfo(state, locale)
        }
        if (state.problem != null && state.feedProblem == null) {
            Box(Modifier.padding(horizontal = 12.dp)) { MyVaultResult(state) }
        }
        HorizontalDivider(color = LocalLoftColors.current.divider)
        MyVaultScrollPaging(scroll, firstContentIndex = 2, rows = state.records.size,
            previousCursor = state.previousCursor, nextCursor = state.nextCursor,
            enabled = !listCovered && !state.busy && state.feedProblem == null,
            loadPrevious = model::loadPreviousPage, loadNext = model::loadNextPage)
        LazyColumn(Modifier.fillMaxSize(), state = scroll, contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item("vault_feed_title") {
                Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(selectedTitle, style = MaterialTheme.typography.titleLarge,
                            modifier = Modifier.semantics { heading() })
                        state.page?.let { page ->
                            Text(stringResource(R.string.my_vault_count, page.total.toString()),
                                color = LocalLoftColors.current.secondaryText, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    if (state.writeEnabled && state.page != null) {
                        FilledTonalIconButton(onClick = model::startCreate, enabled = !state.busy) {
                            Icon(painterResource(R.drawable.ic_add), stringResource(R.string.my_vault_create))
                        }
                    }
                }
            }
            item("vault_feed_head") {
                when {
                    state.feedProblemPrevious && state.feedProblem != null -> {
                        VaultPageError(R.string.my_vault_read_error, onRetry = model::retryPreviousPage)
                    }
                    state.loadingPrevious || loadingInitial -> LinearProgressIndicator(Modifier.fillMaxWidth())
                    state.page == null && state.feedProblem != null -> VaultPageError(R.string.my_vault_read_error) { model.refresh() }
                    state.page == null && state.foldersProblem != null -> VaultPageError(R.string.my_vault_folder_error, onRetry = model::retryFolders)
                    state.page != null && state.records.isEmpty() && state.feedProblem == null && !state.busy -> {
                        Text(stringResource(R.string.my_vault_no_records), Modifier.padding(vertical = 8.dp),
                            style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            items(state.records, key = { it.id }) { row ->
                MyVaultListRow(row, locale, enabled = !state.busy) { model.open(row.id, row.title) }
            }
            item("vault_feed_tail") {
                when {
                    state.loadingNext -> LinearProgressIndicator(Modifier.fillMaxWidth())
                    state.page != null && state.feedProblem != null && !state.feedProblemPrevious -> {
                        VaultPageError(R.string.my_vault_read_error, onRetry = model::retryNextPage)
                    }
                }
            }
        }
    }
}

@Composable
private fun MyVaultListRow(row: WpVaultSummary, locale: String, enabled: Boolean, open: () -> Unit) {
    val date = remember(row.updatedAt, locale) { myVaultDate(row.updatedAt, locale) }
    OutlinedCard(onClick = open, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().padding(14.dp), horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.small) {
                Icon(painterResource(R.drawable.ic_vault), null, Modifier.padding(9.dp).size(20.dp),
                    tint = MaterialTheme.colorScheme.onSecondaryContainer)
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(row.title.trim().ifBlank { stringResource(R.string.my_vault_untitled) },
                    style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                VaultRecordStatus(myVaultTypeLabel(row.itemType), row.archived)
                if (date != null) Text(date, style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText)
            }
            if (row.hasTotp) {
                Text("TOTP", style = MaterialTheme.typography.labelMedium, color = LocalLoftColors.current.secondaryText)
            }
            Icon(painterResource(R.drawable.ic_chevron), null, Modifier.size(16.dp), tint = LocalLoftColors.current.secondaryText)
        }
    }
}
