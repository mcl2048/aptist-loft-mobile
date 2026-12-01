package net.aptist.loft.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.lazy.LazyListState
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.aptist.loft.R
import net.aptist.loft.foundation.PaneBounds

@Composable
internal fun MyVaultScreen(app: LoftUiState, model: MyVaultPresentation, epoch: Long,
    primary: PaneBounds, secondary: PaneBounds?, separatingPanes: Boolean, signIn: () -> Unit) {
    val account = app.hub?.wpAccount
    val owner = account?.takeIf { it.username != null }?.let { "${it.baseUrl}\n${it.username}\n${it.generation}" }
    DisposableEffect(model, epoch, owner) {
        model.activate(epoch, owner)
        onDispose { model.clear() }
    }
    val observed by model.state.collectAsStateWithLifecycle()
    val state = observed.takeIf { model.isActive(epoch, owner) }?.let {
        if (account?.expiresInSeconds == 0u) it.copy(writeEnabled = false) else it
    } ?: MyVaultDisplay()
    val layout = myVaultPaneLayout(primary, secondary, separatingPanes)
    val compactFolders = layout.drawer
    var foldersOpen by remember(owner, epoch, compactFolders) { mutableStateOf(!compactFolders) }
    val recordScroll = remember(owner, epoch, state.selectedFolder, state.page?.revision) { LazyListState() }
    val folderScroll = remember(owner, epoch, state.folderRevision) { LazyListState() }
    val document = state.document
    var editing by remember(document, owner, epoch, state.savedGeneration) { mutableStateOf(false) }
    var discard by remember(document, owner, epoch, state.savedGeneration) { mutableStateOf(false) }
    val editorOpen = state.creating || editing
    DisposableEffect(model, editorOpen) {
        model.setEditorOpen(editorOpen)
        onDispose { model.setEditorOpen(false) }
    }
    val record by key(document, state.metadata) {
        produceState<MyVaultRecordModel?>(null) {
            if (document != null && !state.metadata) value = withContext(Dispatchers.Default) {
                runCatching { MyVaultRecordModel.read(document) }.getOrNull()
            }
        }
    }
    var original by remember(document) { mutableStateOf(state.metadata) }
    var path by remember(document) { mutableStateOf(document?.let { listOf(it.root) } ?: emptyList()) }
    var childOffset by remember(document, path) { mutableStateOf(0) }
    var scalar by remember(document, path) { mutableStateOf<MyVaultDocument.Span?>(null) }
    var revealed by remember(document, path, scalar) { mutableStateOf(false) }
    var rawRoot by remember(document, path) { mutableStateOf(false) }
    var offset by remember(document, scalar, rawRoot, revealed) { mutableIntStateOf(0) }
    var previousOffset by remember(document, scalar, rawRoot, revealed) { mutableStateOf(emptyList<Int>()) }
    fun back() {
        when {
            editorOpen -> if (!state.busy) { discard = true }
            scalar != null || rawRoot -> { scalar = null; rawRoot = false }
            path.size > 1 -> path = path.dropLast(1)
            original && !state.metadata -> original = false
            state.title != null -> model.closeRecord()
            foldersOpen && compactFolders -> foldersOpen = false
        }
    }
    BackHandler(enabled = state.title != null || editorOpen || (foldersOpen && compactFolders)) { back() }
    if (discard) AlertDialog(properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        onDismissRequest = { discard = false }, title = { Text(stringResource(R.string.discard_title)) },
        confirmButton = {
            TextButton(onClick = {
                discard = false
                editing = false
                val stale = state.writeBlocked || vaultEditConflict(state.problem)
                if (state.creating || stale) {
                    model.closeRecord()
                    if (stale) model.refresh()
                }
            }) { Text(stringResource(R.string.discard)) }
        }, dismissButton = { TextButton(onClick = { discard = false }) { Text(stringResource(R.string.cancel)) } })
    val children by key(document, path, childOffset, original) {
        produceState<MyVaultDocument.Children?>(null) {
            if (original && document != null) value = withContext(Dispatchers.Default) {
                runCatching { document.children(path.last(), childOffset) }.getOrNull()
            }
        }
    }
    val selected = if (rawRoot) document?.root else scalar
    val value by key(document, selected, offset, revealed, rawRoot) {
        produceState<MyVaultDocument.Value?>(null) {
            if (revealed && document != null && selected != null) value = withContext(Dispatchers.Default) {
                runCatching { document.value(selected, offset, original = rawRoot) }.getOrNull()
            }
        }
    }
    val untitled = stringResource(R.string.my_vault_untitled)
    if (owner == null) {
        MyVaultPane(layout.contentPane) {
            Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                MyVaultHeading(R.string.my_vault_title)
                Text(stringResource(R.string.my_vault_sign_in))
                TextButton(onClick = signIn) { Text(stringResource(R.string.account_title)) }
            }
        }
        return
    }
    if (editorOpen) {
        MyVaultPane(layout.contentPane) {
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                MyVaultReadOnlySwitch(state, model::setReadOnly)
                Text(if (state.creating) stringResource(R.string.my_vault_create) else record?.title ?: state.title.orEmpty().ifBlank { untitled },
                    style = MaterialTheme.typography.headlineSmall)
                MyVaultResult(state, editing = true)
                key(owner, epoch, state.savedGeneration, state.recordId) {
                    MyVaultEditor(document, record?.type, state, { operationId, changes ->
                        model.save(operationId, changes, state.creating)
                    }, onCancel = { discard = true })
                }
            }
        }
        return
    }
    val listing = state.title == null
    MyVaultWorkspace(layout, foldersOpen && listing, closeFolders = { foldersOpen = false },
        folder = { modifier ->
            MyVaultFolderPane(state, model, folderScroll, compact = compactFolders, onClose = { foldersOpen = false },
                onSelect = { key ->
                    model.selectFolder(key)
                    if (compactFolders) foldersOpen = false
                }, modifier = modifier)
        }) { modifier ->
        if (listing) {
            MyVaultListPane(state, model, app.locale, requireNotNull(account).username.orEmpty(), recordScroll, foldersOpen,
                listCovered = foldersOpen && compactFolders, toggleFolders = { foldersOpen = !foldersOpen }, modifier = modifier)
        } else LazyColumn(modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item("vault_detail_title") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { back() }) { Text(stringResource(R.string.my_vault_back)) }
                    if (state.writeEnabled && record != null && !original && selected == null) {
                        TextButton(onClick = { editing = true }, enabled = !state.busy) { Text(stringResource(R.string.my_vault_edit)) }
                    }
                }
                Text(record?.title ?: state.title.orEmpty().ifBlank { untitled }, style = MaterialTheme.typography.headlineSmall)
                record?.let { VaultRecordStatus(it.typeLabel, it.archived, it.deprecated) }
                MyVaultResult(state)
            }
            if (document != null) {
                if (selected != null) {
                    item {
                        if (!revealed) Button(onClick = { revealed = true }) { Text(stringResource(R.string.my_vault_reveal)) }
                        else {
                            TextButton(onClick = { revealed = false }) { Text(stringResource(R.string.my_vault_hide)) }
                            if (value?.raw == true) Text(stringResource(R.string.my_vault_raw), style = MaterialTheme.typography.labelMedium)
                            Text(value?.text.orEmpty())
                            value?.takeIf { !it.raw && !rawRoot }?.let { CopyVaultValue(it.text) }
                            Row {
                                TextButton(onClick = { offset = previousOffset.last(); previousOffset = previousOffset.dropLast(1) },
                                    enabled = previousOffset.isNotEmpty()) { Text(stringResource(R.string.previous_page)) }
                                TextButton(onClick = { value?.next?.let { previousOffset = previousOffset + offset; offset = it } },
                                    enabled = value?.next != null) { Text(stringResource(R.string.next_page)) }
                            }
                        }
                    }
                } else if (original) {
                    item { TextButton(onClick = { rawRoot = true; revealed = false }) { Text(stringResource(R.string.my_vault_all_json)) } }
                    itemsIndexed(children?.entries.orEmpty()) { _, row ->
                        OutlinedCard(Modifier.fillMaxWidth().clickable {
                            if (document.container(row.span)) path = path + row.span else scalar = row.span
                        }) {
                            Column(Modifier.padding(16.dp)) {
                                Text(row.name, style = MaterialTheme.typography.titleMedium)
                                Text(stringResource(if (document.container(row.span)) R.string.my_vault_open_group else R.string.my_vault_open_value), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    item {
                        Row {
                            TextButton(onClick = { childOffset = (childOffset - 20).coerceAtLeast(0) }, enabled = childOffset > 0) { Text(stringResource(R.string.previous_page)) }
                            TextButton(onClick = { children?.next?.let { childOffset = it } }, enabled = children?.next != null) { Text(stringResource(R.string.next_page)) }
                        }
                    }
                } else {
                    record?.let {
                        val specification = it.sections.firstOrNull { section -> section.heading == R.string.my_vault_authenticator }?.fields?.firstOrNull()?.span
                        if (specification != null) item("vault_dynamic_totp") { MyVaultTotp(document, specification, model) }
                        myVaultRecordDetail(document, it) { span -> scalar = span }
                        item("vault_detail_folders") { MyVaultRecordFolders(state, model) }
                    }
                    item {
                        TextButton(onClick = { original = true }) { Text(stringResource(R.string.my_vault_all_fields)) }
                        TextButton(onClick = { rawRoot = true; revealed = false }) { Text(stringResource(R.string.my_vault_all_json)) }
                    }
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
internal fun MyVaultReadOnlySwitch(state: MyVaultDisplay, setReadOnly: (Boolean) -> Unit, showHelp: Boolean = true) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            val readOnly = stringResource(R.string.my_vault_read_only)
            Text(readOnly, modifier = Modifier.weight(1f))
            Switch(checked = !state.writeEnabled, onCheckedChange = setReadOnly, enabled = !state.busy && !state.offline,
                modifier = Modifier.semantics { contentDescription = readOnly })
        }
        if (showHelp) Text(stringResource(R.string.my_vault_read_only_help), style = MaterialTheme.typography.bodySmall,
            color = LocalLoftColors.current.secondaryText)
    }
}

@Composable
internal fun MyVaultResult(state: MyVaultDisplay, editing: Boolean = false) {
    if (state.busy) {
        LinearProgressIndicator(Modifier.fillMaxWidth())
        if (state.total > 0) Text(stringResource(R.string.my_vault_progress, state.received, state.total))
    }
    state.problem?.takeUnless { editing && (state.writeBlocked || vaultEditConflict(it)) }?.let {
        Text(stringResource(if (it == "too_large") R.string.my_vault_edit_size else R.string.my_vault_error),
            color = MaterialTheme.colorScheme.error)
    }
}

@Composable
internal fun VaultRecordStatus(type: Int, archived: Boolean, deprecated: Boolean = false) {
    val labels = listOfNotNull(
        stringResource(type),
        if (archived) stringResource(R.string.my_vault_archived) else null,
        if (deprecated) stringResource(R.string.my_vault_deprecated) else null,
    )
    Text(labels.joinToString(" · "), style = MaterialTheme.typography.labelMedium,
        color = LocalLoftColors.current.secondaryText)
}
