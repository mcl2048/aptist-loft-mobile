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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.aptist.loft.R

@Composable
internal fun MyVaultScreen(app: LoftUiState, model: MyVaultPresentation, epoch: Long, modifier: Modifier, signIn: () -> Unit) {
    val account = app.hub?.wpAccount
    val owner = account?.takeIf { it.username != null }?.let { "${it.baseUrl}\n${it.username}\n${it.generation}" }
    DisposableEffect(model, epoch, owner) {
        model.activate(epoch, owner)
        onDispose { model.clear() }
    }
    val observed by model.state.collectAsStateWithLifecycle()
    val state = observed.takeIf { model.isActive(epoch, owner) } ?: MyVaultDisplay()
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
        }
    }
    BackHandler(enabled = state.title != null || editorOpen) { back() }
    if (discard) AlertDialog(onDismissRequest = { discard = false }, title = { Text(stringResource(R.string.discard_title)) },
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
    val metadataTitle = stringResource(R.string.my_vault_metadata)
    if (editorOpen && owner != null) {
        Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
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
        return
    }
    LazyColumn(modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item("vault_title") {
            Text(stringResource(R.string.my_vault_title), style = MaterialTheme.typography.headlineSmall)
        }
        if (owner == null) item {
            Text(stringResource(R.string.my_vault_sign_in))
            TextButton(onClick = signIn) { Text(stringResource(R.string.account_title)) }
        } else {
            item {
                Text(requireNotNull(account).username.orEmpty(), style = MaterialTheme.typography.labelLarge)
                MyVaultReadOnlySwitch(state, model::setReadOnly)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.title != null) TextButton(onClick = { back() }, enabled = !state.busy) {
                        Text(stringResource(R.string.my_vault_back))
                    }
                    if (state.title == null) TextButton(onClick = { model.refresh() }, enabled = !state.busy) {
                        Text(stringResource(R.string.my_vault_refresh))
                    }
                    if (state.writeEnabled && state.title == null && state.page != null) {
                        TextButton(onClick = model::startCreate, enabled = !state.busy) { Text(stringResource(R.string.my_vault_create)) }
                    }
                    if (state.writeEnabled && record != null && !original && selected == null) {
                        TextButton(onClick = { editing = true }, enabled = !state.busy) { Text(stringResource(R.string.my_vault_edit)) }
                    }
                }
                state.title?.let {
                    Text(record?.title ?: it.ifBlank { untitled }, style = MaterialTheme.typography.titleLarge)
                    record?.let { model ->
                        VaultRecordStatus(model.typeLabel, model.archived, model.deprecated)
                    }
                }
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
                        myVaultRecordDetail(document, it) { span -> scalar = span }
                    }
                    item {
                        TextButton(onClick = { original = true }) { Text(stringResource(R.string.my_vault_all_fields)) }
                        TextButton(onClick = { rawRoot = true; revealed = false }) { Text(stringResource(R.string.my_vault_all_json)) }
                    }
                }
            } else if (!state.busy && state.title == null) {
                item {
                    state.page?.let { Text(stringResource(R.string.my_vault_count, it.total.toString())) }
                    TextButton(onClick = { model.open(null, metadataTitle) }, enabled = state.page != null) {
                        Text(stringResource(R.string.my_vault_metadata))
                    }
                }
                itemsIndexed(state.page?.items.orEmpty(), key = { _, row -> row.id }) { _, row ->
                    OutlinedCard(Modifier.fillMaxWidth().clip(MaterialTheme.shapes.medium).clickable { model.open(row.id, row.title) }) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(row.title.trim().ifBlank { untitled }, style = MaterialTheme.typography.titleMedium,
                                maxLines = 2, overflow = TextOverflow.Ellipsis)
                            VaultRecordStatus(myVaultTypeLabel(row.itemType), row.archived)
                            remember(row.updatedAt, app.locale) { myVaultDate(row.updatedAt, app.locale) }?.let {
                                Text(it, style = MaterialTheme.typography.bodySmall, color = LocalLoftColors.current.secondaryText)
                            }
                            if (row.hasTotp) Text("TOTP", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
                item {
                    TextButton(onClick = { state.page?.cursor?.let { model.refresh(it) } }, enabled = state.page?.cursor != null) {
                        Text(stringResource(R.string.next_page))
                    }
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun MyVaultReadOnlySwitch(state: MyVaultDisplay, setReadOnly: (Boolean) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            val readOnly = stringResource(R.string.my_vault_read_only)
            Text(readOnly, modifier = Modifier.weight(1f))
            Switch(checked = !state.writeEnabled, onCheckedChange = setReadOnly, enabled = !state.busy,
                modifier = Modifier.semantics { contentDescription = readOnly })
        }
        Text(stringResource(R.string.my_vault_read_only_help), style = MaterialTheme.typography.bodySmall,
            color = LocalLoftColors.current.secondaryText)
    }
}

@Composable
private fun MyVaultResult(state: MyVaultDisplay, editing: Boolean = false) {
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
private fun VaultRecordStatus(type: Int, archived: Boolean, deprecated: Boolean = false) {
    val labels = listOfNotNull(
        stringResource(type),
        if (archived) stringResource(R.string.my_vault_archived) else null,
        if (deprecated) stringResource(R.string.my_vault_deprecated) else null,
    )
    Text(labels.joinToString(" · "), style = MaterialTheme.typography.labelMedium,
        color = LocalLoftColors.current.secondaryText)
}
