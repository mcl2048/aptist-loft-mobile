package net.aptist.loft.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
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
    val state by model.state.collectAsStateWithLifecycle()
    val document = state.document
    var path by remember(document) { mutableStateOf(document?.let { listOf(it.root) } ?: emptyList()) }
    var childOffset by remember(document, path) { mutableStateOf(0) }
    var scalar by remember(document, path) { mutableStateOf<MyVaultDocument.Span?>(null) }
    var revealed by remember(document, path, scalar) { mutableStateOf(false) }
    var rawRoot by remember(document, path) { mutableStateOf(false) }
    var offsets by remember(document, scalar, rawRoot) { mutableStateOf(listOf(0)) }
    fun back() {
        when {
            scalar != null || rawRoot -> { scalar = null; rawRoot = false }
            path.size > 1 -> path = path.dropLast(1)
            state.title != null -> model.closeRecord()
        }
    }
    BackHandler(enabled = state.title != null) { back() }
    val children by key(document, path, childOffset) {
        produceState<MyVaultDocument.Children?>(null) {
            value = withContext(Dispatchers.Default) {
                document?.let { runCatching { it.children(path.last(), childOffset) }.getOrNull() }
            }
        }
    }
    val selected = if (rawRoot) document?.root else scalar
    val value = remember(document, selected, offsets, revealed) {
        if (revealed && document != null && selected != null) runCatching { document.value(selected, offsets.last()) }.getOrNull() else null
    }
    LazyColumn(modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text(stringResource(R.string.my_vault_title), style = MaterialTheme.typography.headlineSmall)
            Text(stringResource(R.string.my_vault_scope), style = MaterialTheme.typography.bodySmall)
        }
        if (owner == null) item {
            Text(stringResource(R.string.my_vault_sign_in))
            TextButton(onClick = signIn) { Text(stringResource(R.string.account_title)) }
        } else {
            item {
                Text(requireNotNull(account).username.orEmpty(), style = MaterialTheme.typography.labelLarge)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.title != null) TextButton(onClick = { back() }) { Text(stringResource(R.string.my_vault_back)) }
                    TextButton(onClick = { model.refresh() }, enabled = !state.busy) { Text(stringResource(R.string.my_vault_refresh)) }
                }
                state.title?.let { Text(it, style = MaterialTheme.typography.titleLarge) }
                if (state.busy) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                    if (state.total > 0) Text(stringResource(R.string.my_vault_progress, state.received, state.total))
                }
                state.problem?.let { Text(stringResource(R.string.my_vault_error), color = MaterialTheme.colorScheme.error) }
            }
            if (document != null) {
                if (selected != null) {
                    item {
                        if (!revealed) Button(onClick = { revealed = true }) { Text(stringResource(R.string.my_vault_reveal)) }
                        else {
                            TextButton(onClick = { revealed = false }) { Text(stringResource(R.string.my_vault_hide)) }
                            if (value?.raw == true) Text(stringResource(R.string.my_vault_raw), style = MaterialTheme.typography.labelMedium)
                            Text(value?.text.orEmpty())
                            Row {
                                TextButton(onClick = { offsets = offsets.dropLast(1) }, enabled = offsets.size > 1) { Text(stringResource(R.string.previous_page)) }
                                TextButton(onClick = { value?.next?.let { offsets = offsets + it } }, enabled = value?.next != null) { Text(stringResource(R.string.next_page)) }
                            }
                        }
                    }
                } else {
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
                }
            } else if (!state.busy && state.title == null) {
                item {
                    state.page?.let { Text(stringResource(R.string.my_vault_count, it.total.toString())) }
                    TextButton(onClick = { model.open(null, appTitleMetadata(app.locale)) }, enabled = state.page != null) {
                        Text(stringResource(R.string.my_vault_metadata))
                    }
                }
                itemsIndexed(state.page?.items.orEmpty()) { _, row ->
                    OutlinedCard(Modifier.fillMaxWidth().clickable { model.open(row.id, row.title) }) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(row.title, style = MaterialTheme.typography.titleMedium)
                            Text(row.itemType, style = MaterialTheme.typography.labelMedium)
                            if (row.updatedAt.isNotBlank()) Text(row.updatedAt, style = MaterialTheme.typography.bodySmall)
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

private fun appTitleMetadata(locale: String) = when (locale) {
    "zh" -> "文件夹与保险库元数据"
    "ja" -> "フォルダーと保管庫のメタデータ"
    "de" -> "Ordner und Tresormetadaten"
    else -> "Folders and vault metadata"
}
