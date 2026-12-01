package net.aptist.loft.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.PersistableBundle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.aptist.loft.R

internal fun LazyListScope.myVaultRecordDetail(
    document: MyVaultDocument,
    record: MyVaultRecordModel,
    openOriginal: (MyVaultDocument.Span) -> Unit,
) {
    items(record.sections, key = { it.heading }) { section ->
        OutlinedCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                MyVaultHeading(section.heading)
                section.fields.forEachIndexed { index, field ->
                    if (index > 0) HorizontalDivider()
                    key(field.span.start) { RecordField(document, field, openOriginal) }
                }
            }
        }
    }
    if (record.tags != null) item("tags") {
        RecordValues(document, record.tags, R.string.my_vault_tags, openOriginal)
    }
    if (record.customFields != null) item("custom") {
        RecordValues(document, record.customFields, R.string.my_vault_custom_fields, openOriginal, custom = true)
    }
}

@Composable
internal fun MyVaultRecordFolders(state: MyVaultDisplay, model: MyVaultPresentation) {
    if (state.itemFolders.isEmpty() && !state.itemFoldersBusy && state.itemFoldersProblem == null && !state.itemUnfiled) return
    OutlinedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            MyVaultHeading(R.string.my_vault_folders)
            if (state.itemUnfiled) Text(stringResource(R.string.my_vault_unfiled))
            val untitled = stringResource(R.string.my_vault_folder_untitled)
            state.itemFolders.forEach { row ->
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(painterResource(R.drawable.ic_vault_folder), null, Modifier.size(18.dp),
                        tint = vaultFolderColor(row.color) ?: LocalLoftColors.current.secondaryText)
                    Text(vaultFolderName(row, untitled))
                }
            }
            if (state.itemFoldersBusy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (state.itemFoldersProblem != null) VaultPageError(R.string.my_vault_folder_error, onRetry = model::retryItemFolders)
            if (state.itemFolderPreviousCursor != null || state.itemFolderNextCursor != null) Row {
                TextButton(onClick = model::loadPreviousItemFolders, enabled = state.itemFolderPreviousCursor != null && !state.busy) {
                    Text(stringResource(R.string.previous_page))
                }
                TextButton(onClick = model::loadNextItemFolders, enabled = state.itemFolderNextCursor != null && !state.busy) {
                    Text(stringResource(R.string.next_page))
                }
            }
        }
    }
}

@Composable
private fun RecordValues(document: MyVaultDocument, span: MyVaultDocument.Span?, heading: Int,
    openOriginal: (MyVaultDocument.Span) -> Unit, fallback: MyVaultDocument.Span? = null, custom: Boolean = false) {
    var offset by remember(document, span) { mutableIntStateOf(0) }
    val page by key(document, span, fallback, custom, offset) {
        produceState<Pair<List<MyVaultField>, Int?>?>(null) {
            value = withContext(Dispatchers.Default) {
                runCatching {
                    val result = span?.let { document.children(it, offset) }
                    val fields = result?.entries.orEmpty().filter { document.hasValue(it.span) }.map { row ->
                        if (custom) MyVaultRecordModel.customField(document, row) else MyVaultField(0, row.span)
                    }
                    if (result?.next == null && offset == 0 && fields.isEmpty() && fallback != null) {
                        listOf(MyVaultField(0, fallback)) to null
                    } else fields to result?.next
                }.getOrNull()
            }
        }
    }
    val current = page ?: return
    if (current.first.isEmpty() && current.second == null && offset == 0) return
    OutlinedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            MyVaultHeading(heading)
            current.first.forEach { field -> key(field.span.start) { RecordField(document, field, openOriginal) } }
            if (offset > 0 || current.second != null) Row {
                TextButton(onClick = { offset = (offset - 20).coerceAtLeast(0) }, enabled = offset > 0) {
                    Text(stringResource(R.string.previous_page))
                }
                TextButton(onClick = { current.second?.let { offset = it } }, enabled = current.second != null) {
                    Text(stringResource(R.string.next_page))
                }
            }
        }
    }
}

@Composable
private fun RecordField(document: MyVaultDocument, field: MyVaultField, openOriginal: (MyVaultDocument.Span) -> Unit) {
    var revealed by remember(document, field.span) { mutableStateOf(!field.secret) }
    val originalOnly = document.isLong(field.span) || document.container(field.span)
    val text by key(document, field.span, revealed) {
        produceState<String?>(null) {
            if (revealed && !originalOnly) value = withContext(Dispatchers.Default) {
                runCatching { document.value(field.span, 0).text }.getOrNull()
            }
        }
    }
    val label = field.label ?: field.caption.takeIf { it != 0 }?.let { stringResource(it) }
    label?.let { Text(it, style = MaterialTheme.typography.labelMedium, color = LocalLoftColors.current.secondaryText) }
    if (originalOnly) {
        TextButton(onClick = { openOriginal(field.span) }) { Text(stringResource(R.string.my_vault_view_full)) }
        return
    }
    val visibleText = text
    if (visibleText != null) {
        if (field.richText && htmlNotePattern.containsMatchIn(visibleText)) {
            Text(remember(visibleText) { formatMailBody(visibleText, visibleText) })
        } else Text(visibleText)
    } else if (!revealed) Text("••••••••")
    if (visibleText != null || field.secret) Row {
        if (field.secret) TextButton(onClick = { revealed = !revealed }) {
            Text(stringResource(if (revealed) R.string.my_vault_hide else R.string.my_vault_reveal))
        }
        if (visibleText != null && label != null) CopyVaultValue(visibleText)
    }
}

@Composable
internal fun MyVaultHeading(text: Int) {
    Text(stringResource(text), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
}

@Composable
internal fun CopyVaultValue(value: String) {
    val context = LocalContext.current
    val label = stringResource(R.string.my_vault_title)
    TextButton(onClick = {
        val clip = ClipData.newPlainText(label, value)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
    }) { Text(stringResource(R.string.my_vault_copy)) }
}

private val htmlNotePattern = Regex("<[a-zA-Z/][^>]*>|&(?:#?[a-zA-Z0-9]+);")
