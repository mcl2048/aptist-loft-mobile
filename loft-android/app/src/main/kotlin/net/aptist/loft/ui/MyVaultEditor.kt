package net.aptist.loft.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.aptist.loft.R
import org.json.JSONObject

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun MyVaultEditor(document: MyVaultDocument?, recordType: String?, state: MyVaultDisplay,
    onSave: (operationId: String, changes: String) -> Unit, onCancel: () -> Unit) {
    var type by remember(document, recordType) { mutableStateOf(recordType ?: "password") }
    var customOffset by remember(document) { mutableIntStateOf(0) }
    val changes = remember(document) { mutableStateMapOf<String, VaultEditorChange>() }
    val input = remember(document) { mutableStateMapOf<String, String>() }
    val invalid = remember(document) { mutableStateMapOf<String, Boolean>() }
    var newField by remember(document) { mutableStateOf(false) }
    var newLabel by remember(document) { mutableStateOf("") }
    var newValue by remember(document) { mutableStateOf("") }
    var newSecret by remember(document) { mutableStateOf(false) }
    var inputError by remember(document) { mutableStateOf<Int?>(null) }
    var operationId by remember(document) { mutableStateOf<String?>(null) }
    val editor by key(document, type, customOffset) {
        produceState<MyVaultEditorModel?>(null) {
            value = withContext(Dispatchers.Default) {
                runCatching { MyVaultEditorModel.read(document, type, customOffset) }.getOrNull()
            }
        }
    }
    val conflict = state.writeBlocked || vaultEditConflict(state.problem)
    val editable = state.writeEnabled && !state.busy && !conflict
    fun edited() {
        operationId = null
        inputError = null
    }
    fun acceptText(value: String, replacing: String): Boolean {
        if (value.length > VAULT_EDIT_BYTES) {
            inputError = R.string.my_vault_edit_size
            return false
        }
        val current = input.values.sumOf(::utf8Size) + utf8Size(newLabel) + utf8Size(newValue)
        if (current - utf8Size(replacing) + utf8Size(value) > VAULT_EDIT_BYTES) {
            inputError = R.string.my_vault_edit_size
            return false
        }
        return true
    }
    fun setField(field: VaultEditorField, value: String) {
        if (value != field.initial && field.path !in input && input.size >= VAULT_EDIT_FIELDS) {
            inputError = R.string.my_vault_edit_size
            return
        }
        val changedInput = value.takeUnless { it == field.initial }.orEmpty()
        if (!acceptText(changedInput, input[field.path].orEmpty())) return
        edited()
        if (value == field.initial) input.remove(field.path) else input[field.path] = value
        val changed = runCatching { field.change(value) }
        if (changed.isFailure) invalid[field.path] = true else invalid.remove(field.path)
        val update = changed.getOrNull()
        if (update == null) changes.remove(field.path) else changes[field.path] = update
    }
    fun newFieldValue(): VaultEditorChange? {
        if (!newField || newLabel.isBlank()) return null
        val value = JSONObject().put("label", newLabel).put("value", newValue)
            .put("type", if (newSecret) "secret" else "text")
        return VaultEditorChange("/custom_fields/-", value)
    }
    fun save() {
        val revision = state.page?.revision ?: return
        val operations = changes.toSortedMap().values.toMutableList()
        if (state.creating) operations += VaultEditorChange("/type", type)
        newFieldValue()?.let(operations::add)
        val json = try { vaultEditorChangesJson(operations, revision, state.recordId) }
        catch (_: VaultEditorCapacity) { inputError = R.string.my_vault_edit_size; return }
        catch (_: IllegalArgumentException) { inputError = R.string.my_vault_invalid_value; return }
        val operation = operationId ?: newVaultOperationId().also { operationId = it }
        onSave(operation, json)
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (conflict) {
            Text(stringResource(R.string.my_vault_edit_conflict), color = MaterialTheme.colorScheme.error)
        } else if (!state.writeEnabled) {
            Text(stringResource(R.string.my_vault_edit_readonly), style = MaterialTheme.typography.bodyMedium)
        }
        if (state.creating) {
            MyVaultHeading(R.string.my_vault_type)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                vaultRecordTypes.forEach { option ->
                    FilterChip(selected = type == option, enabled = editable, onClick = { type = option; edited() },
                        label = { Text(stringResource(myVaultTypeLabel(option))) })
                }
            }
        }
        val form = editor
        form?.sections.orEmpty().forEach { section ->
            OutlinedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    MyVaultHeading(section.caption)
                    section.fields.forEach { field ->
                        key(field.path) { EditorField(field, input[field.path] ?: field.initial, invalid[field.path] == true, editable) { setField(field, it) } }
                    }
                }
            }
        }
        if (form != null) {
            OutlinedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    MyVaultHeading(R.string.my_vault_custom_fields)
                    form.custom.forEach { row ->
                        row.fields.forEach { field ->
                            key(field.path) { EditorField(field, input[field.path] ?: field.initial, invalid[field.path] == true,
                                editable) { setField(field, it) } }
                        }
                    }
                    val next = form.customNext
                    if (next != null || customOffset > 0) Row {
                        TextButton(onClick = { customOffset = (customOffset - 20).coerceAtLeast(0) }, enabled = customOffset > 0) {
                            Text(stringResource(R.string.previous_page))
                        }
                        TextButton(onClick = { next?.let { customOffset = it } }, enabled = next != null) {
                            Text(stringResource(R.string.next_page))
                        }
                    }
                    if (newField) {
                        EditorField(VaultEditorField("", R.string.my_vault_field_name), newLabel, false, editable) {
                            if (acceptText(it, newLabel)) { newLabel = it; edited() }
                        }
                        EditorField(VaultEditorField("", R.string.my_vault_field_value, secret = newSecret, multiline = true), newValue,
                            false, editable) {
                            if (acceptText(it, newValue)) { newValue = it; edited() }
                        }
                        FilterChip(selected = newSecret, enabled = editable, onClick = { newSecret = !newSecret; edited() },
                            label = { Text(stringResource(R.string.my_vault_secret_field)) })
                        TextButton(onClick = {
                            newField = false
                            newLabel = ""
                            newValue = ""
                            newSecret = false
                            edited()
                        }, enabled = editable) { Text(stringResource(R.string.cancel)) }
                    } else TextButton(onClick = { newField = true }, enabled = editable) {
                        Text(stringResource(R.string.my_vault_add_field))
                    }
                }
            }
        }
        inputError?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val validCreate = !state.creating || input["/label"]?.isNotBlank() == true
            val hasChanges = changes.isNotEmpty() || newField && newLabel.isNotBlank()
            Button(onClick = ::save, enabled = editable && validCreate && hasChanges && invalid.isEmpty() &&
                (!newField || newLabel.isNotBlank())) { Text(stringResource(R.string.my_vault_save)) }
            TextButton(onClick = onCancel, enabled = !state.busy) {
                Text(stringResource(if (hasChanges) R.string.discard else R.string.cancel))
            }
        }
    }
}

internal fun vaultEditConflict(problem: String?): Boolean = problem in setOf("vault_changed", "conflict", "stale_revision", "stale_request", "field_shape_changed")

private val vaultRecordTypes = listOf("password", "profile", "api", "passkey", "card")

private fun utf8Size(text: String): Int = text.toByteArray(Charsets.UTF_8).let { bytes ->
    bytes.size.also { bytes.fill(0) }
}

@Composable
private fun EditorField(field: VaultEditorField, text: String, invalid: Boolean, editable: Boolean, onChange: (String) -> Unit) {
    var revealed by remember(field.path, field.secret) { mutableStateOf(!field.secret) }
    val label = stringResource(field.caption)
    if (!field.available) {
        Text(label, style = MaterialTheme.typography.labelMedium)
        Text(stringResource(R.string.my_vault_edit_full_field), style = MaterialTheme.typography.bodySmall)
        return
    }
    OutlinedTextField(value = text, onValueChange = onChange, modifier = Modifier.fillMaxWidth(),
        enabled = editable, isError = invalid, label = { Text(label) }, singleLine = !field.multiline,
        minLines = if (field.multiline) 2 else 1, maxLines = if (field.multiline) 6 else 1,
        keyboardOptions = KeyboardOptions(keyboardType = if (field.secret) KeyboardType.Password else KeyboardType.Text,
            autoCorrectEnabled = false),
        visualTransformation = if (revealed) VisualTransformation.None else PasswordVisualTransformation(),
        supportingText = if (invalid) ({ Text(stringResource(R.string.my_vault_invalid_value)) }) else null)
    if (field.secret) TextButton(onClick = { revealed = !revealed }) {
        Text(stringResource(if (revealed) R.string.my_vault_hide else R.string.my_vault_reveal))
    }
}
