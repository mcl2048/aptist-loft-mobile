package net.aptist.loft.ui

import net.aptist.loft.R
import org.json.JSONObject
import java.util.UUID

internal data class VaultEditorField(
    val path: String,
    val caption: Int,
    val initial: String = "",
    val secret: Boolean = false,
    val multiline: Boolean = false,
    val available: Boolean = true,
    val valueType: VaultEditorValueType = VaultEditorValueType.TEXT,
) { override fun toString() = "VaultEditorField(<redacted>)" }

internal class VaultEditorSection(val caption: Int, val fields: List<VaultEditorField>)
internal class VaultEditorCustom(val fields: List<VaultEditorField>)
internal enum class VaultEditorValueType { TEXT, NUMBER, BOOLEAN }

internal class MyVaultEditorModel(
    val sections: List<VaultEditorSection>,
    val custom: List<VaultEditorCustom>,
    val customNext: Int?,
) {
    companion object {
        fun read(document: MyVaultDocument?, type: String, customOffset: Int = 0): MyVaultEditorModel {
            val root = document?.namedFields(document.root, topKeys).orEmpty()
            val card = root["card"]?.let { document?.namedFields(it, cardKeys) }.orEmpty()
            val profile = root["profile"]?.let { document?.namedFields(it, profileKeys) }.orEmpty()
            fun field(group: String, fields: Map<String, MyVaultDocument.Span>, caption: Int, vararg keys: String,
                secret: Boolean = false, multiline: Boolean = false, typed: Boolean = false): VaultEditorField {
                val name = keys.firstOrNull { fields[it]?.let { span -> document?.hasValue(span) } == true } ?: keys.first()
                val span = fields[name]
                val text = if (span == null || span.kind == 'n') "" else document?.scalarValue(span, VAULT_EDIT_BYTES)
                val valueType = if (typed && span != null) when (span.kind) {
                    't', 'f' -> VaultEditorValueType.BOOLEAN
                    in '0'..'9', '-' -> VaultEditorValueType.NUMBER
                    else -> VaultEditorValueType.TEXT
                } else VaultEditorValueType.TEXT
                return VaultEditorField(group + name, caption, text.orEmpty(), secret, multiline, text != null, valueType)
            }
            val details = listOf(
                field("/", root, R.string.my_vault_record_title, "label", "title", "name"),
                field("/", root, R.string.my_vault_website, "url"),
            )
            val login = listOf(
                field("/", root, R.string.my_vault_username, "username"),
                field("/", root, when (type) {
                    "api" -> R.string.my_vault_api
                    "passkey" -> R.string.my_vault_passkey
                    else -> R.string.vault_password
                }, "password", secret = true),
                field("/", root, R.string.my_vault_totp_secret, "totp", secret = true),
            )
            val notes = listOf(
                field("/", root, R.string.my_vault_short_note, "ps_note", multiline = true),
                field("/", root, R.string.my_vault_notes, "notes", multiline = true),
            )
            val cardFields = listOf(
                field("/card/", card, R.string.my_vault_holder, "holder"),
                field("/card/", card, R.string.my_vault_number, "number", secret = true),
                field("/card/", card, R.string.my_vault_expires_month, "exp_month", typed = true),
                field("/card/", card, R.string.my_vault_expires_year, "exp_year", typed = true),
                field("/card/", card, R.string.my_vault_cvv, "cvv", secret = true),
            )
            val profileFields = listOf(
                field("/profile/", profile, R.string.my_vault_full_name, "full_name"),
                field("/profile/", profile, R.string.my_vault_email, "email"),
                field("/profile/", profile, R.string.my_vault_phone, "phone"),
                field("/profile/", profile, R.string.my_vault_address, "address", multiline = true),
                field("/profile/", profile, R.string.my_vault_id_number, "ssn", secret = true),
                field("/profile/", profile, R.string.my_vault_passport, "passport", secret = true),
                field("/profile/", profile, R.string.my_vault_number, "cc_num", secret = true),
            )
            val customArray = root["custom_fields"]?.takeIf { it.kind == '[' }?.let { document?.children(it, customOffset) }
            val customRows = customArray?.entries.orEmpty().mapIndexedNotNull { index, row ->
                val fields = document?.namedFields(row.span, customKeys).orEmpty()
                if (row.span.kind != '{') return@mapIndexedNotNull null
                val path = "/custom_fields/${customOffset + index}/"
                val kind = field(path, fields, R.string.my_vault_field_type, "type")
                VaultEditorCustom(listOf(
                    field(path, fields, R.string.my_vault_field_name, "label", "name"),
                    field(path, fields, R.string.my_vault_field_value, "value", secret = kind.initial != "text", multiline = true, typed = true),
                    kind,
                ))
            }
            val sections = buildList {
                add(VaultEditorSection(R.string.my_vault_record, details))
                if (type !in setOf("card", "profile", "note")) add(VaultEditorSection(R.string.my_vault_credentials, login))
                if (type == "card" || card.isNotEmpty()) add(VaultEditorSection(R.string.my_vault_card, cardFields))
                if (type == "profile" || profile.isNotEmpty()) add(VaultEditorSection(R.string.my_vault_profile, profileFields))
                add(VaultEditorSection(R.string.my_vault_notes, notes))
            }
            return MyVaultEditorModel(sections, customRows, customArray?.next)
        }

        private val topKeys = setOf("label", "title", "name", "url", "username", "password", "totp", "ps_note", "notes", "profile", "card", "custom_fields")
        private val cardKeys = setOf("holder", "number", "exp_month", "exp_year", "cvv")
        private val profileKeys = setOf("full_name", "email", "phone", "address", "ssn", "passport", "cc_num")
        private val customKeys = setOf("label", "name", "value", "type")
    }
}

internal class VaultEditorChange(val path: String, val value: Any) {
    private fun jsonValue(): String = when (value) {
        is VaultEditorNumber -> value.lexeme
        else -> (JSONObject.wrap(value) ?: JSONObject.NULL).let { if (it is String) JSONObject.quote(it) else it.toString() }
    }

    fun toJson(): String = "{\"path\":${JSONObject.quote(path)},\"value\":${jsonValue()}}"

    override fun toString() = "VaultEditorChange(<redacted>)"
}

private class VaultEditorNumber(val lexeme: String)

internal fun VaultEditorField.change(value: String): VaultEditorChange? {
    if (!available || initial == value) return null
    val replacement = when (valueType) {
        VaultEditorValueType.TEXT -> value
        VaultEditorValueType.BOOLEAN -> requireNotNull(value.toBooleanStrictOrNull())
        VaultEditorValueType.NUMBER -> {
            require(jsonNumber.matches(value))
            // The server rejects non-finite magnitudes but persists the original JSON number.
            require(value.toDoubleOrNull()?.isFinite() == true)
            VaultEditorNumber(value)
        }
    }
    return VaultEditorChange(path, replacement)
}

internal fun vaultEditorChangesJson(changes: Collection<VaultEditorChange>, revision: String, recordId: String?): String {
    if (changes.size > VAULT_EDIT_FIELDS) throw VaultEditorCapacity()
    require(changes.isNotEmpty())
    val patch = changes.joinToString(",", "[", "]") { it.toJson() }
    val id = recordId?.let(JSONObject::quote) ?: "null"
    val envelope = "{\"operation_id\":\"${"0".repeat(32)}\",\"revision\":${JSONObject.quote(revision)},\"id\":$id,\"changes\":$patch}"
    if (envelope.toByteArray(Charsets.UTF_8).size > VAULT_EDIT_BYTES) throw VaultEditorCapacity()
    return patch
}

internal class VaultEditorCapacity : IllegalArgumentException()
internal fun newVaultOperationId(): String = UUID.randomUUID().toString().replace("-", "")
internal const val VAULT_EDIT_BYTES = 32 * 1024
internal const val VAULT_EDIT_FIELDS = 64
private val jsonNumber = Regex("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
