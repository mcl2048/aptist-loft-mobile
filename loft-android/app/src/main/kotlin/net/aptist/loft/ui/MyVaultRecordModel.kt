package net.aptist.loft.ui

import net.aptist.loft.R
import java.text.DateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale

internal class MyVaultField(
    val caption: Int,
    val span: MyVaultDocument.Span,
    val label: String? = null,
    val secret: Boolean = false,
    val richText: Boolean = false,
)

internal class MyVaultSection(val heading: Int, val fields: List<MyVaultField>)

internal class MyVaultRecordModel private constructor(
    val title: String?,
    val type: String?,
    val typeLabel: Int,
    val sections: List<MyVaultSection>,
    val tags: MyVaultDocument.Span?,
    val folders: MyVaultDocument.Span?,
    val folder: MyVaultDocument.Span?,
    val customFields: MyVaultDocument.Span?,
    val archived: Boolean,
    val deprecated: Boolean,
) {
    companion object {
        fun read(document: MyVaultDocument): MyVaultRecordModel {
            val root = document.namedFields(document.root, recordNames)
            val type = document.label(root, "type", "item_type", "kind")?.lowercase(Locale.ROOT)
            val credential = listOfNotNull(
                document.field(root, R.string.my_vault_username, "username", "user_name", "login", "account"),
                document.field(root, myVaultSecretLabel(type),
                    "password", "api_key", "token", "passkey", "secret", secret = true),
                document.field(root, R.string.my_vault_website, "url", "website", "login_url"),
            )
            val card = root["card"]?.let { document.namedFields(it, cardNames) }.orEmpty()
            val payment = listOfNotNull(
                document.field(card, R.string.my_vault_holder, "holder", "cardholder", "name"),
                document.field(card, R.string.my_vault_number, "number", "card_number", secret = true),
                document.field(card, R.string.my_vault_expires_month, "exp_month", "expiry_month"),
                document.field(card, R.string.my_vault_expires_year, "exp_year", "expiry_year"),
                document.field(card, R.string.my_vault_cvv, "cvv", "cvc", secret = true),
            )
            val profile = root["profile"]?.let { document.namedFields(it, profileNames) }.orEmpty()
            val identity = listOfNotNull(
                document.field(profile, R.string.my_vault_full_name, "full_name", "name"),
                document.field(profile, R.string.my_vault_email, "email"),
                document.field(profile, R.string.my_vault_phone, "phone"),
                document.field(profile, R.string.my_vault_address, "address"),
                document.field(profile, R.string.my_vault_id_number, "ssn", "id_number", secret = true),
                document.field(profile, R.string.my_vault_passport, "passport", "passport_number", secret = true),
                document.field(profile, R.string.my_vault_number, "cc_num", "card_number", secret = true),
            )
            val authenticator = listOfNotNull(document.field(root, R.string.my_vault_totp_secret,
                "totp", "totp_secret", "otp_secret", "otp", secret = true))
            val notes = listOfNotNull(
                document.field(root, R.string.my_vault_short_note, "ps_note", "short_note"),
                document.field(root, R.string.my_vault_notes, "notes", "note", richText = true),
            )
            return MyVaultRecordModel(
                document.label(root, "label", "title", "name"),
                type,
                myVaultTypeLabel(type),
                listOf(
                    MyVaultSection(R.string.my_vault_credentials, credential),
                    MyVaultSection(R.string.my_vault_card, payment),
                    MyVaultSection(R.string.my_vault_profile, identity),
                    MyVaultSection(R.string.my_vault_authenticator, authenticator),
                    MyVaultSection(R.string.my_vault_notes, notes),
                ).filter { it.fields.isNotEmpty() },
                root["tags"]?.takeIf(document::container),
                root["folder_ids"]?.takeIf(document::container),
                root["folder_id"]?.takeIf(document::hasValue),
                (root["custom_fields"] ?: root["customFields"])?.takeIf(document::container),
                document.marker(root["is_archived"]),
                document.marker(root["is_void"]),
            )
        }

        private val recordNames = setOf(
            "label", "title", "name", "type", "item_type", "kind", "username", "user_name", "login", "account",
            "password", "api_key", "token", "passkey", "secret", "url", "website", "login_url", "card", "profile",
            "totp", "totp_secret", "otp_secret", "otp", "ps_note", "short_note", "notes", "note", "tags", "custom_fields",
            "customFields", "folder_id", "folder_ids", "is_archived", "is_void",
        )
        private val profileNames = setOf("full_name", "name", "email", "phone", "address", "ssn", "id_number", "passport",
            "passport_number", "cc_num", "card_number")
        private val cardNames = setOf("holder", "cardholder", "name", "number", "card_number", "exp_month", "expiry_month",
            "exp_year", "expiry_year", "cvv", "cvc")
        private val customNames = setOf("label", "name", "value", "type")

        fun customField(document: MyVaultDocument, row: MyVaultDocument.Entry): MyVaultField {
            val fields = document.namedFields(row.span, customNames)
            val label = document.label(fields, "label", "name") ?: row.name.takeUnless { row.name.startsWith('[') }
            val value = fields["value"] ?: row.span
            val type = document.label(fields, "type")?.lowercase(Locale.ROOT)
            val secret = type != "text" || fields["value"] == null
            return MyVaultField(R.string.my_vault_custom_field, value, label, secret)
        }
    }
}

private fun MyVaultDocument.field(fields: Map<String, MyVaultDocument.Span>, caption: Int, vararg aliases: String,
    secret: Boolean = false, richText: Boolean = false): MyVaultField? = aliases.firstNotNullOfOrNull { alias ->
    fields[alias]?.takeIf(::hasValue)?.let { MyVaultField(caption, it, secret = secret, richText = richText) }
}

private fun MyVaultDocument.label(fields: Map<String, MyVaultDocument.Span>, vararg aliases: String): String? =
    aliases.firstNotNullOfOrNull { alias ->
        fields[alias]?.takeIf { it.kind == '"' && !isLong(it) }?.let {
            value(it, 0).text.trim().take(250).takeIf(String::isNotBlank)
        }
    }

private fun MyVaultDocument.marker(span: MyVaultDocument.Span?): Boolean = span != null && !isLong(span) &&
    span.kind in setOf('t', '1', '"') && value(span, 0).text in setOf("true", "1")

internal fun myVaultTypeLabel(type: String?): Int = when (type?.lowercase(Locale.ROOT)) {
    null, "", "password", "credential", "login" -> R.string.my_vault_credentials
    "note", "secure_note" -> R.string.my_vault_secure_note
    "api", "api_key" -> R.string.my_vault_api
    "passkey" -> R.string.my_vault_passkey
    "card" -> R.string.my_vault_card
    "profile", "identity" -> R.string.my_vault_profile
    else -> R.string.my_vault_record
}

private fun myVaultSecretLabel(type: String?): Int = when (type) {
    "api", "api_key" -> R.string.my_vault_api
    "passkey" -> R.string.my_vault_passkey
    else -> R.string.vault_password
}

internal fun myVaultDate(raw: String, locale: String): String? = runCatching {
    val instant = raw.toLongOrNull()?.let(Instant::ofEpochSecond) ?: Instant.parse(raw)
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, Locale.forLanguageTag(locale)).format(Date.from(instant))
}.getOrNull()
