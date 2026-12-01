package net.aptist.loft.ui

import net.aptist.loft.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MyVaultRecordModelTest {
    @Test fun phpCredentialFieldsAreGroupedAndKeepUntrimmedValues() {
        val source = """{"la\u0062el":"研究 \"门户\"","type":"password","username":"operator","password":"  password text  ","url":"https://example.invalid","ps_note":"short","notes":"<p>first</p>\n<p>second</p>","totp":"JBSWY3DPEHPK3PXP","tags":["work"],"folder_ids":["folder-1"],"is_archived":true,"other":{"enabled":true}}"""
        val document = document(source)
        val record = MyVaultRecordModel.read(document)
        assertEquals("研究 \"门户\"", record.title)
        assertEquals(R.string.my_vault_credentials, record.typeLabel)
        assertTrue(record.archived)
        assertFalse(record.deprecated)
        assertEquals(listOf(R.string.my_vault_credentials, R.string.my_vault_authenticator, R.string.my_vault_notes),
            record.sections.map { it.heading })
        val credentials = record.sections.first().fields
        assertEquals(listOf("operator", "  password text  ", "https://example.invalid"), credentials.map { document.value(it.span, 0).text })
        assertEquals(listOf(false, true, false), credentials.map { it.secret })
        assertEquals("JBSWY3DPEHPK3PXP", document.value(record.sections[1].fields.single().span, 0).text)
        assertTrue(record.sections[1].fields.single().secret)
        val notes = record.sections.last().fields.last()
        assertTrue(notes.richText)
        assertEquals("<p>first</p>\n<p>second</p>", document.value(notes.span, 0).text)
        assertEquals("work", document.children(checkNotNull(record.tags)).entries.single().let { document.value(it.span, 0).text })
        assertEquals("folder-1", document.children(checkNotNull(record.folders)).entries.single().let { document.value(it.span, 0).text })
        assertEquals(source, document.value(document.root, 0, original = true).text)
    }

    @Test fun legacyAliasesAndTitleFallbackDecodeJson() {
        val source = """{"label":" ","title":"T\u00edtulo","name":"legacy","item_type":"api_key","login":"legacy-user","password":"","api_key":"legacy-secret","website":"https://example.invalid","otp_secret":"ABCD","note":"legacy note","folder_id":"legacy-folder"}"""
        val document = document(source)
        val record = MyVaultRecordModel.read(document)
        assertEquals("Título", record.title)
        assertEquals(R.string.my_vault_api, record.typeLabel)
        val credentials = record.sections.first().fields
        assertEquals(R.string.my_vault_api, credentials[1].caption)
        assertEquals("legacy-secret", document.value(credentials[1].span, 0).text)
        assertEquals("legacy-folder", document.value(checkNotNull(record.folder), 0).text)
        assertEquals("fallback", MyVaultRecordModel.read(document("""{"title":null,"name":"fallback"}""")).title)
        assertNull(MyVaultRecordModel.read(document("""{"label":{},"title":null}""")).title)
    }

    @Test fun paymentAndProfileKeepTypesAndMaskIdValues() {
        val document = document("""{"label":"Example","type":"card","card":{"holder":"Name","number":"0123456789012345","exp_month":"09","exp_year":2030,"cvv":"123"},"profile":{"full_name":"Name","email":"name@example.invalid","ssn":"001","passport":"002"}}""")
        val record = MyVaultRecordModel.read(document)
        assertEquals(R.string.my_vault_card, record.typeLabel)
        val (card, profile) = record.sections
        assertEquals(listOf("Name", "0123456789012345", "09", "2030", "123"), card.fields.map { document.value(it.span, 0).text })
        assertEquals(listOf(false, true, false, false, true), card.fields.map { it.secret })
        assertEquals(listOf(false, false, true, true), profile.fields.map { it.secret })
    }

    @Test fun customFieldsUsePhpLabelAndPreserveUnknownTypeOrNestedValue() {
        val document = document("""{"custom_fields":[{"label":"Access","type":"secret","value":"line\nvalue"},{"name":"Legacy","type":"text","value":false},{"label":"Nested","type":"extension","value":{"future":[1,2]}}]}""")
        val record = MyVaultRecordModel.read(document)
        val custom = document.children(checkNotNull(record.customFields)).entries.map { MyVaultRecordModel.customField(document, it) }
        assertEquals(listOf("Access", "Legacy", "Nested"), custom.map { it.label })
        assertEquals(listOf(true, false, true), custom.map { it.secret })
        assertEquals(listOf("line\nvalue", "false", """{"future":[1,2]}"""), custom.map { document.value(it.span, 0).text })
        assertTrue(document.container(custom.last().span))
    }

    @Test fun dateSupportsUnixSecondsAndIsoWithSameLocaleFormatting() {
        assertEquals(myVaultDate("1767225600", "ja"), myVaultDate("2026-01-01T00:00:00Z", "ja"))
        assertNotNull(myVaultDate("1767225600", "de"))
        assertNull(myVaultDate("invalid time", "zh"))
    }

    private fun document(source: String) = MyVaultDocument(source.toByteArray())
}
