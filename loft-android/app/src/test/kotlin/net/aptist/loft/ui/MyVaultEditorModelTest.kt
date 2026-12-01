package net.aptist.loft.ui

import net.aptist.loft.R
import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class MyVaultEditorModelTest {
    private val revision = "a".repeat(64)

    @Test fun editsOnlyChangedLeavesAndPreservesSiblingExtensions() {
        val source = """{"label":"","title":"Legacy title","password":" password ","profile":{"full_name":"Old","info":{"future":5}},"custom_fields":[{"label":"Enabled","value":false,"type":"secret","unknown":{"extra":true}}]}"""
        val document = MyVaultDocument(source.toByteArray())
        val editor = MyVaultEditorModel.read(document, "profile")
        val fields = editor.sections.flatMap { it.fields }
        val title = fields.single { it.caption == R.string.my_vault_record_title }
        assertEquals("/title", title.path)
        assertNull(title.change("Legacy title"))
        val name = fields.single { it.path == "/profile/full_name" }
        val field = editor.custom.single().fields.single { it.path.endsWith("/value") }
        assertTrue(field.secret)
        val changes = listOf(requireNotNull(name.change("New")), requireNotNull(field.change("true")))
        val patch = JSONArray(vaultEditorChangesJson(changes, revision, "record:2"))
        assertEquals(2, patch.length())
        assertEquals("/profile/full_name", patch.getJSONObject(0).getString("path"))
        assertEquals("New", patch.getJSONObject(0).getString("value"))
        assertEquals("/custom_fields/0/value", patch.getJSONObject(1).getString("path"))
        assertEquals(true, patch.getJSONObject(1).get("value"))
        assertThrows(IllegalArgumentException::class.java) { field.change("0") }
        assertEquals(source, document.value(document.root, 0, original = true).text)
    }

    @Test fun readsWholeEditableNoteAndProtectsOversizedAndStructuredValues() {
        val note = "x".repeat(12_000) + "終"
        val document = MyVaultDocument("""{"label":"Example","notes":"$note","ps_note":"${"x".repeat(VAULT_EDIT_BYTES)}","custom_fields":[{"label":"Future","value":{"enabled":true}}]}""".toByteArray())
        val editor = MyVaultEditorModel.read(document, "password")
        val fields = editor.sections.flatMap { it.fields }
        assertEquals(note, fields.single { it.path == "/notes" }.initial)
        val long = fields.single { it.path == "/ps_note" }
        assertFalse(long.available)
        assertNull(long.change("replacement"))
        assertFalse(editor.custom.single().fields.single { it.path.endsWith("/value") }.available)
    }

    @Test fun customFieldPaginationKeepsServerIndices() {
        val children = (0..22).joinToString(",") { """{"label":"Field $it","value":$it,"type":"text"}""" }
        val document = MyVaultDocument("""{"custom_fields":[$children]}""".toByteArray())
        val page = MyVaultEditorModel.read(document, "api", 20)
        val value = page.custom.first().fields.single { it.path.endsWith("/value") }
        assertEquals("/custom_fields/20/value", value.path)
        assertEquals("20", value.initial)
        val changes = listOf(requireNotNull(value.change("9007199254740993")))
        val json = vaultEditorChangesJson(changes, revision, "record:2")
        assertTrue(json.contains("9007199254740993"))
        assertThrows(IllegalArgumentException::class.java) { value.change("0x10") }
        assertNull(page.customNext)
    }

    @Test fun rejectsOversizedUtf8EnvelopeAndFieldCountWithoutClipping() {
        val valid = listOf(VaultEditorChange("/notes", "資料".repeat(1000)))
        assertEquals(valid.first().value, JSONArray(vaultEditorChangesJson(valid, revision, null)).getJSONObject(0).getString("value"))
        val oversized = listOf(VaultEditorChange("/notes", "資料".repeat(6000)))
        assertThrows(VaultEditorCapacity::class.java) { vaultEditorChangesJson(oversized, revision, "record:2") }
        val wide = (0..VAULT_EDIT_FIELDS).map { VaultEditorChange("/profile/field$it", "value") }
        assertThrows(VaultEditorCapacity::class.java) { vaultEditorChangesJson(wide, revision, null) }
        assertTrue(newVaultOperationId().matches(Regex("[0-9a-f]{32}")))
    }
}
