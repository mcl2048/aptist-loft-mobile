package net.aptist.loft.ui

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class MyVaultDocumentTest {
    @Test fun retainsEveryUnknownNestedFieldAndDuplicateName() {
        val raw = """{"name":"Example","notes":"中文\nnotes","totp":{"secret":"ABC"},"custom":[{"future":true}],"same":1,"same":2}""".toByteArray()
        val document = MyVaultDocument(raw)
        val page = document.children(document.root)
        assertEquals(listOf("name", "notes", "totp", "custom", "same", "same"), page.entries.map { it.name })
        assertEquals("中文\nnotes", document.value(page.entries[1].span, 0).text)
        val nested = document.children(page.entries[3].span)
        assertEquals("future", document.children(nested.entries.single().span).entries.single().name)
        document.clear()
        assertTrue(raw.all { it == 0.toByte() })
    }

    @Test fun largeValuesAndLargeCollectionsRemainFullyReachable() {
        val content = "x".repeat(100_000) + "终"
        val document = MyVaultDocument(("{\"notes\":\"$content\",\"future\":[" + (0..99).joinToString() + "]}").toByteArray())
        val entries = document.children(document.root).entries
        var offset = 0
        val raw = StringBuilder()
        do {
            val page = document.value(entries[0].span, offset)
            raw.append(page.text)
            offset = page.next ?: -1
        } while (offset >= 0)
        assertEquals("\"$content\"", raw.toString())
        var next: Int? = null
        val names = mutableListOf<String>()
        do {
            val page = document.children(entries[1].span, next)
            names += page.entries.map { it.name }
            next = page.next
        } while (next != null)
        assertEquals((0..99).map { "[$it]" }, names)
    }

    @Test fun supportsExistingDeeplyNestedUnknownExtensions() {
        val raw = ("[".repeat(200) + "true" + "]".repeat(200)).toByteArray()
        val document = MyVaultDocument(raw)
        assertEquals(String(raw), document.value(document.root, 0).text)
    }

    @Test fun rejectsMalformedAndTrailingDataWithoutPublishingPartialFields() {
        listOf("{}x", "{\"a\":}", "[01]", "{\"a\":\"\\q\"}", "[true false]", "\"a\n\"").forEach {
            assertThrows(IOException::class.java) { MyVaultDocument(it.toByteArray()) }
        }
        assertThrows(IOException::class.java) { MyVaultDocument(byteArrayOf(34, -1, 34)) }
    }
}
