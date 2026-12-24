package net.aptist.loft.foundation

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CancellationException

class MailDocumentTest {
    private fun text(rows: List<MailRow>) = rows.flatMap { it.cells }.flatten().joinToString("") { it.text }

    @Test fun renderingTrackerUrlsNeverContactsLocalListener() {
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { listener ->
            listener.soTimeout = 150
            val url = "http://127.0.0.1:${listener.localPort}/pixel"
            val rows = MailDocument.html("<style>@import '$url';</style><link rel='stylesheet' href='$url'>" +
                "<img src='$url'><svg><image href='$url'/></svg><iframe src='$url'></iframe>" +
                "<p style='background-image:url($url)'>Readable</p>")
            assertEquals("Readable", text(rows))
            assertThrows(java.net.SocketTimeoutException::class.java) { listener.accept().close() }
        }
    }

    @Test fun splitUtf8ChunkStreamRequiresExactRevisionLengthAndOrder() {
        val value = "東京🔑".repeat(6000)
        val data = value.toByteArray()
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
        val buffer = MailAssembly(data.size, digest, 1uL)
        buffer.append(1uL, 0, data.copyOfRange(0, 32768))
        assertThrows(IllegalArgumentException::class.java) { buffer.append(1uL, 0, byteArrayOf(1)) }
        assertThrows(IllegalArgumentException::class.java) { buffer.append(2uL, 32768, byteArrayOf(1)) }
        assertThrows(IllegalArgumentException::class.java) { buffer.decode() }
        buffer.append(1uL, 32768, data.copyOfRange(32768, data.size))
        assertEquals(value, buffer.decode())
        buffer.close()
        assertThrows(IllegalArgumentException::class.java) { buffer.decode() }
        assertThrows(IllegalArgumentException::class.java) { MailAssembly(MailDocument.MAX_BYTES + 1, digest, 1uL) }
        assertThrows(IllegalArgumentException::class.java) { MailAssembly(1, digest, 0uL) }
        MailAssembly(1, digest, 3uL).use { partial ->
            partial.append(3uL, 0, byteArrayOf(1))
            assertThrows(IllegalArgumentException::class.java) { partial.decode() }
            assertThrows(IllegalArgumentException::class.java) { partial.append(2uL, 1, byteArrayOf(2)) }
        }
    }

    @Test fun fullUnicodeTableWithNestedCellsAndStyles() {
        val input = "東京🔑".repeat(6000)
        val rows = MailDocument.html("<h1>Title</h1><blockquote><b>Quote</b></blockquote><ol><li>Item</li></ol>" +
            "<table><tr><th>Name</th><td>$input<table><tr><td>Inner</td></tr></table></td></tr></table><pre> x  y\n z</pre>")
        assertTrue(rows.first().heading)
        assertTrue(rows.any { it.quote && it.cells.flatten().any { span -> span.bold } })
        assertTrue(rows.any { it.table && it.cells.size == 2 })
        assertTrue(text(rows).contains(input))
        assertTrue(text(rows).contains("Inner"))
        assertTrue(text(rows).contains(" x  y\n z"))
    }

    @Test fun noActiveResourcesOrImplicitLinksSurvive() {
        val rows = MailDocument.html("<base href='https://example.invalid/'><style>@import 'tracker';</style>" +
            "<script>secret</script><svg><text>secret</text></svg><form>secret</form><iframe>secret</iframe>" +
            "<b style='background:url(tracker)' onclick='secret'>Visible</b><img src='tracker' alt='Logo'>" +
            "<a href='javascript:secret'>bad</a><a href='//tracker'>relative</a><a href='https://a@tracker/'>user</a>" +
            "<a href='https://example.invalid/path'>valid</a>")
        assertTrue(text(rows).contains("Visible"))
        assertTrue(text(rows).contains("Logo"))
        assertFalse(text(rows).contains("secret"))
        assertFalse(text(rows).contains("tracker"))
        assertEquals(listOf("https://example.invalid/path"), rows.mapNotNull { it.destination })
    }

    @Test fun malformedTextRemainsReadableAndExhaustionFailsClosed() {
        assertTrue(text(MailDocument.html("<b>one<i>two")).contains("onetwo"))
        for (input in listOf("<div>".repeat(70), "<br>".repeat(20001), "a".repeat(2 * 1024 * 1024 + 1),
            "<table><tr>" + "<td>".repeat(10001))) {
            assertThrows(IllegalArgumentException::class.java) { MailDocument.html(input) }
        }
        var checks = 0
        assertThrows(CancellationException::class.java) {
            MailDocument.html("<p>row</p>".repeat(1000)) { if (++checks >= 3) throw CancellationException() }
        }
    }

    @Test fun distinctPlatformPostsRequireNewDiscoveryAndExactScope() {
        val posts = DiscoveryPosts()
        assertFalse(posts.admit("mail", "scope", 1uL, 0u))
        assertTrue(posts.admit("mail", "scope", 2uL, 1u))
        assertFalse(posts.admit("mail", "scope", 2uL, 1u))
        assertTrue(posts.admit("ping", "scope", 2uL, 1u))
        assertTrue(posts.admit("mail", "other", 2uL, 1u))
        assertFalse(posts.admit("other", "scope", 3uL, 1u))
    }
}
