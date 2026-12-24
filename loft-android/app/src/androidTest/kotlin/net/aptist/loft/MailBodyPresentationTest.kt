package net.aptist.loft

import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.test.ext.junit.runners.AndroidJUnit4
import net.aptist.loft.ui.formatMailBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MailBodyPresentationTest {
    @Test fun rendersHtmlTypographyWithoutCreatingClickableLinksOrImages() {
        val body = formatMailBody(
            "<h2>Title</h2><p>A &amp; <b>bold</b> <i>italic</i> <a href='https://mail.example.invalid/track'>link</a>" +
                "<img src='https://mail.example.invalid/pixel' /></p>",
            "Unused plain alternative",
        )
        assertTrue(body.text.contains("Title"))
        assertTrue(body.text.contains("A & bold italic link"))
        assertFalse(body.text.contains('\uFFFC'))
        assertTrue(body.getLinkAnnotations(0, body.length).isEmpty())
        assertTrue(body.spanStyles.any { it.item.fontWeight == FontWeight.Bold && body.text.substring(it.start, it.end) == "bold" })
        assertTrue(body.spanStyles.any { it.item.fontStyle == FontStyle.Italic && body.text.substring(it.start, it.end) == "italic" })
    }

    @Test fun nativeRowsRetainCellsLostByThePreviousSpanProjection() {
        val input = "<table><tr><td>First</td><td>Second</td></tr></table>"
        val spans = android.text.Html.fromHtml(input, android.text.Html.FROM_HTML_MODE_COMPACT)
        assertTrue(spans.toString().contains("First"))
        val row = net.aptist.loft.foundation.MailDocument.html(input).single()
        assertEquals(listOf("First", "Second"), row.cells.map { cell -> cell.joinToString("") { it.text } })
        assertTrue(row.table)
    }

    @Test fun rendersPlainAlternativeWhenTheHtmlHasNoDisplayableContent() {
        val fallback = formatMailBody("<img src='https://mail.example.invalid/pixel' />", "Plain alternative")
        assertEquals("Plain alternative", fallback.text)
        assertEquals("Plain alternative", formatMailBody(null, "Plain alternative").text)
    }
}
