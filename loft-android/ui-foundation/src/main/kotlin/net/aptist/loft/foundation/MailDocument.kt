package net.aptist.loft.foundation

import org.jsoup.nodes.Element
import org.jsoup.nodes.Node
import org.jsoup.nodes.TextNode
import org.jsoup.parser.Parser
import java.io.StringReader
import java.net.URI

class MailRun(val text: String, val bold: Boolean, val italic: Boolean, val underline: Boolean,
    val strike: Boolean, val monospace: Boolean)

class MailRow(val cells: List<List<MailRun>>, val heading: Boolean, val quote: Boolean, val pre: Boolean,
    val table: Boolean, val destination: String? = null)

object MailDocument {
    const val MAX_BYTES = 2 * 1024 * 1024
    private const val MAX_NODES = 20_000
    private val denied = setOf("script", "style", "noscript", "template", "svg", "math", "iframe", "frame",
        "frameset", "object", "embed", "applet", "form", "button", "textarea", "input", "select", "audio", "video", "canvas")
    private val whitespace = Regex("[ \\t\\n\\r\\u000c]+")

    fun plain(text: String): List<MailRow> = Rows().apply { append(text, Styles()) }.finish()

    fun html(text: String, check: () -> Unit = {}): List<MailRow> {
        check()
        require(text.length <= MAX_BYTES && text.toByteArray().let { bytes ->
            try { bytes.size <= MAX_BYTES } finally { bytes.fill(0) }
        })
        var tokens = 0
        text.forEachIndexed { index, char ->
            if (index % 4096 == 0) check()
            if (char == '<' && text.getOrNull(index + 1)?.let { it.isLetter() || it in "/!?" } == true) {
                require(++tokens <= MAX_NODES)
            }
        }
        val reader = object : StringReader(text) {
            override fun read(buffer: CharArray, offset: Int, length: Int): Int {
                check()
                return super.read(buffer, offset, length)
            }
        }
        val document = Parser.htmlParser().setMaxDepth(68).parseInput(reader, "")
        var nodes = 0
        var cells = 0
        fun validate(node: Node, depth: Int) {
            check()
            require(depth <= 64 && ++nodes <= MAX_NODES)
            if (node.nodeName() == "td" || node.nodeName() == "th") require(++cells <= 10_000)
            node.childNodes().forEach { validate(it, depth + 1) }
        }
        validate(document, 0)
        val rows = Rows()
        fun visit(node: Node, parent: Styles) {
            check()
            if (node is TextNode) {
                rows.append(if (parent.pre) node.wholeText else whitespace.replace(node.wholeText, " "), parent)
                return
            }
            if (node !is Element) return
            val tag = node.normalName()
            if (tag in denied || node.tag().namespace() != Parser.NamespaceHtml) return
            val style = Styles(parent.bold || tag in setOf("strong", "b", "th"), parent.italic || tag in setOf("i", "em"),
                parent.underline || tag == "u", parent.strike || tag in setOf("s", "strike", "del"),
                parent.code || tag == "code", parent.heading || tag in setOf("h1", "h2", "h3", "h4", "h5", "h6"),
                parent.quote || tag == "blockquote", parent.pre || tag == "pre", parent.table || tag == "table")
            val block = tag == "tr" || tag == "table" || (!style.table && node.isBlock)
            if (block) rows.flush()
            when (tag) {
                "th", "td" -> rows.nextCell()
                "br" -> rows.append("\n", style)
                "img" -> node.attr("alt").takeIf { it.isNotBlank() }?.let { rows.append("[$it]", style) }
                "li" -> rows.append(if (node.parent()?.normalName() == "ol") "${node.elementSiblingIndex() + 1}. " else "• ", style)
                "p", "div" -> if (style.table) rows.append("\n", style)
            }
            node.childNodes().forEach { visit(it, style) }
            if (tag == "a") link(node.attr("href"))?.let { rows.destination(it) }
            if (block) rows.flush()
        }
        visit(document.body(), Styles())
        return rows.finish()
    }

    private fun link(raw: String): String? {
        if (raw.length !in 1..2048 || raw.any { it.code !in 33..126 }) return null
        val uri = runCatching { URI(raw) }.getOrNull() ?: return null
        return raw.takeIf { uri.scheme == "https" && !uri.host.isNullOrBlank() && uri.rawUserInfo == null && uri.rawFragment == null &&
            uri.port in -1..65535 && '\\' !in raw }
    }

    private data class Styles(val bold: Boolean = false, val italic: Boolean = false, val underline: Boolean = false,
        val strike: Boolean = false, val code: Boolean = false, val heading: Boolean = false,
        val quote: Boolean = false, val pre: Boolean = false, val table: Boolean = false)

    private class Rows {
        private val output = mutableListOf<MailRow>()
        private val cells = mutableListOf<MutableList<MailRun>>()
        private var length = 0
        private var styles = Styles()
        fun nextCell() {
            if (cells.size == 64) flush()
            cells.add(mutableListOf())
        }
        fun append(text: String, style: Styles) {
            if (!style.pre && text.isBlank() && cells.lastOrNull().isNullOrEmpty()) return
            var start = 0
            while (start < text.length) {
                if (length >= 4095) flush()
                if (cells.isEmpty()) nextCell()
                var end = minOf(text.length, start + 4096 - length)
                if (end < text.length && text[end - 1].isHighSurrogate()) end--
                styles = style
                cells.last().add(MailRun(text.substring(start, end), style.bold, style.italic, style.underline,
                    style.strike, style.code || style.pre))
                length += end - start
                start = end
            }
        }
        fun flush() {
            if (length > 0) output.add(MailRow(cells.map { it.toList() }, styles.heading, styles.quote, styles.pre, styles.table))
            cells.clear()
            length = 0
        }
        fun destination(link: String) {
            flush()
            output.add(MailRow(emptyList(), false, false, false, false, link))
        }
        fun finish(): List<MailRow> { flush(); return output.toList() }
    }
}
