package net.aptist.loft.ui

import org.json.JSONTokener
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStreamReader
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** Read-only views refer to the original bytes: unknown fields and duplicate names are retained.
 * Only one record (maximum 32 MiB) is held, never saved to plaintext files or preferences. */
internal class MyVaultDocument(private val bytes: ByteArray) {
    class Span(val start: Int, val end: Int, val kind: Char)
    class Entry(val name: String, val span: Span)
    class Children(val entries: List<Entry>, val next: Int?)
    class Value(val text: String, val next: Int?, val raw: Boolean)
    val root: Span

    init {
        if (bytes.isEmpty() || bytes.size > 32 * 1024 * 1024) throw IOException()
        // Validate UTF-8 without allocating another complete decoded record.
        val decoder = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        InputStreamReader(ByteArrayInputStream(bytes), decoder).use { reader ->
            val buffer = CharArray(4096)
            try { while (reader.read(buffer) >= 0) Unit } finally { buffer.fill('\u0000') }
        }
        val start = space(0)
        val end = scan(start, 0)
        if (space(end) != bytes.size) throw IOException()
        root = Span(start, end, char(start))
    }

    fun clear() = bytes.fill(0)
    fun rawValue(span: Span, maxBytes: Int): String? =
        if (span.end - span.start > maxBytes) null else Charsets.UTF_8.decode(ByteBuffer.wrap(bytes, span.start, span.end - span.start)).toString()
    fun container(span: Span) = span.kind == '{' || span.kind == '['

    fun namedFields(span: Span, names: Set<String>): Map<String, Span> {
        if (span.kind != '{') return emptyMap()
        val matches = LinkedHashMap<String, Span>()
        var position = space(span.start + 1)
        while (char(position) != '}') {
            val nameEnd = stringEnd(position)
            val name = if (nameEnd - position <= 1024) decode(position, nameEnd, 1024) else null
            position = space(nameEnd)
            if (char(position) != ':') throw IOException()
            val start = space(position + 1)
            val end = scan(start, 0)
            if (name != null && name in names) matches.putIfAbsent(name, Span(start, end, char(start)))
            if (matches.size == names.size) break
            position = space(end)
            if (char(position) == '}') break
            if (char(position) != ',') throw IOException()
            position = space(position + 1)
        }
        return matches
    }

    fun hasValue(span: Span): Boolean = span.kind != 'n' &&
        (span.kind != '"' || span.end - span.start > 2)

    fun isLong(span: Span): Boolean = span.end - span.start > VALUE_PAGE_BYTES

    fun scalarValue(span: Span, maxBytes: Int): String? {
        if (container(span) || span.end - span.start > maxBytes) return null
        return decode(span.start, span.end, maxBytes)
    }

    /** Cursor is a child ordinal, keeping UI state bounded even with millions of scalar fields. */
    fun children(span: Span, cursor: Int? = null): Children {
        if (!container(span)) throw IOException()
        val from = cursor ?: 0
        if (from < 0) throw IOException()
        var position = space(span.start + 1)
        var index = 0
        val rows = ArrayList<Entry>(20)
        val close = if (span.kind == '{') '}' else ']'
        while (char(position) != close) {
            var name = "[$index]"
            if (span.kind == '{') {
                val end = stringEnd(position)
                if (index >= from) name = decode(position, end, 1024)
                position = space(end)
                if (char(position) != ':') throw IOException()
                position = space(position + 1)
            }
            val end = scan(position, 0)
            if (index >= from) rows += Entry(name, Span(position, end, char(position)))
            index++
            position = space(end)
            if (char(position) == close) break
            if (char(position) != ',') throw IOException()
            position = space(position + 1)
            if (rows.size == 20) return Children(rows, index)
        }
        return Children(rows, null)
    }

    fun value(span: Span, offset: Int, original: Boolean = false): Value {
        if (offset < 0 || offset > span.end - span.start) throw IOException()
        if (!original && offset == 0 && !isLong(span)) {
            return Value(decode(span.start, span.end, VALUE_PAGE_BYTES), null, false)
        }
        val start = span.start + offset
        var end = minOf(span.end, start + VALUE_PAGE_BYTES)
        // Boundaries always begin at a UTF-8 code point, including subsequent pages.
        while (end < span.end && (bytes[end].toInt() and 0xc0) == 0x80) end--
        val text = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes, start, end - start)).toString()
        return Value(text, (end - span.start).takeIf { end < span.end }, true)
    }

    private fun decode(start: Int, end: Int, limit: Int): String {
        if (end - start > limit) return Charsets.UTF_8.decode(ByteBuffer.wrap(bytes, start, minOf(240, end - start))).toString() + "…"
        val raw = Charsets.UTF_8.decode(ByteBuffer.wrap(bytes, start, end - start)).toString()
        return if (char(start) == '"') JSONTokener(raw).nextValue() as String else raw
    }

    private fun scan(start: Int, depth: Int): Int {
        if (depth > 512) throw IOException()
        var p = space(start)
        when (char(p)) {
            '"' -> return stringEnd(p)
            '{', '[' -> {
                val objectValue = char(p) == '{'
                val close = if (objectValue) '}' else ']'
                p = space(p + 1)
                if (char(p) == close) return p + 1
                while (true) {
                    if (objectValue) {
                        p = space(stringEnd(p))
                        if (char(p) != ':') throw IOException()
                        p = space(p + 1)
                    }
                    p = space(scan(p, depth + 1))
                    if (char(p) == close) return p + 1
                    if (char(p) != ',') throw IOException()
                    p = space(p + 1)
                }
            }
            't' -> return literal(p, "true")
            'f' -> return literal(p, "false")
            'n' -> return literal(p, "null")
            else -> {
                val begin = p
                if (char(p) == '-') p++
                if (char(p) == '0') p++ else {
                    if (char(p) !in '1'..'9') throw IOException()
                    while (char(p) in '0'..'9') p++
                }
                if (char(p) == '.') {
                    p++
                    if (char(p) !in '0'..'9') throw IOException()
                    while (char(p) in '0'..'9') p++
                }
                if (char(p) == 'e' || char(p) == 'E') {
                    p++
                    if (char(p) == '+' || char(p) == '-') p++
                    if (char(p) !in '0'..'9') throw IOException()
                    while (char(p) in '0'..'9') p++
                }
                if (p == begin) throw IOException()
                return p
            }
        }
    }
    private fun stringEnd(start: Int): Int {
        if (char(start) != '"') throw IOException()
        var p = start + 1
        while (p < bytes.size) {
            val c = bytes[p].toInt() and 255
            if (c == 34) return p + 1
            if (c < 32) throw IOException()
            if (c == 92) {
                p++
                when (char(p)) {
                    '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> Unit
                    'u' -> repeat(4) { p++; if (char(p) !in "0123456789abcdefABCDEF") throw IOException() }
                    else -> throw IOException()
                }
            }
            p++
        }
        throw IOException()
    }
    private fun literal(start: Int, value: String): Int {
        value.forEachIndexed { i, c -> if (char(start + i) != c) throw IOException() }
        return start + value.length
    }
    private fun char(position: Int) = if (position in bytes.indices) (bytes[position].toInt() and 255).toChar() else '\u0000'
    private fun space(start: Int): Int { var p = start; while (char(p) in " \t\r\n") p++; return p }

    private companion object { const val VALUE_PAGE_BYTES = 8192 }
}
