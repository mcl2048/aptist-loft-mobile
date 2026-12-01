package net.aptist.loft.ui

import java.io.IOException

internal enum class VaultPageDirection { FIRST, NEXT, PREVIOUS }

/** Presentation metadata only. Rust independently admits each page and record identity. */
internal class MyVaultPageWindow<T>(private val key: (T) -> String) {
    private class Page<T>(val revision: String, val offset: ULong, val rows: List<T>, val total: ULong,
        val previous: String?, val next: String?)
    private var pages: List<Page<T>> = emptyList()
    val rows: List<T> get() = pages.flatMap { it.rows }
    val offset: ULong get() = pages.firstOrNull()?.offset ?: 0uL
    val previous: String? get() = pages.firstOrNull()?.previous
    val next: String? get() = pages.lastOrNull()?.next
    val revision: String? get() = pages.firstOrNull()?.revision

    fun clear() { pages = emptyList() }

    fun accept(revision: String, offset: ULong, rows: List<T>, total: ULong, previous: String?, next: String?,
        direction: VaultPageDirection) {
        if (rows.size > 20 || offset > total || rows.size.toULong() > total - offset ||
            rows.map(key).distinct().size != rows.size) throw IOException()
        val page = Page(revision, offset, rows.toList(), total, previous, next)
        val candidate = when (direction) {
            VaultPageDirection.FIRST -> listOf(page)
            VaultPageDirection.NEXT -> {
                val last = pages.lastOrNull() ?: throw IOException()
                if (last.revision != revision || last.total != total || last.offset + last.rows.size.toULong() != offset) throw IOException()
                (pages + page).takeLast(10)
            }
            VaultPageDirection.PREVIOUS -> {
                val first = pages.firstOrNull() ?: throw IOException()
                if (first.revision != revision || first.total != total || offset + rows.size.toULong() != first.offset) throw IOException()
                (listOf(page) + pages).take(10)
            }
        }
        val keys = candidate.flatMap { it.rows }.map(key)
        if (keys.distinct().size != keys.size) throw IOException()
        pages = candidate
    }
}
