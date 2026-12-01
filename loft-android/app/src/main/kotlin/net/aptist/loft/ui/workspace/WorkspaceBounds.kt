package net.aptist.loft.ui.workspace

import net.aptist.loft.foundation.FoldAxis
import net.aptist.loft.foundation.FoldRegion
import net.aptist.loft.foundation.PaneBounds

/** Presentation bounds only; server and Rust remain authoritative for operations. */
internal object WorkspaceBounds {
    fun pane(primary: PaneBounds, secondary: PaneBounds?, folds: List<FoldRegion>): PaneBounds {
        if (secondary == null || secondary.top != primary.top || secondary.left < primary.right) return primary
        val physicalGap = folds.any { it.axis == FoldAxis.VERTICAL && (it.separating || it.occluding) &&
            minOf(it.start, it.end) <= secondary.left && maxOf(it.start, it.end) >= primary.right }
        return if (physicalGap) primary else primary.copy(right = secondary.right)
    }
    const val PING_TEXT_BYTES = 4 * 1024 * 1024
    fun utf8Prefix(value: String, limit: Int): String {
        val bytes = value.toByteArray(Charsets.UTF_8)
        return try {
            var end = minOf(bytes.size, limit)
            while (end < bytes.size && end > 0 && bytes[end].toInt() and 0xc0 == 0x80) end--
            String(bytes, 0, end, Charsets.UTF_8)
        } finally { bytes.fill(0) }
    }

    fun textBlocks(value: String, limit: Int = 6000): List<String> {
        require(limit > 1)
        val blocks = mutableListOf<String>()
        var start = 0
        while (start < value.length) {
            var end = minOf(value.length, start + limit)
            if (end < value.length && value[end - 1].isHighSurrogate()) end--
            blocks += value.substring(start, end)
            start = end
        }
        return blocks
    }

    fun imageSample(width: Int, height: Int): Int? {
        if (width <= 0 || height <= 0 || width.toLong() * height > 100_000_000) return null
        var sample = 1
        while (width / sample > 1024 || height / sample > 1024) sample *= 2
        return sample
    }

    fun <T> boundedRows(rows: List<T>, bytes: (T) -> Int): List<T> {
        var charge = 0L
        return rows.take(200).takeWhile { row ->
            val size = bytes(row)
            charge += size
            size >= 0 && charge <= PING_TEXT_BYTES
        }
    }
}
