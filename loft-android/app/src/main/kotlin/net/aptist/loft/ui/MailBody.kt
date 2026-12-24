package net.aptist.loft.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import net.aptist.loft.foundation.MailDocument
import net.aptist.loft.foundation.MailRow
import net.aptist.loft.foundation.MailRun
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration

internal fun formatMailBody(html: String?, plain: String): AnnotatedString {
    if (html.isNullOrBlank()) return AnnotatedString(plain)
    val rows = runCatching { MailDocument.html(html) }.getOrNull().orEmpty()
    return buildAnnotatedString {
        rows.forEach { row ->
            row.cells.forEach { append(styledCell(it)) }
            append("\n")
        }
    }.takeIf { it.text.isNotBlank() } ?: AnnotatedString(plain)
}

private fun styledCell(runs: List<MailRun>) = buildAnnotatedString {
    runs.forEach { run ->
        val start = length
        append(run.text)
        addStyle(SpanStyle(
            fontWeight = if (run.bold) FontWeight.Bold else null,
            fontStyle = if (run.italic) FontStyle.Italic else null,
            fontFamily = if (run.monospace) FontFamily.Monospace else null,
            textDecoration = when {
                run.underline && run.strike -> TextDecoration.combine(listOf(TextDecoration.Underline, TextDecoration.LineThrough))
                run.underline -> TextDecoration.Underline
                run.strike -> TextDecoration.LineThrough
                else -> null
            },
        ), start, length)
    }
}

@Composable
internal fun MailBodyRow(row: MailRow, open: (String) -> Unit) {
    val target = row.destination
    if (target != null) {
        LinkButton(onClick = { open(target) }) { Text(target) }
        return
    }
    SelectionContainer {
        val horizontal = if (row.table || row.pre) Modifier.horizontalScroll(rememberScrollState()) else Modifier
        Row(horizontal.padding(start = if (row.quote) 14.dp else 0.dp)) {
            row.cells.forEach { runs ->
                val text = remember(runs) { styledCell(runs) }
                val frame = if (row.table) Modifier.width(196.dp).border(1.dp, LocalLoftColors.current.divider).padding(8.dp)
                    else if (row.heading) Modifier.semantics { heading() } else Modifier
                Text(text, frame, style = if (row.heading) MaterialTheme.typography.titleLarge else MaterialTheme.typography.bodyLarge,
                    color = if (row.quote) LocalLoftColors.current.secondaryText else MaterialTheme.colorScheme.onSurface)
            }
        }
    }
}
