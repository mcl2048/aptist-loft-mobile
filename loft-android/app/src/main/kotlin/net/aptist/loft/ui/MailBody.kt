package net.aptist.loft.ui

import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.text.Html
import android.text.SpannableStringBuilder
import android.text.style.ImageSpan
import android.text.style.RelativeSizeSpan
import android.text.style.StrikethroughSpan
import android.text.style.StyleSpan
import android.text.style.SubscriptSpan
import android.text.style.SuperscriptSpan
import android.text.style.TypefaceSpan
import android.text.style.UnderlineSpan
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.BaselineShift
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.em

internal fun formatMailBody(html: String?, plain: String): AnnotatedString {
    if (html.isNullOrBlank()) return AnnotatedString(plain)
    // Parse text and typography locally. Ignore URL, color and image spans supplied by the message.
    val formatted = runCatching {
        val parsed = SpannableStringBuilder(Html.fromHtml(html, Html.FROM_HTML_MODE_COMPACT,
            { ColorDrawable(Color.TRANSPARENT) }, null))
        parsed.getSpans(0, parsed.length, ImageSpan::class.java)
            .sortedByDescending(parsed::getSpanStart)
            .forEach { image -> parsed.delete(parsed.getSpanStart(image), parsed.getSpanEnd(image)) }
        buildAnnotatedString {
            append(parsed.toString())
            parsed.getSpans(0, parsed.length, Any::class.java).forEach { span ->
                val start = parsed.getSpanStart(span)
                val end = parsed.getSpanEnd(span)
                val style = when (span) {
                    is StyleSpan -> when (span.style) {
                        Typeface.BOLD -> SpanStyle(fontWeight = FontWeight.Bold)
                        Typeface.ITALIC -> SpanStyle(fontStyle = FontStyle.Italic)
                        Typeface.BOLD_ITALIC -> SpanStyle(fontWeight = FontWeight.Bold, fontStyle = FontStyle.Italic)
                        else -> null
                    }
                    is TypefaceSpan -> span.family?.takeIf { it.equals("monospace", ignoreCase = true) }
                        ?.let { SpanStyle(fontFamily = FontFamily.Monospace) }
                    is UnderlineSpan -> SpanStyle(textDecoration = TextDecoration.Underline)
                    is StrikethroughSpan -> SpanStyle(textDecoration = TextDecoration.LineThrough)
                    is RelativeSizeSpan -> SpanStyle(fontSize = span.sizeChange.coerceIn(1f, 1.6f).em)
                    is SuperscriptSpan -> SpanStyle(baselineShift = BaselineShift.Superscript)
                    is SubscriptSpan -> SpanStyle(baselineShift = BaselineShift.Subscript)
                    else -> null
                }
                if (style != null && start >= 0 && end > start) addStyle(style, start, end)
            }
        }
    }.getOrNull()
    return formatted?.takeIf { it.text.isNotBlank() } ?: AnnotatedString(plain)
}
