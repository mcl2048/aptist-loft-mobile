package net.aptist.loft.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.aptist.loft.R

private val Leather = Color(0xFF162C48)
private val Foil = Color(0xFFF4D799)

@Composable
internal fun passportStock(): Color = if (MaterialTheme.colorScheme.surface.luminance() < 0.5f) {
    Color(0xFF20272F)
} else Color(0xFFFFF9EB)

internal fun Modifier.passportCover(stock: Color, ink: Color, spineRight: Boolean): Modifier = clip(RoundedCornerShape(12.dp))
    .background(Leather).drawWithCache {
        val spine = 12.dp.toPx()
        val thread = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx()))
        val edge = 3.dp.toPx()
        val corners = CornerRadius(8.dp.toPx())
        val shadow = Brush.horizontalGradient(listOf(Color.Black.copy(alpha = 0.38f), Color.Transparent), spine, spine * 2)
        val fold = Brush.horizontalGradient(listOf(Leather, Color(0xFF395170), Leather, Color(0xFF091523)), 0f, spine)
        val engraving = Path().apply {
            val radius = minOf(size.width * 0.38f, 104.dp.toPx())
            val center = Offset(size.width * 0.66f, size.height * 0.64f)
            repeat(24) { ring ->
                val angle = ring * Math.PI / 12.0
                val horizontal = kotlin.math.cos(angle).toFloat() * radius
                val vertical = kotlin.math.sin(angle).toFloat() * radius
                moveTo(center.x, center.y)
                cubicTo(center.x + horizontal - vertical, center.y + vertical + horizontal,
                    center.x + horizontal + vertical, center.y + vertical - horizontal, center.x, center.y)
            }
        }
        onDrawBehind {
            if (size.width < spine + edge * 3 || size.height < edge * 3) return@onDrawBehind
            scale(scaleX = if (spineRight) -1f else 1f, scaleY = 1f) {
                for (layer in 0..2) {
                    val inset = edge * (layer + 1) / 2
                    drawRoundRect(stock.copy(alpha = if (layer == 2) 1f else 0.52f),
                        topLeft = Offset(spine, inset), size = Size(size.width - spine - inset, size.height - 2 * inset),
                        cornerRadius = corners)
                }
                drawRect(fold, size = Size(spine, size.height))
                drawLine(Foil.copy(alpha = 0.75f), Offset(spine / 2, edge), Offset(spine / 2, size.height - edge),
                    strokeWidth = 1.dp.toPx(), pathEffect = thread)
                drawRect(shadow, Offset(spine, 0f), Size(spine, size.height))
                drawPath(engraving, ink.copy(alpha = 0.09f), style = Stroke(0.6.dp.toPx()))
            }
        }
    }

@Composable
internal fun PassportHeading() {
    Row(Modifier.fillMaxWidth().background(Brush.linearGradient(listOf(Leather, Color(0xFF274461), Leather)),
        RoundedCornerShape(8.dp)).padding(horizontal = 12.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        Canvas(Modifier.size(48.dp)) {
            val radius = size.minDimension / 2
            val stroke = Stroke(1.dp.toPx())
            val globe = radius * 0.68f
            drawCircle(Color.Black.copy(alpha = 0.6f), radius - 1.dp.toPx(), center + Offset(0f, 1.dp.toPx()), style = stroke)
            drawCircle(Foil, radius - 1.dp.toPx(), style = stroke)
            repeat(24) { tick ->
                rotate(tick * 15f) {
                    drawLine(Foil, Offset(center.x, radius * 0.14f), Offset(center.x, radius * 0.22f), 1.dp.toPx())
                }
            }
            drawCircle(Foil, globe, style = stroke)
            drawOval(Foil, center - Offset(globe / 2, globe), Size(globe, globe * 2), style = stroke)
            drawOval(Foil, center - Offset(globe, globe / 2), Size(globe * 2, globe), style = stroke)
            drawLine(Foil, center - Offset(globe, 0f), center + Offset(globe, 0f), 1.dp.toPx())
        }
        Column(Modifier.weight(1f)) {
            Text(stringResource(R.string.passport_name), color = Foil, style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Serif, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
            Text(stringResource(R.string.overview_title), color = Color.White, style = MaterialTheme.typography.headlineSmall,
                fontFamily = FontFamily.Serif, modifier = Modifier.semantics { heading() })
        }
    }
}
