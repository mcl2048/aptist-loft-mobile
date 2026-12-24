package net.aptist.loft.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.aptist.loft.R

@Composable
internal fun passportStock(): Color = MaterialTheme.colorScheme.background

internal fun Modifier.passportCover(stock: Color, ink: Color, spineRight: Boolean): Modifier =
    background(stock).drawWithCache {
        val spine = if (spineRight) size.width - 2.dp.toPx() else 2.dp.toPx()
        val thread = PathEffect.dashPathEffect(floatArrayOf(3.dp.toPx(), 5.dp.toPx()))
        onDrawBehind {
            drawLine(ink.copy(alpha = 0.32f), Offset(spine, 0f), Offset(spine, size.height),
                1.dp.toPx(), pathEffect = thread)
        }
    }

@Composable
internal fun PassportHeading() {
    val ink = LocalLoftColors.current.link
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        Canvas(Modifier.size(48.dp)) {
            val radius = size.minDimension / 2
            val stroke = Stroke(1.dp.toPx())
            val globe = radius * 0.68f
            drawCircle(ink, radius - 1.dp.toPx(), style = stroke)
            repeat(24) { tick ->
                rotate(tick * 15f) {
                    drawLine(ink, Offset(center.x, radius * 0.14f), Offset(center.x, radius * 0.22f), 1.dp.toPx())
                }
            }
            drawCircle(ink, globe, style = stroke)
            drawOval(ink, center - Offset(globe / 2, globe), Size(globe, globe * 2), style = stroke)
            drawOval(ink, center - Offset(globe, globe / 2), Size(globe * 2, globe), style = stroke)
            drawLine(ink, center - Offset(globe, 0f), center + Offset(globe, 0f), 1.dp.toPx())
        }
        Column(Modifier.weight(1f)) {
            Text(stringResource(R.string.passport_name), color = ink, style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Serif, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
            Text(stringResource(R.string.overview_title), color = MaterialTheme.colorScheme.onBackground, style = MaterialTheme.typography.headlineSmall,
                fontFamily = FontFamily.Serif, modifier = Modifier.semantics { heading() })
        }
    }
}
