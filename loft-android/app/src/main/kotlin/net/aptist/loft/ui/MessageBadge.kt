package net.aptist.loft.ui

import android.animation.ValueAnimator
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import net.aptist.loft.R
import net.aptist.loft.core.generated.MessageIndicator
import net.aptist.loft.foundation.ModuleId

internal fun LoftUiState.indicator(module: ModuleId): MessageIndicator? =
    hub?.messageIndicators?.singleOrNull { it.moduleId == module.stableId && it.pendingCount > 0u }

@Composable
internal fun MessageBadge(indicator: MessageIndicator?, modifier: Modifier) {
    if (indicator == null) return
    val scale = remember { Animatable(1f) }
    LaunchedEffect(indicator.scopeId, indicator.revision) {
        scale.snapTo(1f)
        if (indicator.newCount != 0u && ValueAnimator.areAnimatorsEnabled()) {
            scale.animateTo(1.45f, tween(170))
            scale.animateTo(1f, tween(220))
        }
    }
    val label = stringResource(R.string.message_badge)
    Box(modifier.size(10.dp).scale(scale.value).background(Color(0xFF168849), CircleShape)
        .semantics { contentDescription = label })
}
