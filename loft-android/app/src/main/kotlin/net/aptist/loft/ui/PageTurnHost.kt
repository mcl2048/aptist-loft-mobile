@file:OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)

package net.aptist.loft.ui

import android.view.MotionEvent
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.tween
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.input.pointer.PointerEvent
import androidx.compose.ui.input.pointer.PointerType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import net.aptist.loft.foundation.*

private class TurningSheet(val pane: PaneBounds, val turn: PageTurn, val target: Page, val grip: Float) {
    var progress by mutableFloatStateOf(0f)
    var settle by mutableStateOf<Boolean?>(null)
}

private fun LoftUiState.turnAllowed() = pendingRequest == null && stopRequest == null && !vpnPermissionPending &&
    !deleteConfirmation && !importConfirmation && !presentation.navigation.menuOpen && presentation.navigation.pendingPage == null

private fun PointerEvent.safeTouch(): Boolean {
    val event = motionEvent ?: return false
    val obscured = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
    return event.flags and obscured == 0 && event.actionMasked != MotionEvent.ACTION_CANCEL && event.pointerCount == 1 &&
        changes.singleOrNull()?.type == PointerType.Touch
}

@Composable
internal fun PageTurnHost(
    state: LoftUiState, model: LoftViewModel, rail: List<ModuleId>, layout: AdaptiveLayout,
    protectionEpoch: Long, imeVisible: Boolean, origin: IntOffset, unframed: Boolean,
    modifier: Modifier, content: @Composable BoxScope.(Modifier) -> Unit,
) {
    val navigation = state.presentation.navigation
    val window = LocalWindowInfo.current
    val enabled = window.isWindowFocused && !imeVisible && state.turnAllowed() && navigation.module in rail
    val density = LocalDensity.current
    val measurement = remember(layout, navigation.page, origin, density, unframed) { mutableStateOf<PaneBounds?>(null) }
    val measure = remember(measurement) {
        Modifier.onGloballyPositioned { coordinates ->
            val bounds = coordinates.boundsInWindow()
            measurement.value = PaneBounds((bounds.left - origin.x) / density.density, (bounds.top - origin.y) / density.density,
                (bounds.right - origin.x) / density.density, (bounds.bottom - origin.y) / density.density)
        }
    }
    val workspace = navigation.page == Page.PING || navigation.page == Page.ASSISTANT
    val turnAreas = listOfNotNull(
        if (unframed) layout.primary else layout.primary.turnArea(measurement.value),
        if (workspace) layout.secondary?.turnArea(measurement.value) else layout.secondary,
    )
    val direction = LocalLayoutDirection.current
    val system = WindowInsets.systemGestures
    val left = system.getLeft(density, direction)
    val right = system.getRight(density, direction)
    val bottom = system.getBottom(density)
    val hubGeneration = state.hub?.generation
    val accountGeneration = state.hub?.wpAccount?.generation
    val mailAvailable = state.mailTabAvailable
    val sheetState = remember(enabled, navigation, rail, layout, turnAreas, protectionEpoch, density, left, right, bottom,
        hubGeneration, accountGeneration) { mutableStateOf<TurningSheet?>(null) }
    var sheet by sheetState
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { sheet = null }
    val gesture = if (!enabled) Modifier else Modifier.pointerInput(sheetState) {
        awaitEachGesture {
            val down = awaitFirstDown(requireUnconsumed = false)
            sheet = null
            if (!currentEvent.safeTouch() || down.isConsumed || down.position.x < left ||
                down.position.x >= size.width - right || down.position.y >= size.height - bottom) return@awaitEachGesture
            val pane = turnAreas.firstOrNull { bounds ->
                down.position.x / density.density in bounds.left..<bounds.right &&
                    down.position.y / density.density in bounds.top..<bounds.bottom
            } ?: return@awaitEachGesture
            val drag = PageTurnDrag(pane.width * density.density, viewConfiguration.touchSlop, density.density)
            try {
                while (true) {
                    val event = awaitPointerEvent()
                    if (!event.safeTouch()) break
                    val change = event.changes.single()
                    if (change.id != down.id || change.isConsumed || change.position.y / density.density !in pane.top..<pane.bottom) break
                    val travel = change.position - down.position
                    drag.update(travel.x, travel.y)
                    if (drag.cancelled) break
                    if (!change.pressed) {
                        if (event.motionEvent?.actionMasked == MotionEvent.ACTION_UP) sheet?.settle = drag.committed
                        break
                    }
                    val turn = drag.direction ?: continue
                    val target = navigation.adjacentPage(turn, rail) ?: break
                    if (sheet == null) {
                        val grip = (down.position.y / density.density - pane.top) / pane.height
                        sheet = TurningSheet(pane, turn, target, grip)
                    }
                    change.consume()
                    sheet?.progress = drag.progress
                }
            } finally {
                if (sheet?.settle == null) sheet = null
            }
        }
    }
    Box(modifier.then(gesture)) {
        content(measure)
        sheet?.let { active ->
            Pane(active.pane) { TurningPaper(active) }
            active.settle?.let { commit ->
                LaunchedEffect(active, commit) {
                    animate(active.progress, if (commit) 1f else 0f, animationSpec = tween(165)) { progress, _ ->
                        active.progress = progress
                    }
                    if (sheet === active) {
                        sheet = null
                        val current = model.ui.value
                        if (commit && window.isWindowFocused && current.turnAllowed() && current.presentation.layout == layout &&
                            current.mailTabAvailable == mailAvailable && current.hub?.generation == hubGeneration &&
                            current.hub?.wpAccount?.generation == accountGeneration &&
                            current.presentation.navigation == navigation && model.protection.state.value.epoch == protectionEpoch) {
                            model.navigate(active.target)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TurningPaper(sheet: TurningSheet) {
    val paper = passportStock()
    val module = sheet.target.module
    val ink = LocalLoftColors.current.link
    Box(Modifier.fillMaxSize().clearAndSetSemantics { }.drawWithContent {
        val progress = sheet.progress
        if (progress <= 0f) return@drawWithContent
        val sign = sheet.turn.step.toFloat()
        val edge = if (sign > 0) size.width else 0f
        val crease = edge - sign * size.width * progress
        val lift = 4f * progress * (1f - progress)
        val radius = minOf(size.width * 0.17f, 64.dp.toPx()) * lift
        val tilt = (sheet.grip - 0.5f) * radius * sign
        val top = crease + tilt
        val base = crease - tilt
        val bulge = crease - sign * radius * 0.8f
        val reveal = Path().apply {
            moveTo(edge, 0f)
            lineTo(top, 0f)
            quadraticTo(bulge, size.height / 2f, base, size.height)
            lineTo(edge, size.height)
            close()
        }
        clipPath(reveal) {
            drawRect(paper)
            this@drawWithContent.drawContent()
            if (radius > 0f) {
                drawRect(Brush.linearGradient(listOf(Color.Black.copy(alpha = 0.38f), Color.Transparent),
                    Offset(crease, 0f), Offset(crease + sign * radius * 1.7f, 0f)))
            }
        }
        if (radius > 0f) {
            val underside = Path().apply {
                moveTo(top, 0f)
                quadraticTo(bulge, size.height / 2f, base, size.height)
                lineTo(base + sign * radius * (1.4f - sheet.grip), size.height)
                quadraticTo(crease + sign * radius, size.height / 2f, top + sign * radius * (0.4f + sheet.grip), 0f)
                close()
            }
            drawPath(underside, Brush.linearGradient(listOf(lerp(paper, Color.Black, 0.48f), paper,
                lerp(paper, Color.White, 0.42f), lerp(paper, Color.Black, 0.32f)),
                Offset(crease - sign * radius * 0.45f, 0f), Offset(crease + sign * radius, -tilt * 0.4f)))
        }
    }, contentAlignment = if (sheet.turn == PageTurn.NEXT) Alignment.CenterEnd else Alignment.CenterStart) {
        Column(Modifier.fillMaxWidth(0.58f).padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(painterResource(moduleIcon(module)), contentDescription = null, tint = ink, modifier = Modifier.size(44.dp))
            Text(stringResource(moduleTitle(module)), style = MaterialTheme.typography.headlineSmall,
                fontFamily = FontFamily.Serif, textAlign = TextAlign.Center, color = ink)
        }
    }
}
