package net.aptist.loft.foundation

import kotlin.math.abs

enum class PageTurn(val step: Int) { PREVIOUS(-1), NEXT(1) }

fun PaneBounds.turnArea(measured: PaneBounds?): PaneBounds? {
    if (measured == null) return null
    return PaneBounds(maxOf(left, measured.left), maxOf(top, measured.top),
        minOf(right, measured.right), minOf(bottom, measured.bottom)).takeIf { it.width > 0f && it.height > 0f }
}

fun NavigationState.adjacentPage(turn: PageTurn, rail: List<ModuleId>): Page? {
    if (menuOpen || pendingPage != null) return null
    val current = rail.indexOf(module)
    if (current < 0) return null
    return rail.getOrNull(current + turn.step)?.let(ModuleCatalog::entry)
}

class PageTurnDrag(private val width: Float, private val touchSlop: Float, density: Float) {
    private val threshold = (width * 0.26f).coerceIn(56f * density, 120f * density)
    private var peak = 0f
    private var distance = 0f
    var direction: PageTurn? = null
        private set
    var cancelled = false
        private set
    val progress: Float get() = if (cancelled) 0f else (distance / width).coerceIn(0f, 1f)
    val committed: Boolean get() = !cancelled && distance >= threshold

    fun update(horizontal: Float, vertical: Float) {
        if (cancelled) return
        if (!horizontal.isFinite() || !vertical.isFinite() || width <= 0f) {
            cancelled = true
            return
        }
        if (direction == null) {
            if (maxOf(abs(horizontal), abs(vertical)) <= touchSlop) return
            direction = if (horizontal < 0f) PageTurn.NEXT else PageTurn.PREVIOUS
        }
        distance = -horizontal * requireNotNull(direction).step
        peak = maxOf(peak, distance)
        cancelled = distance < abs(vertical) * 1.5f || peak - distance > touchSlop * 2f
    }
}
