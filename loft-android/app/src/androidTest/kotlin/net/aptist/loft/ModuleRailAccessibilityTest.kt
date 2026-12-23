package net.aptist.loft

import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.PixelCopy
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.unit.IntOffset
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import net.aptist.loft.foundation.AdaptiveLayoutPolicy
import net.aptist.loft.foundation.ModuleCatalog
import net.aptist.loft.foundation.Page
import net.aptist.loft.foundation.Viewport
import net.aptist.loft.ui.AppearancePreferences
import net.aptist.loft.ui.LoftTheme
import net.aptist.loft.ui.LoftUiState
import net.aptist.loft.ui.LoftViewModel
import net.aptist.loft.ui.PageTurnHost
import net.aptist.loft.ui.Pane
import net.aptist.loft.ui.ServiceAvailability
import net.aptist.loft.ui.ThemeChoice
import net.aptist.loft.ui.VpnShieldControl
import net.aptist.loft.ui.moduleTitle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.roundToInt

@RunWith(AndroidJUnit4::class)
class ModuleRailAccessibilityTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    @Test fun workspaceDraftBlocksModuleExitWithoutSendingOrRetainingAfterDiscard() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for (page in listOf(Page.ASSISTANT, Page.PING)) {
                lateinit var pageName: String
                lateinit var homeName: String
                scenario.onActivity { activity ->
                    pageName = activity.getString(moduleTitle(page.module))
                    homeName = activity.getString(R.string.module_welcome)
                    ViewModelProvider(activity)[LoftViewModel::class.java].navigate(page)
                }
                awaitRailTab("WORKSPACE_OPEN", pageName, true)
                scenario.onActivity { activity ->
                    val model = ViewModelProvider(activity)[LoftViewModel::class.java]
                    model.workspace.draft("local test draft")
                    model.navigate(Page.WELCOME)
                    assertEquals(page, model.ui.value.presentation.navigation.page)
                    assertEquals(Page.WELCOME, model.ui.value.presentation.navigation.pendingPage)
                    model.keepEditing()
                    assertEquals("local test draft", model.workspace.ui.value.draft)
                    model.navigate(Page.WELCOME)
                    model.discardEdits()
                    assertEquals(Page.WELCOME, model.ui.value.presentation.navigation.page)
                }
                awaitRailTab("WORKSPACE_LEFT", homeName, true)
                scenario.onActivity { activity ->
                    assertEquals("", ViewModelProvider(activity)[LoftViewModel::class.java].workspace.ui.value.draft)
                }
            }
        }
    }

    @Test fun heldPageTurnLeavesUnavailableStopVisibleAndActionable() {
        val stops = AtomicInteger()
        val body = Rect()
        val shield = Rect()
        fun record(bounds: Rect) = Modifier.onGloballyPositioned { coordinates ->
            val region = coordinates.boundsInWindow()
            bounds.set(region.left.roundToInt(), region.top.roundToInt(), region.right.roundToInt(), region.bottom.roundToInt())
        }
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            lateinit var stopName: String
            scenario.onActivity { activity ->
                stopName = activity.getString(R.string.stop_vpn)
                val model = ViewModelProvider(activity)[LoftViewModel::class.java]
                val unavailable = LoftUiState(availability = ServiceAvailability.UNAVAILABLE)
                activity.setContent {
                    LoftTheme(ThemeChoice.LIGHT) {
                        BoxWithConstraints(Modifier.fillMaxSize()) {
                            val layout = AdaptiveLayoutPolicy.measure(Viewport(maxWidth.value, maxHeight.value))
                            PageTurnHost(unavailable, model, ModuleCatalog.rail(false), layout, 0L, false,
                                IntOffset.Zero, false, Modifier.fillMaxSize()) { measure ->
                                Pane(layout.primary) {
                                    Column(Modifier.fillMaxSize()) {
                                        Box(Modifier.fillMaxWidth().weight(1f).then(measure).then(record(body)).background(Color.Magenta))
                                        VpnShieldControl(unavailable, { error("No connect expected") }, { stops.incrementAndGet() }, record(shield))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            fun stop() = awaitAction("UNAVAILABLE_STOP") { it.contentDescription?.toString() == stopName }
            stop()
            instrumentation.waitForIdleSync()
            assertTrue(!body.isEmpty && !shield.isEmpty && body.bottom <= shield.top)
            val bodyBefore = sampleCenter(scenario, body)
            val shieldBefore = sampleCenter(scenario, shield)
            val started = SystemClock.uptimeMillis()
            fun dispatch(action: Int, fraction: Float) = scenario.onActivity { activity ->
                val pointer = MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }
                val point = MotionEvent.PointerCoords().apply {
                    x = body.left + fraction * body.width()
                    y = body.exactCenterY()
                    pressure = 1f
                    size = 1f
                }
                val event = MotionEvent.obtain(started, SystemClock.uptimeMillis(), action, 1, arrayOf(pointer),
                    arrayOf(point), 0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0)
                try { activity.dispatchTouchEvent(event) } finally { event.recycle() }
            }
            dispatch(MotionEvent.ACTION_DOWN, 0.85f)
            try {
                dispatch(MotionEvent.ACTION_MOVE, 0.12f)
                val deadline = SystemClock.elapsedRealtime() + 3000
                while (sampleCenter(scenario, body) == bodyBefore && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(32)
                assertTrue("The curl actually covers the test body", sampleCenter(scenario, body) != bodyBefore)
                assertEquals("The curl must not cover Stop", shieldBefore, sampleCenter(scenario, shield))
                click("HELD_STOP", stop())
                instrumentation.waitForIdleSync()
                assertEquals(1, stops.get())
            } finally {
                dispatch(MotionEvent.ACTION_CANCEL, 0.12f)
            }
        }
    }

    private fun sampleCenter(scenario: ActivityScenario<MainActivity>, bounds: Rect): Int {
        val bitmap = Bitmap.createBitmap(1, 1, Bitmap.Config.ARGB_8888)
        val sampled = CountDownLatch(1)
        var result = PixelCopy.ERROR_UNKNOWN
        scenario.onActivity { activity ->
            val center = Rect(bounds.centerX(), bounds.centerY(), bounds.centerX() + 1, bounds.centerY() + 1)
            PixelCopy.request(activity.window, center, bitmap, { status -> result = status; sampled.countDown() }, Handler(Looper.getMainLooper()))
        }
        assertTrue(sampled.await(3, TimeUnit.SECONDS))
        assertEquals(PixelCopy.SUCCESS, result)
        return try { bitmap.getPixel(0, 0) } finally { bitmap.recycle() }
    }

    @Test fun passportTurnsUpdateActualRailSelectionAndRespectCancellation() {
        val context = instrumentation.targetContext
        val locale = Locale.forLanguageTag(AppearancePreferences(context).locale())
        val localized = context.createConfigurationContext(Configuration(context.resources.configuration).apply { setLocale(locale) })
        val welcome = localized.getString(R.string.module_welcome)
        val network = localized.getString(R.string.module_vpn)
        val overview = localized.getString(R.string.overview_title)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            awaitRailTab("PASSPORT_INITIAL", welcome, true)
            drag(scenario, overview, forward = true, cancel = true)
            drag(scenario, overview, forward = true, obscured = true)
            SystemClock.sleep(400)
            awaitRailTab("PASSPORT_REJECTED_DRAGS", welcome, true)
            drag(scenario, overview, forward = true)
            awaitRailTab("TURN_TO_NODES", network, true)
            drag(scenario, localized.getString(R.string.node_list), forward = false, belowHeader = true)
            awaitRailTab("RETURN_TO_PASSPORT", welcome, true)

            scenario.onActivity { activity ->
                val model = ViewModelProvider(activity)[LoftViewModel::class.java]
                model.navigate(Page.IMPORT_NODE)
                model.setImportText("unsaved local draft")
            }
            drag(scenario, localized.getString(R.string.import_link), forward = false)
            val keep = awaitAction("KEEP_DRAFT") { it.text?.toString() == localized.getString(R.string.keep_editing) }
            scenario.onActivity { activity ->
                val state = ViewModelProvider(activity)[LoftViewModel::class.java].ui.value
                assertEquals(Page.IMPORT_NODE, state.presentation.navigation.page)
                assertEquals(Page.WELCOME, state.presentation.navigation.pendingPage)
            }
            click("KEEP_DRAFT", keep)
            awaitRailTab("CHILD_STILL_SELECTED", network, true)
            scenario.onActivity { activity ->
                val state = ViewModelProvider(activity)[LoftViewModel::class.java].ui.value
                assertEquals("unsaved local draft", state.importText)
                assertEquals(Page.IMPORT_NODE, state.presentation.navigation.page)
            }
        }
    }

    private fun drag(scenario: ActivityScenario<MainActivity>, title: String, forward: Boolean,
        cancel: Boolean = false, obscured: Boolean = false, belowHeader: Boolean = false) {
        val heading = awaitMatch("TURN_PAGE_HEADING") { node -> node.takeIf { it.isHeading && it.text?.toString() == title } }
        val bounds = Rect().also(heading::getBoundsInScreen)
        scenario.onActivity { activity ->
            val pane = ViewModelProvider(activity)[LoftViewModel::class.java].ui.value.presentation.layout.primary
            val density = activity.resources.displayMetrics.density
            val origin = IntArray(2).also(activity.window.decorView::getLocationOnScreen)
            val started = SystemClock.uptimeMillis()
            val pointer = MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }
            fun dispatch(action: Int, fraction: Float, flags: Int = 0) {
                val position = MotionEvent.PointerCoords().apply {
                    x = (pane.left + pane.width * if (forward) 1f - fraction else fraction) * density
                    y = (if (belowHeader) bounds.bottom + 24f * density else bounds.exactCenterY()) - origin[1]
                    pressure = 1f
                    size = 1f
                }
                val event = MotionEvent.obtain(started, SystemClock.uptimeMillis(), action, 1, arrayOf(pointer),
                    arrayOf(position), 0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, flags)
                try { activity.dispatchTouchEvent(event) } finally { event.recycle() }
            }
            dispatch(MotionEvent.ACTION_DOWN, 0.25f)
            dispatch(MotionEvent.ACTION_MOVE, 0.40f)
            dispatch(MotionEvent.ACTION_MOVE, 0.65f, if (obscured) MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED else 0)
            dispatch(if (cancel) MotionEvent.ACTION_CANCEL else MotionEvent.ACTION_UP, 0.75f)
        }
    }

    @Test fun networkTabOpensNodesAndItsMenuOpensImport() {
        val context = instrumentation.targetContext
        val locale = Locale.forLanguageTag(AppearancePreferences(context).locale())
        val localized = context.createConfigurationContext(Configuration(context.resources.configuration).apply { setLocale(locale) })
        val density = localized.resources.displayMetrics.density
        ActivityScenario.launch(MainActivity::class.java).use {
            val home = awaitRailTab("HOME_SELECTED", localized.getString(R.string.module_welcome), selected = true)
            val networkName = localized.getString(R.string.module_vpn)
            val network = awaitRailTab("VPN_UNSELECTED", networkName, selected = false)
            for (node in listOf(home, network)) {
                val bounds = Rect()
                node.getBoundsInScreen(bounds)
                assertTrue("RAIL_TOUCH_WIDTH", bounds.width() >= (48 * density).roundToInt())
                assertTrue("RAIL_TOUCH_HEIGHT", bounds.height() >= (56 * density).roundToInt())
            }
            val overviewName = localized.getString(R.string.overview_title)
            awaitMatch("OVERVIEW_PAGE_TITLE") { node ->
                node.takeIf { it.text?.toString() == overviewName && it.isHeading && !it.isClickable }
            }
            click("VPN_TAB", network)
            awaitRailTab("VPN_SELECTED", networkName, selected = true)
            val nodesName = localized.getString(R.string.node_list)
            val heading = awaitMatch("NODES_PAGE_TITLE") { node ->
                node.takeIf { it.text?.toString() == nodesName && it.isHeading && !it.isClickable }
            }
            val menuName = localized.getString(R.string.open_secondary)
            val menu = awaitAction("VPN_MENU") { it.contentDescription?.toString() == menuName }
            val menuBounds = Rect().also(menu::getBoundsInScreen)
            val headingBounds = Rect().also(heading::getBoundsInScreen)
            assertTrue("VPN_MENU_AT_RIGHT", menuBounds.centerX() > headingBounds.centerX())
            assertTrue("VPN_MENU_TOUCH_WIDTH", menuBounds.width() >= (48 * density).roundToInt())
            assertTrue("VPN_MENU_TOUCH_HEIGHT", menuBounds.height() >= (48 * density).roundToInt())
            click("VPN_MENU", menu)
            val routingName = localized.getString(R.string.routing_title)
            awaitAction("ROUTING_MENU_ITEM") { it.text?.toString() == routingName }
            val importName = localized.getString(R.string.import_link)
            click("IMPORT_MENU_ITEM", awaitAction("IMPORT_MENU_ITEM") { it.text?.toString() == importName })
            awaitMatch("IMPORT_PAGE_TITLE") { node ->
                node.takeIf { it.text?.toString() == importName && it.isHeading && !it.isClickable }
            }
            awaitRailTab("VPN_SELECTED_ON_CHILD", networkName, selected = true)
        }
    }

    private fun awaitRailTab(stage: String, name: String, selected: Boolean): AccessibilityNodeInfo = awaitMatch(stage) { label ->
        if (label.contentDescription?.toString() != name) return@awaitMatch null
        // Compose can expose a merged description as a virtual child of the
        // actionable tab. Read Android's selected property on the tab itself.
        fun isTab(node: AccessibilityNodeInfo) = node.isSelected == selected && (selected || node.isClickable)
        if (isTab(label)) label else label.parent?.takeIf(::isTab)
    }

    private fun awaitAction(stage: String, matches: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo =
        awaitMatch(stage) { label ->
            if (!matches(label)) return@awaitMatch null
            if (label.isClickable) label else label.parent?.takeIf { it.isClickable }
        }

    private fun click(stage: String, node: AccessibilityNodeInfo) {
        assertTrue("RAIL_${stage}_ACTION_AVAILABLE", node.isClickable && node.isEnabled)
        assertTrue("RAIL_${stage}_ACTION_FAILED", node.performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }

    private fun awaitMatch(stage: String, match: (AccessibilityNodeInfo) -> AccessibilityNodeInfo?): AccessibilityNodeInfo {
        val automation = instrumentation.uiAutomation
        val deadline = SystemClock.elapsedRealtime() + 12_000
        do {
            val root = automation.rootInActiveWindow
            if (root != null) find(root, match)?.let { return it }
            SystemClock.sleep(100)
        } while (SystemClock.elapsedRealtime() < deadline)
        error("RAIL_${stage}_ACCESSIBILITY_NODE_MISSING")
    }

    private fun find(node: AccessibilityNodeInfo, match: (AccessibilityNodeInfo) -> AccessibilityNodeInfo?): AccessibilityNodeInfo? {
        match(node)?.let { return it }
        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            find(child, match)?.let { return it }
        }
        return null
    }
}
