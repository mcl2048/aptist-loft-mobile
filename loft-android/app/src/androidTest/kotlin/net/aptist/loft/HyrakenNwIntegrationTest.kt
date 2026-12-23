package net.aptist.loft

import android.accessibilityservice.AccessibilityServiceInfo
import android.graphics.Bitmap
import android.graphics.Rect
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.PixelCopy
import android.view.accessibility.AccessibilityNodeInfo
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import net.aptist.loft.core.generated.ConnectionState
import net.aptist.loft.core.generated.DnsMode
import net.aptist.loft.core.generated.NetworkPrivacyEnforcement
import net.aptist.loft.core.generated.ProtocolKind
import net.aptist.loft.foundation.Page
import net.aptist.loft.service.ReceiptCode
import net.aptist.loft.service.SnapshotFrame
import net.aptist.loft.ui.LoftViewModel
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.DataInputStream
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class HyrakenNwIntegrationTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val automation get() = instrumentation.uiAutomation
    private lateinit var model: LoftViewModel
    private lateinit var labels: Map<Int, String>
    private var mode = "startup"

    @Test fun directWssH2H3ThroughOverviewVpnAndJoinedStop() {
        val fixtures = readFixtures()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                model = ViewModelProvider(activity)[LoftViewModel::class.java]
                labels = listOf(R.string.connect, R.string.stop_vpn, R.string.overview_title).associateWith { activity.getString(it) }
            }
            val initial = await("GUEST") { model.ui.value.takeIf { it.canChangeConfiguration && it.native != null } }
            val guest = checkNotNull(initial.native)
            check(guest.core.connectionState == ConnectionState.DISCONNECTED && guest.resourcesReleased && !guest.tunHeld)
            check(guest.core.nodeCount == 0u && !guest.core.routingEnabled) { "FRESH_GUEST_REQUIRED" }
            for ((name, link) in fixtures) {
                mode = name
                val node = importAndSelect(scenario, link)
                try {
                    val connected = connect(node)
                    verifyForwarding()
                    if (name == "direct") heldTurnStop(scenario) else click(action(R.string.stop_vpn))
                    awaitJoinedStop(connected)
                } finally {
                    val state = model.ui.value
                    if (state.native?.resourcesReleased != true || state.vpnPermissionPending || state.vpnStartPending) {
                        instrumentation.runOnMainSync { model.stopControl() }
                        await("CLEANUP") { model.ui.value.native?.takeIf { !it.tunHeld && it.resourcesReleased } }
                    }
                }
            }
        }
    }

    private fun readFixtures(): Map<String, String> {
        check(InstrumentationRegistry.getArguments().getString("fixturePath") == FIXTURE_PATH)
        // Exercise the same private-service flow on supported disposable guests.
        check(Build.VERSION.SDK_INT in 29..36 && Build.HARDWARE in setOf("ranchu", "goldfish")) { "ISOLATED_EMULATOR_REQUIRED" }
        val bytes = ByteArray(65536)
        return try {
            var length = 0
            ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand("cat $FIXTURE_PATH")).use { input ->
                while (length < bytes.size) {
                    val count = input.read(bytes, length, bytes.size - length)
                    if (count < 0) break
                    length += count
                }
            }
            check(length in 1 until bytes.size)
            val document = JSONObject(String(bytes, 0, length, Charsets.UTF_8))
            check(document.getInt("schema") == 1 && document.getString("targetHost") == TARGET && document.getInt("targetPort") == 80)
            check(document.getString("certificatePem").startsWith("-----BEGIN CERTIFICATE-----"))
            val entries = document.getJSONArray("modes")
            val names = listOf("direct", "wss", "h2", "h3")
            check(entries.length() == names.size)
            names.associateWith { name ->
                val entry = (0 until entries.length()).map(entries::getJSONObject).single { it.getString("name") == name }
                val link = entry.getString("uri")
                val uri = Uri.parse(link)
                check(uri.scheme == "hyraken-nw" && uri.host == "10.0.2.2" && uri.port in 1..65535)
                check((uri.getQueryParameter("websocket_cdn_mode") == "1") == (name == "wss"))
                check((uri.getQueryParameter("http2_cdn_mode") == "1") == (name == "h2" || name == "h3"))
                check((uri.getQueryParameter("edge_http3") == "1") == (name == "h3"))
                check(uri.getQueryParameter("edge_http2_http3") == null && uri.getQueryParameter("allow_insecure") == null)
                link
            }
        } catch (_: Exception) {
            error("INVALID_NW_FIXTURE")
        } finally { bytes.fill(0) }
    }

    private fun importAndSelect(scenario: ActivityScenario<MainActivity>, link: String): String {
        val existing = checkNotNull(model.ui.value.native).core.nodes.map { it.id }
        scenario.onActivity {
            model.navigate(Page.IMPORT_NODE)
            check(model.ui.value.presentation.navigation.page == Page.IMPORT_NODE)
            model.setImportText(link)
            model.reviewImport()
            check(model.ui.value.importConfirmation)
            model.confirmImport()
        }
        val node = await("IMPORT") {
            val state = model.ui.value
            state.native?.core?.nodes?.singleOrNull { it.id !in existing }?.takeIf {
                state.receipts.firstOrNull()?.code == ReceiptCode.NODE_IMPORTED && state.importText.isEmpty() &&
                    !state.importConfirmation && state.presentation.navigation.page == Page.NODES
            }
        }
        check(node.protocol == ProtocolKind.HYRAKEN_NW && node.credentialMaterialPresent)
        scenario.onActivity {
            model.selectNode(node.id, showDetails = false)
            check(model.ui.value.presentation.selectedNodeId == node.id)
            model.navigate(Page.WELCOME)
            check(model.ui.value.presentation.navigation.page == Page.WELCOME)
        }
        return node.id
    }

    private fun connect(node: String): SnapshotFrame {
        val previous = checkNotNull(model.ui.value.native).core.connectionAttemptId
        val permission = VpnService.prepare(context)
        click(action(R.string.connect))
        if (permission != null) {
            val info = checkNotNull(automation.serviceInfo)
            val originalFlags = info.flags
            try {
                automation.serviceInfo = info.apply { flags = originalFlags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS }
                val dialog = checkNotNull(permission.component).packageName
                click(await("VPN_PERMISSION") {
                    automation.rootInActiveWindow?.takeIf { it.packageName?.toString() == dialog }
                        ?.findAccessibilityNodeInfosByViewId("android:id/button1")?.singleOrNull { it.isEnabled && it.isClickable }
                })
            } finally { automation.serviceInfo = info.apply { flags = originalFlags } }
        }
        val frame = await("CONNECTED", 45_000) {
            val state = model.ui.value
            state.native?.takeIf {
                state.receipts.firstOrNull()?.code == ReceiptCode.VPN_STARTING && !state.vpnPermissionPending &&
                    it.core.connectionState == ConnectionState.CONNECTED && it.core.connectionAttemptId > previous &&
                    it.core.activeNodeId == node && it.transportReady && it.tunHeld && !it.forwardingDisabled && !it.resourcesReleased
            }
        }
        check(VpnService.prepare(context) == null)
        val applied = checkNotNull(frame.core.appliedNetworkPrivacy)
        val resources = checkNotNull(frame.networkResources)
        check(frame.core.networkPrivacyEnforcement == NetworkPrivacyEnforcement.ACTIVE && applied.policy.dnsMode == DnsMode.NODE_DOMAIN_FAKE_IP)
        check(resources.attemptId == frame.core.connectionAttemptId && resources.scopeId == applied.scopeId &&
            resources.policyEpoch == applied.policyEpoch && resources.physicalOpen > 0 && !resources.ownershipPending && !resources.finalized)
        return frame
    }

    private fun verifyForwarding() {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val vpn = await("ACTIVE_VPN") {
            manager.activeNetwork?.takeIf { manager.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        }
        val alias = vpn.getAllByName(TARGET).filterIsInstance<Inet4Address>().firstOrNull {
            (it.address[0].toInt() and 255) == 198 && it.address[1].toInt() == 19
        } ?: error("${mode}_FAKE_IP_REQUIRED")
        vpn.socketFactory.createSocket().use { socket ->
            socket.connect(InetSocketAddress(alias, 80), 10_000)
            socket.soTimeout = 10_000
            socket.outputStream.write("GET / HTTP/1.1\r\nHost: independent-header.invalid\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
            socket.outputStream.flush()
            val input = DataInputStream(socket.inputStream.buffered())
            val header = StringBuilder()
            while (!header.endsWith("\r\n\r\n")) {
                check(header.length < 2048)
                header.append(input.readUnsignedByte().toChar())
            }
            val body = "$TARGET:80".toByteArray(Charsets.US_ASCII)
            check(header.startsWith("HTTP/1.1 200 ") && header.contains("\r\nContent-Length: ${body.size}\r\n"))
            assertTrue("${mode}_OPEN_DESTINATION", ByteArray(body.size).also { input.readFully(it) }.contentEquals(body))
        }
    }

    private fun awaitJoinedStop(connected: SnapshotFrame) {
        val stopped = await("JOINED_STOP", 30_000) {
            val state = model.ui.value
            state.native?.takeIf {
                state.stopRequest == null && state.receipts.firstOrNull()?.code == ReceiptCode.CONTROL_STOPPED &&
                    it.core.connectionAttemptId == connected.core.connectionAttemptId && it.core.connectionState == ConnectionState.DISCONNECTED &&
                    !it.tunHeld && !it.transportReady && it.resourcesReleased && it.forwardingDisabled
            }
        }
        check(stopped.core.appliedNetworkPrivacy == null && stopped.core.networkPrivacyEnforcement == NetworkPrivacyEnforcement.INACTIVE)
        val totals = checkNotNull(stopped.networkResources)
        check(totals.finalized && !totals.ownershipPending && totals.scopeId == connected.networkResources?.scopeId)
        check(totals.physicalOpen == 0 && totals.activeFlows == 0 && totals.queuedBytes == 0L && totals.dnsMapEntries == 0)
        check(totals.dnsSyntheticCount > 0L && totals.businessResolverCalls == 0L && totals.dnsValidatedWireCount == 0L)
        val manager = context.getSystemService(ConnectivityManager::class.java)
        await("PHYSICAL_NETWORK_RESTORED") {
            manager.activeNetwork?.takeIf { manager.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true }
        }
    }

    private fun heldTurnStop(scenario: ActivityScenario<MainActivity>) {
        val heading = await("OVERVIEW") {
            find(automation.rootInActiveWindow) { it.isHeading && it.text?.toString() == labels.getValue(R.string.overview_title) }
        }
        val title = Rect().also(heading::getBoundsInScreen)
        val before = Rect().also(action(R.string.stop_vpn)::getBoundsInScreen)
        val pane = model.ui.value.presentation.layout.primary
        val density = context.resources.displayMetrics.density
        val started = SystemClock.uptimeMillis()
        fun drag(action: Int, fraction: Float) = scenario.onActivity { activity ->
            val origin = IntArray(2).also(activity.window.decorView::getLocationOnScreen)
            val pointer = MotionEvent.PointerProperties().apply { id = 0; toolType = MotionEvent.TOOL_TYPE_FINGER }
            val point = MotionEvent.PointerCoords().apply {
                x = (pane.left + fraction * pane.width) * density
                y = title.exactCenterY() - origin[1]
                pressure = 1f
                size = 1f
            }
            val event = MotionEvent.obtain(started, SystemClock.uptimeMillis(), action, 1, arrayOf(pointer),
                arrayOf(point), 0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0)
            try { activity.dispatchTouchEvent(event) } finally { event.recycle() }
        }
        fun headingPixel(): Int {
            val pixel = Bitmap.createBitmap(1, 1, Bitmap.Config.ARGB_8888)
            val done = CountDownLatch(1)
            var result = PixelCopy.ERROR_UNKNOWN
            scenario.onActivity { activity ->
                val origin = IntArray(2).also(activity.window.decorView::getLocationOnScreen)
                val left = ((pane.left + pane.width * 0.65f) * density).toInt()
                val top = title.centerY() - origin[1]
                PixelCopy.request(activity.window, Rect(left, top, left + 1, top + 1), pixel,
                    { status -> result = status; done.countDown() }, Handler(Looper.getMainLooper()))
            }
            check(done.await(3, TimeUnit.SECONDS) && result == PixelCopy.SUCCESS) { "OVERVIEW_PIXEL_REQUIRED" }
            return try { pixel.getPixel(0, 0) } finally { pixel.recycle() }
        }
        val original = headingPixel()
        drag(MotionEvent.ACTION_DOWN, 0.84f)
        try {
            drag(MotionEvent.ACTION_MOVE, 0.62f)
            drag(MotionEvent.ACTION_MOVE, 0.12f)
            await("HELD_TURN", 3000) { headingPixel().takeIf { it != original } }
            val stop = action(R.string.stop_vpn)
            check(before == Rect().also(stop::getBoundsInScreen))
            check(model.ui.value.native?.core?.connectionState == ConnectionState.CONNECTED)
            click(stop)
        } finally { drag(MotionEvent.ACTION_CANCEL, 0.12f) }
        check(model.ui.value.presentation.navigation.page == Page.WELCOME)
    }

    private fun action(label: Int): AccessibilityNodeInfo = await("SHIELD") {
        val name = labels.getValue(label)
        val node = find(automation.rootInActiveWindow) { it.contentDescription?.toString() == name }
        (if (node?.isClickable == true) node else node?.parent)?.takeIf { it.isClickable && it.isEnabled }
    }

    private fun click(node: AccessibilityNodeInfo) = assertTrue("${mode}_CLICK", node.performAction(AccessibilityNodeInfo.ACTION_CLICK))

    private fun find(node: AccessibilityNodeInfo?, matches: (AccessibilityNodeInfo) -> Boolean): AccessibilityNodeInfo? {
        if (node == null || matches(node)) return node
        for (index in 0 until node.childCount) find(node.getChild(index), matches)?.let { return it }
        return null
    }

    private fun <Value : Any> await(stage: String, timeout: Long = 15_000, read: () -> Value?): Value {
        val deadline = SystemClock.elapsedRealtime() + timeout
        do {
            read()?.let { return it }
            SystemClock.sleep(80)
        } while (SystemClock.elapsedRealtime() < deadline)
        val state = model.ui.value
        val core = state.native?.core
        error("${mode}_${stage}: ${state.availability} ${state.notice} ${core?.connectionState} ${core?.vpnFailure}")
    }

    private companion object {
        const val FIXTURE_PATH = "/data/local/tmp/loft-nw-fixtures.json"
        const val TARGET = "loft-fixture.invalid"
    }
}
