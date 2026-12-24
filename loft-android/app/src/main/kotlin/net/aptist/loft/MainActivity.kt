package net.aptist.loft

import android.os.Bundle
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import android.Manifest
import android.app.KeyguardManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.content.pm.PackageManager
import android.content.Intent
import android.content.ActivityNotFoundException
import android.net.Uri
import android.net.VpnService
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.window.layout.FoldingFeature
import androidx.window.layout.WindowInfoTracker
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.aptist.loft.foundation.ObscuredTouchGate
import net.aptist.loft.foundation.Page
import net.aptist.loft.foundation.TouchDispatch
import net.aptist.loft.core.generated.VaultEntry
import net.aptist.loft.ui.*
import net.aptist.loft.service.LoftNotificationChannels

class MainActivity : AppCompatActivity() {
    private lateinit var model: LoftViewModel
    private val touchGate = ObscuredTouchGate()
    private var sensitivePage = false
    private var windowActive = false
    private var appBiometric: CancellationSignal? = null
    private var vaultAuthorization: VaultEntry? = null
    private var vaultBiometric: CancellationSignal? = null
    private val vaultCredential = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        finishVaultAuthorization(result.resultCode == RESULT_OK)
    }
    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        model.completeVpnPermission(result.resultCode == RESULT_OK)
    }
    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        model.refreshNotificationAccess(); launchVpnPermission()
    }
    private val messagePermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        model.refreshNotificationAccess()
    }
    internal fun enableMessageNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            messagePermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
    private val hubExport = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        model.finishHubExport(result.data?.data.takeIf { result.resultCode == RESULT_OK })
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        val preferences = AppearancePreferences(this)
        applyTheme(preferences.theme())
        AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(preferences.locale()))
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        model = ViewModelProvider(this)[LoftViewModel::class.java]
        LoftNotificationChannels.ensure(this)
        if (savedInstanceState == null) openNotification(intent?.action)
        setSensitivePage(model.ui.value.presentation.navigation.page)
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                WindowInfoTracker.getOrCreate(this@MainActivity).windowLayoutInfo(this@MainActivity).collect { info ->
                    model.setFolds(info.displayFeatures.filterIsInstance<FoldingFeature>().map { fold ->
                        PhysicalFold(fold.bounds.left, fold.bounds.top, fold.bounds.right, fold.bounds.bottom,
                            fold.orientation == FoldingFeature.Orientation.VERTICAL, fold.isSeparating,
                            fold.occlusionType == FoldingFeature.OcclusionType.FULL, fold.state == FoldingFeature.State.HALF_OPENED)
                    })
                }
            }
        }
        setContent {
            LoftApp(model, onExit = ::finish, onTheme = { value -> model.setTheme(value); applyTheme(value) },
                onLocale = { value -> model.setLocale(value); AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(value)) }, onConnect = ::requestConnection)
        }
    }
    override fun onStart() {
        super.onStart()
        windowActive = true
        setSensitivePage(model.ui.value.presentation.navigation.page)
        applySensitiveWindow()
        model.setVisible(true)
        model.refreshNotificationAccess()
    }
    override fun onStop() {
        model.setVisible(false)
        windowActive = false
        cancelAppBiometric()
        applySensitiveWindow()
        super.onStop()
    }
    override fun onDestroy() {
        cancelAppBiometric()
        vaultAuthorization = null
        vaultBiometric?.cancel()
        vaultBiometric = null
        windowActive = false
        sensitivePage = false
        applySensitiveWindow()
        touchGate.reset()
        super.onDestroy()
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent); setIntent(intent)
        openNotification(intent.action)
    }
    private fun openNotification(action: String?) {
        when (action) {
            LoftNotificationChannels.OPEN_MAIL -> model.navigate(Page.MAIL)
            LoftNotificationChannels.OPEN_PING -> model.navigate(Page.PING)
        }
    }

    fun setSensitivePage(page: Page) {
        if (page != Page.TOTP) {
            vaultAuthorization = null
            vaultBiometric?.cancel()
            vaultBiometric = null
        }
        if (page != Page.TOTP && page != Page.NOTES && page != Page.MY_VAULT) cancelAppBiometric()
        val sensitive = page in setOf(Page.ASSISTANT, Page.PING, Page.IMPORT_NODE, Page.ACCOUNT, Page.MAIL, Page.TOTP, Page.MY_VAULT, Page.NOTES, Page.APP_PROTECTION, Page.SETTINGS)
        if (sensitivePage == sensitive) return
        sensitivePage = sensitive
        applySensitiveWindow()
    }
    private fun applySensitiveWindow() {
        val protectInput = sensitivePage && windowActive
        touchGate.setSensitive(protectInput)
        window.decorView.filterTouchesWhenObscured = protectInput
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(protectInput)
        // Keep sensitive background/recents protected until page leave or destroy.
        if (sensitivePage) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
    override fun dispatchTouchEvent(event: MotionEvent): Boolean = when (touchGate.decide(event.actionMasked, event.flags)) {
        TouchDispatch.PASS -> super.dispatchTouchEvent(event)
        TouchDispatch.CONSUME -> true
        TouchDispatch.CANCEL_AND_CONSUME -> {
            val properties = Array(event.pointerCount) { MotionEvent.PointerProperties().also { pointer -> event.getPointerProperties(it, pointer) } }
            val coordinates = Array(event.pointerCount) { MotionEvent.PointerCoords().also { pointer -> event.getPointerCoords(it, pointer) } }
            // A cloned obscured event can be filtered by decor before Compose
            // receives CANCEL. Use public APIs to clear obscuration flags.
            val cancel = MotionEvent.obtain(event.downTime, event.eventTime, MotionEvent.ACTION_CANCEL, event.pointerCount,
                properties, coordinates, event.metaState, event.buttonState, event.xPrecision, event.yPrecision,
                event.deviceId, event.edgeFlags, event.source, 0)
            try { super.dispatchTouchEvent(cancel) } finally { cancel.recycle() }
            true
        }
    }
    private fun requestConnection() {
        if (!model.prepareVpnPermission()) return
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else launchVpnPermission()
    }
    private fun launchVpnPermission() {
        if (!model.ui.value.vpnPermissionPending) return
        val intent = VpnService.prepare(this)
        if (intent == null) model.completeVpnPermission(true) else vpnPermission.launch(intent)
    }
    @Suppress("DEPRECATION")
    internal fun appBiometricAvailable(): Boolean {
        val manager = getSystemService(BiometricManager::class.java) ?: return false
        return try {
            val status = if (Build.VERSION.SDK_INT >= 30) manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            else manager.canAuthenticate()
            status == BiometricManager.BIOMETRIC_SUCCESS
        } catch (_: RuntimeException) { false }
    }

    @Suppress("DEPRECATION")
    internal fun requestAppBiometric(epoch: Long) {
        if (!windowActive || appBiometric != null || !appBiometricAvailable()) return
        val signal = CancellationSignal()
        appBiometric = signal
        lifecycleScope.launch {
            try {
                val cipher = withContext(Dispatchers.IO) { appBiometricCipher() }
                if (appBiometric !== signal || !windowActive) return@launch
                val builder = BiometricPrompt.Builder(this@MainActivity).setTitle(getString(R.string.protection_title))
                    .setNegativeButton(getString(R.string.cancel), mainExecutor) { _, _ ->
                        finishAppBiometric(signal, epoch, false)
                    }
                if (Build.VERSION.SDK_INT >= 30) builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                else builder.setDeviceCredentialAllowed(false)
                builder.build().authenticate(BiometricPrompt.CryptoObject(cipher), signal, mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                            val verified = runCatching {
                                check(result?.cryptoObject?.cipher === cipher)
                                cipher.doFinal(byteArrayOf(1)).fill(0)
                            }.isSuccess
                            finishAppBiometric(signal, epoch, verified)
                        }
                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            finishAppBiometric(signal, epoch, false)
                        }
                    })
            } catch (_: Exception) { finishAppBiometric(signal, epoch, false) }
        }
    }

    @Suppress("DEPRECATION")
    private fun appBiometricCipher(): Cipher {
        val alias = "net.aptist.loft.app-protection-biometric.v1"
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        fun generate(): SecretKey {
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= 30) builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            else builder.setUserAuthenticationValidityDurationSeconds(-1)
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(builder.build()); generateKey()
            }
        }
        fun cipher(key: SecretKey) = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        return try {
            cipher(store.getKey(alias, null) as? SecretKey ?: generate())
        } catch (_: KeyPermanentlyInvalidatedException) {
            store.deleteEntry(alias)
            cipher(generate())
        }
    }

    private fun finishAppBiometric(signal: CancellationSignal, epoch: Long, verified: Boolean) {
        if (appBiometric !== signal) return
        appBiometric = null
        if (windowActive) model.protection.biometric(epoch, verified)
    }

    private fun cancelAppBiometric() {
        val signal = appBiometric
        appBiometric = null
        signal?.cancel()
    }

    @Suppress("DEPRECATION")
    internal fun requestVaultReveal(entry: VaultEntry) {
        if (vaultAuthorization != null || !windowActive || model.ui.value.presentation.navigation.page != Page.TOTP) return
        val keyguard = getSystemService(KeyguardManager::class.java)
        if (keyguard?.isDeviceSecure != true) { model.vault.notice("device_lock"); return }
        vaultAuthorization = entry
        val title = getString(R.string.vault_verify)
        if (Build.VERSION.SDK_INT >= 30) {
            val signal = CancellationSignal()
            vaultBiometric = signal
            try {
                BiometricPrompt.Builder(this).setTitle(title)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                    .build().authenticate(signal, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) { finishVaultAuthorization(true) }
                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) { finishVaultAuthorization(false) }
                    })
            } catch (_: RuntimeException) { finishVaultAuthorization(false) }
        } else {
            val intent = keyguard.createConfirmDeviceCredentialIntent(title, null)
            if (intent == null) { finishVaultAuthorization(false); return }
            try { vaultCredential.launch(intent) } catch (_: ActivityNotFoundException) { finishVaultAuthorization(false) }
        }
    }

    private fun finishVaultAuthorization(granted: Boolean) {
        val entry = vaultAuthorization ?: return
        vaultAuthorization = null
        vaultBiometric = null
        if (model.ui.value.presentation.navigation.page != Page.TOTP) return
        if (granted) model.vault.authorizedReveal(entry) else model.vault.notice("device_auth")
    }

    fun launchHubBrowser(url: String): Boolean {
        val uri = Uri.parse(url)
        if (uri.scheme != "https" || uri.host == null || uri.userInfo != null || uri.fragment != null) return false
        return try {
            startActivity(Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE))
            true
        } catch (_: ActivityNotFoundException) { false }
    }
    fun launchHubExport(mediaType: String, filename: String): Boolean = try {
        hubExport.launch(Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType(mediaType).putExtra(Intent.EXTRA_TITLE, filename))
        true
    } catch (_: ActivityNotFoundException) { false }
    private fun applyTheme(choice: ThemeChoice) {
        AppCompatDelegate.setDefaultNightMode(when (choice.darkOverride) {
            null -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
            false -> AppCompatDelegate.MODE_NIGHT_NO
            true -> AppCompatDelegate.MODE_NIGHT_YES
        })
    }
}
