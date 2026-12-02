package io.github.sc8z35a.daytool.mangan

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.github.sc8z35a.daytool.BuildConfig
import io.github.sc8z35a.daytool.security.SecurityEngine
import java.util.concurrent.Executors

/**
 * Flutter MethodChannel (`io.github.sc8z35a.daytool/ss_mangan`) and EventChannel
 * (`io.github.sc8z35a.daytool/ss_mangan_events`) bridge for **SS Mangan**
 * (セキュリティー・シークレット・マンガン).
 *
 * Enforces:
 * - Immediate Bucket PASS force-lock before entering/launching SS Mangan (same-UID defense).
 * - Runtime Android 16 (API 36+) + 64-bit + Secua Z2 non-Tier-D + Q21:A strict fail-closed
 *   VPN/external-proxy gate.
 * - Platform `android.hardware.biometrics.BiometricPrompt` (`BIOMETRIC_STRONG | DEVICE_CREDENTIAL`)
 *   authentication gate on API 30+/36+ without requiring `FragmentActivity` migration (Q6:A).
 * - Fail-safe `app_webview_ss_mangan/` directory sweep before every launch.
 * - Hardware-encrypted BYOK/proxy/uBlacklist configuration management (zero history persistence).
 * - Secua Z2 L21 active kill-switch (`terminateAllActiveSessions`).
 */
class SsManganChannelHandler(
    private val activity: Activity,
    messenger: BinaryMessenger,
    private val securityEngine: SecurityEngine,
    private val lockPassVaultNow: (String) -> Unit,
) : MethodChannel.MethodCallHandler {

    companion object {
        const val CH_METHODS = "io.github.sc8z35a.daytool/ss_mangan"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/ss_mangan_events"
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "ss-mangan-main-worker") }
    private val configStore = SsManganConfigStore(context, securityEngine)
    private var eventSink: EventChannel.EventSink? = null
    @Volatile
    private var activeAuthCancel: CancellationSignal? = null

    private val stateListener: () -> Unit = {
        emit(mapOf("type" to "mangan_state_changed"))
    }

    init {
        MethodChannel(messenger, CH_METHODS).setMethodCallHandler(this)
        EventChannel(messenger, CH_EVENTS).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                eventSink = events
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
        SsManganBrokerService.registerStateChangeListener(stateListener)
        runCatching {
            worker.execute {
                runCatching { SsManganBrokerService.sweepResidualWebViewDataDir(context) }
            }
        }
    }

    private fun emit(payload: Map<String, Any?>) {
        main.post { runCatching { eventSink?.success(payload) } }
    }

    private fun runWorker(result: MethodChannel.Result, errorCode: String, block: () -> Unit) {
        try {
            worker.execute {
                try {
                    block()
                } catch (t: Throwable) {
                    main.post { result.error(errorCode, t.message, null) }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            main.post { result.error("HANDLER_DISPOSED", "SS Mangan ハンドラは終了しました", null) }
        }
    }

    fun forceTerminateForSecurityLockdown(reason: String) {
        SsManganBrokerService.terminateAllActiveSessions(reason)
    }

    fun dispose() {
        SsManganBrokerService.unregisterStateChangeListener(stateListener)
        eventSink = null
        activeAuthCancel?.let { runCatching { it.cancel() } }
        activeAuthCancel = null
        worker.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "enterShell" -> {
                lockPassVaultNow("enter_ss_mangan")
                SecurityEngine.setScreenProtection(activity, true)
                result.success(true)
            }
            "leaveShell" -> {
                SecurityEngine.setScreenProtection(activity, false)
                result.success(true)
            }
            "probeEnvironment" -> {
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                runWorker(result, "PROBE_FAILED") {
                    val env = buildEnvironmentMap(trustTier)
                    main.post { result.success(env) }
                }
            }
            "saveConfig" -> {
                runWorker(result, "SAVE_CONFIG_FAILED") {
                    val existing = configStore.readConfig()
                    val braveRaw = call.argument<String>("braveApiKey")
                    val clearBrave = call.argument<Boolean>("clearBraveApiKey") ?: false
                    val nextBrave = when {
                        clearBrave -> ""
                        !braveRaw.isNullOrBlank() -> braveRaw.trim()
                        else -> existing.braveApiKey
                    }
                    if (nextBrave.length > 512 || nextBrave.any { it.code < 0x20 || it.code == 0x7F }) {
                        throw IllegalArgumentException("Brave API キーに不正な文字または長すぎる値が含まれています")
                    }
                    val next = SsManganConfigStore.Config(
                        webSearchPresetId = call.argument<String>("webSearchPresetId") ?: existing.webSearchPresetId,
                        dohResolverId = call.argument<String>("dohResolverId") ?: existing.dohResolverId,
                        braveApiKey = nextBrave,
                        customSearxngUrl = call.argument<String>("customSearxngUrl") ?: existing.customSearxngUrl,
                        externalProxyType = call.argument<String>("externalProxyType") ?: existing.externalProxyType,
                        externalProxyHost = call.argument<String>("externalProxyHost") ?: existing.externalProxyHost,
                        externalProxyPort = call.argument<Int>("externalProxyPort") ?: existing.externalProxyPort,
                        airlockDefaultEnabled = call.argument<Boolean>("airlockDefaultEnabled")
                            ?: existing.airlockDefaultEnabled,
                        fingerprintObserverEnabled = call.argument<Boolean>("fingerprintObserverEnabled")
                            ?: existing.fingerprintObserverEnabled,
                        uBlacklistRules = call.argument<String>("uBlacklistRules") ?: existing.uBlacklistRules,
                    )
                    configStore.saveConfig(next)
                    main.post { result.success(next.toPublicMap()) }
                }
            }
            "wipeAllData" -> {
                runWorker(result, "WIPE_FAILED") {
                    SsManganBrokerService.terminateAllActiveSessions("user_wipe_all")
                    configStore.wipeAllStoredConfig()
                    SsManganBrokerService.sweepResidualWebViewDataDir(context)
                    SsManganBrokerService.diagBuffer.clear()
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "SS_MANGAN_FULL_WIPE",
                        severity = "safe",
                        layer = "L22",
                        detail = "config_and_webview_dir_wiped",
                    )
                    main.post { result.success(true) }
                }
            }
            "getZeroPiiDiagnostics" -> {
                val entries = SsManganBrokerService.diagBuffer.snapshot().map { it.toMap() }
                result.success(entries)
            }
            "launchSession" -> {
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                handleLaunchSession(trustTier, result)
            }
            else -> result.notImplemented()
        }
    }

    private fun buildEnvironmentMap(trustTier: String): Map<String, Any> {
        val posture = SsManganIsolationVerifier.verify(context)
        val cfg = configStore.readConfig()
        val is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        val vpnActive = SsManganTransportClient.NetworkProbe.isSystemVpnActive(context)
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val deviceSecure = km?.isDeviceSecure == true

        val gate = SsManganGatePolicy.evaluate(
            SsManganGatePolicy.GateInput(
                apiLevel = Build.VERSION.SDK_INT,
                is64Bit = is64Bit,
                trustTier = trustTier,
                mainProcessWebViewDisabled = posture.mainProcessWebViewDisabled,
                runnerProcessVerified = posture.runnerProcessVerified,
                brokerServiceVerified = posture.brokerServiceVerified,
                quarantineServiceVerified = posture.quarantineIsolatedProcessVerified,
                vpnActive = vpnActive,
                externalProxyConfigured = cfg.hasExternalProxy,
                deviceLockSecure = deviceSecure,
                isDebugBuild = BuildConfig.DEBUG,
            ),
        )
        return mapOf(
            "apiLevel" to Build.VERSION.SDK_INT,
            "minRequiredApi" to SsManganGatePolicy.MIN_REQUIRED_API,
            "is64Bit" to is64Bit,
            "trustTier" to trustTier,
            "platformSupported" to gate.platformSupported,
            "isolationVerified" to gate.isolationVerified,
            "egressVerified" to gate.egressVerified,
            "vpnActive" to vpnActive,
            "deviceLockSecure" to deviceSecure,
            "launchAllowed" to gate.launchAllowed,
            "reasons" to gate.reasons,
            "isolationDetailJa" to posture.detailJa,
            "config" to cfg.toPublicMap(),
        )
    }

    private fun handleLaunchSession(trustTier: String, result: MethodChannel.Result) {
        lockPassVaultNow("launch_ss_mangan")
        runWorker(result, "LAUNCH_FAILED") {
            val posture = SsManganIsolationVerifier.verify(context)
            val cfg = configStore.readConfig()
            val vpnActive = SsManganTransportClient.NetworkProbe.isSystemVpnActive(context)
            val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            val deviceSecure = km?.isDeviceSecure == true

            val gate = SsManganGatePolicy.evaluate(
                SsManganGatePolicy.GateInput(
                    apiLevel = Build.VERSION.SDK_INT,
                    is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty(),
                    trustTier = trustTier,
                    mainProcessWebViewDisabled = posture.mainProcessWebViewDisabled,
                    runnerProcessVerified = posture.runnerProcessVerified,
                    brokerServiceVerified = posture.brokerServiceVerified,
                    quarantineServiceVerified = posture.quarantineIsolatedProcessVerified,
                    vpnActive = vpnActive,
                    externalProxyConfigured = cfg.hasExternalProxy,
                    deviceLockSecure = deviceSecure,
                    isDebugBuild = BuildConfig.DEBUG,
                ),
            )
            if (!gate.launchAllowed) {
                main.post {
                    result.error(
                        "GATE_BLOCKED",
                        gate.reasons.firstOrNull() ?: "SS Mangan 起動条件を満たしていません",
                        null,
                    )
                }
                return@runWorker
            }

            // Fail-safe sweep of any residual `:ss_mangan` WebView data before launch
            SsManganBrokerService.sweepResidualWebViewDataDir(context)

            main.post {
                authenticateAndStartActivity(cfg, result)
            }
        }
    }

    /** Q6:A — Authenticates via Android platform BiometricPrompt (BIOMETRIC_STRONG | DEVICE_CREDENTIAL). */
    private fun authenticateAndStartActivity(
        cfg: SsManganConfigStore.Config,
        result: MethodChannel.Result,
    ) {
        if (activity.isFinishing || activity.isDestroyed) {
            result.error("LAUNCH_FAILED", "Activity is no longer active", null)
            return
        }
        val replied = java.util.concurrent.atomic.AtomicBoolean(false)
        fun replySuccess() {
            if (replied.compareAndSet(false, true)) result.success(true)
        }
        fun replyError(code: String, msg: String?) {
            if (replied.compareAndSet(false, true)) result.error(code, msg, null)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                activeAuthCancel?.let { runCatching { it.cancel() } }
                val cancelSignal = CancellationSignal()
                activeAuthCancel = cancelSignal
                val prompt = BiometricPrompt.Builder(activity)
                    .setTitle("SS Mangan を起動")
                    .setSubtitle("セキュリティー・シークレット・マンガン（全揮発セッション）")
                    .setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                    )
                    .build()
                prompt.authenticate(
                    cancelSignal,
                    activity.mainExecutor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult?) {
                            if (activeAuthCancel === cancelSignal) activeAuthCancel = null
                            startIsolatedActivity(cfg, ::replySuccess, ::replyError)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            if (activeAuthCancel === cancelSignal) activeAuthCancel = null
                            replyError("AUTH_CANCELLED", errString?.toString() ?: "認証がキャンセルされました")
                        }
                    },
                )
                return
            } catch (_: Throwable) {
                activeAuthCancel = null
                if (!BuildConfig.DEBUG) {
                    replyError("BIOMETRIC_UNAVAILABLE", "生体認証または端末ロック認証を開始できませんでした")
                    return
                }
            }
        } else if (!BuildConfig.DEBUG) {
            replyError("BIOMETRIC_UNAVAILABLE", "Android 11+ の生体認証/端末ロック認証が必要です")
            return
        }
        startIsolatedActivity(cfg, ::replySuccess, ::replyError)
    }

    private fun startIsolatedActivity(
        cfg: SsManganConfigStore.Config,
        onSuccess: () -> Unit,
        onError: (String, String?) -> Unit,
    ) {
        if (activity.isFinishing || activity.isDestroyed) {
            onError("LAUNCH_FAILED", "Activity is no longer active")
            return
        }
        try {
            val nonce = SsManganBrokerService.issueLaunchNonce(cfg)
            val intent = Intent(activity, SsManganActivity::class.java).apply {
                putExtra(SsManganActivity.EXTRA_SESSION_NONCE, nonce)
                addFlags(Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
            }
            activity.startActivity(intent)
            onSuccess()
        } catch (t: Throwable) {
            onError("LAUNCH_FAILED", t.message)
        }
    }
}
