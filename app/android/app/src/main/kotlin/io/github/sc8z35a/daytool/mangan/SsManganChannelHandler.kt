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
        private const val SCREEN_PROTECTION_OWNER = "ss_mangan"
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ss-mangan-main-worker").apply { isDaemon = true }
    }
    private val configStore = SsManganConfigStore(context, securityEngine)
    private val methodChannel = MethodChannel(messenger, CH_METHODS)
    private val eventChannel = EventChannel(messenger, CH_EVENTS)
    private val disposed = java.util.concurrent.atomic.AtomicBoolean(false)
    private val securedByHandler = java.util.concurrent.atomic.AtomicBoolean(false)
    private val configGen = java.util.concurrent.atomic.AtomicLong(0L)
    private val pendingMainResults = java.util.Collections.newSetFromMap(
        java.util.concurrent.ConcurrentHashMap<MethodChannel.Result, Boolean>(),
    )
    @Volatile
    private var eventSink: EventChannel.EventSink? = null
    @Volatile
    private var activeAuthCancel: CancellationSignal? = null
    @Volatile
    private var pendingAuthResult: MethodChannel.Result? = null

    private class CancelableTask(
        private val result: MethodChannel.Result,
        private val body: () -> Unit,
    ) : Runnable {
        override fun run() {
            body()
        }

        fun cancel(code: String, message: String) {
            result.error(code, message, null)
        }
    }

    private val stateListener: () -> Unit = {
        emit(mapOf("type" to "mangan_state_changed"))
    }

    init {
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(object : EventChannel.StreamHandler {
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
                if (disposed.get()) return@execute
                runCatching { SsManganBrokerService.sweepResidualWebViewDataDir(context) }
            }
        }
    }

    private fun singleShot(delegate: MethodChannel.Result): MethodChannel.Result {
        val replied = java.util.concurrent.atomic.AtomicBoolean(false)
        lateinit var wrapper: MethodChannel.Result
        wrapper = object : MethodChannel.Result {
            override fun success(res: Any?) {
                if (!replied.compareAndSet(false, true)) return
                pendingMainResults.remove(wrapper)
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    runCatching { delegate.success(res) }
                } else {
                    main.post { runCatching { delegate.success(res) } }
                }
            }

            override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                if (!replied.compareAndSet(false, true)) return
                pendingMainResults.remove(wrapper)
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    runCatching { delegate.error(errorCode, errorMessage, errorDetails) }
                } else {
                    main.post { runCatching { delegate.error(errorCode, errorMessage, errorDetails) } }
                }
            }

            override fun notImplemented() {
                if (!replied.compareAndSet(false, true)) return
                pendingMainResults.remove(wrapper)
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    runCatching { delegate.notImplemented() }
                } else {
                    main.post { runCatching { delegate.notImplemented() } }
                }
            }
        }
        pendingMainResults.add(wrapper)
        return wrapper
    }

    private fun cancelPendingAuth(code: String, message: String) {
        val cancel = activeAuthCancel
        activeAuthCancel = null
        val pending = pendingAuthResult
        pendingAuthResult = null
        cancel?.let { runCatching { it.cancel() } }
        pending?.error(code, message, null)
    }

    private fun resolveEffectiveTrustTier(requestedTier: String): String {
        fun rank(tier: String): Int = when (tier.trim().lowercase(java.util.Locale.ROOT)) {
            "tier_a" -> 0
            "tier_b" -> 1
            "tier_c" -> 2
            "tier_d" -> 3
            else -> 4
        }
        val nativeTier = runCatching {
            (securityEngine.getSecurityPostureSummary()["trustTier"] as? String).orEmpty()
        }.getOrDefault("tier_d")
        return if (rank(nativeTier) >= rank(requestedTier)) nativeTier else requestedTier
    }

    private fun emit(payload: Map<String, Any?>) {
        if (disposed.get()) return
        main.post {
            if (!disposed.get()) {
                runCatching { eventSink?.success(payload) }
            }
        }
    }

    private fun runWorker(result: MethodChannel.Result, errorCode: String, block: () -> Unit) {
        if (disposed.get()) {
            result.error("HANDLER_DISPOSED", "SS Mangan ハンドラは終了しました", null)
            return
        }
        val task = CancelableTask(result) {
            if (disposed.get()) {
                result.error("HANDLER_DISPOSED", "SS Mangan ハンドラは終了しました", null)
                return@CancelableTask
            }
            try {
                block()
            } catch (t: Exception) {
                result.error(errorCode, t.message, null)
            }
        }
        try {
            worker.execute(task)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            result.error("HANDLER_DISPOSED", "SS Mangan ハンドラは終了しました", null)
        }
    }

    fun forceTerminateForSecurityLockdown(reason: String) {
        configGen.incrementAndGet()
        cancelPendingAuth("SECURITY_LOCKDOWN", "セキュリティロックダウンにより起動認証を中断しました")
        SsManganBrokerService.terminateAllActiveSessions(reason)
    }

    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        SsManganBrokerService.unregisterStateChangeListener(stateListener)
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
        eventSink = null
        if (securedByHandler.compareAndSet(true, false)) {
            runCatching { SecurityEngine.setScreenProtection(activity, false, owner = SCREEN_PROTECTION_OWNER) }
        }
        val queued = worker.shutdownNow()
        main.removeCallbacksAndMessages(null)
        cancelPendingAuth("AUTH_CANCELLED", "Activity disposed")
        for (runnable in queued) {
            if (runnable is CancelableTask) {
                runnable.cancel("HANDLER_DISPOSED", "SS Mangan ハンドラは終了しました")
            }
        }
        for (pending in pendingMainResults.toList()) {
            pending.error("HANDLER_DISPOSED", "SS Mangan ハンドラは終了しました", null)
        }
        pendingMainResults.clear()
    }

    override fun onMethodCall(call: MethodCall, rawResult: MethodChannel.Result) {
        val result = singleShot(rawResult)
        if (disposed.get()) {
            result.error("HANDLER_DISPOSED", "SS Mangan ハンドラは終了しました", null)
            return
        }
        when (call.method) {
            "enterShell" -> {
                lockPassVaultNow("enter_ss_mangan")
                if (securedByHandler.compareAndSet(false, true)) {
                    SecurityEngine.setScreenProtection(activity, true, owner = SCREEN_PROTECTION_OWNER)
                }
                result.success(true)
            }
            "leaveShell" -> {
                if (securedByHandler.compareAndSet(true, false)) {
                    SecurityEngine.setScreenProtection(activity, false, owner = SCREEN_PROTECTION_OWNER)
                }
                result.success(true)
            }
            "probeEnvironment" -> {
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                runWorker(result, "PROBE_FAILED") {
                    val env = buildEnvironmentMap(trustTier)
                    result.success(env)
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
                    val proxyPortArg = (call.argument<Any?>("externalProxyPort") as? Number)?.toInt()
                    val next = SsManganConfigStore.Config(
                        webSearchPresetId = call.argument<String>("webSearchPresetId") ?: existing.webSearchPresetId,
                        dohResolverId = call.argument<String>("dohResolverId") ?: existing.dohResolverId,
                        braveApiKey = nextBrave,
                        customSearxngUrl = call.argument<String>("customSearxngUrl") ?: existing.customSearxngUrl,
                        externalProxyType = call.argument<String>("externalProxyType") ?: existing.externalProxyType,
                        externalProxyHost = call.argument<String>("externalProxyHost") ?: existing.externalProxyHost,
                        externalProxyPort = proxyPortArg ?: existing.externalProxyPort,
                        airlockDefaultEnabled = call.argument<Boolean>("airlockDefaultEnabled")
                            ?: existing.airlockDefaultEnabled,
                        fingerprintObserverEnabled = call.argument<Boolean>("fingerprintObserverEnabled")
                            ?: existing.fingerprintObserverEnabled,
                        uBlacklistRules = call.argument<String>("uBlacklistRules") ?: existing.uBlacklistRules,
                    )
                    configStore.saveConfig(next)
                    result.success(next.toPublicMap())
                }
            }
            "wipeAllData" -> {
                configGen.incrementAndGet()
                cancelPendingAuth("WIPE_IN_PROGRESS", "全データ消去により起動認証を中断しました")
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
                    result.success(true)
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
        var configIntegrityError: String? = null
        val cfg = try {
            configStore.readConfig()
        } catch (se: SecurityException) {
            configIntegrityError = se.message ?: "CONFIG_INTEGRITY_FAILED"
            SsManganConfigStore.Config()
        }
        val is64Bit = android.os.Process.is64Bit()
        val effectiveTier = resolveEffectiveTrustTier(trustTier)
        val vpnActive = SsManganTransportClient.NetworkProbe.isSystemVpnActive(context)
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val deviceSecure = km?.isDeviceSecure == true

        val gate = SsManganGatePolicy.evaluate(
            SsManganGatePolicy.GateInput(
                apiLevel = Build.VERSION.SDK_INT,
                is64Bit = is64Bit,
                trustTier = effectiveTier,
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
        val reasons = gate.reasons.toMutableList()
        if (configIntegrityError != null) {
            reasons.add(0, "暗号化設定ファイルの改ざん・破損を検出しました（全データ消去で再初期化してください）: CONFIG_INTEGRITY_FAILED")
        }
        val launchAllowed = gate.launchAllowed && configIntegrityError == null
        return mapOf(
            "apiLevel" to Build.VERSION.SDK_INT,
            "minRequiredApi" to SsManganGatePolicy.MIN_REQUIRED_API,
            "is64Bit" to is64Bit,
            "trustTier" to effectiveTier,
            "platformSupported" to gate.platformSupported,
            "isolationVerified" to gate.isolationVerified,
            "egressVerified" to gate.egressVerified,
            "vpnActive" to vpnActive,
            "deviceLockSecure" to deviceSecure,
            "launchAllowed" to launchAllowed,
            "reasons" to reasons,
            "isolationDetailJa" to posture.detailJa,
            "config" to cfg.toPublicMap(),
        )
    }

    private fun handleLaunchSession(trustTier: String, result: MethodChannel.Result) {
        lockPassVaultNow("launch_ss_mangan")
        runWorker(result, "LAUNCH_FAILED") {
            if (SecurityEngine.isCriticalLockdownActive()) {
                result.error("SECURITY_LOCKDOWN", "Secua Z2 ロックダウン中のため SS Mangan を起動できません", null)
                return@runWorker
            }
            val capturedGen = configGen.get()
            val posture = SsManganIsolationVerifier.verify(context)
            val cfg = configStore.readConfig()
            val vpnActive = SsManganTransportClient.NetworkProbe.isSystemVpnActive(context)
            val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            val deviceSecure = km?.isDeviceSecure == true
            val effectiveTier = resolveEffectiveTrustTier(trustTier)

            val gate = SsManganGatePolicy.evaluate(
                SsManganGatePolicy.GateInput(
                    apiLevel = Build.VERSION.SDK_INT,
                    is64Bit = android.os.Process.is64Bit(),
                    trustTier = effectiveTier,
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
                result.error(
                    "GATE_BLOCKED",
                    gate.reasons.firstOrNull() ?: "SS Mangan 起動条件を満たしていません",
                    null,
                )
                return@runWorker
            }

            // Fail-safe sweep of any residual `:ss_mangan` WebView data before launch
            SsManganBrokerService.sweepResidualWebViewDataDir(context)

            main.post {
                authenticateAndStartActivity(cfg, capturedGen, result)
            }
        }
    }

    /** Q6:A — Authenticates via Android platform BiometricPrompt (BIOMETRIC_STRONG | DEVICE_CREDENTIAL). */
    private fun authenticateAndStartActivity(
        cfg: SsManganConfigStore.Config,
        capturedGen: Long,
        result: MethodChannel.Result,
    ) {
        if (disposed.get() || activity.isFinishing || activity.isDestroyed) {
            result.error("LAUNCH_FAILED", "Activity is no longer active", null)
            return
        }
        fun replySuccess() {
            if (pendingAuthResult === result) pendingAuthResult = null
            result.success(true)
        }
        fun replyError(code: String, msg: String?) {
            if (pendingAuthResult === result) pendingAuthResult = null
            result.error(code, msg, null)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                val prevCancel = activeAuthCancel
                val prevResult = pendingAuthResult
                activeAuthCancel = null
                pendingAuthResult = null
                prevCancel?.let { runCatching { it.cancel() } }
                prevResult?.error("AUTH_CANCELLED", "新しい認証要求により置換されました", null)

                val cancelSignal = CancellationSignal()
                activeAuthCancel = cancelSignal
                pendingAuthResult = result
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
                            startIsolatedActivity(cfg, capturedGen, ::replySuccess, ::replyError)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            if (activeAuthCancel === cancelSignal) activeAuthCancel = null
                            replyError("AUTH_CANCELLED", errString?.toString() ?: "認証がキャンセルされました")
                        }
                    },
                )
                return
            } catch (_: Exception) {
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
        startIsolatedActivity(cfg, capturedGen, ::replySuccess, ::replyError)
    }

    private fun startIsolatedActivity(
        cfg: SsManganConfigStore.Config,
        capturedGen: Long,
        onSuccess: () -> Unit,
        onError: (String, String?) -> Unit,
    ) {
        if (disposed.get() || activity.isFinishing || activity.isDestroyed) {
            onError("LAUNCH_FAILED", "Activity is no longer active")
            return
        }
        if (SecurityEngine.isCriticalLockdownActive()) {
            onError("SECURITY_LOCKDOWN", "Secua Z2 ロックダウン中のため SS Mangan を起動できません")
            return
        }
        if (configGen.get() != capturedGen) {
            onError("CONFIG_WIPED", "認証中に全データ消去またはロックダウンが実行されました")
            return
        }
        val liveEgressOk = cfg.hasExternalProxy || SsManganTransportClient.NetworkProbe.isSystemVpnActive(context)
        if (!liveEgressOk) {
            onError("GATE_BLOCKED", "匿名出口（VPN / 外部プロキシ）が切断されたため起動を中止しました")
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
        } catch (t: Exception) {
            onError("LAUNCH_FAILED", t.message)
        }
    }
}
