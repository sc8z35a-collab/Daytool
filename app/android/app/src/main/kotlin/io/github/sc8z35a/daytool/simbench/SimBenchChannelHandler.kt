package io.github.sc8z35a.daytool.simbench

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
 * Flutter MethodChannel (`io.github.sc8z35a.daytool/simbench`) and EventChannel
 * (`io.github.sc8z35a.daytool/simbench_events`) bridge for **SimBench v1.0** (Tool #9).
 *
 * Enforces:
 * - Immediate Bucket PASS force-lock on entry (`Q2:A`, same-UID defense).
 * - Mandatory platform `BiometricPrompt` (`BIOMETRIC_STRONG | DEVICE_CREDENTIAL`) authentication
 *   before launching `:sim_worker` (`Q2:A`, `Q15:A`).
 * - Runtime Android 16 (API 36+) + 64-bit + Secua Z2 non-Tier-D gate (`Q6:B`).
 * - Hardware-encrypted configuration & 4-tier (24/30/60/120 Hz) quality switching.
 * - `isolatedProcess` blueprint quarantine via [SimQuarantineCoordinator] (`Q22:A`).
 * - Idea C Dual-Gear 24 Hz Cinema Ultra FGS export trigger (`Q9:B`).
 * - Secua Z2 L21 active kill-switch (`forceTerminateForSecurityLockdown`).
 */
class SimBenchChannelHandler(
    private val activity: Activity,
    messenger: BinaryMessenger,
    private val securityEngine: SecurityEngine,
    private val lockPassVaultNow: (String) -> Unit,
) : MethodChannel.MethodCallHandler {

    companion object {
        const val CH_METHODS = "io.github.sc8z35a.daytool/simbench"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/simbench_events"
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "simbench-main-worker") }
    private val vaultStore = SimBenchVaultStore(context)
    private var eventSink: EventChannel.EventSink? = null
    @Volatile
    private var activeAuthCancel: CancellationSignal? = null

    private val stateListener: () -> Unit = {
        emit(mapOf("type" to "simbench_state_changed"))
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
        SimBenchBrokerService.registerStateChangeListener(stateListener)
        SimExportForegroundService.onExportEvent = { payload -> emit(payload) }
        runCatching {
            worker.execute {
                runCatching {
                    val swept = vaultStore.sweepOrphanTempFiles()
                    if (swept > 0) {
                        SimBenchBrokerService.diagBuffer.record("ORPHAN_SWEEP", "removed=$swept")
                    }
                }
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
            main.post { result.error("HANDLER_DISPOSED", "SimBench ハンドラは終了しました", null) }
        }
    }

    fun forceTerminateForSecurityLockdown(reason: String) {
        SimBenchBrokerService.terminateAllActiveSessions(reason)
    }

    fun dispose() {
        SimBenchBrokerService.unregisterStateChangeListener(stateListener)
        SimExportForegroundService.onExportEvent = null
        eventSink = null
        activeAuthCancel?.let { runCatching { it.cancel() } }
        activeAuthCancel = null
        worker.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "enterShell" -> {
                lockPassVaultNow("enter_simbench")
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
            "listPresets" -> {
                val list = SimBenchGatePolicy.BUILTIN_PRESETS.map { it.toMap() }
                result.success(list)
            }
            "saveConfig" -> {
                val qualityTierArg = call.argument<String>("qualityTierId")
                val optoThermalArg = call.argument<Boolean>("optoThermalEnabled")
                val modalAudioArg = call.argument<Boolean>("modalAudioEnabled")
                val lockPhysicsArg = call.argument<Boolean>("lockAuthoredPhysics")
                val slowMotionArg = call.argument<Double>("slowMotionScale")
                val lastPresetArg = call.argument<String>("lastPresetId")
                val exportFormatArg = call.argument<String>("exportFormat")
                val exportFpsArg = call.argument<Int>("exportFps")
                runWorker(result, "SAVE_CONFIG_FAILED") {
                    val cur = vaultStore.readConfig()
                    val safeSlowMotion = slowMotionArg
                        ?.takeIf { it.isFinite() }
                        ?.coerceIn(0.1, 2.0)
                        ?: cur.slowMotionScale
                    val safeFormat = exportFormatArg?.let {
                        if (it in setOf("mp4", "webm", "apng", "png", "csv")) it else cur.exportFormat
                    } ?: cur.exportFormat
                    val safeFps = exportFpsArg?.let {
                        if (it in setOf(24, 30, 60, 120)) it else cur.exportFps
                    } ?: cur.exportFps
                    val next = SimBenchVaultStore.Config(
                        qualityTierId = qualityTierArg?.let { SimBenchGatePolicy.QualityTier.fromId(it).id }
                            ?: cur.qualityTierId,
                        optoThermalEnabled = optoThermalArg ?: cur.optoThermalEnabled,
                        modalAudioEnabled = modalAudioArg ?: cur.modalAudioEnabled,
                        lockAuthoredPhysics = lockPhysicsArg ?: cur.lockAuthoredPhysics,
                        slowMotionScale = safeSlowMotion,
                        lastPresetId = lastPresetArg?.let {
                            if (SimBenchGatePolicy.isKnownPresetId(it)) it else cur.lastPresetId
                        } ?: cur.lastPresetId,
                        exportFormat = safeFormat,
                        exportFps = safeFps,
                    )
                    vaultStore.saveConfig(next)
                    SimBenchBrokerService.diagBuffer.record("CONFIG_SAVED", next.qualityTierId)
                    main.post { result.success(next.toPublicMap()) }
                }
            }
            "launchSandbox" -> {
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                val presetArg = call.argument<String>("presetId")
                val tierArg = call.argument<String>("qualityTierId")
                handleLaunchSandbox(trustTier, presetArg, tierArg, sbirBytes = null, result = result)
            }
            "quarantineAndLaunchJson" -> {
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                val rawJson = call.argument<String>("rawJson") ?: ""
                val tierArg = call.argument<String>("qualityTierId")
                if (rawJson.length > SimBenchGatePolicy.MAX_BLUEPRINT_JSON_BYTES) {
                    result.error("QUARANTINE_REJECTED", "BLUEPRINT_EXCEEDS_2MIB", null)
                    return
                }
                runWorker(result, "QUARANTINE_FAILED") {
                    val rawBytes = rawJson.toByteArray(Charsets.UTF_8)
                    if (rawBytes.size > SimBenchGatePolicy.MAX_BLUEPRINT_JSON_BYTES) {
                        main.post { result.error("QUARANTINE_REJECTED", "BLUEPRINT_EXCEEDS_2MIB", null) }
                        return@runWorker
                    }
                    val verdict = SimQuarantineCoordinator.inspectBlueprintFailClosed(
                        context = context,
                        rawBytes = rawBytes,
                    )
                    if (!verdict.allowed) {
                        SimBenchBrokerService.diagBuffer.record("QUARANTINE_DENY", verdict.error)
                        main.post { result.error("QUARANTINE_REJECTED", verdict.error, null) }
                        return@runWorker
                    }
                    vaultStore.saveQuarantinedBlueprint(verdict.sha256.take(16), verdict.sbirBytes ?: rawBytes)
                    SimBenchBrokerService.diagBuffer.record(
                        "QUARANTINE_OK",
                        "signed=${verdict.signedVerified},bytes=${verdict.sizeBytes}",
                    )
                    main.post {
                        handleLaunchSandbox(trustTier, "cpl_solar_steam_turbine", tierArg, verdict.sbirBytes, result)
                    }
                }
            }
            "startDualGearExport" -> {
                val presetArg = call.argument<String>("presetId")
                val rawFormat = call.argument<String>("format") ?: "png"
                val format = if (rawFormat in setOf("mp4", "webm", "apng", "png", "csv")) rawFormat else "png"
                val fps = (call.argument<Int>("fps") ?: 24).coerceIn(24, 120)
                val lockPhysics = call.argument<Boolean>("lockAuthoredPhysics") ?: false
                runWorker(result, "EXPORT_START_FAILED") {
                    val presetId = presetArg?.takeIf { SimBenchGatePolicy.isKnownPresetId(it) }
                        ?: vaultStore.readConfig().lastPresetId
                    val svcIntent = SimExportForegroundService.buildStartIntent(
                        context = context,
                        presetId = presetId,
                        format = format,
                        fps = fps,
                        lockAuthoredPhysics = lockPhysics,
                    )
                    val started = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        context.startForegroundService(svcIntent)
                    } else {
                        context.startService(svcIntent)
                    }
                    if (started == null) {
                        main.post { result.error("EXPORT_START_FAILED", "Export service could not be started", null) }
                    } else {
                        main.post { result.success(true) }
                    }
                }
            }
            "getZeroPiiDiagnostics" -> {
                result.success(SimBenchBrokerService.diagBuffer.snapshot().map { it.toMap() })
            }
            "wipeAllData" -> {
                runWorker(result, "WIPE_FAILED") {
                    SimBenchBrokerService.terminateAllActiveSessions("user_wipe_all")
                    vaultStore.wipeAllData()
                    SimBenchBrokerService.diagBuffer.clear()
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "SIMBENCH_FULL_WIPE",
                        severity = "safe",
                        layer = "L22",
                        detail = "vault_pcache_keystore_shredded",
                    )
                    main.post { result.success(true) }
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun buildEnvironmentMap(trustTier: String): Map<String, Any> {
        val posture = SimBenchIsolationVerifier.verify(context)
        val cfg = vaultStore.readConfig()
        val is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val deviceSecure = km?.isDeviceSecure == true
        val gate = SimBenchGatePolicy.evaluateEnvironmentGate(
            sdkInt = Build.VERSION.SDK_INT,
            is64Bit = is64Bit,
            trustTier = trustTier,
            deviceSecure = deviceSecure,
            debugBuild = BuildConfig.DEBUG,
        )
        return mapOf(
            "allowed" to (gate.allowed && posture.allGreen),
            "reasons" to gate.reasons,
            "sdkInt" to Build.VERSION.SDK_INT,
            "is64Bit" to is64Bit,
            "deviceSecure" to deviceSecure,
            "offlineOnly" to true,
            "memoryCapMb" to 512,
            "presetCount" to SimBenchGatePolicy.BUILTIN_PRESETS.size,
            "isolation" to posture.toMap(),
            "config" to cfg.toPublicMap(),
        )
    }

    private fun handleLaunchSandbox(
        trustTier: String,
        presetIdArg: String?,
        tierIdArg: String?,
        sbirBytes: ByteArray?,
        result: MethodChannel.Result,
    ) {
        lockPassVaultNow("launch_simbench_worker")
        runWorker(result, "LAUNCH_FAILED") {
            val posture = SimBenchIsolationVerifier.verify(context)
            val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            val gate = SimBenchGatePolicy.evaluateEnvironmentGate(
                sdkInt = Build.VERSION.SDK_INT,
                is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty(),
                trustTier = trustTier,
                deviceSecure = km?.isDeviceSecure == true,
                debugBuild = BuildConfig.DEBUG,
            )
            if (!gate.allowed || !posture.allGreen) {
                main.post {
                    result.error(
                        "SIMBENCH_GATE_BLOCKED",
                        (gate.reasons + if (!posture.allGreen) listOf("ISOLATION_POSTURE_FAIL") else emptyList()).joinToString(","),
                        null,
                    )
                }
                return@runWorker
            }

            val existing = vaultStore.readConfig()
            val resolvedTierId = tierIdArg ?: existing.qualityTierId
            val resolvedPresetId = presetIdArg ?: existing.lastPresetId
            val cfg = existing.copy(
                qualityTierId = SimBenchGatePolicy.QualityTier.fromId(resolvedTierId).id,
                lastPresetId = if (SimBenchGatePolicy.isKnownPresetId(resolvedPresetId)) resolvedPresetId else "cpl_solar_steam_turbine",
            )
            vaultStore.saveConfig(cfg)

            main.post {
                authenticateAndStartWorker(cfg, sbirBytes, result)
            }
        }
    }

    private fun authenticateAndStartWorker(
        cfg: SimBenchVaultStore.Config,
        sbirBytes: ByteArray?,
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

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !BuildConfig.DEBUG) {
            try {
                activeAuthCancel?.let { runCatching { it.cancel() } }
                val cancelSignal = CancellationSignal()
                activeAuthCancel = cancelSignal
                val prompt = BiometricPrompt.Builder(activity)
                    .setTitle("SimBench v1.0 セッション認証")
                    .setSubtitle("隔離プロセス (:sim_worker) を起動します")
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
                            startWorkerActivity(cfg, sbirBytes, ::replySuccess, ::replyError)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                            if (activeAuthCancel === cancelSignal) activeAuthCancel = null
                            replyError("AUTH_CANCELLED", errString?.toString() ?: "AUTH_ERROR")
                        }
                    },
                )
            } catch (_: Throwable) {
                activeAuthCancel = null
                replyError("BIOMETRIC_UNAVAILABLE", "生体認証または端末ロック認証を開始できませんでした")
            }
        } else if (!BuildConfig.DEBUG) {
            replyError("BIOMETRIC_UNAVAILABLE", "Android 11+ の生体認証/端末ロック認証が必要です")
        } else {
            startWorkerActivity(cfg, sbirBytes, ::replySuccess, ::replyError)
        }
    }

    private fun startWorkerActivity(
        cfg: SimBenchVaultStore.Config,
        sbirBytes: ByteArray?,
        onSuccess: () -> Unit,
        onError: (String, String?) -> Unit,
    ) {
        if (activity.isFinishing || activity.isDestroyed) {
            onError("LAUNCH_FAILED", "Activity is no longer active")
            return
        }
        try {
            val nonce = SimBenchBrokerService.issueSessionNonce()
            val launch = Intent(activity, SimBenchActivity::class.java).apply {
                putExtra(SimBenchActivity.EXTRA_SESSION_NONCE, nonce)
                putExtra(SimBenchActivity.EXTRA_PRESET_ID, cfg.lastPresetId)
                putExtra(SimBenchActivity.EXTRA_TIER_ID, cfg.qualityTierId)
                putExtra(SimBenchActivity.EXTRA_OPTO_THERMAL, cfg.optoThermalEnabled)
                putExtra(SimBenchActivity.EXTRA_MODAL_AUDIO, cfg.modalAudioEnabled)
                putExtra(SimBenchActivity.EXTRA_LOCK_PHYSICS, cfg.lockAuthoredPhysics)
                if (sbirBytes != null && sbirBytes.size <= 450 * 1024) {
                    putExtra(SimBenchActivity.EXTRA_SBIR_BYTES, sbirBytes)
                }
            }
            activity.startActivity(launch)
            runCatching {
                securityEngine.appendSecuaAuditEvent(
                    eventCode = "SIMBENCH_LAUNCHED",
                    severity = "safe",
                    layer = "L22",
                    detail = "tier=${cfg.qualityTierId},preset=${cfg.lastPresetId}",
                )
            }
            onSuccess()
        } catch (t: Throwable) {
            onError("LAUNCH_FAILED", t.message)
        }
    }
}
