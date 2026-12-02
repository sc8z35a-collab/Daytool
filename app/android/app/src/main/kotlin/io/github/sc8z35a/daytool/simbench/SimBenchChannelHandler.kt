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
        worker.execute {
            runCatching {
                val swept = vaultStore.sweepOrphanTempFiles()
                if (swept > 0) {
                    SimBenchBrokerService.diagBuffer.record("ORPHAN_SWEEP", "removed=$swept")
                }
            }
        }
    }

    private fun emit(payload: Map<String, Any?>) {
        main.post { runCatching { eventSink?.success(payload) } }
    }

    fun forceTerminateForSecurityLockdown(reason: String) {
        SimBenchBrokerService.terminateAllActiveSessions(reason)
    }

    fun dispose() {
        SimBenchBrokerService.unregisterStateChangeListener(stateListener)
        SimExportForegroundService.onExportEvent = null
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
                worker.execute {
                    try {
                        val env = buildEnvironmentMap(trustTier)
                        main.post { result.success(env) }
                    } catch (t: Throwable) {
                        main.post { result.error("PROBE_FAILED", t.message, null) }
                    }
                }
            }
            "listPresets" -> {
                val list = SimBenchGatePolicy.BUILTIN_PRESETS.map { it.toMap() }
                result.success(list)
            }
            "saveConfig" -> {
                worker.execute {
                    try {
                        val cur = vaultStore.readConfig()
                        val next = SimBenchVaultStore.Config(
                            qualityTierId = call.argument<String>("qualityTierId") ?: cur.qualityTierId,
                            optoThermalEnabled = call.argument<Boolean>("optoThermalEnabled") ?: cur.optoThermalEnabled,
                            modalAudioEnabled = call.argument<Boolean>("modalAudioEnabled") ?: cur.modalAudioEnabled,
                            lockAuthoredPhysics = call.argument<Boolean>("lockAuthoredPhysics") ?: cur.lockAuthoredPhysics,
                            slowMotionScale = call.argument<Double>("slowMotionScale") ?: cur.slowMotionScale,
                            lastPresetId = call.argument<String>("lastPresetId") ?: cur.lastPresetId,
                            exportFormat = call.argument<String>("exportFormat") ?: cur.exportFormat,
                            exportFps = call.argument<Int>("exportFps") ?: cur.exportFps,
                        )
                        vaultStore.saveConfig(next)
                        SimBenchBrokerService.diagBuffer.record("CONFIG_SAVED", next.qualityTierId)
                        main.post { result.success(next.toPublicMap()) }
                    } catch (t: Throwable) {
                        main.post { result.error("SAVE_CONFIG_FAILED", t.message, null) }
                    }
                }
            }
            "launchSandbox" -> {
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                val presetId = call.argument<String>("presetId") ?: vaultStore.readConfig().lastPresetId
                val tierId = call.argument<String>("qualityTierId") ?: vaultStore.readConfig().qualityTierId
                handleLaunchSandbox(trustTier, presetId, tierId, sbirBytes = null, result = result)
            }
            "quarantineAndLaunchJson" -> {
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                val rawJson = call.argument<String>("rawJson") ?: ""
                val tierId = call.argument<String>("qualityTierId") ?: vaultStore.readConfig().qualityTierId
                worker.execute {
                    val verdict = SimQuarantineCoordinator.inspectBlueprintFailClosed(
                        context = context,
                        rawBytes = rawJson.toByteArray(Charsets.UTF_8),
                    )
                    if (!verdict.allowed) {
                        SimBenchBrokerService.diagBuffer.record("QUARANTINE_DENY", verdict.error)
                        main.post { result.error("QUARANTINE_REJECTED", verdict.error, null) }
                        return@execute
                    }
                    vaultStore.saveQuarantinedBlueprint(verdict.sha256.take(16), verdict.sbirBytes ?: rawJson.toByteArray())
                    SimBenchBrokerService.diagBuffer.record(
                        "QUARANTINE_OK",
                        "signed=${verdict.signedVerified},bytes=${verdict.sizeBytes}",
                    )
                    main.post {
                        handleLaunchSandbox(trustTier, "cpl_solar_steam_turbine", tierId, verdict.sbirBytes, result)
                    }
                }
            }
            "startDualGearExport" -> {
                val presetId = call.argument<String>("presetId") ?: vaultStore.readConfig().lastPresetId
                val format = call.argument<String>("format") ?: "png"
                val fps = call.argument<Int>("fps") ?: 24
                val lockPhysics = call.argument<Boolean>("lockAuthoredPhysics") ?: false
                try {
                    val svcIntent = SimExportForegroundService.buildStartIntent(
                        context = context,
                        presetId = presetId,
                        format = format,
                        fps = fps,
                        lockAuthoredPhysics = lockPhysics,
                    )
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        context.startForegroundService(svcIntent)
                    } else {
                        context.startService(svcIntent)
                    }
                    result.success(true)
                } catch (t: Throwable) {
                    result.error("EXPORT_START_FAILED", t.message, null)
                }
            }
            "getZeroPiiDiagnostics" -> {
                result.success(SimBenchBrokerService.diagBuffer.snapshot().map { it.toMap() })
            }
            "wipeAllData" -> {
                worker.execute {
                    try {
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
                    } catch (t: Throwable) {
                        main.post { result.error("WIPE_FAILED", t.message, null) }
                    }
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
        presetId: String,
        tierId: String,
        sbirBytes: ByteArray?,
        result: MethodChannel.Result,
    ) {
        lockPassVaultNow("launch_simbench_worker")
        worker.execute {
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
                return@execute
            }

            val cfg = vaultStore.readConfig().copy(
                qualityTierId = SimBenchGatePolicy.QualityTier.fromId(tierId).id,
                lastPresetId = if (SimBenchGatePolicy.isKnownPresetId(presetId)) presetId else "cpl_solar_steam_turbine",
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !BuildConfig.DEBUG) {
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle("SimBench v1.0 セッション認証")
                .setSubtitle("隔離プロセス (:sim_worker) を起動します")
                .setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL,
                )
                .build()
            prompt.authenticate(
                CancellationSignal(),
                activity.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult?) {
                        startWorkerActivity(cfg, sbirBytes, result)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        result.error("AUTH_CANCELLED", errString?.toString() ?: "AUTH_ERROR", null)
                    }
                },
            )
        } else {
            startWorkerActivity(cfg, sbirBytes, result)
        }
    }

    private fun startWorkerActivity(
        cfg: SimBenchVaultStore.Config,
        sbirBytes: ByteArray?,
        result: MethodChannel.Result,
    ) {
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
            securityEngine.appendSecuaAuditEvent(
                eventCode = "SIMBENCH_LAUNCHED",
                severity = "safe",
                layer = "L22",
                detail = "tier=${cfg.qualityTierId},preset=${cfg.lastPresetId}",
            )
            result.success(true)
        } catch (t: Throwable) {
            result.error("LAUNCH_FAILED", t.message, null)
        }
    }
}
