package io.github.sc8z35a.daytool.cashdrive

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.github.sc8z35a.daytool.BuildConfig
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.security.SecurityEngine
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Flutter MethodChannel (`io.github.sc8z35a.daytool/cash_drive`) and EventChannel
 * (`io.github.sc8z35a.daytool/cash_drive_events`) bridge for **Cash Drive APP v1.0**.
 *
 * Enforces:
 * - Immediate Bucket PASS force-lock before entering or launching Cash Drive (Q4:A).
 * - Runtime Android 16 (API 36+) + 64-bit + Secua Z2 non-Tier-D + manifest SHA-256 pin gate (Q19:A).
 * - Automatic intake of queued `:cash_drive` `ApplicationExitInfo` kills (including Android 17
 *   `REASON_MEMORY_LIMITER`) into per-entry Auto-Epitaph & 3-in-10-min auto-quarantine (Q8:A).
 * - SAF `.cdsave` export/import with mandatory zero-privilege `isolatedProcess` pre-quarantine (Q21:A, Q26:A).
 * - Secua Z2 L21 active termination hook (`terminateAllActiveRunners`).
 */
class CashDriveChannelHandler(
    private val activity: Activity,
    messenger: BinaryMessenger,
    private val securityEngine: SecurityEngine,
    private val lockPassVaultNow: (String) -> Unit,
) : MethodChannel.MethodCallHandler {

    companion object {
        const val CH_METHODS = "io.github.sc8z35a.daytool/cash_drive"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/cash_drive_events"

        const val REQ_EXPORT_CDSAVE = 45201
        const val REQ_IMPORT_CDSAVE = 45202
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "cashdrive-main-worker") }
    private val vaultStore = CashDriveVaultStore(context, securityEngine)

    @Volatile
    private var eventSink: EventChannel.EventSink? = null
    private var pendingExport: PendingSnapshotOp? = null
    private var pendingImport: PendingSnapshotOp? = null

    private data class PendingSnapshotOp(
        val entryId: String,
        val passphraseBytes: ByteArray,
        val result: MethodChannel.Result,
    )

    private val stateListener: () -> Unit = {
        emit(mapOf("type" to "runtime_state_changed"))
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
        CashDriveBrokerService.registerStateChangeListener(stateListener)
        runCatching {
            worker.execute {
                runCatching { vaultStore.sweepStagingCache() }
                runCatching { ingestQueuedCashDriveExits() }
            }
        }
    }

    private fun runWorker(result: MethodChannel.Result, errCode: String, block: () -> Unit) {
        try {
            worker.execute {
                try {
                    block()
                } catch (t: Throwable) {
                    main.post { result.error(errCode, t.message ?: errCode, null) }
                }
            }
        } catch (_: RejectedExecutionException) {
            result.error("DISPOSED", "Cash Drive channel disposed", null)
        }
    }

    private fun emit(payload: Map<String, Any?>) {
        main.post { runCatching { eventSink?.success(payload) } }
    }

    fun forceTerminateForSecurityLockdown(reason: String) {
        CashDriveBrokerService.terminateAllActiveRunners(reason)
    }

    fun dispose() {
        eventSink = null
        CashDriveBrokerService.unregisterStateChangeListener(stateListener)
        pendingExport?.let { op ->
            pendingExport = null
            op.passphraseBytes.fill(0)
            runCatching { op.result.error("DISPOSED", "Cash Drive channel disposed", null) }
        }
        pendingImport?.let { op ->
            pendingImport = null
            op.passphraseBytes.fill(0)
            runCatching { op.result.error("DISPOSED", "Cash Drive channel disposed", null) }
        }
        worker.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "enterCashDrive" -> {
                // Q4:A: Force-lock Bucket PASS immediately before entering Cash Drive
                lockPassVaultNow("enter_cash_drive")
                SecurityEngine.setScreenProtection(activity, true)
                result.success(true)
            }
            "leaveCashDrive" -> {
                SecurityEngine.setScreenProtection(activity, false)
                result.success(true)
            }
            "probeEnvironment" -> {
                val expectedPin = call.argument<String>("expectedManifestSha256").orEmpty()
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                runWorker(result, "PROBE_FAILED") {
                    ingestQueuedCashDriveExits()
                    val env = buildEnvironmentMap(expectedPin, trustTier)
                    main.post { result.success(env) }
                }
            }
            "getRuntimeStates" -> {
                runWorker(result, "STATE_FAILED") {
                    ingestQueuedCashDriveExits()
                    val states = vaultStore.getAllEntryRuntimeStates()
                    main.post { result.success(states) }
                }
            }
            "setPacingMode" -> {
                val entryId = call.argument<String>("entryId").orEmpty()
                val modeId = call.argument<String>("modeId") ?: "auto"
                runWorker(result, "PACING_FAILED") {
                    vaultStore.setPacingMode(entryId, modeId)
                    main.post { result.success(true) }
                }
            }
            "clearQuarantine" -> {
                val entryId = call.argument<String>("entryId").orEmpty()
                runWorker(result, "CLEAR_QUARANTINE_FAILED") {
                    vaultStore.clearQuarantineSafeMode(entryId)
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "CASH_DRIVE_QUARANTINE_CLEARED",
                        severity = "safe",
                        layer = "L22",
                        detail = "entry=$entryId",
                    )
                    main.post { result.success(true) }
                }
            }
            "wipeEntryData" -> {
                val entryId = call.argument<String>("entryId").orEmpty()
                runWorker(result, "WIPE_FAILED") {
                    vaultStore.wipeEntryData(entryId)
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "CASH_DRIVE_ENTRY_WIPED",
                        severity = "safe",
                        layer = "L22",
                        detail = "entry=$entryId",
                    )
                    main.post { result.success(true) }
                }
            }
            "listFailureCapsules" -> {
                val entryId = call.argument<String>("entryId").orEmpty()
                runWorker(result, "CAPSULE_LIST_FAILED") {
                    val list = vaultStore.listFailureCapsules(entryId)
                    main.post { result.success(list) }
                }
            }
            "launchEntry" -> {
                handleLaunchEntry(call, result)
            }
            "exportSnapshotSaf" -> {
                handleStartExportSaf(call, result)
            }
            "importSnapshotSaf" -> {
                handleStartImportSaf(call, result)
            }
            else -> result.notImplemented()
        }
    }

    private fun verifyManifestPinConstantTime(expectedPin: String, actualSha: String?): Boolean {
        val normExpected = expectedPin.trim().lowercase(Locale.US)
        val normActual = actualSha?.trim()?.lowercase(Locale.US) ?: return false
        if (normExpected.length != 64 || normActual.length != 64) return false
        return MessageDigest.isEqual(
            normExpected.toByteArray(Charsets.US_ASCII),
            normActual.toByteArray(Charsets.US_ASCII),
        )
    }

    private fun buildEnvironmentMap(expectedManifestSha256: String, trustTier: String): Map<String, Any> {
        val posture = CashDriveIsolationVerifier.verify(context)
        val is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        val actualManifestSha = computeBundledManifestSha256()
        val pinOk = verifyManifestPinConstantTime(expectedManifestSha256, actualManifestSha)
        val gate = CashDriveGatePolicy.evaluate(
            CashDriveGatePolicy.GateInput(
                apiLevel = Build.VERSION.SDK_INT,
                is64Bit = is64Bit,
                trustTier = trustTier,
                manifestPinVerified = pinOk,
                mainProcessWebViewDisabled = posture.mainProcessWebViewDisabled,
                runnerProcessVerified = posture.runnerProcessVerified,
                quarantineServiceVerified = posture.quarantineIsolatedProcessVerified,
                isDebugBuild = BuildConfig.DEBUG,
            ),
        )
        return mapOf(
            "apiLevel" to Build.VERSION.SDK_INT,
            "minRequiredApi" to CashDriveGatePolicy.MIN_REQUIRED_API,
            "is64Bit" to is64Bit,
            "trustTier" to trustTier,
            "platformSupported" to gate.platformSupported,
            "catalogReadable" to gate.catalogReadable,
            "executionAllowed" to gate.executionAllowed,
            "reasons" to gate.reasons,
            "manifestPinVerified" to pinOk,
            "manifestSha256" to (actualManifestSha ?: ""),
            "mainProcessWebViewDisabled" to posture.mainProcessWebViewDisabled,
            "runnerProcessVerified" to posture.runnerProcessVerified,
            "brokerServiceVerified" to posture.brokerServiceVerified,
            "quarantineIsolatedProcessVerified" to posture.quarantineIsolatedProcessVerified,
            "isolationDetailJa" to posture.detailJa,
        )
    }

    private fun handleLaunchEntry(call: MethodCall, result: MethodChannel.Result) {
        val entryId = call.argument<String>("entryId").orEmpty()
        val title = call.argument<String>("title").orEmpty()
        val runtime = call.argument<String>("runtime").orEmpty()
        val entrypoint = call.argument<String>("entrypoint").orEmpty()
        val cdpakAsset = call.argument<String>("cdpakAssetPath").orEmpty()
        val cdpakSha = call.argument<String>("cdpakSha256").orEmpty()
        val needsWasm = call.argument<Boolean>("needsWasm") ?: false
        val failureCapsule = call.argument<Boolean>("failureCapsule") ?: false
        val targetFps = call.argument<Int>("targetFps") ?: 60
        val expectedPin = call.argument<String>("expectedManifestSha256").orEmpty()
        val trustTier = call.argument<String>("trustTier") ?: "tier_c"

        lockPassVaultNow("launch_cash_drive_entry")

        runWorker(result, "LAUNCH_FAILED") {
            if (!CashDriveGatePolicy.isValidEntryId(entryId)) {
                main.post { result.error("INVALID_ENTRY_ID", "不正な作品 ID です", null) }
                return@runWorker
            }
            val posture = CashDriveIsolationVerifier.verify(context)
            val actualSha = computeBundledManifestSha256()
            val pinOk = verifyManifestPinConstantTime(expectedPin, actualSha)
            val quarantined = vaultStore.isEntryQuarantined(entryId)
            val gate = CashDriveGatePolicy.evaluate(
                CashDriveGatePolicy.GateInput(
                    apiLevel = Build.VERSION.SDK_INT,
                    is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty(),
                    trustTier = trustTier,
                    manifestPinVerified = pinOk,
                    mainProcessWebViewDisabled = posture.mainProcessWebViewDisabled,
                    runnerProcessVerified = posture.runnerProcessVerified,
                    quarantineServiceVerified = posture.quarantineIsolatedProcessVerified,
                    entryQuarantined = quarantined,
                    isDebugBuild = BuildConfig.DEBUG,
                ),
            )
            if (!gate.executionAllowed) {
                main.post {
                    result.error("GATE_BLOCKED", gate.reasons.joinToString("\n"), null)
                }
                return@runWorker
            }

            val nonce = CashDriveBrokerService.issueLaunchNonce(entryId, failureCapsule)
            val pacingMode = vaultStore.getPacingMode(entryId)
            val launchIntent = Intent(activity, CashDriveRunnerActivity::class.java).apply {
                putExtra(CashDriveRunnerActivity.EXTRA_ENTRY_ID, entryId)
                putExtra(CashDriveRunnerActivity.EXTRA_TITLE, title)
                putExtra(CashDriveRunnerActivity.EXTRA_RUNTIME, runtime)
                putExtra(CashDriveRunnerActivity.EXTRA_ENTRYPOINT, entrypoint)
                putExtra(CashDriveRunnerActivity.EXTRA_CDPAK_ASSET, cdpakAsset)
                putExtra(CashDriveRunnerActivity.EXTRA_CDPAK_SHA256, cdpakSha)
                putExtra(CashDriveRunnerActivity.EXTRA_NEEDS_WASM, needsWasm)
                putExtra(CashDriveRunnerActivity.EXTRA_FAILURE_CAPSULE, failureCapsule)
                putExtra(CashDriveRunnerActivity.EXTRA_TARGET_FPS, targetFps)
                putExtra(CashDriveRunnerActivity.EXTRA_PACING_MODE, pacingMode.id)
                putExtra(CashDriveRunnerActivity.EXTRA_SESSION_NONCE, nonce)
            }
            main.post {
                if (activity.isFinishing || activity.isDestroyed) {
                    result.error("ACTIVITY_UNAVAILABLE", "Activity is not active", null)
                    return@post
                }
                try {
                    activity.startActivity(launchIntent)
                    result.success(true)
                } catch (t: Throwable) {
                    result.error("LAUNCH_FAILED", t.message ?: "Unable to launch runner", null)
                }
            }
        }
    }

    private fun handleStartExportSaf(call: MethodCall, result: MethodChannel.Result) {
        val entryId = call.argument<String>("entryId").orEmpty()
        val passphrase = call.argument<ByteArray>("passphrase") ?: ByteArray(0)
        if (pendingExport != null) {
            passphrase.fill(0)
            result.error("EXPORT_BUSY", "エクスポート処理が進行中です", null)
            return
        }
        if (!CashDriveGatePolicy.isValidEntryId(entryId) || passphrase.size < CashDriveSnapshotCodec.MIN_PASSPHRASE_CHARS) {
            passphrase.fill(0)
            result.error("INVALID_ARGS", "作品 ID またはパスフレーズ（8文字以上）が不正です", null)
            return
        }
        if (activity.isFinishing || activity.isDestroyed) {
            passphrase.fill(0)
            result.error("ACTIVITY_UNAVAILABLE", "Activity is not active", null)
            return
        }
        pendingExport = PendingSnapshotOp(entryId, passphrase, result)
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, "cashdrive_${entryId}.cdsave")
        }
        try {
            @Suppress("DEPRECATION")
            activity.startActivityForResult(intent, REQ_EXPORT_CDSAVE)
        } catch (t: Throwable) {
            pendingExport = null
            passphrase.fill(0)
            result.error("SAF_LAUNCH_FAILED", t.message ?: "Failed to open SAF export picker", null)
        }
    }

    private fun handleStartImportSaf(call: MethodCall, result: MethodChannel.Result) {
        val entryId = call.argument<String>("entryId").orEmpty()
        val passphrase = call.argument<ByteArray>("passphrase") ?: ByteArray(0)
        if (pendingImport != null) {
            passphrase.fill(0)
            result.error("IMPORT_BUSY", "インポート処理が進行中です", null)
            return
        }
        if (passphrase.isEmpty() || (entryId.isNotEmpty() && !CashDriveGatePolicy.isValidEntryId(entryId))) {
            passphrase.fill(0)
            result.error("INVALID_ARGS", "パスフレーズまたは作品 ID が不正です", null)
            return
        }
        if (activity.isFinishing || activity.isDestroyed) {
            passphrase.fill(0)
            result.error("ACTIVITY_UNAVAILABLE", "Activity is not active", null)
            return
        }
        pendingImport = PendingSnapshotOp(entryId, passphrase, result)
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        try {
            @Suppress("DEPRECATION")
            activity.startActivityForResult(intent, REQ_IMPORT_CDSAVE)
        } catch (t: Throwable) {
            pendingImport = null
            passphrase.fill(0)
            result.error("SAF_LAUNCH_FAILED", t.message ?: "Failed to open SAF import picker", null)
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        when (requestCode) {
            REQ_EXPORT_CDSAVE -> {
                val op = pendingExport ?: return true
                pendingExport = null
                val uri = data?.data
                if (resultCode != Activity.RESULT_OK || uri == null) {
                    op.passphraseBytes.fill(0)
                    op.result.success(mapOf("cancelled" to true))
                    return true
                }
                executeSafExport(op, uri)
                return true
            }
            REQ_IMPORT_CDSAVE -> {
                val op = pendingImport ?: return true
                pendingImport = null
                val uri = data?.data
                if (resultCode != Activity.RESULT_OK || uri == null) {
                    op.passphraseBytes.fill(0)
                    op.result.success(mapOf("cancelled" to true))
                    return true
                }
                executeSafImportWithQuarantine(op, uri)
                return true
            }
            else -> return false
        }
    }

    private fun executeSafExport(op: PendingSnapshotOp, uri: Uri) {
        try {
            worker.execute {
                try {
                    val kv = vaultStore.readEntryKv(op.entryId)
                    val sealed = CashDriveSnapshotCodec.sealWithNativeCore(
                        entryId = op.entryId,
                        passphrase = op.passphraseBytes,
                        kv = kv,
                    )
                    context.contentResolver.openOutputStream(uri)?.use { it.write(sealed) }
                        ?: throw IllegalStateException("SAF 出力先を開けませんでした")
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "CASH_DRIVE_SNAPSHOT_EXPORTED",
                        severity = "safe",
                        layer = "L22",
                        detail = "entry=${op.entryId};bytes=${sealed.size}",
                    )
                    main.post {
                        op.result.success(mapOf("cancelled" to false, "bytes" to sealed.size, "entryId" to op.entryId))
                    }
                } catch (t: Throwable) {
                    main.post { op.result.error("EXPORT_FAILED", t.message, null) }
                } finally {
                    op.passphraseBytes.fill(0)
                }
            }
        } catch (_: RejectedExecutionException) {
            op.passphraseBytes.fill(0)
            op.result.error("DISPOSED", "Cash Drive channel disposed", null)
        }
    }

    private fun executeSafImportWithQuarantine(op: PendingSnapshotOp, uri: Uri) {
        try {
            worker.execute {
                try {
                    // Novel Idea #2 (Q26:A): Mandatory Fail-Close pre-quarantine in zero-privilege isolatedProcess
                    val pfd = context.contentResolver.openFileDescriptor(uri, "r")
                        ?: throw SecurityException("SAF 入力 FD を開けませんでした")
                    val verdict = pfd.use {
                        CashDriveQuarantineCoordinator.inspectViaIsolatedProcess(context, it)
                    }
                    if (!verdict.allowed) {
                        throw SecurityException("isolatedProcess プレ検疫で拒否されました: ${verdict.error}")
                    }
                    if (op.entryId.isNotEmpty() && verdict.entryId != op.entryId) {
                        throw SecurityException("スナップショット対象作品 ID が一致しません (${verdict.entryId})")
                    }
                    val bytes = readUriBounded(uri, CashDriveSnapshotCodec.MAX_CONTAINER_BYTES)
                    val mainSha = MessageDigest.getInstance("SHA-256")
                        .digest(bytes)
                        .joinToString("") { String.format(Locale.US, "%02x", it) }
                    if (verdict.sha256.length != 64 || !MessageDigest.isEqual(
                            mainSha.toByteArray(Charsets.US_ASCII),
                            verdict.sha256.lowercase(Locale.US).toByteArray(Charsets.US_ASCII),
                        )
                    ) {
                        throw SecurityException("スナップショット入力の検疫後改変（TOCTOU）を検知しました")
                    }
                    val kv = CashDriveSnapshotCodec.openWithNativeCore(
                        expectedEntryId = verdict.entryId,
                        passphrase = op.passphraseBytes,
                        container = bytes,
                    )
                    vaultStore.writeEntryKv(verdict.entryId, kv)
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "CASH_DRIVE_SNAPSHOT_IMPORTED",
                        severity = "safe",
                        layer = "L22",
                        detail = "entry=${verdict.entryId};keys=${kv.size}",
                    )
                    main.post {
                        op.result.success(
                            mapOf(
                                "cancelled" to false,
                                "entryId" to verdict.entryId,
                                "restoredKeys" to kv.size,
                                "quarantineVerified" to true,
                            ),
                        )
                    }
                } catch (t: Throwable) {
                    main.post { op.result.error("IMPORT_FAILED", t.message, null) }
                } finally {
                    op.passphraseBytes.fill(0)
                }
            }
        } catch (_: RejectedExecutionException) {
            op.passphraseBytes.fill(0)
            op.result.error("DISPOSED", "Cash Drive channel disposed", null)
        }
    }

    private fun ingestQueuedCashDriveExits() {
        CrashRecorder.captureHistoricalExitIfNeeded(context)
        val queued = CrashRecorder.drainCashDrivePendingExits(context)
        for (item in queued) {
            val id = item.optString("entryId", "")
            if (!CashDriveGatePolicy.isValidEntryId(id)) continue
            val reason = item.optString("reason", "ABNORMAL_EXIT")
            val isMemLimiter = item.optBoolean("isMemoryLimiter", false)
            val rssKb = item.optLong("rssKb", 0L)
            val ts = item.optLong("timestampMs", System.currentTimeMillis())
            val newlyQuarantined = vaultStore.recordExitTelemetry(
                entryId = id,
                survivalMs = 0L,
                abnormal = true,
                reason = reason,
                isMemoryLimiter = isMemLimiter,
                peakRssKb = rssKb,
                thermalHitsDelta = 0,
                nowMs = ts,
            )
            if (newlyQuarantined) {
                runCatching {
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "CASH_DRIVE_AUTO_QUARANTINE",
                        severity = "warning",
                        layer = "L22",
                        detail = "entry=$id;reason=$reason;memLimiter=$isMemLimiter",
                    )
                }
            }
        }
    }

    private fun computeBundledManifestSha256(): String? = try {
        context.assets.open("flutter_assets/assets/cash_drive/manifest.json").use { stream ->
            val bytes = stream.readBytes()
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { String.format(Locale.US, "%02x", it) }
        }
    } catch (_: Throwable) {
        null
    }

    private fun readUriBounded(uri: Uri, maxBytes: Int): ByteArray {
        val bos = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        context.contentResolver.openInputStream(uri)?.use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) throw SecurityException("ファイルサイズが 64 MiB 上限を超過しました")
                bos.write(buf, 0, n)
            }
        } ?: throw SecurityException("SAF 入力ストリームを開けませんでした")
        return bos.toByteArray()
    }
}
