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
import java.util.concurrent.Executors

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

    internal data class VerifiedManifestEntry(
        val id: String,
        val title: String,
        val runtime: String,
        val entrypoint: String,
        val cdpakAssetPath: String,
        val cdpakSha256: String,
        val needsWasm: Boolean,
        val failureCapsule: Boolean,
        val targetFps: Int,
    )

    companion object {
        const val CH_METHODS = "io.github.sc8z35a.daytool/cash_drive"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/cash_drive_events"

        const val REQ_EXPORT_CDSAVE = 45201
        const val REQ_IMPORT_CDSAVE = 45202

        internal fun isSafeSafAuthority(rawAuthority: String?, ownPackageName: String): Boolean {
            if (rawAuthority.isNullOrBlank()) return false
            val ownPkg = ownPackageName.trim().lowercase(java.util.Locale.ROOT)
            if (ownPkg.isEmpty()) return false
            val trimmed = rawAuthority.trim()
            if (trimmed.contains('@') ||
                trimmed.contains(':') ||
                trimmed.any { it.code < 0x20 || it.code == 0x7F || it.isWhitespace() }
            ) {
                return false
            }
            val lower = trimmed.lowercase(java.util.Locale.ROOT)
            if (lower == ownPkg || lower.startsWith("$ownPkg.")) return false
            return true
        }

        internal fun resolveVerifiedManifestEntry(
            manifestJson: String,
            entryId: String,
            requestedRuntime: String,
            requestedEntrypoint: String,
            requestedCdpakAsset: String,
            requestedCdpakSha256: String,
            requestedNeedsWasm: Boolean,
            requestedFailureCapsule: Boolean,
        ): VerifiedManifestEntry? = try {
            val root = CashDriveJson.parseObject(manifestJson)
            val entries = root["entries"] as? List<*> ?: return null
            for (rawEntry in entries) {
                val obj = rawEntry as? Map<*, *> ?: continue
                val id = obj["id"] as? String ?: continue
                if (id != entryId) continue
                val title = (obj["title"] as? String).orEmpty()
                val runtime = (obj["runtime"] as? String).orEmpty()
                val entrypoint = (obj["entrypoint"] as? String).orEmpty()
                val caps = obj["capabilities"] as? Map<*, *> ?: return null
                val pkg = obj["package"] as? Map<*, *> ?: return null
                val assetPath = (pkg["assetPath"] as? String).orEmpty()
                val sha256 = (pkg["sha256"] as? String).orEmpty().trim().lowercase(java.util.Locale.ROOT)
                val wasm = caps["wasm"] as? Boolean ?: false
                val failureCapsule = caps["failureCapsule"] as? Boolean ?: false
                val targetFps = ((caps["targetFps"] as? Number)?.toInt() ?: 60).coerceIn(24, 120)

                if (runtime != requestedRuntime) return null
                if (entrypoint != requestedEntrypoint) return null
                if (assetPath != requestedCdpakAsset) return null
                if (!sha256.equals(requestedCdpakSha256.trim(), ignoreCase = true)) return null
                if (wasm != requestedNeedsWasm) return null
                if (failureCapsule != requestedFailureCapsule) return null

                return VerifiedManifestEntry(
                    id = id,
                    title = title,
                    runtime = runtime,
                    entrypoint = entrypoint,
                    cdpakAssetPath = assetPath,
                    cdpakSha256 = sha256,
                    needsWasm = wasm,
                    failureCapsule = failureCapsule,
                    targetFps = targetFps,
                )
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "cashdrive-main-worker").apply { isDaemon = true }
    }
    private val vaultStore = CashDriveVaultStore(context, securityEngine)
    private val methodChannel = MethodChannel(messenger, CH_METHODS)
    private val eventChannel = EventChannel(messenger, CH_EVENTS)
    private val disposed = java.util.concurrent.atomic.AtomicBoolean(false)
    private val securedByHandler = java.util.concurrent.atomic.AtomicBoolean(false)
    private val opLock = Any()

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
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(object : EventChannel.StreamHandler {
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
                if (disposed.get()) return@execute
                runCatching { vaultStore.sweepStagingCache() }
                runCatching { ingestQueuedCashDriveExits() }
            }
        }
    }

    private class CancelableTask(
        private val runBody: () -> Unit,
        private val onCancel: () -> Unit,
    ) : Runnable {
        private val done = java.util.concurrent.atomic.AtomicBoolean(false)
        override fun run() {
            if (done.compareAndSet(false, true)) runBody()
        }

        fun cancel() {
            if (done.compareAndSet(false, true)) onCancel()
        }
    }

    private val pendingMainResults = java.util.concurrent.CopyOnWriteArraySet<MethodChannel.Result>()

    private fun singleShot(delegate: MethodChannel.Result): MethodChannel.Result {
        val replied = java.util.concurrent.atomic.AtomicBoolean(false)
        fun dispatch(block: () -> Unit) {
            if (Looper.myLooper() === Looper.getMainLooper()) {
                runCatching(block)
            } else {
                main.post { runCatching(block) }
            }
        }
        return object : MethodChannel.Result {
            override fun success(res: Any?) {
                if (!replied.compareAndSet(false, true)) return
                pendingMainResults.remove(this)
                dispatch { delegate.success(res) }
            }

            override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                if (!replied.compareAndSet(false, true)) return
                pendingMainResults.remove(this)
                dispatch { delegate.error(errorCode, errorMessage, errorDetails) }
            }

            override fun notImplemented() {
                if (!replied.compareAndSet(false, true)) return
                pendingMainResults.remove(this)
                dispatch { delegate.notImplemented() }
            }
        }
    }

    private fun emit(payload: Map<String, Any?>) {
        if (disposed.get()) return
        main.post {
            if (!disposed.get()) {
                runCatching { eventSink?.success(payload) }
            }
        }
    }

    private fun runWorker(
        result: MethodChannel.Result,
        errorCode: String,
        onReject: (() -> Unit)? = null,
        block: () -> Unit,
    ) {
        if (disposed.get()) {
            onReject?.invoke()
            result.error("HANDLER_DISPOSED", "Cash Drive ハンドラは終了しました", null)
            return
        }
        val task = CancelableTask(
            runBody = {
                if (disposed.get()) {
                    onReject?.invoke()
                    result.error("HANDLER_DISPOSED", "Cash Drive ハンドラは終了しました", null)
                    return@CancelableTask
                }
                try {
                    block()
                } catch (t: Exception) {
                    result.error(errorCode, t.message, null)
                }
            },
            onCancel = {
                runCatching { onReject?.invoke() }
                result.error("HANDLER_DISPOSED", "Cash Drive ハンドラは終了しました", null)
            },
        )
        try {
            worker.execute(task)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            task.cancel()
        }
    }

    fun forceTerminateForSecurityLockdown(reason: String) {
        CashDriveBrokerService.terminateAllActiveRunners(reason)
    }

    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        CashDriveBrokerService.unregisterStateChangeListener(stateListener)
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
        eventSink = null
        if (securedByHandler.compareAndSet(true, false)) {
            runCatching { SecurityEngine.setScreenProtection(activity, false, owner = "cash_drive") }
        }
        val (exp, imp) = synchronized(opLock) {
            val e = pendingExport
            pendingExport = null
            val i = pendingImport
            pendingImport = null
            e to i
        }
        // Clear pending main-thread callbacks BEFORE replying synchronously so replies are never dropped.
        main.removeCallbacksAndMessages(null)
        if (exp != null) {
            exp.passphraseBytes.fill(0)
            exp.result.error("CANCELLED", "Activity disposed", null)
        }
        if (imp != null) {
            imp.passphraseBytes.fill(0)
            imp.result.error("CANCELLED", "Activity disposed", null)
        }
        val handoffs = pendingMainResults.toList()
        pendingMainResults.clear()
        handoffs.forEach { it.error("HANDLER_DISPOSED", "Cash Drive ハンドラは終了しました", null) }
        val drained = worker.shutdownNow()
        for (r in drained) {
            if (r is CancelableTask) runCatching { r.cancel() }
        }
    }

    private fun resolveEffectiveTrustTier(requestedTier: String): String {
        fun rank(tier: String): Int = when (tier.trim().lowercase(java.util.Locale.ROOT)) {
            "tier_a" -> 0
            "tier_b" -> 1
            "tier_c" -> 2
            "tier_d" -> 3
            else -> 4 // Fail-closed unknown tier
        }
        val nativeTier = runCatching {
            (securityEngine.getSecurityPostureSummary()["trustTier"] as? String).orEmpty()
        }.getOrDefault("tier_d")
        return if (rank(nativeTier) >= rank(requestedTier)) nativeTier else requestedTier
    }

    private fun isSafeSafUri(uri: Uri): Boolean {
        if (!uri.scheme.equals("content", ignoreCase = true)) return false
        val rawAuthority = uri.authority.orEmpty()
        if (!isSafeSafAuthority(rawAuthority, context.packageName)) return false
        val hostAuth = rawAuthority.trim().substringAfterLast('@')
        val resolvedPkg = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.resolveContentProvider(
                    hostAuth,
                    android.content.pm.PackageManager.ComponentInfoFlags.of(0L),
                )?.packageName
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.resolveContentProvider(hostAuth, 0)?.packageName
            }
        }.getOrNull()
        if (resolvedPkg != null && resolvedPkg.equals(context.packageName, ignoreCase = true)) {
            return false
        }
        return true
    }

    override fun onMethodCall(call: MethodCall, rawResult: MethodChannel.Result) {
        val result = singleShot(rawResult)
        if (disposed.get()) {
            result.error("HANDLER_DISPOSED", "Cash Drive ハンドラは終了しました", null)
            return
        }
        when (call.method) {
            "enterCashDrive" -> {
                // Q4:A: Force-lock Bucket PASS immediately before entering Cash Drive
                lockPassVaultNow("enter_cash_drive")
                if (securedByHandler.compareAndSet(false, true)) {
                    SecurityEngine.setScreenProtection(activity, true, owner = "cash_drive")
                }
                result.success(true)
            }
            "leaveCashDrive" -> {
                if (securedByHandler.compareAndSet(true, false)) {
                    SecurityEngine.setScreenProtection(activity, false, owner = "cash_drive")
                }
                result.success(true)
            }
            "probeEnvironment" -> {
                val expectedPin = call.argument<String>("expectedManifestSha256").orEmpty()
                val trustTier = call.argument<String>("trustTier") ?: "tier_c"
                runWorker(result, "PROBE_FAILED") {
                    ingestQueuedCashDriveExits()
                    val env = buildEnvironmentMap(expectedPin, trustTier)
                    result.success(env)
                }
            }
            "getRuntimeStates" -> {
                runWorker(result, "STATE_FAILED") {
                    ingestQueuedCashDriveExits()
                    val states = vaultStore.getAllEntryRuntimeStates()
                    result.success(states)
                }
            }
            "setPacingMode" -> {
                val entryId = call.argument<String>("entryId").orEmpty()
                val modeId = call.argument<String>("modeId") ?: "auto"
                runWorker(result, "PACING_FAILED") {
                    vaultStore.setPacingMode(entryId, modeId)
                    result.success(true)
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
                    result.success(true)
                }
            }
            "wipeEntryData" -> {
                val entryId = call.argument<String>("entryId").orEmpty()
                runWorker(result, "WIPE_FAILED") {
                    CashDriveBrokerService.terminateSessionsForEntry(entryId, "user_wipe_entry")
                    vaultStore.wipeEntryData(entryId)
                    securityEngine.appendSecuaAuditEvent(
                        eventCode = "CASH_DRIVE_ENTRY_WIPED",
                        severity = "safe",
                        layer = "L22",
                        detail = "entry=$entryId",
                    )
                    result.success(true)
                }
            }
            "listFailureCapsules" -> {
                val entryId = call.argument<String>("entryId").orEmpty()
                runWorker(result, "CAPSULE_LIST_FAILED") {
                    val list = vaultStore.listFailureCapsules(entryId)
                    result.success(list)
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

    private fun isManifestPinMatch(expectedManifestSha256: String, actualManifestSha: String?): Boolean {
        if (expectedManifestSha256.length != 64 || actualManifestSha == null || actualManifestSha.length != 64) {
            return false
        }
        return MessageDigest.isEqual(
            expectedManifestSha256.lowercase(java.util.Locale.ROOT).toByteArray(Charsets.US_ASCII),
            actualManifestSha.lowercase(java.util.Locale.ROOT).toByteArray(Charsets.US_ASCII),
        )
    }

    private fun buildEnvironmentMap(expectedManifestSha256: String, trustTier: String): Map<String, Any> {
        val posture = CashDriveIsolationVerifier.verify(context)
        val is64Bit = android.os.Process.is64Bit()
        val effectiveTier = resolveEffectiveTrustTier(trustTier)
        val actualManifestSha = computeBundledManifestSha256()
        val pinOk = isManifestPinMatch(expectedManifestSha256, actualManifestSha)
        val gate = CashDriveGatePolicy.evaluate(
            CashDriveGatePolicy.GateInput(
                apiLevel = Build.VERSION.SDK_INT,
                is64Bit = is64Bit,
                trustTier = effectiveTier,
                manifestPinVerified = pinOk,
                mainProcessWebViewDisabled = posture.mainProcessWebViewDisabled,
                runnerProcessVerified = posture.runnerProcessVerified,
                quarantineServiceVerified = posture.quarantineIsolatedProcessVerified,
                isDebugBuild = BuildConfig.DEBUG,
                brokerServiceVerified = posture.brokerServiceVerified,
            ),
        )
        return mapOf(
            "apiLevel" to Build.VERSION.SDK_INT,
            "minRequiredApi" to CashDriveGatePolicy.MIN_REQUIRED_API,
            "is64Bit" to is64Bit,
            "trustTier" to effectiveTier,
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
        val expectedPin = call.argument<String>("expectedManifestSha256").orEmpty()
        val trustTier = call.argument<String>("trustTier") ?: "tier_c"

        lockPassVaultNow("launch_cash_drive_entry")

        runWorker(result, "LAUNCH_FAILED") {
            if (!CashDriveGatePolicy.isValidEntryId(entryId)) {
                result.error("INVALID_ENTRY_ID", "不正な作品 ID です", null)
                return@runWorker
            }
            val posture = CashDriveIsolationVerifier.verify(context)
            val manifestBytes = readBundledManifestBytes()
            val actualSha = manifestBytes?.let { bytes ->
                MessageDigest.getInstance("SHA-256")
                    .digest(bytes)
                    .joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
            }
            val pinOk = isManifestPinMatch(expectedPin, actualSha)
            val quarantined = vaultStore.isEntryQuarantined(entryId)
            val effectiveTier = resolveEffectiveTrustTier(trustTier)
            val gate = CashDriveGatePolicy.evaluate(
                CashDriveGatePolicy.GateInput(
                    apiLevel = Build.VERSION.SDK_INT,
                    is64Bit = android.os.Process.is64Bit(),
                    trustTier = effectiveTier,
                    manifestPinVerified = pinOk,
                    mainProcessWebViewDisabled = posture.mainProcessWebViewDisabled,
                    runnerProcessVerified = posture.runnerProcessVerified,
                    quarantineServiceVerified = posture.quarantineIsolatedProcessVerified,
                    entryQuarantined = quarantined,
                    isDebugBuild = BuildConfig.DEBUG,
                    brokerServiceVerified = posture.brokerServiceVerified,
                ),
            )
            if (!gate.executionAllowed || manifestBytes == null) {
                result.error("GATE_BLOCKED", gate.reasons.joinToString("\n").ifEmpty { "MANIFEST_UNAVAILABLE" }, null)
                return@runWorker
            }
            val verifiedEntry = resolveVerifiedManifestEntry(
                manifestJson = String(manifestBytes, Charsets.UTF_8),
                entryId = entryId,
                requestedRuntime = runtime,
                requestedEntrypoint = entrypoint,
                requestedCdpakAsset = cdpakAsset,
                requestedCdpakSha256 = cdpakSha,
                requestedNeedsWasm = needsWasm,
                requestedFailureCapsule = failureCapsule,
            )
            if (verifiedEntry == null) {
                result.error("GATE_BLOCKED", "MANIFEST_ENTRY_MISMATCH", null)
                return@runWorker
            }

            val pacingMode = vaultStore.getPacingMode(entryId)
            pendingMainResults.add(result)
            val posted = main.post {
                pendingMainResults.remove(result)
                if (disposed.get() || activity.isFinishing || activity.isDestroyed) {
                    result.error("LAUNCH_FAILED", "Activity is no longer active", null)
                    return@post
                }
                try {
                    val nonce = CashDriveBrokerService.issueLaunchNonce(verifiedEntry.id, verifiedEntry.failureCapsule)
                    val launchIntent = Intent(activity, CashDriveRunnerActivity::class.java).apply {
                        putExtra(CashDriveRunnerActivity.EXTRA_ENTRY_ID, verifiedEntry.id)
                        putExtra(CashDriveRunnerActivity.EXTRA_TITLE, title.ifBlank { verifiedEntry.title })
                        putExtra(CashDriveRunnerActivity.EXTRA_RUNTIME, verifiedEntry.runtime)
                        putExtra(CashDriveRunnerActivity.EXTRA_ENTRYPOINT, verifiedEntry.entrypoint)
                        putExtra(CashDriveRunnerActivity.EXTRA_CDPAK_ASSET, verifiedEntry.cdpakAssetPath)
                        putExtra(CashDriveRunnerActivity.EXTRA_CDPAK_SHA256, verifiedEntry.cdpakSha256)
                        putExtra(CashDriveRunnerActivity.EXTRA_NEEDS_WASM, verifiedEntry.needsWasm)
                        putExtra(CashDriveRunnerActivity.EXTRA_FAILURE_CAPSULE, verifiedEntry.failureCapsule)
                        putExtra(CashDriveRunnerActivity.EXTRA_TARGET_FPS, verifiedEntry.targetFps)
                        putExtra(CashDriveRunnerActivity.EXTRA_PACING_MODE, pacingMode.id)
                        putExtra(CashDriveRunnerActivity.EXTRA_SESSION_NONCE, nonce)
                    }
                    activity.startActivity(launchIntent)
                    result.success(true)
                } catch (t: Exception) {
                    result.error("LAUNCH_FAILED", t.message, null)
                }
            }
            if (!posted) {
                pendingMainResults.remove(result)
                result.error("HANDLER_DISPOSED", "Cash Drive ハンドラは終了しました", null)
            }
        }
    }

    private fun utf8CodePointCount(bytes: ByteArray): Int {
        var count = 0
        for (b in bytes) {
            if ((b.toInt() and 0xC0) != 0x80) count++
        }
        return count
    }

    private fun handleStartExportSaf(call: MethodCall, result: MethodChannel.Result) {
        val passphrase = call.argument<ByteArray>("passphrase") ?: ByteArray(0)
        val entryId = call.argument<String>("entryId").orEmpty()
        if (!CashDriveGatePolicy.isValidEntryId(entryId) ||
            passphrase.size < CashDriveSnapshotCodec.MIN_PASSPHRASE_CHARS ||
            utf8CodePointCount(passphrase) < CashDriveSnapshotCodec.MIN_PASSPHRASE_CHARS
        ) {
            passphrase.fill(0)
            result.error("INVALID_ARGS", "作品 ID またはパスフレーズ（8文字以上）が不正です", null)
            return
        }
        if (activity.isFinishing || activity.isDestroyed) {
            passphrase.fill(0)
            result.error("EXPORT_FAILED", "Activity is no longer active", null)
            return
        }
        val copy = passphrase.copyOf()
        passphrase.fill(0)
        val registered = synchronized(opLock) {
            if (pendingExport != null) {
                false
            } else {
                pendingExport = PendingSnapshotOp(entryId, copy, result)
                true
            }
        }
        if (!registered) {
            copy.fill(0)
            result.error("EXPORT_BUSY", "エクスポート処理が進行中です", null)
            return
        }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, "cashdrive_${entryId}.cdsave")
        }
        try {
            @Suppress("DEPRECATION")
            activity.startActivityForResult(intent, REQ_EXPORT_CDSAVE)
        } catch (t: Exception) {
            synchronized(opLock) { pendingExport = null }
            copy.fill(0)
            result.error("EXPORT_FAILED", t.message ?: "SAF ピッカーを起動できませんでした", null)
        }
    }

    private fun handleStartImportSaf(call: MethodCall, result: MethodChannel.Result) {
        val passphrase = call.argument<ByteArray>("passphrase") ?: ByteArray(0)
        val entryId = call.argument<String>("entryId").orEmpty()
        if (passphrase.isEmpty() || (entryId.isNotEmpty() && !CashDriveGatePolicy.isValidEntryId(entryId))) {
            passphrase.fill(0)
            result.error("INVALID_ARGS", "パスフレーズまたは作品 ID が不正です", null)
            return
        }
        if (activity.isFinishing || activity.isDestroyed) {
            passphrase.fill(0)
            result.error("IMPORT_FAILED", "Activity is no longer active", null)
            return
        }
        val copy = passphrase.copyOf()
        passphrase.fill(0)
        val registered = synchronized(opLock) {
            if (pendingImport != null) {
                false
            } else {
                pendingImport = PendingSnapshotOp(entryId, copy, result)
                true
            }
        }
        if (!registered) {
            copy.fill(0)
            result.error("IMPORT_BUSY", "インポート処理が進行中です", null)
            return
        }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        try {
            @Suppress("DEPRECATION")
            activity.startActivityForResult(intent, REQ_IMPORT_CDSAVE)
        } catch (t: Exception) {
            synchronized(opLock) { pendingImport = null }
            copy.fill(0)
            result.error("IMPORT_FAILED", t.message ?: "SAF ピッカーを起動できませんでした", null)
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        when (requestCode) {
            REQ_EXPORT_CDSAVE -> {
                val op = synchronized(opLock) {
                    val cur = pendingExport
                    pendingExport = null
                    cur
                } ?: return true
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
                val op = synchronized(opLock) {
                    val cur = pendingImport
                    pendingImport = null
                    cur
                } ?: return true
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
        runWorker(op.result, "EXPORT_FAILED", onReject = { op.passphraseBytes.fill(0) }) {
            var sealed: ByteArray? = null
            try {
                if (!isSafeSafUri(uri)) {
                    throw SecurityException("許可されない出力 URI スキームまたは内部 Authority です")
                }
                val kv = vaultStore.readEntryKv(op.entryId)
                sealed = CashDriveSnapshotCodec.sealWithNativeCore(
                    entryId = op.entryId,
                    passphrase = op.passphraseBytes,
                    kv = kv,
                )
                val outStream = runCatching { context.contentResolver.openOutputStream(uri, "wt") }.getOrNull()
                    ?: context.contentResolver.openOutputStream(uri)
                    ?: throw IllegalStateException("SAF 出力先を開けませんでした")
                outStream.use { os ->
                    os.write(sealed)
                    os.flush()
                }
                val byteCount = sealed.size
                securityEngine.appendSecuaAuditEvent(
                    eventCode = "CASH_DRIVE_SNAPSHOT_EXPORTED",
                    severity = "safe",
                    layer = "L22",
                    detail = "entry=${op.entryId};bytes=$byteCount",
                )
                op.result.success(mapOf("cancelled" to false, "bytes" to byteCount, "entryId" to op.entryId))
            } finally {
                sealed?.fill(0)
                op.passphraseBytes.fill(0)
            }
        }
    }

    private fun executeSafImportWithQuarantine(op: PendingSnapshotOp, uri: Uri) {
        runWorker(op.result, "IMPORT_FAILED", onReject = { op.passphraseBytes.fill(0) }) {
            var bytes: ByteArray? = null
            try {
                if (!isSafeSafUri(uri)) {
                    throw SecurityException("許可されない入力 URI スキームまたは内部 Authority です")
                }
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
                bytes = readUriBounded(uri, CashDriveSnapshotCodec.MAX_CONTAINER_BYTES)
                val mainSha = MessageDigest.getInstance("SHA-256")
                    .digest(bytes)
                    .joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
                if (verdict.sha256.length != 64 || !MessageDigest.isEqual(
                        mainSha.toByteArray(Charsets.US_ASCII),
                        verdict.sha256.toByteArray(Charsets.US_ASCII),
                    )
                ) {
                    throw SecurityException("スナップショット入力の検疫後改変（TOCTOU）を検知しました")
                }
                val kv = CashDriveSnapshotCodec.openWithNativeCore(
                    expectedEntryId = verdict.entryId,
                    passphrase = op.passphraseBytes,
                    container = bytes,
                )
                CashDriveBrokerService.terminateSessionsForEntry(verdict.entryId, "snapshot_import")
                vaultStore.writeEntryKv(verdict.entryId, kv)
                securityEngine.appendSecuaAuditEvent(
                    eventCode = "CASH_DRIVE_SNAPSHOT_IMPORTED",
                    severity = "safe",
                    layer = "L22",
                    detail = "entry=${verdict.entryId};keys=${kv.size}",
                )
                op.result.success(
                    mapOf(
                        "cancelled" to false,
                        "entryId" to verdict.entryId,
                        "restoredKeys" to kv.size,
                        "quarantineVerified" to true,
                    ),
                )
            } finally {
                bytes?.fill(0)
                op.passphraseBytes.fill(0)
            }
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
                        detail = "entry=$id;reason=${reason.filter { it.code >= 0x20 && it.code != 0x7F }.take(64)};memLimiter=$isMemLimiter",
                    )
                }
            }
        }
    }

    private fun readBundledManifestBytes(): ByteArray? = try {
        context.assets.open("flutter_assets/assets/cash_drive/manifest.json").use { stream ->
            val maxManifestBytes = 4 * 1024 * 1024
            val bos = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0L
            try {
                while (true) {
                    val n = stream.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                    if (total > maxManifestBytes) return null
                    bos.write(buf, 0, n)
                }
            } finally {
                buf.fill(0)
            }
            bos.toByteArray()
        }
    } catch (_: Exception) {
        null
    }

    private fun computeBundledManifestSha256(): String? {
        val bytes = readBundledManifestBytes() ?: return null
        return MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
    }

    private fun readUriBounded(uri: Uri, maxBytes: Int): ByteArray {
        val bos = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0L
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                    if (total > maxBytes.toLong()) throw SecurityException("ファイルサイズが 64 MiB 上限を超過しました")
                    bos.write(buf, 0, n)
                }
            } ?: throw SecurityException("SAF 入力ストリームを開けませんでした")
        } finally {
            buf.fill(0)
        }
        return bos.toByteArray()
    }
}
