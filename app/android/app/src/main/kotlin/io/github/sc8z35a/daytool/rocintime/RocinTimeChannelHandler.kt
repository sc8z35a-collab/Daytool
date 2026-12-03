package io.github.sc8z35a.daytool.rocintime

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.github.sc8z35a.daytool.BuildConfig
import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNative
import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNativeBridge
import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNativeException
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Flutter MethodChannel (`io.github.sc8z35a.daytool/rocintime`) and EventChannel
 * (`io.github.sc8z35a.daytool/rocintime_events`) bridge for **Rocin'Time v1.0**.
 *
 * Enforces:
 * - Runtime Android 16 (API 36+) + 64-bit ABI gate while DAYTOOL Hub remains `minSdk = 24`.
 * - Secua Z1 (`SecurityEngine`) tamper / hook / debugger gate before sealing or unlocking.
 * - `FLAG_SECURE` screen protection while Rocin'Time is active.
 * - Constant-RAM streaming file I/O + `RocinTimeForegroundService` (`mediaProcessing`) + thermal telemetry.
 */
class RocinTimeChannelHandler(
    private val activity: Activity,
    messenger: BinaryMessenger,
    private val securityEngine: SecurityEngine,
) : MethodChannel.MethodCallHandler {

    companion object {
        const val CH_METHODS = "io.github.sc8z35a.daytool/rocintime"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/rocintime_events"

        const val MIN_REQUIRED_API = 36 // Android 16+
        const val REQ_PICK_MEDIA = 44101
        const val REQ_PICK_CAPSULES = 44102
        const val REQ_DELETE_ORIGINALS = 44103
        private const val MAX_CAPSULE_COPY_URIS = 16
        private const val QUORUM_FRESHNESS_MS = 30L * 60L * 1000L

        @Volatile
        private var lastVerifiedQuorumRound: Long = 0L

        @Volatile
        private var lastVerifiedQuorumElapsedMs: Long = 0L

        internal fun deduplicateEntryName(rawName: String, usedLowerNames: MutableSet<String>): String {
            val base = RocinTimeStorageHelper.sanitizeLeafName(rawName)
            if (usedLowerNames.add(base.lowercase(Locale.ROOT))) return base
            val dot = base.lastIndexOf('.')
            val hasExt = dot > 0 && base.length - dot in 2..12
            val stem = if (hasExt) base.substring(0, dot) else base
            val ext = if (hasExt) base.substring(dot) else ""
            var n = 2
            while (n < 10_000) {
                val suffix = "_$n"
                val maxStem = (120 - suffix.length - ext.length).coerceAtLeast(1)
                val trimmedStem = stem.take(maxStem).trimEnd('.').ifEmpty { "item" }
                val candidate = "$trimmedStem$suffix$ext"
                if (usedLowerNames.add(candidate.lowercase(Locale.ROOT))) return candidate
                n++
            }
            return "${stem.take(96)}_${System.nanoTime()}$ext".take(120)
        }

        internal fun parseFiniteIntegralLong(raw: Any?): Long? = when (raw) {
            is Byte -> raw.toLong()
            is Short -> raw.toLong()
            is Int -> raw.toLong()
            is Long -> raw
            is Double -> if (raw.isFinite() && raw == kotlin.math.truncate(raw) && raw >= Long.MIN_VALUE.toDouble() && raw <= Long.MAX_VALUE.toDouble()) raw.toLong() else null
            is Float -> if (raw.isFinite() && raw == kotlin.math.truncate(raw)) raw.toLong() else null
            else -> null
        }

        internal fun isSafeExtractedLeafName(name: String): Boolean {
            if (name.isEmpty() || name.startsWith('.') || name == ".." || name.length > 255) return false
            if (name.contains('/') || name.contains('\\') || name.indexOf('\u0000') >= 0) return false
            return true
        }
    }

    private class CancelableTask(
        private val runBody: () -> Unit,
        private val onCancel: () -> Unit,
    ) : Runnable {
        private val done = AtomicBoolean(false)
        override fun run() {
            if (done.compareAndSet(false, true)) runBody()
        }

        fun cancel() {
            if (done.compareAndSet(false, true)) onCancel()
        }
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "rocintime-worker") }
    private val poller = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "rocintime-poll") }
    private val storage = RocinTimeStorageHelper(context)
    private val beacon = RocinTimeBeaconClient()
    private val methodChannel = MethodChannel(messenger, CH_METHODS)
    private val eventChannel = EventChannel(messenger, CH_EVENTS)
    private val disposed = AtomicBoolean(false)
    private val operationCancelled = AtomicBoolean(false)
    private var securedByHandler = false
    private var keepScreenOnByHandler = false

    private val timeoutCallback: (Int) -> Unit = { fgsType ->
        operationCancelled.set(true)
        emit(mapOf("type" to "fgs_timeout", "fgsType" to fgsType))
    }

    @Volatile
    private var eventSink: EventChannel.EventSink? = null
    private var pendingPickerResult: MethodChannel.Result? = null
    private var pendingDeleteResult: MethodChannel.Result? = null

    init {
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                if (disposed.get()) return
                eventSink = events
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
        RocinTimeForegroundService.onTimeoutCallback = timeoutCallback
        try {
            worker.execute { storage.cleanWorkDir() }
        } catch (_: Throwable) {}
    }

    private fun MethodChannel.Result.singleShot(): MethodChannel.Result {
        val delegate = this
        val replied = AtomicBoolean(false)
        fun onMain(block: () -> Unit) {
            if (Looper.myLooper() === Looper.getMainLooper()) {
                runCatching(block)
            } else {
                main.post { runCatching(block) }
            }
        }
        return object : MethodChannel.Result {
            override fun success(result: Any?) {
                if (replied.compareAndSet(false, true)) onMain { delegate.success(result) }
            }

            override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                if (replied.compareAndSet(false, true)) onMain { delegate.error(errorCode, errorMessage, errorDetails) }
            }

            override fun notImplemented() {
                if (replied.compareAndSet(false, true)) onMain { delegate.notImplemented() }
            }
        }
    }

    private fun emit(event: Map<String, Any?>) {
        if (disposed.get()) return
        main.post {
            if (disposed.get()) return@post
            runCatching { eventSink?.success(event) }
        }
    }

    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        operationCancelled.set(true)
        runCatching { methodChannel.setMethodCallHandler(null) }
        runCatching { eventChannel.setStreamHandler(null) }
        eventSink = null
        if (keepScreenOnByHandler && !activity.isDestroyed) {
            keepScreenOnByHandler = false
            runCatching { activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
        }
        if (securedByHandler && !activity.isDestroyed) {
            securedByHandler = false
            SecurityEngine.setScreenProtection(activity, false)
        }
        val pickerCb = pendingPickerResult
        pendingPickerResult = null
        pickerCb?.error("DISPOSED", "Rocin'Time handler disposed", null)
        val deleteCb = pendingDeleteResult
        pendingDeleteResult = null
        deleteCb?.error("DISPOSED", "Rocin'Time handler disposed", null)
        if (RocinTimeForegroundService.onTimeoutCallback === timeoutCallback) {
            RocinTimeForegroundService.onTimeoutCallback = null
            RocinTimeForegroundService.stopSafely(context)
        }
        runCatching { beacon.cancelActiveRequests() }
        if (RocinTimeNativeBridge.isLoaded) {
            runCatching { RocinTimeNativeBridge.nativeRequestCancel() }
        }
        poller.shutdownNow()
        val drained = worker.shutdownNow()
        for (task in drained) {
            if (task is CancelableTask) runCatching { task.cancel() }
        }
        main.removeCallbacksAndMessages(null)
        // Clean workDir off the main thread AFTER active worker has had a chance to unwind.
        Thread {
            runCatching { worker.awaitTermination(1_500L, TimeUnit.MILLISECONDS) }
            storage.cleanWorkDir()
        }.apply {
            name = "rocintime-cleanup"
            isDaemon = true
            start()
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        when (requestCode) {
            REQ_PICK_MEDIA, REQ_PICK_CAPSULES -> {
                val cb = pendingPickerResult ?: return true
                pendingPickerResult = null
                if (disposed.get()) {
                    cb.error("DISPOSED", "Rocin'Time handler disposed", null)
                    return true
                }
                if (resultCode != Activity.RESULT_OK || data == null) {
                    cb.success(emptyList<Map<String, Any>>())
                    return true
                }
                val uris = collectUris(data)
                runAsync(cb) {
                    uris.map { uri ->
                        val info = storage.queryUriMetadata(uri)
                        mapOf(
                            "uri" to info.uriString,
                            "name" to info.displayName,
                            "mime" to info.mimeType,
                            "sizeBytes" to info.sizeBytes,
                            "entryType" to info.entryType,
                        )
                    }
                }
                return true
            }
            REQ_DELETE_ORIGINALS -> {
                val cb = pendingDeleteResult ?: return true
                pendingDeleteResult = null
                cb.success(resultCode == Activity.RESULT_OK)
                return true
            }
            else -> return false
        }
    }

    private fun collectUris(data: Intent): List<Uri> {
        val out = mutableListOf<Uri>()
        val clip = data.clipData
        if (clip != null) {
            for (i in 0 until clip.itemCount) {
                clip.getItemAt(i)?.uri?.let { out.add(it) }
            }
        }
        if (out.isEmpty()) {
            data.data?.let { out.add(it) }
        }
        return out
    }

    private fun evaluateEnvironment(): Map<String, Any> {
        val apiLevel = Build.VERSION.SDK_INT
        val is64Bit = Process.is64Bit() && Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        val nativeAvailable = RocinTimeNativeBridge.isAvailable
        val nativeVer = if (nativeAvailable) runCatching { RocinTimeNativeBridge.nativeVersion() }.getOrDefault("") else ""

        val snap = runCatching { securityEngine.inspectDetailedSnapshot() }.getOrNull()
        val outcome = RocinTimeGatePolicy.evaluate(
            RocinTimeGatePolicy.GateInput(
                apiLevel = apiLevel,
                is64Bit = is64Bit,
                nativeAvailable = nativeAvailable,
                isDebugBuild = BuildConfig.DEBUG,
                apkTampered = snap?.apkTampered ?: true,
                hookDetected = snap?.hookDetected ?: false,
                debuggerAttached = snap?.debuggerAttached ?: false,
                tracerPid = snap?.tracerPid ?: 0,
            ),
        )
        val thermal = RocinTimeForegroundService.readThermalStatus(context)
        return mapOf(
            "apiLevel" to apiLevel,
            "minRequiredApi" to RocinTimeGatePolicy.MIN_REQUIRED_API,
            "is64Bit" to is64Bit,
            "platformSupported" to outcome.platformSupported,
            "nativeAvailable" to nativeAvailable,
            "nativeVersion" to nativeVer,
            "nativeLoadError" to (RocinTimeNativeBridge.loadError ?: ""),
            "secuaZ1Allowed" to outcome.allowed,
            "reasons" to outcome.reasons,
            "thermalStatus" to thermal.label,
            "thermalShouldThrottle" to thermal.shouldThrottle,
            "freeSpaceBytes" to storage.availableSpaceBytes(),
        )
    }

    private fun enforceRuntimeGate() {
        val env = evaluateEnvironment()
        val allowed = env["secuaZ1Allowed"] as? Boolean ?: false
        if (!allowed) {
            @Suppress("UNCHECKED_CAST")
            val reasons = env["reasons"] as? List<String> ?: emptyList()
            throw IllegalStateException(reasons.joinToString(" / ").ifEmpty { "実行環境ゲートにより拒否されました" })
        }
    }

    private fun checkNotCancelled() {
        if (operationCancelled.get() || disposed.get() || Thread.currentThread().isInterrupted) {
            throw InterruptedException("処理がキャンセルされました")
        }
    }

    private fun startProgressPoller(opName: String, fgsTitle: String): ScheduledFuture<*>? {
        return try {
            poller.scheduleAtFixedRate({
                runCatching {
                    val prog = RocinTimeNative.progress()
                    val done = prog.optLong("done", 0L).coerceAtLeast(0L)
                    val total = prog.optLong("total", 0L).coerceAtLeast(0L)
                    val pct = if (total > 0L) {
                        ((done.toDouble() / total.toDouble()) * 100.0).toInt().coerceIn(0, 100)
                    } else {
                        0
                    }
                    val thermal = RocinTimeForegroundService.readThermalStatus(context)
                    RocinTimeForegroundService.updateProgressSafely(
                        context,
                        fgsTitle,
                        if (thermal.shouldThrottle) "発熱抑制中 (${thermal.label})" else "Super-Stripe $done / $total",
                        pct,
                    )
                    emit(
                        mapOf(
                            "type" to "progress",
                            "operation" to opName,
                            "done" to done,
                            "total" to total,
                            "percent" to pct,
                            "thermalStatus" to thermal.label,
                            "thermalShouldThrottle" to thermal.shouldThrottle,
                        ),
                    )
                }
            }, 350L, 450L, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
            null
        }
    }

    private fun launchPicker(intent: Intent, requestCode: Int, result: MethodChannel.Result) {
        if (disposed.get() || activity.isFinishing || activity.isDestroyed) {
            result.error("ACTIVITY_DESTROYED", "画面が終了しています", null)
            return
        }
        if (pendingPickerResult != null) {
            result.error("PICKER_BUSY", "ファイル選択が既に開いています", null)
            return
        }
        pendingPickerResult = result
        try {
            @Suppress("DEPRECATION")
            activity.startActivityForResult(intent, requestCode)
        } catch (t: Throwable) {
            pendingPickerResult = null
            result.error("PICKER_LAUNCH_FAILED", t.message ?: t.javaClass.simpleName, null)
        }
    }

    override fun onMethodCall(call: MethodCall, rawResult: MethodChannel.Result) {
        val result = rawResult.singleShot()
        if (disposed.get()) {
            result.error("DISPOSED", "Rocin'Time handler disposed", null)
            return
        }
        when (call.method) {
            "checkEnvironment" -> {
                runAsync(result) { evaluateEnvironment() }
            }
            "enterRocinTime" -> {
                if (!activity.isFinishing && !activity.isDestroyed) {
                    val win = activity.window
                    val alreadySecure = ((win?.attributes?.flags ?: 0) and WindowManager.LayoutParams.FLAG_SECURE) != 0
                    if (!alreadySecure) {
                        SecurityEngine.setScreenProtection(activity, true)
                        securedByHandler = true
                    }
                    val alreadyKeepOn = ((win?.attributes?.flags ?: 0) and WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) != 0
                    if (!alreadyKeepOn) {
                        win?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                        keepScreenOnByHandler = true
                    }
                }
                result.success(true)
            }
            "leaveRocinTime" -> {
                if (!activity.isFinishing && !activity.isDestroyed) {
                    if (keepScreenOnByHandler) {
                        keepScreenOnByHandler = false
                        activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    }
                    if (securedByHandler) {
                        securedByHandler = false
                        SecurityEngine.setScreenProtection(activity, false)
                    }
                }
                runCatching { worker.execute { storage.cleanWorkDir() } }
                result.success(true)
            }
            "pickMediaFiles" -> {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                    putExtra(
                        Intent.EXTRA_MIME_TYPES,
                        arrayOf("image/jpeg", "video/mp4", "video/quicktime", "video/*", "text/plain"),
                    )
                    putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                }
                launchPicker(intent, REQ_PICK_MEDIA, result)
            }
            "pickCapsuleZips" -> {
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                    putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/zip", "application/octet-stream", "*/*"))
                    putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                }
                launchPicker(intent, REQ_PICK_CAPSULES, result)
            }
            "diagnoseMediaCompat" -> {
                val uriStr = call.argument<String>("uri") ?: ""
                val entryType = (parseFiniteIntegralLong(call.argument<Any?>("entryType")) ?: 1L)
                    .coerceIn(1L, 16L).toInt()
                runAsync(result) {
                    enforceRuntimeGate()
                    val tmp = File(storage.workDir(), "probe_${System.nanoTime()}.bin")
                    try {
                        storage.copyUriToFile(Uri.parse(uriStr), tmp, maxBytes = 65_536L)
                        val rep = RocinTimeNative.diagnoseCompat(tmp.absolutePath, entryType)
                        jsonToMap(rep)
                    } finally {
                        tmp.delete()
                    }
                }
            }
            "fetchQuorumRound" -> {
                val customRelay = call.argument<String>("customRelay")
                runAsync(result) {
                    enforceRuntimeGate()
                    val q = beacon.fetchVerifiedQuorum(customRelay)
                    lastVerifiedQuorumRound = q.currentRound
                    lastVerifiedQuorumElapsedMs = SystemClock.elapsedRealtime()
                    mapOf(
                        "currentRound" to q.currentRound,
                        "unlockRound" to q.unlockRound,
                        "unlockUtcUnix" to q.unlockUtcUnix,
                        "lockRounds" to q.lockRounds,
                        "verifiedRelays" to q.verifiedRelays,
                    )
                }
            }
            "fetchBeaconSignature" -> {
                val round = parseFiniteIntegralLong(call.argument<Any?>("round")) ?: 0L
                val customRelay = call.argument<String>("customRelay")
                runAsync(result) {
                    enforceRuntimeGate()
                    require(round >= 1L) { "round must be >= 1" }
                    val obs = beacon.fetchRoundSignature(round, customRelay)
                    mapOf(
                        "round" to obs.round,
                        "signatureHex" to obs.signatureHex,
                        "relay" to obs.relay,
                    )
                }
            }
            "verifyRecoveryQuiz" -> {
                val sheet = (call.argument<List<*>>("sheet") ?: emptyList<Any?>()).mapNotNull { it as? String }
                val indices = (call.argument<List<*>>("indices") ?: emptyList<Any?>())
                    .mapNotNull { parseFiniteIntegralLong(it)?.coerceIn(Int.MIN_VALUE.toLong(), Int.MAX_VALUE.toLong())?.toInt() }
                val answers = (call.argument<List<*>>("answers") ?: emptyList<Any?>()).mapNotNull { it as? String }
                runAsync(result) {
                    enforceRuntimeGate()
                    RocinTimeNative.verifyRecoveryQuiz(sheet, indices, answers)
                }
            }
            "sealCapsule" -> {
                val inlineText = call.argument<String>("inlineText")
                val inlineTextName = RocinTimeStorageHelper.sanitizeLeafName(
                    call.argument<String>("inlineTextName") ?: "letter_2036.txt",
                )
                val mediaUris = (call.argument<List<*>>("mediaUris") ?: emptyList<Any?>()).mapNotNull { it as? String }
                val currentRound = parseFiniteIntegralLong(call.argument<Any?>("currentRound")) ?: 0L
                val timelockOnly = call.argument<Boolean>("timelockOnly") ?: false
                val ackTimelockOnly = call.argument<Boolean>("acknowledgeTimelockOnly") ?: false
                val sanitizeMedia = call.argument<Boolean>("sanitizeMedia") ?: true
                val passphrase = call.argument<ByteArray>("passphrase")

                runAsync(result, onReject = { passphrase?.fill(0) }) {
                    try {
                        operationCancelled.set(false)
                        enforceRuntimeGate()
                        require(currentRound >= 1L) { "有効な drand ラウンド番号を取得してから封印してください" }
                        val cachedRound = lastVerifiedQuorumRound
                        val cachedAt = lastVerifiedQuorumElapsedMs
                        val nowElapsed = SystemClock.elapsedRealtime()
                        if (cachedRound > 0L) {
                            require(
                                currentRound == cachedRound &&
                                    nowElapsed >= cachedAt &&
                                    nowElapsed - cachedAt <= QUORUM_FRESHNESS_MS,
                            ) {
                                "取得済みの drand クォーラムラウンドが古いか一致しません。再度ラウンドを取得してください。"
                            }
                        }
                        // Pre-flight metadata and free-space check BEFORE staging multi-GiB inputs.
                        val parsedMedia = mediaUris.map { uriStr ->
                            val uri = Uri.parse(uriStr)
                            uri to storage.queryUriMetadata(uri)
                        }
                        var preflightBytes = if (!inlineText.isNullOrEmpty()) inlineText.toByteArray(Charsets.UTF_8).size.toLong() else 0L
                        for ((_, meta) in parsedMedia) {
                            preflightBytes = safeAdd(preflightBytes, meta.sizeBytes)
                        }
                        require(!inlineText.isNullOrEmpty() || parsedMedia.isNotEmpty()) {
                            "封印するテキストまたはメディアを指定してください"
                        }
                        // Account for staged inputs (1x) + capsule zip (3x) + MediaStore export copy (3x) on same /data partition.
                        val preflightBudget = safeAdd(safeMul(preflightBytes, 7L), 128L * 1024L * 1024L)
                        storage.assertFreeSpace(preflightBudget)

                        val work = File(storage.workDir(), "seal_${System.nanoTime()}").apply { mkdirs() }
                        var pollFuture: ScheduledFuture<*>? = null
                        // Promote FGS while Activity is still foreground before long staging I/O.
                        RocinTimeForegroundService.startSafely(context, "Rocin'Time 封印中", "入力データを準備中...")
                        try {
                            val usedNames = HashSet<String>()
                            val itemsArr = JSONArray()
                            var totalInputBytes = 0L
                            if (!inlineText.isNullOrEmpty()) {
                                checkNotCancelled()
                                val txtFile = File(work, "inline_note.txt")
                                val txtBytes = inlineText.toByteArray(Charsets.UTF_8)
                                try {
                                    txtFile.writeBytes(txtBytes)
                                    totalInputBytes = safeAdd(totalInputBytes, txtBytes.size.toLong())
                                } finally {
                                    txtBytes.fill(0)
                                }
                                val uniqueInlineName = deduplicateEntryName(inlineTextName, usedNames)
                                itemsArr.put(
                                    JSONObject()
                                        .put("path", txtFile.absolutePath)
                                        .put("name", uniqueInlineName)
                                        .put("entryType", 1)
                                        .put("mime", "text/plain; charset=utf-8"),
                                )
                            }
                            parsedMedia.forEachIndexed { idx, (uri, meta) ->
                                checkNotCancelled()
                                val staged = File(work, "in_${idx}_${meta.displayName}")
                                val copied = storage.copyUriToFile(uri, staged) { operationCancelled.get() || disposed.get() }
                                totalInputBytes = safeAdd(totalInputBytes, copied)
                                val uniqueName = deduplicateEntryName(meta.displayName, usedNames)
                                itemsArr.put(
                                    JSONObject()
                                        .put("path", staged.absolutePath)
                                        .put("name", uniqueName)
                                        .put("entryType", meta.entryType)
                                        .put("mime", meta.mimeType),
                                )
                            }
                            checkNotCancelled()

                            // Post-copy free-space check covering outTmpZip (3x) + Downloads copy (3x) + safety margin.
                            val estRemaining = safeAdd(safeMul(totalInputBytes, 6L), 64L * 1024L * 1024L)
                            storage.assertFreeSpace(estRemaining)

                            val outTmpZip = File(work, "capsule_out.zip")
                            val (wasmFile, wasmSigFile) = extractBundledWasm(work)
                            val req = JSONObject()
                                .put("items", itemsArr)
                                .put("outZipPath", outTmpZip.absolutePath)
                                .put("currentRound", currentRound)
                                .put("timelockOnly", timelockOnly)
                                .put("acknowledgeTimelockOnly", ackTimelockOnly)
                                .put("sanitizeMedia", sanitizeMedia)
                                .put("enforceSizeBudget", true)
                            if (wasmFile != null) {
                                req.put("wasmPath", wasmFile.absolutePath)
                            }
                            if (wasmSigFile != null) {
                                req.put("wasmSigJsonPath", wasmSigFile.absolutePath)
                            }

                            checkNotCancelled()
                            pollFuture = startProgressPoller("seal", "Rocin'Time 封印中")
                            val sealed = RocinTimeNative.sealStreaming(req, passphrase)
                            pollFuture?.cancel(true)
                            pollFuture = null

                            checkNotCancelled()
                            RocinTimeForegroundService.updateProgressSafely(context, "Rocin'Time 封印中", "Downloads へ書き出し中...", 99)
                            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).apply {
                                timeZone = TimeZone.getTimeZone("UTC")
                            }.format(Date())
                            val shortId = sealed.optString("capsuleIdHex", "capsule").take(8)
                            val exportName = "RocinTime_2036_${ts}_${shortId}.zip"
                            val saved = storage.exportFileToDownloads(
                                outTmpZip,
                                exportName,
                                "application/zip",
                                isCancelled = { operationCancelled.get() || disposed.get() },
                            )

                            val outMap = jsonToMap(sealed).toMutableMap()
                            outMap["saved"] = saved
                            outMap["sourceMediaUris"] = mediaUris
                            outMap
                        } finally {
                            pollFuture?.cancel(true)
                            RocinTimeForegroundService.stopSafely(context)
                            RocinTimeStorageHelper.deleteRecursivelyNoSymlink(work)
                        }
                    } finally {
                        passphrase?.fill(0)
                    }
                }
            }
            "requestDeleteOriginals" -> {
                if (disposed.get() || activity.isFinishing || activity.isDestroyed) {
                    result.success(false)
                    return
                }
                if (pendingDeleteResult != null) {
                    result.error("DELETE_BUSY", "削除確認が既に表示中です", null)
                    return
                }
                val uris = (call.argument<List<*>>("uris") ?: emptyList<Any?>()).mapNotNull { it as? String }
                if (uris.isEmpty()) {
                    result.success(false)
                    return
                }
                pendingDeleteResult = result
                val task = CancelableTask(
                    runBody = {
                        try {
                            enforceRuntimeGate()
                            val pi = storage.buildDeleteRequest(uris)
                            main.post {
                                if (disposed.get() || activity.isFinishing || activity.isDestroyed) {
                                    val cb = pendingDeleteResult
                                    pendingDeleteResult = null
                                    cb?.success(false)
                                    return@post
                                }
                                if (pi == null) {
                                    val cb = pendingDeleteResult
                                    pendingDeleteResult = null
                                    cb?.success(false)
                                    return@post
                                }
                                try {
                                    @Suppress("DEPRECATION")
                                    activity.startIntentSenderForResult(
                                        pi.intentSender,
                                        REQ_DELETE_ORIGINALS,
                                        null,
                                        0,
                                        0,
                                        0,
                                    )
                                } catch (t: Throwable) {
                                    val cb = pendingDeleteResult
                                    pendingDeleteResult = null
                                    cb?.error("DELETE_LAUNCH_FAILED", t.message, null)
                                }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                val cb = pendingDeleteResult
                                pendingDeleteResult = null
                                cb?.error("ROCINTIME_ERROR", t.message ?: t.javaClass.simpleName, null)
                            }
                        }
                    },
                    onCancel = {
                        main.post {
                            val cb = pendingDeleteResult
                            pendingDeleteResult = null
                            cb?.error("DISPOSED", "Rocin'Time handler disposed", null)
                        }
                    },
                )
                try {
                    worker.execute(task)
                } catch (_: Throwable) {
                    task.cancel()
                }
            }
            "inspectCapsuleHealth" -> {
                val uriStr = call.argument<String>("uri") ?: ""
                runAsync(result) {
                    operationCancelled.set(false)
                    enforceRuntimeGate()
                    val uri = Uri.parse(uriStr)
                    val meta = storage.queryUriMetadata(uri)
                    storage.assertFreeSpace(safeAdd(meta.sizeBytes, 64L * 1024L * 1024L))
                    val tmp = File(storage.workDir(), "inspect_${System.nanoTime()}.zip")
                    try {
                        storage.copyUriToFile(uri, tmp) { operationCancelled.get() || disposed.get() }
                        checkNotCancelled()
                        val summary = RocinTimeNative.inspectHealth(tmp.absolutePath)
                        jsonToMap(summary)
                    } finally {
                        tmp.delete()
                    }
                }
            }
            "scrubRepairCapsules" -> {
                val uris = (call.argument<List<*>>("uris") ?: emptyList<Any?>()).mapNotNull { it as? String }
                runAsync(result) {
                    operationCancelled.set(false)
                    enforceRuntimeGate()
                    require(uris.isNotEmpty()) { "修復対象のカプセルZIPを選択してください" }
                    require(uris.size <= MAX_CAPSULE_COPY_URIS) { "同時に処理できるカプセルは最大 $MAX_CAPSULE_COPY_URIS 件です" }
                    val parsed = uris.map { u ->
                        val uri = Uri.parse(u)
                        uri to storage.queryUriMetadata(uri)
                    }
                    val totalSize = parsed.fold(0L) { acc, (_, m) -> safeAdd(acc, m.sizeBytes) }
                    val maxSingle = parsed.maxOfOrNull { it.second.sizeBytes } ?: 0L
                    storage.assertFreeSpace(safeAdd(safeAdd(totalSize, safeMul(maxSingle, 2L)), 64L * 1024L * 1024L))

                    val work = File(storage.workDir(), "scrub_${System.nanoTime()}").apply { mkdirs() }
                    var pollFuture: ScheduledFuture<*>? = null
                    RocinTimeForegroundService.startSafely(context, "Rocin'Time 非復号修復中", "入力カプセルを準備中...")
                    try {
                        val paths = parsed.mapIndexed { i, (uri, _) ->
                            checkNotCancelled()
                            val f = File(work, "copy_$i.zip")
                            storage.copyUriToFile(uri, f) { operationCancelled.get() || disposed.get() }
                            f.absolutePath
                        }
                        checkNotCancelled()
                        val outTmp = File(work, "repaired.zip")
                        pollFuture = startProgressPoller("scrub", "Rocin'Time 非復号修復中")
                        val res = RocinTimeNative.scrubRepair(paths, outTmp.absolutePath)
                        pollFuture?.cancel(true)
                        pollFuture = null

                        checkNotCancelled()
                        RocinTimeForegroundService.updateProgressSafely(context, "Rocin'Time 非復号修復中", "Downloads へ書き出し中...", 99)
                        val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                        val saved = storage.exportFileToDownloads(
                            outTmp,
                            "RocinTime_Repaired_${ts}.zip",
                            "application/zip",
                            isCancelled = { operationCancelled.get() || disposed.get() },
                        )
                        val outMap = jsonToMap(res).toMutableMap()
                        outMap["saved"] = saved
                        outMap
                    } finally {
                        pollFuture?.cancel(true)
                        RocinTimeForegroundService.stopSafely(context)
                        RocinTimeStorageHelper.deleteRecursivelyNoSymlink(work)
                    }
                }
            }
            "unlockCapsules" -> {
                val uris = (call.argument<List<*>>("uris") ?: emptyList<Any?>()).mapNotNull { it as? String }
                val sigHex = call.argument<String>("sigHex") ?: ""
                val recoveryLines = call.argument<List<*>>("recoveryLines")?.mapNotNull { it as? String }
                val passphrase = call.argument<ByteArray>("passphrase")
                runAsync(result, onReject = { passphrase?.fill(0) }) {
                    try {
                        operationCancelled.set(false)
                        enforceRuntimeGate()
                        require(uris.isNotEmpty()) { "解錠するカプセルZIPを選択してください" }
                        require(uris.size <= MAX_CAPSULE_COPY_URIS) { "同時に処理できるカプセルは最大 $MAX_CAPSULE_COPY_URIS 件です" }
                        val parsed = uris.map { u ->
                            val uri = Uri.parse(u)
                            uri to storage.queryUriMetadata(uri)
                        }
                        val totalSize = parsed.fold(0L) { acc, (_, m) -> safeAdd(acc, m.sizeBytes) }
                        val maxSingle = parsed.maxOfOrNull { it.second.sizeBytes } ?: 0L
                        storage.assertFreeSpace(safeAdd(safeAdd(totalSize, safeMul(maxSingle, 2L)), 64L * 1024L * 1024L))

                        val work = File(storage.workDir(), "unlock_${System.nanoTime()}").apply { mkdirs() }
                        val extractDir = File(work, "extracted").apply { mkdirs() }
                        var pollFuture: ScheduledFuture<*>? = null
                        RocinTimeForegroundService.startSafely(context, "Rocin'Time 解錠中", "入力カプセルを準備中...")
                        try {
                            val pathsArr = JSONArray()
                            parsed.forEachIndexed { i, (uri, _) ->
                                checkNotCancelled()
                                val f = File(work, "copy_$i.zip")
                                storage.copyUriToFile(uri, f) { operationCancelled.get() || disposed.get() }
                                pathsArr.put(f.absolutePath)
                            }
                            checkNotCancelled()
                            val req = JSONObject()
                                .put("paths", pathsArr)
                                .put("sigHex", sigHex.trim())
                                .put("outDir", extractDir.absolutePath)
                            if (!recoveryLines.isNullOrEmpty()) {
                                req.put("recoveryLines", JSONArray(recoveryLines))
                            }

                            pollFuture = startProgressPoller("unlock", "Rocin'Time 解錠中")
                            val res = RocinTimeNative.unlockStreaming(req, passphrase)
                            pollFuture?.cancel(true)
                            pollFuture = null

                            checkNotCancelled()
                            RocinTimeForegroundService.updateProgressSafely(context, "Rocin'Time 解錠中", "解錠済みファイルを書き出し中...", 99)
                            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                            val subDir = "DAYTOOL/RocinTime_Unlocked_$ts"
                            val exportedFiles = mutableListOf<Map<String, Any>>()
                            val canonicalExtract = extractDir.canonicalFile
                            val extractPrefix = if (canonicalExtract.path.endsWith(File.separator)) {
                                canonicalExtract.path
                            } else {
                                canonicalExtract.path + File.separator
                            }
                            // Only export explicit non-hidden filenames reported by Rust's extractedFiles array.
                            val reported = res.optJSONArray("extractedFiles")
                            val candidateNames = if (reported != null) {
                                (0 until reported.length()).mapNotNull { i ->
                                    reported.optString(i, "").takeIf { isSafeExtractedLeafName(it) }
                                }
                            } else {
                                emptyList()
                            }
                            for (leaf in candidateNames) {
                                checkNotCancelled()
                                val f = File(extractDir, leaf)
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && Files.isSymbolicLink(f.toPath())) {
                                    continue
                                }
                                val canonical = runCatching { f.canonicalFile }.getOrNull() ?: continue
                                if (canonical.isFile && canonical.path.startsWith(extractPrefix)) {
                                    val mime = guessMime(canonical.name)
                                    exportedFiles.add(
                                        storage.exportFileToDownloads(
                                            canonical,
                                            canonical.name,
                                            mime,
                                            subDir,
                                            isCancelled = { operationCancelled.get() || disposed.get() },
                                        ),
                                    )
                                }
                            }
                            val outMap = jsonToMap(res).toMutableMap()
                            outMap["exportedFiles"] = exportedFiles
                            outMap
                        } finally {
                            pollFuture?.cancel(true)
                            RocinTimeForegroundService.stopSafely(context)
                            RocinTimeStorageHelper.deleteRecursivelyNoSymlink(work)
                        }
                    } finally {
                        passphrase?.fill(0)
                    }
                }
            }
            "cancelOperation" -> {
                operationCancelled.set(true)
                runCatching { beacon.cancelActiveRequests() }
                // Never trigger System.loadLibrary on the main thread inside cancelOperation.
                val ok = if (RocinTimeNativeBridge.isLoaded) {
                    runCatching { RocinTimeNativeBridge.nativeRequestCancel() }.getOrDefault(false)
                } else {
                    true
                }
                result.success(ok)
            }
            else -> result.notImplemented()
        }
    }

    private fun safeAdd(a: Long, b: Long): Long {
        val sa = a.coerceAtLeast(0L)
        val sb = b.coerceAtLeast(0L)
        return if (sa > Long.MAX_VALUE - sb) Long.MAX_VALUE else sa + sb
    }

    private fun safeMul(a: Long, factor: Long): Long {
        val sa = a.coerceAtLeast(0L)
        if (factor <= 0L || sa == 0L) return 0L
        return if (sa > Long.MAX_VALUE / factor) Long.MAX_VALUE else sa * factor
    }

    private fun runAsync(result: MethodChannel.Result, onReject: (() -> Unit)? = null, block: () -> Any?) {
        val task = CancelableTask(
            runBody = {
                try {
                    val value = block()
                    result.success(value)
                } catch (e: RocinTimeNativeException) {
                    result.error(e.code.uppercase(Locale.US), e.message, null)
                } catch (t: Throwable) {
                    if (t is InterruptedException) Thread.currentThread().interrupt()
                    result.error("ROCINTIME_ERROR", t.message ?: t.javaClass.simpleName, null)
                }
            },
            onCancel = {
                runCatching { onReject?.invoke() }
                result.error("DISPOSED", "Rocin'Time handler disposed", null)
            },
        )
        try {
            worker.execute(task)
        } catch (_: Throwable) {
            task.cancel()
        }
    }

    private fun guessMime(name: String): String {
        val lower = name.lowercase(Locale.ROOT)
        return when {
            lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> "image/jpeg"
            lower.endsWith(".mp4") -> "video/mp4"
            lower.endsWith(".mov") -> "video/quicktime"
            lower.endsWith(".txt") || lower.endsWith(".md") -> "text/plain"
            else -> "application/octet-stream"
        }
    }

    /**
     * Idea 14: Extracts the APK-bundled 2036 standalone `decryptor.wasm` (and optional
     * Dual PQC signature JSON) into `workDir` so Rust `jni_bridge` can fail-closed verify
     * and auto-embed it whenever the 3.0x/30.0x storage budget permits.
     */
    private fun extractBundledWasm(workDir: File): Pair<File?, File?> {
        val wasmOut = File(workDir, "decryptor.wasm")
        val hasWasm = runCatching {
            context.assets.open("rocintime/decryptor.wasm").use { input ->
                wasmOut.outputStream().use { output -> input.copyTo(output) }
            }
            true
        }.getOrElse {
            wasmOut.delete()
            false
        }
        if (!hasWasm) return Pair(null, null)

        val sigOut = File(workDir, "decryptor.wasm.pqc.sig.json")
        val hasSig = runCatching {
            context.assets.open("rocintime/decryptor.wasm.pqc.sig.json").use { input ->
                sigOut.outputStream().use { output -> input.copyTo(output) }
            }
            true
        }.getOrElse {
            sigOut.delete()
            false
        }
        return Pair(wasmOut, if (hasSig) sigOut else null)
    }

    private fun jsonArrayToList(arr: JSONArray): List<Any?> =
        (0 until arr.length()).map { i -> jsonValueToPlain(arr.opt(i)) }

    private fun jsonValueToPlain(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> jsonToMap(v)
        is JSONArray -> jsonArrayToList(v)
        else -> v
    }

    private fun jsonToMap(obj: JSONObject): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        val it = obj.keys()
        while (it.hasNext()) {
            val k = it.next()
            out[k] = jsonValueToPlain(obj.opt(k))
        }
        return out
    }
}
