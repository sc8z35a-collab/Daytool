package io.github.sc8z35a.daytool.rocintime

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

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
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "rocintime-worker") }
    private val poller = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "rocintime-poll") }
    private val storage = RocinTimeStorageHelper(context)
    private val beacon = RocinTimeBeaconClient()

    @Volatile
    private var eventSink: EventChannel.EventSink? = null
    private var pendingPickerResult: MethodChannel.Result? = null
    private var pendingDeleteResult: MethodChannel.Result? = null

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
        RocinTimeForegroundService.onTimeoutCallback = { fgsType ->
            emit(mapOf("type" to "fgs_timeout", "fgsType" to fgsType))
        }
        storage.cleanWorkDir()
    }

    private fun emit(event: Map<String, Any?>) {
        main.post {
            runCatching { eventSink?.success(event) }
        }
    }

    fun dispose() {
        eventSink = null
        val pickerCb = pendingPickerResult
        pendingPickerResult = null
        pickerCb?.let { main.post { runCatching { it.error("DISPOSED", "Rocin'Time handler disposed", null) } } }
        val deleteCb = pendingDeleteResult
        pendingDeleteResult = null
        deleteCb?.let { main.post { runCatching { it.error("DISPOSED", "Rocin'Time handler disposed", null) } } }
        RocinTimeForegroundService.onTimeoutCallback = null
        RocinTimeForegroundService.stopSafely(context)
        if (RocinTimeNativeBridge.isAvailable) {
            runCatching { RocinTimeNativeBridge.nativeRequestCancel() }
        }
        storage.cleanWorkDir()
        poller.shutdownNow()
        worker.shutdownNow()
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        when (requestCode) {
            REQ_PICK_MEDIA, REQ_PICK_CAPSULES -> {
                val cb = pendingPickerResult ?: return true
                pendingPickerResult = null
                if (resultCode != Activity.RESULT_OK || data == null) {
                    cb.success(emptyList<Map<String, Any>>())
                    return true
                }
                val uris = collectUris(data)
                try {
                    worker.execute {
                        try {
                            val items = uris.map { uri ->
                                val info = storage.queryUriMetadata(uri)
                                mapOf(
                                    "uri" to info.uriString,
                                    "name" to info.displayName,
                                    "mime" to info.mimeType,
                                    "sizeBytes" to info.sizeBytes,
                                    "entryType" to info.entryType,
                                )
                            }
                            main.post { cb.success(items) }
                        } catch (t: Throwable) {
                            main.post { cb.error("PICK_FAILED", t.message, null) }
                        }
                    }
                } catch (_: java.util.concurrent.RejectedExecutionException) {
                    main.post { cb.error("DISPOSED", "Rocin'Time handler disposed", null) }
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
        } else {
            data.data?.let { out.add(it) }
        }
        return out
    }

    private fun evaluateEnvironment(): Map<String, Any> {
        val apiLevel = Build.VERSION.SDK_INT
        val is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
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
            }, 250L, 450L, TimeUnit.MILLISECONDS)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            null
        }
    }

    private fun launchPicker(intent: Intent, requestCode: Int, result: MethodChannel.Result) {
        if (activity.isFinishing || activity.isDestroyed) {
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

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "checkEnvironment" -> {
                runAsync(result) { evaluateEnvironment() }
            }
            "enterRocinTime" -> {
                if (!activity.isDestroyed) {
                    SecurityEngine.setScreenProtection(activity, true)
                    activity.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                }
                result.success(true)
            }
            "leaveRocinTime" -> {
                if (!activity.isDestroyed) {
                    activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    SecurityEngine.setScreenProtection(activity, false)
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
                val entryType = call.argument<Int>("entryType") ?: 1
                runAsync(result) {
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
                val round = (call.argument<Number>("round")?.toLong()) ?: 0L
                val customRelay = call.argument<String>("customRelay")
                runAsync(result) {
                    val obs = beacon.fetchRoundSignature(round, customRelay)
                    mapOf(
                        "round" to obs.round,
                        "signatureHex" to obs.signatureHex,
                        "relay" to obs.relay,
                    )
                }
            }
            "verifyRecoveryQuiz" -> {
                val sheet = call.argument<List<String>>("sheet") ?: emptyList()
                val indices = call.argument<List<Int>>("indices") ?: emptyList()
                val answers = call.argument<List<String>>("answers") ?: emptyList()
                runAsync(result) {
                    RocinTimeNative.verifyRecoveryQuiz(sheet, indices, answers)
                }
            }
            "sealCapsule" -> {
                val inlineText = call.argument<String>("inlineText")
                val inlineTextName = RocinTimeStorageHelper.sanitizeLeafName(
                    call.argument<String>("inlineTextName") ?: "letter_2036.txt",
                )
                val mediaUris = call.argument<List<String>>("mediaUris") ?: emptyList()
                val currentRound = call.argument<Number>("currentRound")?.toLong() ?: 0L
                val timelockOnly = call.argument<Boolean>("timelockOnly") ?: false
                val ackTimelockOnly = call.argument<Boolean>("acknowledgeTimelockOnly") ?: false
                val sanitizeMedia = call.argument<Boolean>("sanitizeMedia") ?: true
                val passphrase = call.argument<ByteArray>("passphrase")

                runAsync(result, onReject = { passphrase?.fill(0) }) {
                    try {
                        enforceRuntimeGate()
                        val work = File(storage.workDir(), "seal_${System.nanoTime()}").apply { mkdirs() }
                        var pollFuture: ScheduledFuture<*>? = null
                        try {
                            val itemsArr = JSONArray()
                            var totalInputBytes = 0L
                            if (!inlineText.isNullOrEmpty()) {
                                val txtFile = File(work, "inline_note.txt")
                                val txtBytes = inlineText.toByteArray(Charsets.UTF_8)
                                txtFile.writeBytes(txtBytes)
                                totalInputBytes = safeAdd(totalInputBytes, txtBytes.size.toLong())
                                itemsArr.put(
                                    JSONObject()
                                        .put("path", txtFile.absolutePath)
                                        .put("name", inlineTextName)
                                        .put("entryType", 1)
                                        .put("mime", "text/plain; charset=utf-8"),
                                )
                            }
                            mediaUris.forEachIndexed { idx, uriStr ->
                                val uri = Uri.parse(uriStr)
                                val meta = storage.queryUriMetadata(uri)
                                val staged = File(work, "in_${idx}_${meta.displayName}")
                                val copied = storage.copyUriToFile(uri, staged)
                                totalInputBytes = safeAdd(totalInputBytes, copied)
                                itemsArr.put(
                                    JSONObject()
                                        .put("path", staged.absolutePath)
                                        .put("name", meta.displayName)
                                        .put("entryType", meta.entryType)
                                        .put("mime", meta.mimeType),
                                )
                            }
                            require(itemsArr.length() > 0) { "封印するテキストまたはメディアを指定してください" }

                            // Worst-case 3x budget + 1 GiB free disk margin check (overflow-safe)
                            val tripled = if (totalInputBytes > Long.MAX_VALUE / 3L) Long.MAX_VALUE else totalInputBytes * 3L
                            val estCapsule = safeAdd(tripled, 64L * 1024L * 1024L)
                            storage.assertFreeSpace(estCapsule)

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

                            RocinTimeForegroundService.startSafely(context, "Rocin'Time 封印中", "10年固定カプセルを生成中...")
                            pollFuture = startProgressPoller("seal", "Rocin'Time 封印中")

                            val sealed = RocinTimeNative.sealStreaming(req, passphrase)

                            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).apply {
                                timeZone = TimeZone.getTimeZone("UTC")
                            }.format(Date())
                            val shortId = sealed.optString("capsuleIdHex", "capsule").take(8)
                            val exportName = "RocinTime_2036_${ts}_${shortId}.zip"
                            val saved = storage.exportFileToDownloads(outTmpZip, exportName, "application/zip")

                            val outMap = jsonToMap(sealed).toMutableMap()
                            outMap["saved"] = saved
                            outMap["sourceMediaUris"] = mediaUris
                            outMap
                        } finally {
                            pollFuture?.cancel(true)
                            RocinTimeForegroundService.stopSafely(context)
                            work.deleteRecursively()
                        }
                    } finally {
                        passphrase?.fill(0)
                    }
                }
            }
            "requestDeleteOriginals" -> {
                if (activity.isFinishing || activity.isDestroyed) {
                    result.success(false)
                    return
                }
                val uris = call.argument<List<String>>("uris") ?: emptyList()
                val pi = storage.buildDeleteRequest(uris)
                if (pi == null) {
                    result.success(false)
                    return
                }
                if (pendingDeleteResult != null) {
                    result.error("DELETE_BUSY", "削除確認が既に表示中です", null)
                    return
                }
                pendingDeleteResult = result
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
                    pendingDeleteResult = null
                    result.error("DELETE_LAUNCH_FAILED", t.message, null)
                }
            }
            "inspectCapsuleHealth" -> {
                val uriStr = call.argument<String>("uri") ?: ""
                runAsync(result) {
                    enforceRuntimeGate()
                    val tmp = File(storage.workDir(), "inspect_${System.nanoTime()}.zip")
                    try {
                        storage.copyUriToFile(Uri.parse(uriStr), tmp)
                        val summary = RocinTimeNative.inspectHealth(tmp.absolutePath)
                        jsonToMap(summary)
                    } finally {
                        tmp.delete()
                    }
                }
            }
            "scrubRepairCapsules" -> {
                val uris = call.argument<List<String>>("uris") ?: emptyList()
                runAsync(result) {
                    enforceRuntimeGate()
                    require(uris.isNotEmpty()) { "修復対象のカプセルZIPを選択してください" }
                    val work = File(storage.workDir(), "scrub_${System.nanoTime()}").apply { mkdirs() }
                    var pollFuture: ScheduledFuture<*>? = null
                    try {
                        val paths = uris.mapIndexed { i, u ->
                            val f = File(work, "copy_$i.zip")
                            storage.copyUriToFile(Uri.parse(u), f)
                            f.absolutePath
                        }
                        val outTmp = File(work, "repaired.zip")
                        RocinTimeForegroundService.startSafely(context, "Rocin'Time 非復号修復中", "RS-FEC で劣化シャードを再生成中...")
                        pollFuture = startProgressPoller("scrub", "Rocin'Time 非復号修復中")

                        val res = RocinTimeNative.scrubRepair(paths, outTmp.absolutePath)
                        val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                        val saved = storage.exportFileToDownloads(
                            outTmp,
                            "RocinTime_Repaired_${ts}.zip",
                            "application/zip",
                        )
                        val outMap = jsonToMap(res).toMutableMap()
                        outMap["saved"] = saved
                        outMap
                    } finally {
                        pollFuture?.cancel(true)
                        RocinTimeForegroundService.stopSafely(context)
                        work.deleteRecursively()
                    }
                }
            }
            "unlockCapsules" -> {
                val uris = call.argument<List<String>>("uris") ?: emptyList()
                val sigHex = call.argument<String>("sigHex") ?: ""
                val recoveryLines = call.argument<List<String>>("recoveryLines")
                val passphrase = call.argument<ByteArray>("passphrase")
                runAsync(result, onReject = { passphrase?.fill(0) }) {
                    try {
                        enforceRuntimeGate()
                        require(uris.isNotEmpty()) { "解錠するカプセルZIPを選択してください" }
                        val work = File(storage.workDir(), "unlock_${System.nanoTime()}").apply { mkdirs() }
                        val extractDir = File(work, "extracted").apply { mkdirs() }
                        var pollFuture: ScheduledFuture<*>? = null
                        try {
                            val pathsArr = JSONArray()
                            uris.forEachIndexed { i, u ->
                                val f = File(work, "copy_$i.zip")
                                storage.copyUriToFile(Uri.parse(u), f)
                                pathsArr.put(f.absolutePath)
                            }
                            val req = JSONObject()
                                .put("paths", pathsArr)
                                .put("sigHex", sigHex.trim())
                                .put("outDir", extractDir.absolutePath)
                            if (!recoveryLines.isNullOrEmpty()) {
                                req.put("recoveryLines", JSONArray(recoveryLines))
                            }

                            RocinTimeForegroundService.startSafely(context, "Rocin'Time 解錠中", "タイムロック検証および復号中...")
                            pollFuture = startProgressPoller("unlock", "Rocin'Time 解錠中")

                            val res = RocinTimeNative.unlockStreaming(req, passphrase)
                            val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                            val subDir = "DAYTOOL/RocinTime_Unlocked_$ts"
                            val exportedFiles = mutableListOf<Map<String, Any>>()
                            val canonicalExtract = extractDir.canonicalFile
                            val extractPrefix = if (canonicalExtract.path.endsWith(File.separator)) {
                                canonicalExtract.path
                            } else {
                                canonicalExtract.path + File.separator
                            }
                            extractDir.listFiles()?.sortedBy { it.name }?.forEach { f ->
                                val canonical = runCatching { f.canonicalFile }.getOrNull() ?: return@forEach
                                if (canonical.isFile && canonical.path.startsWith(extractPrefix)) {
                                    val mime = guessMime(canonical.name)
                                    exportedFiles.add(storage.exportFileToDownloads(canonical, canonical.name, mime, subDir))
                                }
                            }
                            val outMap = jsonToMap(res).toMutableMap()
                            outMap["exportedFiles"] = exportedFiles
                            outMap
                        } finally {
                            pollFuture?.cancel(true)
                            RocinTimeForegroundService.stopSafely(context)
                            work.deleteRecursively()
                        }
                    } finally {
                        passphrase?.fill(0)
                    }
                }
            }
            "cancelOperation" -> {
                val ok = if (RocinTimeNativeBridge.isAvailable) {
                    runCatching { RocinTimeNativeBridge.nativeRequestCancel() }.getOrDefault(false)
                } else {
                    false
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

    private fun runAsync(result: MethodChannel.Result, onReject: (() -> Unit)? = null, block: () -> Any?) {
        try {
            worker.execute {
                try {
                    val value = block()
                    main.post { result.success(value) }
                } catch (e: RocinTimeNativeException) {
                    main.post { result.error(e.code.uppercase(Locale.US), e.message, null) }
                } catch (t: Throwable) {
                    main.post { result.error("ROCINTIME_ERROR", t.message ?: t.javaClass.simpleName, null) }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            onReject?.invoke()
            main.post { result.error("DISPOSED", "Rocin'Time handler disposed", null) }
        }
    }

    private fun guessMime(name: String): String {
        val lower = name.lowercase(Locale.US)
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
