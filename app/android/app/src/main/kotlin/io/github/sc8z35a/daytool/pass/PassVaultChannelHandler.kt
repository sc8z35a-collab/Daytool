package io.github.sc8z35a.daytool.pass

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.view.TextureRegistry
import io.github.sc8z35a.daytool.pass.internal.PassAudioOutputGuard
import io.github.sc8z35a.daytool.pass.internal.PassFileBrowser
import io.github.sc8z35a.daytool.pass.internal.PassImeGuard
import io.github.sc8z35a.daytool.pass.internal.PassMediaService
import io.github.sc8z35a.daytool.pass.internal.PassSecureClipboard
import io.github.sc8z35a.daytool.pass.internal.PassVaultService
import io.github.sc8z35a.daytool.pass.internal.PassVideoPlayer
import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.pass.jni.PassNativeException
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

/**
 * MethodChannel `io.github.sc8z35a.daytool/pass_vault` and EventChannel
 * `io.github.sc8z35a.daytool/pass_events` of Bucket PASS 2026.
 *
 * Instant lock: [forceLockNow] runs synchronously from the activity's lifecycle hooks
 * (pause, stop, focus loss, screen off, 10 min idle) and from Dart (double back, leaving
 * PASS). It wipes the native keys and plaintext, interrupts imports (keeping only sealed,
 * completed encrypted chunks), releases players / surfaces, clears FLAG_KEEP_SCREEN_ON and
 * tells Dart to dispose decoded images and controllers.
 */
class PassVaultChannelHandler(
    private val activity: Activity,
    messenger: BinaryMessenger,
    textures: TextureRegistry,
    securityEngine: SecurityEngine,
) : MethodChannel.MethodCallHandler {

    companion object {
        const val CH_VAULT = "io.github.sc8z35a.daytool/pass_vault"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/pass_events"
        const val IDLE_LOCK_MS = 10 * 60 * 1000L
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val serial = Executors.newSingleThreadExecutor { r -> Thread(r, "pass-vault") }
    private val vault = PassVaultService(context, securityEngine)
    private val browser = PassFileBrowser(context)
    private val clipboard = PassSecureClipboard(context)
    private val imeGuard = PassImeGuard(context)
    private var eventSink: EventChannel.EventSink? = null
    private val media = PassMediaService(context, vault, browser) { emit(it) }
    private val player = PassVideoPlayer(context, textures) { emit(it) }
    private val audioGuard = PassAudioOutputGuard(
        context,
        onLeakRisk = { reason ->
            player.pauseAndMuteAll()
            emit(mapOf("type" to "audioLeakRisk", "reason" to reason))
        },
        onOutputsChanged = { privateConnected ->
            emit(mapOf("type" to "audioOutputs", "privateConnected" to privateConnected))
        },
    )

    /** True while the PASS area is on screen (set by Dart through enterPass / leavePass). */
    @Volatile
    var passActive = false
        private set

    private val idleLock = Runnable { forceLockNow("idle_10min") }

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) forceLockNow("screen_off")
        }
    }

    init {
        MethodChannel(messenger, CH_VAULT).setMethodCallHandler(this)
        EventChannel(messenger, CH_EVENTS).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                eventSink = events
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
        ContextCompat.registerReceiver(context, screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
        vault.onReauthLockout = { main.post { forceLockNow("reauth_failed") } }
        cleanCapsuleCache()
    }

    private fun emit(event: Map<String, Any?>) {
        main.post {
            try {
                eventSink?.success(event)
            } catch (_: Throwable) {}
        }
    }

    // ---------------------------------------------------------------------------------
    // lifecycle hooks (called by MainActivity)
    // ---------------------------------------------------------------------------------

    fun onUserInteraction() {
        if (!passActive) return
        main.removeCallbacks(idleLock)
        main.postDelayed(idleLock, IDLE_LOCK_MS)
    }

    /** Synchronous instant lock. Safe to call any time; does nothing outside PASS. */
    fun forceLockNow(reason: String) {
        if (!passActive && !vault.unlocked) {
            // Still wipe any sensitive PASS clipboard entry if one is pending.
            if (clipboard.pendingClearScheduled()) {
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    clipboard.clearIfOurs()
                } else {
                    main.post { clipboard.clearIfOurs() }
                }
            }
            return
        }
        main.removeCallbacks(idleLock)
        if (Looper.myLooper() == Looper.getMainLooper()) {
            clipboard.clearIfOurs()
        } else {
            main.post { clipboard.clearIfOurs() }
        }
        media.onLocked()
        try {
            vault.lock()
        } catch (_: Throwable) {}
        player.disposeAll()
        audioGuard.stop()
        setKeepScreenOn(false)
        emit(mapOf("type" to "locked", "reason" to reason))
    }

    fun dispose() {
        forceLockNow("destroy")
        eventSink = null
        main.removeCallbacks(idleLock)
        clipboard.release()
        media.shutdown()
        serial.shutdownNow()
        try {
            context.unregisterReceiver(screenOffReceiver)
        } catch (_: Throwable) {}
    }

    private fun setKeepScreenOn(on: Boolean) {
        main.post {
            try {
                if (on) {
                    activity.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                } else {
                    activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                }
            } catch (_: Throwable) {}
        }
    }

    private fun applyWindowProtection(on: Boolean, keepSecure: Boolean) {
        SecurityEngine.setScreenProtection(activity, on || keepSecure)
        SecurityEngine.applyAccessibilityPrivacy(activity, on)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            try {
                activity.setRecentsScreenshotEnabled(!on)
            } catch (_: Throwable) {}
        }
    }

    private fun cleanCapsuleCache() {
        val dir = File(context.cacheDir, PassEncryptedCapsuleProvider.DIR)
        val cutoff = System.currentTimeMillis() - 24 * 3600 * 1000L
        dir.listFiles()?.forEach { if (it.lastModified() < cutoff) it.delete() }
    }

    // ---------------------------------------------------------------------------------
    // dispatch
    // ---------------------------------------------------------------------------------

    /**
     * After a successful sign-in: start the idle timer and, right after the unlock result,
     * delete unfinished imports whose cleanup period has passed (PQ6-B). Dart is told how
     * many were removed (`resumePruned`).
     */
    private fun afterSignIn() {
        onUserInteraction()
        try {
            serial.execute {
                try {
                    if (vault.unlocked) media.listResumable()
                } catch (_: Throwable) {}
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {}
    }

    private fun background(result: MethodChannel.Result, block: () -> Any?) {
        try {
            serial.execute {
                try {
                    val value = block()
                    main.post { result.success(value) }
                } catch (e: PassNativeException) {
                    main.post { result.error(e.code, e.message, null) }
                } catch (e: SecurityException) {
                    main.post { result.error("forbidden", e.message, null) }
                } catch (e: Throwable) {
                    main.post { result.error("failed", e.message ?: e.javaClass.simpleName, null) }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            main.post { result.error("disposed", "PASS チャンネルは既に終了しています", null) }
        }
    }

    private fun bytes(call: MethodCall, key: String): ByteArray? = call.argument<ByteArray>(key)

    private fun jsonToPlain(v: Any?): Any? = when (v) {
        is JSONObject -> v.keys().asSequence().associateWith { jsonToPlain(v.opt(it)) }
        is JSONArray -> (0 until v.length()).map { jsonToPlain(v.opt(it)) }
        JSONObject.NULL -> null
        else -> v
    }

    private fun nativeJson(method: String, args: JSONObject = JSONObject(), vararg bins: ByteArray?): Any? =
        jsonToPlain(JSONObject(String(PassNative.call(method, args, *bins), Charsets.UTF_8)))

    private fun nativeArray(method: String, args: JSONObject = JSONObject(), vararg bins: ByteArray?): Any? =
        jsonToPlain(JSONArray(String(PassNative.call(method, args, *bins), Charsets.UTF_8)))

    private fun requireUnlocked() {
        if (!vault.unlocked) throw PassNativeException("locked", "PASS はロックされています")
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            // --- entrance ------------------------------------------------------------
            "getStatus" -> background(result) { vault.status() }
            "runGate" -> background(result) { vault.runGate() }
            "enterPass" -> {
                passActive = true
                applyWindowProtection(true, false)
                onUserInteraction()
                result.success(true)
            }
            "leavePass" -> {
                forceLockNow(call.argument<String>("reason") ?: "leave")
                passActive = false
                applyWindowProtection(false, call.argument<Boolean>("keepSecure") ?: false)
                result.success(true)
            }
            "lockNow" -> {
                forceLockNow(call.argument<String>("reason") ?: "manual")
                result.success(true)
            }
            "touch" -> {
                onUserInteraction()
                result.success(true)
            }
            "markBackPracticeDone" -> background(result) { vault.markBackPracticeDone(); true }

            // --- setup / sign-in -----------------------------------------------------
            "calibrate" -> background(result) { vault.calibrate() }
            "evaluatePassword" -> background(result) {
                val pw = bytes(call, "password") ?: ByteArray(0)
                try {
                    jsonToPlain(JSONObject(String(PassNative.unwrap(io.github.sc8z35a.daytool.pass.jni.PassNativeBridge.nativeEvaluatePassword(pw)), Charsets.UTF_8)))
                } finally {
                    pw.fill(0)
                }
            }
            "generatePassword" -> background(result) {
                val out = PassNative.call("generatePassword", JSONObject().put("length", call.argument<Int>("length") ?: 20))
                String(out, Charsets.UTF_8).also { out.fill(0) }
            }
            "setBlockWords" -> background(result) {
                if (vault.vaultExists()) requireUnlocked()
                nativeJson("setBlockWords", JSONObject().put("words", JSONArray(call.argument<List<String>>("words") ?: emptyList<String>())).put("append", call.argument<Boolean>("append") ?: true))
            }
            "createVault" -> background(result) {
                val pw = bytes(call, "password") ?: ByteArray(0)
                try {
                    vault.createVault(pw, call.argument<Map<*, *>>("kdf"))
                } finally {
                    pw.fill(0)
                }
            }
            "unlock" -> background(result) {
                val pw = bytes(call, "password") ?: ByteArray(0)
                try {
                    vault.unlock(pw, recovery = false).also { if (it["ok"] == true) afterSignIn() }
                } finally {
                    pw.fill(0)
                }
            }
            "unlockWithRecovery" -> background(result) {
                val code = bytes(call, "code") ?: ByteArray(0)
                try {
                    vault.unlock(code, recovery = true).also { if (it["ok"] == true) afterSignIn() }
                } finally {
                    code.fill(0)
                }
            }
            "rotateRecovery" -> background(result) {
                requireUnlocked()
                val cur = bytes(call, "current")
                try {
                    vault.rotateRecoveryCode(cur)
                } finally {
                    cur?.fill(0)
                }
            }
            "changePassword" -> background(result) {
                requireUnlocked()
                val pw = bytes(call, "password") ?: ByteArray(0)
                val cur = bytes(call, "current")
                try {
                    vault.changePassword(pw, cur)
                } finally {
                    pw.fill(0)
                    cur?.fill(0)
                }
            }

            // --- password entries ----------------------------------------------------
            "secretsList" -> background(result) { requireUnlocked(); nativeArray("secretsList") }
            "secretReveal" -> background(result) {
                requireUnlocked()
                val out = PassNative.call("secretReveal", JSONObject().put("id", call.argument<String>("id")))
                String(out, Charsets.UTF_8).also { out.fill(0) }
            }
            "secretCopy" -> background(result) {
                requireUnlocked()
                val out = PassNative.call("secretReveal", JSONObject().put("id", call.argument<String>("id")))
                val text = String(out, Charsets.UTF_8)
                out.fill(0)
                main.post { clipboard.copy(text, "PASS") }
                true
            }
            "copySensitiveText" -> {
                clipboard.copy(call.argument<String>("text") ?: "", "PASS")
                result.success(true)
            }
            "secretUpsert" -> background(result) {
                requireUnlocked()
                val rec = bytes(call, "record")
                try {
                    nativeJson("secretUpsert", JSONObject(), rec)
                } finally {
                    rec?.fill(0)
                }
            }
            "secretDelete" -> background(result) {
                requireUnlocked()
                nativeJson("secretDelete", JSONObject().put("id", call.argument<String>("id")))
            }
            "secretsImport" -> background(result) {
                requireUnlocked()
                val recs = bytes(call, "records")
                try {
                    nativeJson("secretsImport", JSONObject(), recs)
                } finally {
                    recs?.fill(0)
                }
            }
            "readImportFile" -> background(result) {
                requireUnlocked()
                val f = browser.resolve(call.argument<String>("path") ?: "")
                if (f.length() > 8L * 1024 * 1024) throw PassNativeException("invalid_input", "8 MiB を超えるファイルは取り込めません")
                f.readBytes()
            }

            // --- media ---------------------------------------------------------------
            "mediaList" -> background(result) { requireUnlocked(); nativeArray("mediaList") }
            "mediaThumb" -> background(result) {
                requireUnlocked()
                PassNative.call("mediaThumb", JSONObject().put("id", call.argument<String>("id")))
            }
            "mediaRead" -> background(result) {
                requireUnlocked()
                PassNative.call("mediaRead", JSONObject().put("id", call.argument<String>("id")))
            }
            "mediaAddText" -> background(result) {
                requireUnlocked()
                val text = bytes(call, "text")
                try {
                    nativeJson("mediaAddText", JSONObject().put("name", call.argument<String>("name") ?: "memo.txt"), text)
                } finally {
                    text?.fill(0)
                }
            }
            "mediaSaveText" -> background(result) {
                requireUnlocked()
                val text = bytes(call, "text")
                try {
                    nativeJson("mediaSaveText", JSONObject().put("id", call.argument<String>("id")), text)
                } finally {
                    text?.fill(0)
                }
            }
            "mediaRename" -> background(result) {
                requireUnlocked()
                nativeJson("mediaRename", JSONObject().put("id", call.argument<String>("id")).put("name", call.argument<String>("name")))
            }
            "mediaDelete" -> background(result) {
                requireUnlocked()
                nativeJson("mediaDelete", JSONObject().put("id", call.argument<String>("id")))
            }
            "mediaExport" -> background(result) {
                requireUnlocked()
                media.export(call.argument<String>("id") ?: "", call.argument<String>("destDir") ?: "")
            }
            "importEstimate" -> background(result) {
                requireUnlocked()
                media.estimate(call.argument<List<String>>("paths") ?: emptyList())
            }
            "importStart" -> {
                if (!vault.unlocked) {
                    result.error("locked", "PASS はロックされています", null)
                } else {
                    setKeepScreenOn(true)
                    media.startBatch(call.argument<List<String>>("paths") ?: emptyList(), call.argument<Boolean>("strip")) {
                        setKeepScreenOn(false)
                    }
                    result.success(true)
                }
            }
            "importCancel" -> {
                media.cancelBatch()
                result.success(true)
            }
            "resumeList" -> background(result) { requireUnlocked(); media.listResumable() }
            "resumeJob" -> background(result) {
                requireUnlocked()
                setKeepScreenOn(true)
                media.resume(call.argument<String>("itemId") ?: "") { setKeepScreenOn(false) }
                true
            }
            "discardJob" -> background(result) {
                requireUnlocked()
                media.discard(call.argument<String>("itemId") ?: "")
            }

            // --- video ---------------------------------------------------------------
            "videoOpen" -> background(result) {
                requireUnlocked()
                val id = call.argument<String>("id") ?: ""
                val st = JSONObject(String(PassNative.call("streamOpen", JSONObject().put("id", id)), Charsets.UTF_8))
                val handle = st.getLong("handle")
                val handleOwned = java.util.concurrent.atomic.AtomicBoolean(false)
                try {
                    val settings = JSONObject(String(PassNative.call("settingsGet"), Charsets.UTF_8))
                    val latch = java.util.concurrent.CountDownLatch(1)
                    var opened: Map<String, Any>? = null
                    var failure: Throwable? = null
                    val posted = main.post {
                        try {
                            opened = player.open(handle, settings.optBoolean("softwareDecode"), settings.optBoolean("autoMute", true)) { h ->
                                try {
                                    serial.execute {
                                        try {
                                            PassNative.call("streamClose", JSONObject().put("handle", h))
                                        } catch (_: Throwable) {}
                                    }
                                } catch (_: java.util.concurrent.RejectedExecutionException) {
                                    runCatching { PassNative.call("streamClose", JSONObject().put("handle", h)) }
                                }
                            }
                            handleOwned.set(true)
                            audioGuard.start()
                        } catch (t: Throwable) {
                            failure = t
                        } finally {
                            latch.countDown()
                        }
                    }
                    if (!posted) throw PassNativeException("failed", "動画再生の初期化に失敗しました")
                    val completed = try {
                        latch.await(10L, java.util.concurrent.TimeUnit.SECONDS)
                    } catch (ie: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw ie
                    }
                    if (!completed) {
                        throw PassNativeException("timeout", "動画の読み込みがタイムアウトしました")
                    }
                    failure?.let { throw it }
                    (opened ?: emptyMap()) + mapOf(
                        "privateOutput" to audioGuard.privateOutputConnected(),
                        "outputs" to audioGuard.outputNames(),
                        "softwareDecode" to settings.optBoolean("softwareDecode"),
                    )
                } catch (t: Throwable) {
                    if (!handleOwned.get()) {
                        runCatching { PassNative.call("streamClose", JSONObject().put("handle", handle)) }
                    }
                    throw t
                }
            }
            "videoPlay" -> {
                player.play(call.argument<Number>("textureId")?.toLong() ?: -1)
                result.success(true)
            }
            "videoPause" -> {
                player.pause(call.argument<Number>("textureId")?.toLong() ?: -1)
                result.success(true)
            }
            "videoSeek" -> {
                player.seekTo(call.argument<Number>("textureId")?.toLong() ?: -1, call.argument<Number>("positionMs")?.toLong() ?: 0)
                result.success(true)
            }
            "videoSetMuted" -> {
                player.setMuted(call.argument<Number>("textureId")?.toLong() ?: -1, call.argument<Boolean>("muted") ?: true)
                result.success(true)
            }
            "videoStatus" -> result.success(player.status(call.argument<Number>("textureId")?.toLong() ?: -1))
            "videoDispose" -> {
                player.dispose(call.argument<Number>("textureId")?.toLong() ?: -1)
                if (!player.isOpen()) audioGuard.stop()
                result.success(true)
            }
            "audioOutputs" -> result.success(
                mapOf("privateConnected" to audioGuard.privateOutputConnected(), "outputs" to audioGuard.outputNames()),
            )

            // --- file browser / IME --------------------------------------------------
            "browserVolumes" -> background(result) {
                requireUnlocked()
                mapOf(
                    "allFilesAccess" to browser.hasAllFilesAccess(),
                    "volumes" to browser.volumes().map { mapOf("path" to it.path, "label" to it.label, "primary" to it.primary, "removable" to it.removable) },
                )
            }
            "browserList" -> background(result) {
                requireUnlocked()
                browser.list(call.argument<String>("path") ?: "", call.argument<List<String>>("kinds")?.toSet())
            }
            "browserRequestAccess" -> {
                val intent = browser.allFilesAccessIntent()
                if (intent == null) {
                    result.success(false)
                } else {
                    // Opening system settings pauses the app: PASS locks (by design).
                    try {
                        activity.startActivity(intent)
                        result.success(true)
                    } catch (e: Throwable) {
                        result.error("failed", e.message, null)
                    }
                }
            }
            "activeIme" -> result.success(imeGuard.current().toMap())
            "showImePicker" -> result.success(imeGuard.showPicker())

            // --- engraved log --------------------------------------------------------
            "logEvent" -> background(result) {
                requireUnlocked()
                vault.engrave(call.argument<String>("eventType") ?: "", call.argument<String>("vaultName") ?: "", call.argument<String>("result") ?: "SUCCESS")
            }
            "logsList" -> background(result) {
                requireUnlocked()
                val args = JSONObject()
                    .put("offset", call.argument<Int>("offset") ?: 0)
                    .put("limit", call.argument<Int>("limit") ?: 100)
                    .put("query", call.argument<String>("query") ?: "")
                    .put("types", JSONArray(call.argument<List<String>>("types") ?: emptyList<String>()))
                call.argument<String>("archiveId")?.let { args.put("archiveId", it) }
                nativeJson("logList", args)
            }
            "logsVerify" -> {
                val full = call.argument<Boolean>("full") ?: false
                background(result) {
                    requireUnlocked()
                    val out = nativeJson("logVerify", JSONObject().put("full", full).put("threads", 4))
                    if (full) emit(mapOf("type" to "logVerified", "report" to out))
                    out
                }
            }
            "archivesList" -> background(result) { requireUnlocked(); nativeArray("archiveList") }
            "archiveVerify" -> background(result) {
                requireUnlocked()
                nativeJson("archiveVerify", JSONObject().put("id", call.argument<String>("id")))
            }

            // --- backup / share ------------------------------------------------------
            "backupCreate" -> background(result) {
                requireUnlocked()
                val dir = browser.exportDir(call.argument<String>("destDir") ?: "")
                val stamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
                var n = 0
                var dest: File
                do {
                    dest = File(dir, io.github.sc8z35a.daytool.pass.internal.PathPolicy.numberedName("BucketPASS2026_backup_$stamp.bpass26", n++))
                } while (dest.exists())
                createCapsule(call, dest, "backup", null)
            }
            "shareCapsule" -> background(result) {
                requireUnlocked()
                val dir = File(context.cacheDir, PassEncryptedCapsuleProvider.DIR).apply { mkdirs() }
                val dest = File(dir, "BucketPASS2026_share_${System.currentTimeMillis()}.bpass26")
                val rep = createCapsule(call, dest, "share", call.argument<List<String>>("mediaIds") ?: emptyList())
                val uri = FileProvider.getUriForFile(context, PassEncryptedCapsuleProvider.authority(context.packageName), dest)
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "application/octet-stream"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                main.post {
                    // The share sheet pauses the app: PASS locks (by design).
                    if (!activity.isFinishing && !activity.isDestroyed) {
                        runCatching {
                            activity.startActivity(Intent.createChooser(send, "暗号化カプセル (.bpass26) を共有"))
                        }
                    }
                }
                rep
            }
            "backupVerify" -> background(result) {
                requireUnlocked()
                val f = browser.resolve(call.argument<String>("path") ?: "")
                val mp = bytes(call, "masterPassword")
                val pp = bytes(call, "passphrase")
                try {
                    nativeJson("backupVerify", JSONObject().put("path", f.path), mp, pp)
                } finally {
                    mp?.fill(0)
                    pp?.fill(0)
                }
            }
            "backupRestore" -> background(result) {
                requireUnlocked()
                val f = browser.resolve(call.argument<String>("path") ?: "")
                val label = "復元 " + SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
                val mp = bytes(call, "masterPassword")
                val pp = bytes(call, "passphrase")
                try {
                    nativeJson("backupRestore", JSONObject().put("path", f.path).put("label", label), mp, pp)
                } finally {
                    mp?.fill(0)
                    pp?.fill(0)
                }
            }

            // --- settings ------------------------------------------------------------
            "settingsGet" -> background(result) { requireUnlocked(); nativeJson("settingsGet") }
            "settingsSet" -> background(result) {
                requireUnlocked()
                val patch = JSONObject((call.arguments as? Map<*, *>)?.mapKeys { it.key.toString() } ?: emptyMap<String, Any>())
                nativeJson("settingsSet", patch)
            }
            else -> result.notImplemented()
        }
    }

    private fun createCapsule(call: MethodCall, dest: File, kind: String, mediaIds: List<String>?): Any? {
        val (header, pepper) = vault.headerAndPepper()
        val mp = bytes(call, "masterPassword")
        val pp = bytes(call, "passphrase")
        val mpConfirm = bytes(call, "masterPasswordConfirm")
        val ppConfirm = bytes(call, "passphraseConfirm")
        val pepperCopy = pepper.copyOf()
        try {
            val args = JSONObject().put("dest", dest.path).put("kind", kind)
            if (mediaIds != null) args.put("mediaIds", JSONArray(mediaIds))
            call.argument<Map<*, *>>("kdf")?.let { k ->
                args.put(
                    "kdf",
                    JSONObject()
                        .put("m_kib", (k["mKib"] as Number).toInt())
                        .put("t_cost", (k["tCost"] as Number).toInt())
                        .put("p_lanes", (k["pLanes"] as Number).toInt()),
                )
            }
            return nativeJson(
                "backupCreate",
                args,
                mp,
                pp,
                mpConfirm,
                ppConfirm,
                header,
                pepperCopy,
            )
        } finally {
            mp?.fill(0)
            pp?.fill(0)
            mpConfirm?.fill(0)
            ppConfirm?.fill(0)
            header.fill(0)
            pepper.fill(0)
            pepperCopy.fill(0)
        }
    }

    /** Whether an import is running (the activity keeps the screen on meanwhile). */
    fun importRunning(): Boolean = media.running
}
