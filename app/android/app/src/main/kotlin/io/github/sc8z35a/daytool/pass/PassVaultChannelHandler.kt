package io.github.sc8z35a.daytool.pass

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.ClipData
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
import io.github.sc8z35a.daytool.pass.internal.PassSealedFile
import io.github.sc8z35a.daytool.pass.internal.PassSecureClipboard
import io.github.sc8z35a.daytool.pass.internal.PassVaultService
import io.github.sc8z35a.daytool.pass.internal.PassVideoPlayer
import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import io.github.sc8z35a.daytool.pass.jni.PassNativeException
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
        private const val VIDEO_OPEN_TIMEOUT_SEC = 10L
        private const val SECRET_COPY_TIMEOUT_SEC = 5L
        private const val MAX_IMPORT_READ_BYTES = 8 * 1024 * 1024
        private const val MAX_BACKUP_NAME_ATTEMPTS = 10_000

        internal fun safeIntArg(call: MethodCall, key: String, default: Int, minVal: Int = Int.MIN_VALUE, maxVal: Int = Int.MAX_VALUE): Int {
            val raw = call.argument<Any?>(key) as? Number ?: return default
            if (raw is Double && !raw.isFinite()) return default
            if (raw is Float && !raw.isFinite()) return default
            return raw.toLong().coerceIn(minVal.toLong(), maxVal.toLong()).toInt()
        }

        /**
         * Three-state atomic handoff coordinating a worker thread waiting on a main-thread action
         * (videoOpen, secretCopy, shareCapsule) so timeouts never cause double-close, leaked
         * players/guards, or post-timeout clipboard writes.
         */
        internal class MainThreadHandoff {
            companion object {
                const val PENDING = 0
                const val COMPLETED = 1
                const val CANCELLED = 2
            }

            private val state = java.util.concurrent.atomic.AtomicInteger(PENDING)

            fun isPending(): Boolean = state.get() == PENDING
            fun tryComplete(): Boolean = state.compareAndSet(PENDING, COMPLETED)
            fun tryCancel(): Boolean = state.compareAndSet(PENDING, CANCELLED)
            fun isCompleted(): Boolean = state.get() == COMPLETED
        }
    }

    private class CancelableTask(
        private val runBody: () -> Unit,
        private val onCancel: () -> Unit,
    ) : Runnable {
        private val finished = AtomicBoolean(false)
        override fun run() {
            if (finished.compareAndSet(false, true)) {
                runBody()
            }
        }

        fun cancel() {
            if (finished.compareAndSet(false, true)) {
                onCancel()
            }
        }
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val serial = Executors.newSingleThreadExecutor { r -> Thread(r, "pass-vault") }
    private val vault = PassVaultService(context, securityEngine)
    private val browser = PassFileBrowser(context)
    private val clipboard = PassSecureClipboard(context)
    private val imeGuard = PassImeGuard(context)
    private val vaultChannel = MethodChannel(messenger, CH_VAULT)
    private val eventsChannel = EventChannel(messenger, CH_EVENTS)
    private val disposed = AtomicBoolean(false)
    @Volatile
    private var eventSink: EventChannel.EventSink? = null
    private var screenOffRegistered = false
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
        vaultChannel.setMethodCallHandler(this)
        eventsChannel.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                if (disposed.get()) return
                eventSink = events
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
        try {
            ContextCompat.registerReceiver(context, screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
            screenOffRegistered = true
        } catch (_: Throwable) {
            screenOffRegistered = false
        }
        vault.onReauthLockout = { main.post { forceLockNow("reauth_failed") } }
        try {
            serial.execute { cleanCapsuleCache() }
        } catch (_: Throwable) {}
    }

    private fun MethodChannel.Result.singleShot(): MethodChannel.Result {
        val delegate = this
        val replied = AtomicBoolean(false)
        fun onMain(block: () -> Unit) {
            if (Looper.myLooper() === Looper.getMainLooper()) {
                try {
                    block()
                } catch (_: Throwable) {}
            } else {
                main.post {
                    try {
                        block()
                    } catch (_: Throwable) {}
                }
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
            try {
                eventSink?.success(event)
            } catch (_: Throwable) {}
        }
    }

    // ---------------------------------------------------------------------------------
    // lifecycle hooks (called by MainActivity)
    // ---------------------------------------------------------------------------------

    fun onUserInteraction() {
        if ((!passActive && !vault.unlocked) || disposed.get()) return
        main.removeCallbacks(idleLock)
        main.postDelayed(idleLock, IDLE_LOCK_MS)
    }

    /**
     * Synchronous instant lock. Always increments the vault lockEpoch and wipes native keys so
     * an in-flight Argon2id unlock/createVault can never complete after pause/stop/security lockdown.
     */
    fun forceLockNow(reason: String) {
        val wasActiveOrUnlocked = passActive || vault.unlocked
        main.removeCallbacks(idleLock)
        media.onLocked()
        try {
            vault.lock()
        } catch (_: Throwable) {}
        if (!wasActiveOrUnlocked) return
        if (Looper.myLooper() == Looper.getMainLooper()) {
            clipboard.clearIfOurs()
        } else {
            main.post { clipboard.clearIfOurs() }
        }
        player.disposeAll()
        audioGuard.stop()
        setKeepScreenOn(false)
        emit(mapOf("type" to "locked", "reason" to reason))
    }

    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        try {
            vaultChannel.setMethodCallHandler(null)
        } catch (_: Throwable) {}
        try {
            eventsChannel.setStreamHandler(null)
        } catch (_: Throwable) {}
        forceLockNow("destroy")
        passActive = false
        eventSink = null
        clipboard.clearIfOurs()
        clipboard.release()
        media.shutdown()
        val drained = serial.shutdownNow()
        for (task in drained) {
            if (task is CancelableTask) {
                try {
                    task.cancel()
                } catch (_: Throwable) {}
            }
        }
        // Only remove idleLock (never removeCallbacksAndMessages(null)) so posted ByteArray
        // zeroization callbacks and pending MethodChannel replies still execute cleanly.
        main.removeCallbacks(idleLock)
        if (screenOffRegistered) {
            screenOffRegistered = false
            try {
                context.unregisterReceiver(screenOffReceiver)
            } catch (_: Throwable) {}
        }
    }

    private fun setKeepScreenOn(on: Boolean) {
        main.post {
            try {
                if (activity.isDestroyed) return@post
                if (on) {
                    activity.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                } else {
                    activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                }
            } catch (_: Throwable) {}
        }
    }

    private fun applyWindowProtection(on: Boolean, keepSecure: Boolean) {
        SecurityEngine.setScreenProtection(activity, on, owner = "pass")
        if (!on && keepSecure) {
            SecurityEngine.setScreenProtection(activity, true, owner = "main")
        }
        SecurityEngine.applyAccessibilityPrivacy(activity, on)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            try {
                activity.setRecentsScreenshotEnabled(!on)
            } catch (_: Throwable) {}
        }
    }

    private fun cleanCapsuleCache() {
        try {
            val dir = File(context.cacheDir, PassEncryptedCapsuleProvider.DIR)
            val cutoff = System.currentTimeMillis() - 24 * 3600 * 1000L
            dir.listFiles()?.forEach { f ->
                if (f.isFile && !PassSealedFile.isSymlinkSafe(f) && f.lastModified() in 1L until cutoff) {
                    f.delete()
                }
            }
        } catch (_: Throwable) {}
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
                    if (vault.unlocked && !disposed.get()) media.listResumable()
                } catch (_: Throwable) {}
            }
        } catch (_: Throwable) {}
    }

    private fun background(
        result: MethodChannel.Result,
        onReject: (() -> Unit)? = null,
        wipeSensitiveBytesOnReply: Boolean = false,
        block: () -> Any?,
    ) {
        val task = CancelableTask(
            runBody = {
                try {
                    val value = block()
                    if (wipeSensitiveBytesOnReply && value is ByteArray) {
                        val posted = main.post {
                            try {
                                if (!vault.unlocked || !passActive || disposed.get()) {
                                    result.error("locked", "PASS はロックされています", null)
                                } else {
                                    result.success(value)
                                }
                            } finally {
                                value.fill(0)
                            }
                        }
                        if (!posted) {
                            value.fill(0)
                            result.error("disposed", "Main looper unavailable", null)
                        }
                    } else {
                        result.success(value)
                    }
                } catch (e: PassNativeException) {
                    result.error(e.code, e.message, null)
                } catch (e: SecurityException) {
                    result.error("forbidden", e.message, null)
                } catch (e: Throwable) {
                    if (e is InterruptedException) Thread.currentThread().interrupt()
                    result.error("failed", e.message ?: e.javaClass.simpleName, null)
                }
            },
            onCancel = {
                try {
                    onReject?.invoke()
                } catch (_: Throwable) {}
                result.error("disposed", "PASS handler disposed", null)
            },
        )
        try {
            serial.execute(task)
        } catch (_: Throwable) {
            task.cancel()
        }
    }

    private fun bytes(call: MethodCall, key: String): ByteArray? = call.argument<ByteArray>(key)

    private fun wipeAll(vararg arrays: ByteArray?) {
        for (a in arrays) a?.fill(0)
    }

    private fun jsonToPlain(v: Any?): Any? = when (v) {
        is JSONObject -> v.keys().asSequence().associateWith { jsonToPlain(v.opt(it)) }
        is JSONArray -> (0 until v.length()).map { jsonToPlain(v.opt(it)) }
        JSONObject.NULL -> null
        else -> v
    }

    private fun nativeJson(method: String, args: JSONObject = JSONObject(), vararg bins: ByteArray?): Any? {
        val raw = PassNative.call(method, args, *bins)
        return try {
            jsonToPlain(JSONObject(String(raw, Charsets.UTF_8)))
        } finally {
            raw.fill(0)
        }
    }

    private fun nativeArray(method: String, args: JSONObject = JSONObject(), vararg bins: ByteArray?): Any? {
        val raw = PassNative.call(method, args, *bins)
        return try {
            jsonToPlain(JSONArray(String(raw, Charsets.UTF_8)))
        } finally {
            raw.fill(0)
        }
    }

    private fun requireUnlocked() {
        if (!vault.unlocked || !passActive) throw PassNativeException("locked", "PASS はロックされています")
    }

    private fun closeNativeStreamSafely(handle: Long) {
        try {
            PassNative.call("streamClose", JSONObject().put("handle", handle)).fill(0)
        } catch (_: Throwable) {}
    }

    override fun onMethodCall(call: MethodCall, rawResult: MethodChannel.Result) {
        val result = rawResult.singleShot()
        if (disposed.get()) {
            result.error("disposed", "PASS handler disposed", null)
            return
        }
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
            "evaluatePassword" -> {
                val pw = bytes(call, "password") ?: ByteArray(0)
                background(result, onReject = { pw.fill(0) }) {
                    try {
                        if (!PassNativeBridge.isAvailable) {
                            throw PassNativeException("native_unavailable", PassNativeBridge.loadError ?: "libpass_core.so missing")
                        }
                        val out = PassNative.unwrap(PassNativeBridge.nativeEvaluatePassword(pw))
                        try {
                            jsonToPlain(JSONObject(String(out, Charsets.UTF_8)))
                        } finally {
                            out.fill(0)
                        }
                    } finally {
                        pw.fill(0)
                    }
                }
            }
            "generatePassword" -> background(result) {
                val len = safeIntArg(call, "length", 20, minVal = 1, maxVal = 512)
                val out = PassNative.call("generatePassword", JSONObject().put("length", len))
                try {
                    String(out, Charsets.UTF_8)
                } finally {
                    out.fill(0)
                }
            }
            "setBlockWords" -> background(result) {
                if (vault.vaultExists()) requireUnlocked()
                val rawWords = (call.argument<List<*>>("words") ?: emptyList<Any?>()).mapNotNull { it as? String }
                nativeJson("setBlockWords", JSONObject().put("words", JSONArray(rawWords)).put("append", call.argument<Boolean>("append") ?: true))
            }
            "createVault" -> {
                val pw = bytes(call, "password") ?: ByteArray(0)
                val kdf = call.argument<Map<*, *>>("kdf")
                background(result, onReject = { pw.fill(0) }) {
                    if (!passActive || disposed.get()) {
                        pw.fill(0)
                        throw PassNativeException("locked", "PASS 画面がアクティブではありません")
                    }
                    val out = vault.createVault(pw, kdf)
                    if (!passActive || disposed.get()) {
                        forceLockNow("inactive_after_create")
                    } else {
                        onUserInteraction()
                    }
                    out
                }
            }
            "unlock" -> {
                val pw = bytes(call, "password") ?: ByteArray(0)
                background(result, onReject = { pw.fill(0) }) {
                    if (!passActive || disposed.get()) {
                        pw.fill(0)
                        return@background mapOf("ok" to false, "error" to "cancelled")
                    }
                    val res = vault.unlock(pw, recovery = false)
                    if (res["ok"] == true) {
                        if (!passActive || disposed.get()) {
                            forceLockNow("inactive_after_unlock")
                            return@background mapOf("ok" to false, "error" to "cancelled")
                        }
                        afterSignIn()
                    }
                    res
                }
            }
            "unlockWithRecovery" -> {
                val code = bytes(call, "code") ?: ByteArray(0)
                background(result, onReject = { code.fill(0) }) {
                    if (!passActive || disposed.get()) {
                        code.fill(0)
                        return@background mapOf("ok" to false, "error" to "cancelled")
                    }
                    val res = vault.unlock(code, recovery = true)
                    if (res["ok"] == true) {
                        if (!passActive || disposed.get()) {
                            forceLockNow("inactive_after_unlock")
                            return@background mapOf("ok" to false, "error" to "cancelled")
                        }
                        afterSignIn()
                    }
                    res
                }
            }
            "rotateRecovery" -> {
                val current = bytes(call, "current")
                background(result, onReject = { wipeAll(current) }) {
                    try {
                        requireUnlocked()
                        vault.rotateRecoveryCode(current)
                    } finally {
                        wipeAll(current)
                    }
                }
            }
            "changePassword" -> {
                val pw = bytes(call, "password") ?: ByteArray(0)
                val current = bytes(call, "current")
                background(result, onReject = { wipeAll(pw, current) }) {
                    try {
                        requireUnlocked()
                        vault.changePassword(pw, current)
                    } finally {
                        wipeAll(pw, current)
                    }
                }
            }

            // --- password entries ----------------------------------------------------
            "secretsList" -> background(result) { requireUnlocked(); nativeArray("secretsList") }
            "secretReveal" -> {
                val id = call.argument<String>("id")
                val task = CancelableTask(
                    runBody = {
                        try {
                            requireUnlocked()
                            val out = PassNative.call("secretReveal", JSONObject().put("id", id))
                            val text = try {
                                String(out, Charsets.UTF_8)
                            } finally {
                                out.fill(0)
                            }
                            val posted = main.post {
                                if (!vault.unlocked || !passActive || disposed.get()) {
                                    result.error("locked", "PASS はロックされています", null)
                                } else {
                                    result.success(text)
                                }
                            }
                            if (!posted) {
                                result.error("disposed", "Main looper unavailable", null)
                            }
                        } catch (e: PassNativeException) {
                            result.error(e.code, e.message, null)
                        } catch (e: SecurityException) {
                            result.error("forbidden", e.message, null)
                        } catch (e: Throwable) {
                            if (e is InterruptedException) Thread.currentThread().interrupt()
                            result.error("failed", e.message ?: e.javaClass.simpleName, null)
                        }
                    },
                    onCancel = {
                        result.error("disposed", "PASS handler disposed", null)
                    },
                )
                try {
                    serial.execute(task)
                } catch (_: Throwable) {
                    task.cancel()
                }
            }
            "secretCopy" -> background(result) {
                requireUnlocked()
                val out = PassNative.call("secretReveal", JSONObject().put("id", call.argument<String>("id")))
                val text = try {
                    String(out, Charsets.UTF_8)
                } finally {
                    out.fill(0)
                }
                val handoff = MainThreadHandoff()
                val copied = AtomicBoolean(false)
                val locked = AtomicBoolean(false)
                val latch = CountDownLatch(1)
                val posted = main.post {
                    try {
                        if (!handoff.isPending()) return@post
                        if (vault.unlocked && passActive && !disposed.get()) {
                            if (handoff.tryComplete()) {
                                copied.set(clipboard.copy(text, "PASS"))
                            }
                        } else {
                            locked.set(true)
                            handoff.tryCancel()
                        }
                    } finally {
                        latch.countDown()
                    }
                }
                if (!posted) {
                    handoff.tryCancel()
                    throw IllegalStateException("Main looper unavailable for secretCopy")
                }
                val completed = try {
                    latch.await(SECRET_COPY_TIMEOUT_SEC, TimeUnit.SECONDS)
                } catch (ie: InterruptedException) {
                    handoff.tryCancel()
                    Thread.currentThread().interrupt()
                    throw ie
                }
                if (!completed) {
                    if (handoff.tryCancel()) {
                        throw IllegalStateException("Clipboard copy timed out")
                    }
                }
                if (locked.get()) throw PassNativeException("locked", "PASS はロックされています")
                copied.get()
            }
            "copySensitiveText" -> {
                val ok = clipboard.copy(call.argument<String>("text") ?: "", "PASS")
                result.success(ok)
            }
            "secretUpsert" -> {
                val record = bytes(call, "record")
                background(result, onReject = { wipeAll(record) }) {
                    try {
                        requireUnlocked()
                        nativeJson("secretUpsert", JSONObject(), record)
                    } finally {
                        wipeAll(record)
                    }
                }
            }
            "secretDelete" -> background(result) {
                requireUnlocked()
                nativeJson("secretDelete", JSONObject().put("id", call.argument<String>("id")))
            }
            "secretsImport" -> {
                val records = bytes(call, "records")
                background(result, onReject = { wipeAll(records) }) {
                    try {
                        requireUnlocked()
                        nativeJson("secretsImport", JSONObject(), records)
                    } finally {
                        wipeAll(records)
                    }
                }
            }
            "readImportFile" -> background(result, wipeSensitiveBytesOnReply = true) {
                requireUnlocked()
                val f = browser.resolve(call.argument<String>("path") ?: "")
                if (!f.isFile || PassSealedFile.isSymlinkSafe(f)) {
                    throw PassNativeException("invalid_input", "ファイルではありません")
                }
                PassSealedFile.readBounded(f, MAX_IMPORT_READ_BYTES)
                    ?: throw PassNativeException("invalid_input", "8 MiB を超えるファイルは取り込めません")
            }

            // --- media ---------------------------------------------------------------
            "mediaList" -> background(result) { requireUnlocked(); nativeArray("mediaList") }
            "mediaThumb" -> background(result, wipeSensitiveBytesOnReply = true) {
                requireUnlocked()
                PassNative.call("mediaThumb", JSONObject().put("id", call.argument<String>("id")))
            }
            "mediaRead" -> background(result, wipeSensitiveBytesOnReply = true) {
                requireUnlocked()
                PassNative.call("mediaRead", JSONObject().put("id", call.argument<String>("id")))
            }
            "mediaAddText" -> {
                val name = call.argument<String>("name") ?: "memo.txt"
                val textBytes = bytes(call, "text")
                background(result, onReject = { wipeAll(textBytes) }) {
                    try {
                        requireUnlocked()
                        nativeJson("mediaAddText", JSONObject().put("name", name), textBytes)
                    } finally {
                        wipeAll(textBytes)
                    }
                }
            }
            "mediaSaveText" -> {
                val id = call.argument<String>("id")
                val textBytes = bytes(call, "text")
                background(result, onReject = { wipeAll(textBytes) }) {
                    try {
                        requireUnlocked()
                        nativeJson("mediaSaveText", JSONObject().put("id", id), textBytes)
                    } finally {
                        wipeAll(textBytes)
                    }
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
                val rawPaths = (call.argument<List<*>>("paths") ?: emptyList<Any?>()).mapNotNull { it as? String }
                media.estimate(rawPaths)
            }
            "importStart" -> {
                if (!vault.unlocked || !passActive) {
                    result.error("locked", "PASS はロックされています", null)
                } else {
                    val paths = (call.argument<List<*>>("paths") ?: emptyList<Any?>()).mapNotNull { it as? String }
                    val strip = call.argument<Boolean>("strip")
                    setKeepScreenOn(true)
                    media.startBatch(paths, strip) {
                        if (!media.running) setKeepScreenOn(false)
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
                val itemId = call.argument<String>("itemId") ?: ""
                setKeepScreenOn(true)
                try {
                    media.resume(itemId) {
                        if (!media.running) setKeepScreenOn(false)
                    }
                } catch (t: Throwable) {
                    if (!media.running) setKeepScreenOn(false)
                    throw t
                }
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
                val st = PassNative.json("streamOpen", JSONObject().put("id", id))
                val handle = st.getLong("handle")
                val handoff = MainThreadHandoff()
                val openedRef = AtomicReference<Map<String, Any>?>(null)
                try {
                    val settings = PassNative.json("settingsGet")
                    val latch = CountDownLatch(1)
                    val failureRef = AtomicReference<Throwable?>(null)
                    val posted = main.post {
                        try {
                            if (!handoff.isPending() || disposed.get() || !vault.unlocked || !passActive || activity.isDestroyed) {
                                failureRef.set(PassNativeException("locked", "PASS はロックされています"))
                                return@post
                            }
                            val res = player.open(handle, settings.optBoolean("softwareDecode"), settings.optBoolean("autoMute", true)) { h ->
                                try {
                                    serial.execute { closeNativeStreamSafely(h) }
                                } catch (_: Throwable) {
                                    closeNativeStreamSafely(h)
                                }
                            }
                            // Atomically hand stream ownership to player ONLY if worker has not timed out/cancelled.
                            if (handoff.tryComplete()) {
                                openedRef.set(res)
                                try {
                                    audioGuard.start()
                                } catch (_: Throwable) {}
                            } else {
                                // Worker cancelled concurrently: player.dispose owns closing the handle once.
                                (res["textureId"] as? Number)?.toLong()?.let { player.dispose(it) }
                                if (!player.isOpen()) audioGuard.stop()
                                failureRef.set(IllegalStateException("Video player open cancelled"))
                            }
                        } catch (t: Throwable) {
                            failureRef.set(t)
                        } finally {
                            latch.countDown()
                        }
                    }
                    if (!posted) {
                        throw IllegalStateException("Main looper unavailable for videoOpen")
                    }
                    val completed = try {
                        latch.await(VIDEO_OPEN_TIMEOUT_SEC, TimeUnit.SECONDS)
                    } catch (ie: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw ie
                    }
                    if (!completed) {
                        throw IllegalStateException("Video player open timed out")
                    }
                    failureRef.get()?.let { throw it }
                    (openedRef.get() ?: emptyMap()) + mapOf(
                        "privateOutput" to audioGuard.privateOutputConnected(),
                        "outputs" to audioGuard.outputNames(),
                        "softwareDecode" to settings.optBoolean("softwareDecode"),
                    )
                } catch (t: Throwable) {
                    if (handoff.tryCancel()) {
                        // Main thread never completed player.open -> worker still exclusively owns handle.
                        closeNativeStreamSafely(handle)
                    } else if (handoff.isCompleted()) {
                        // Main thread completed player.open right before timeout/failure -> tear down player.
                        (openedRef.get()?.get("textureId") as? Number)?.toLong()?.let { player.dispose(it) }
                        if (!player.isOpen()) audioGuard.stop()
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
                val rawKinds = call.argument<List<*>>("kinds")?.mapNotNull { it as? String }?.toSet()
                browser.list(call.argument<String>("path") ?: "", rawKinds)
            }
            "browserRequestAccess" -> {
                val intent = browser.allFilesAccessIntent()
                if (intent == null || activity.isFinishing || activity.isDestroyed) {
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
                val rawTypes = (call.argument<List<*>>("types") ?: emptyList<Any?>()).mapNotNull { it as? String }
                val args = JSONObject()
                    .put("offset", safeIntArg(call, "offset", 0, minVal = 0))
                    .put("limit", safeIntArg(call, "limit", 100, minVal = 1, maxVal = 1000))
                    .put("query", call.argument<String>("query") ?: "")
                    .put("types", JSONArray(rawTypes))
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
            "backupCreate" -> {
                val mp = bytes(call, "masterPassword")
                val pp = bytes(call, "passphrase")
                val mpc = bytes(call, "masterPasswordConfirm")
                val ppc = bytes(call, "passphraseConfirm")
                background(result, onReject = { wipeAll(mp, pp, mpc, ppc) }) {
                    try {
                        requireUnlocked()
                        val dir = browser.exportDir(call.argument<String>("destDir") ?: "")
                        val stamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
                        var n = 0
                        var dest: File
                        do {
                            if (n >= MAX_BACKUP_NAME_ATTEMPTS) {
                                throw IllegalStateException("バックアップ出力先ファイル名の採番上限を超えました")
                            }
                            dest = File(dir, io.github.sc8z35a.daytool.pass.internal.PathPolicy.numberedName("BucketPASS2026_backup_$stamp.bpass26", n++))
                        } while (dest.exists() || PassSealedFile.isSymlinkSafe(dest))
                        createCapsule(call, dest, "backup", null, mp, pp, mpc, ppc)
                    } finally {
                        wipeAll(mp, pp, mpc, ppc)
                    }
                }
            }
            "shareCapsule" -> {
                val mp = bytes(call, "masterPassword")
                val pp = bytes(call, "passphrase")
                val mpc = bytes(call, "masterPasswordConfirm")
                val ppc = bytes(call, "passphraseConfirm")
                background(result, onReject = { wipeAll(mp, pp, mpc, ppc) }) {
                    var dest: File? = null
                    val handoff = MainThreadHandoff()
                    try {
                        requireUnlocked()
                        cleanCapsuleCache()
                        val dir = File(context.cacheDir, PassEncryptedCapsuleProvider.DIR).apply { mkdirs() }
                        dest = File(dir, "BucketPASS2026_share_${System.currentTimeMillis()}_${System.nanoTime()}.bpass26")
                        val mediaIds = (call.argument<List<*>>("mediaIds") ?: emptyList<Any?>()).mapNotNull { it as? String }
                        val rep = createCapsule(call, dest, "share", mediaIds, mp, pp, mpc, ppc)
                        val uri = FileProvider.getUriForFile(context, PassEncryptedCapsuleProvider.authority(context.packageName), dest)
                        val send = Intent(Intent.ACTION_SEND).apply {
                            type = "application/octet-stream"
                            putExtra(Intent.EXTRA_STREAM, uri)
                            clipData = ClipData.newRawUri("PASS Capsule", uri)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        val chooser = Intent.createChooser(send, "暗号化カプセル (.bpass26) を共有").apply {
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        val launchError = AtomicReference<Throwable?>(null)
                        val latch = CountDownLatch(1)
                        val posted = main.post {
                            try {
                                if (!handoff.isPending() || disposed.get() || !vault.unlocked || !passActive || activity.isFinishing || activity.isDestroyed) {
                                    launchError.set(IllegalStateException("画面が終了したため共有できません"))
                                } else if (handoff.tryComplete()) {
                                    // The share sheet pauses the app: PASS locks (by design).
                                    activity.startActivity(chooser)
                                }
                            } catch (t: Throwable) {
                                launchError.set(t)
                            } finally {
                                latch.countDown()
                            }
                        }
                        if (!posted || !latch.await(SECRET_COPY_TIMEOUT_SEC, TimeUnit.SECONDS)) {
                            throw IllegalStateException("共有シートの起動に失敗しました")
                        }
                        launchError.get()?.let { throw it }
                        rep
                    } catch (t: Throwable) {
                        if (handoff.tryCancel()) {
                            runCatching { dest?.takeIf { !PassSealedFile.isSymlinkSafe(it) }?.delete() }
                        }
                        throw t
                    } finally {
                        wipeAll(mp, pp, mpc, ppc)
                    }
                }
            }
            "backupVerify" -> {
                val mp = bytes(call, "masterPassword")
                val pp = bytes(call, "passphrase")
                background(result, onReject = { wipeAll(mp, pp) }) {
                    try {
                        requireUnlocked()
                        val f = browser.resolve(call.argument<String>("path") ?: "")
                        if (!f.isFile || PassSealedFile.isSymlinkSafe(f)) {
                            throw PassNativeException("invalid_input", "バックアップファイルではありません")
                        }
                        nativeJson("backupVerify", JSONObject().put("path", f.path), mp, pp)
                    } finally {
                        wipeAll(mp, pp)
                    }
                }
            }
            "backupRestore" -> {
                val mp = bytes(call, "masterPassword")
                val pp = bytes(call, "passphrase")
                background(result, onReject = { wipeAll(mp, pp) }) {
                    try {
                        requireUnlocked()
                        val f = browser.resolve(call.argument<String>("path") ?: "")
                        if (!f.isFile || PassSealedFile.isSymlinkSafe(f)) {
                            throw PassNativeException("invalid_input", "バックアップファイルではありません")
                        }
                        val label = "復元 " + SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
                        nativeJson("backupRestore", JSONObject().put("path", f.path).put("label", label), mp, pp)
                    } finally {
                        wipeAll(mp, pp)
                    }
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

    private fun createCapsule(
        call: MethodCall,
        dest: File,
        kind: String,
        mediaIds: List<String>?,
        masterPassword: ByteArray?,
        passphrase: ByteArray?,
        masterPasswordConfirm: ByteArray?,
        passphraseConfirm: ByteArray?,
    ): Any? {
        if (PassSealedFile.isSymlinkSafe(dest)) {
            throw SecurityException("出力先にシンボリックリンクは指定できません")
        }
        val (header, pepper) = vault.headerAndPepper()
        var pepperCopy: ByteArray? = null
        var nativeInvoked = false
        try {
            val args = JSONObject().put("dest", dest.path).put("kind", kind)
            if (mediaIds != null) args.put("mediaIds", JSONArray(mediaIds))
            call.argument<Map<*, *>>("kdf")?.let { k ->
                val mKib = PassVaultService.requirePositiveInt(k["mKib"], "kdf.mKib")
                val tCost = PassVaultService.requirePositiveInt(k["tCost"], "kdf.tCost")
                val pLanes = PassVaultService.requirePositiveInt(k["pLanes"], "kdf.pLanes")
                args.put(
                    "kdf",
                    JSONObject()
                        .put("m_kib", mKib)
                        .put("t_cost", tCost)
                        .put("p_lanes", pLanes),
                )
            }
            pepperCopy = pepper.copyOf()
            return vault.withReauth {
                nativeInvoked = true
                nativeJson(
                    "backupCreate",
                    args,
                    masterPassword,
                    passphrase,
                    masterPasswordConfirm,
                    passphraseConfirm,
                    header,
                    pepperCopy,
                )
            }
        } catch (t: Throwable) {
            if (nativeInvoked && !PassSealedFile.isSymlinkSafe(dest)) {
                runCatching { dest.delete() }
            }
            throw t
        } finally {
            wipeAll(header, pepper, pepperCopy)
        }
    }

    /** Whether an import is running (the activity keeps the screen on meanwhile). */
    fun importRunning(): Boolean = media.running
}
