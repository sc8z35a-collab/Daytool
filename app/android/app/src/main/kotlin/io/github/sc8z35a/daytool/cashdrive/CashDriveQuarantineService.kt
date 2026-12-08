package io.github.sc8z35a.daytool.cashdrive

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Novel Idea #2 (Q26:A): Zero-privilege `android:isolatedProcess="true"` pre-quarantine
 * service for untrusted `.cdsave` external file imports.
 *
 * Receives ONLY a read-only [ParcelFileDescriptor], inspects header magic, version, KDF bounds,
 * total container size (<= 64 MiB), and `entry_id` format inside a disposable zero-privilege
 * process before the main process ever reads the file.
 */
class CashDriveQuarantineService : Service() {

    companion object {
        const val MSG_INSPECT_CDSAVE = 1001
        const val EXTRA_INPUT_FD = "input_fd"
        const val RESULT_VALID = "valid"
        const val RESULT_ENTRY_ID = "entry_id"
        const val RESULT_ERROR = "error"
        const val RESULT_SIZE_BYTES = "size_bytes"
        const val RESULT_SHA256 = "sha256"
        private const val READ_DEADLINE_MS = 6_000L
    }

    private lateinit var workerThread: HandlerThread
    private lateinit var workerHandler: Handler
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        workerThread = HandlerThread("cashdrive-quarantine").apply {
            isDaemon = true
            start()
        }
        workerHandler = object : Handler(workerThread.looper) {
            override fun handleMessage(msg: Message) {
                if (msg.what != MSG_INSPECT_CDSAVE) return
                val reply = msg.replyTo ?: return
                val out = Bundle()
                val reqData = msg.peekData()
                val pfd = if (reqData != null) {
                    reqData.classLoader = ParcelFileDescriptor::class.java.classLoader
                    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                        reqData.getParcelable(EXTRA_INPUT_FD, ParcelFileDescriptor::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        reqData.getParcelable(EXTRA_INPUT_FD)
                    }
                } else {
                    null
                }
                if (pfd == null) {
                    out.putBoolean(RESULT_VALID, false)
                    out.putString(RESULT_ERROR, "MISSING_FD")
                } else {
                    try {
                        pfd.use { fd ->
                            val streamed = streamInspectBounded(fd, CashDriveSnapshotCodec.MAX_CONTAINER_BYTES + 1)
                            try {
                                if (streamed.totalBytes > CashDriveSnapshotCodec.MAX_CONTAINER_BYTES) {
                                    out.putBoolean(RESULT_VALID, false)
                                    out.putString(RESULT_ERROR, "CONTAINER_EXCEEDS_64MIB")
                                } else {
                                    val prefix = streamed.headerPrefix.copyOf(streamed.prefixLen)
                                    try {
                                        val verdict = CashDriveSnapshotCodec.inspectContainerHeaderPrefix(
                                            headerPrefix = prefix,
                                            totalSize = streamed.totalBytes,
                                        )
                                        out.putBoolean(RESULT_VALID, verdict.valid)
                                        out.putString(RESULT_ENTRY_ID, verdict.entryId)
                                        out.putString(RESULT_ERROR, verdict.error)
                                        out.putInt(RESULT_SIZE_BYTES, streamed.totalBytes)
                                        if (verdict.valid) {
                                            out.putString(RESULT_SHA256, streamed.sha256Hex)
                                        }
                                    } finally {
                                        prefix.fill(0)
                                    }
                                }
                            } finally {
                                streamed.headerPrefix.fill(0)
                            }
                        }
                    } catch (_: Throwable) {
                        out.putBoolean(RESULT_VALID, false)
                        out.putString(RESULT_ERROR, "QUARANTINE_READ_FAILED")
                    }
                }
                try {
                    val resp = Message.obtain(null, MSG_INSPECT_CDSAVE).apply { data = out }
                    reply.send(resp)
                } catch (_: Exception) {}
            }
        }
        messenger = Messenger(workerHandler)
    }

    private class StreamedContainerStats(
        val headerPrefix: ByteArray,
        val prefixLen: Int,
        val totalBytes: Int,
        val sha256Hex: String,
    )

    private fun streamInspectBounded(pfd: ParcelFileDescriptor, maxBytes: Int): StreamedContainerStats {
        val maxPrefix = CashDriveSnapshotCodec.HEADER_FIXED_LEN + 64
        val headerPrefix = ByteArray(maxPrefix)
        var prefixLen = 0
        val buf = ByteArray(8192)
        val md = java.security.MessageDigest.getInstance("SHA-256")
        var total = 0
        val deadline = android.os.SystemClock.elapsedRealtime() + READ_DEADLINE_MS
        try {
            FileInputStream(pfd.fileDescriptor).use { fis ->
                while (total < maxBytes) {
                    if (android.os.SystemClock.elapsedRealtime() > deadline) {
                        throw SecurityException("QUARANTINE_READ_TIMEOUT")
                    }
                    val n = fis.read(buf, 0, minOf(buf.size, maxBytes - total))
                    if (n < 0) break
                    if (n == 0) continue
                    if (prefixLen < maxPrefix) {
                        val copyLen = minOf(n, maxPrefix - prefixLen)
                        System.arraycopy(buf, 0, headerPrefix, prefixLen, copyLen)
                        prefixLen += copyLen
                    }
                    md.update(buf, 0, n)
                    total += n
                }
            }
        } catch (t: Throwable) {
            headerPrefix.fill(0)
            throw t
        } finally {
            buf.fill(0)
        }
        val shaHex = md.digest().joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
        return StreamedContainerStats(headerPrefix, prefixLen, total, shaHex)
    }

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        if (::workerHandler.isInitialized) {
            workerHandler.removeCallbacksAndMessages(null)
        }
        if (::workerThread.isInitialized) {
            workerThread.quitSafely()
        }
        super.onDestroy()
    }
}

/**
 * Main-process Fail-Close coordinator for [CashDriveQuarantineService].
 * If binding or IPC fails/times out, `.cdsave` import is unconditionally rejected (Q26:A).
 */
object CashDriveQuarantineCoordinator {

    data class QuarantineVerdict(
        val allowed: Boolean,
        val entryId: String = "",
        val sizeBytes: Int = 0,
        val sha256: String = "",
        val error: String = "",
    )

    fun inspectViaIsolatedProcess(
        context: Context,
        readOnlyFd: ParcelFileDescriptor,
        timeoutMs: Long = 8_000L,
    ): QuarantineVerdict {
        val safeTimeout = timeoutMs.coerceIn(1_000L, 60_000L)
        val appContext = context.applicationContext
        val replyThread = HandlerThread("cashdrive-quarantine-reply").apply {
            isDaemon = true
            start()
        }
        val connectedLatch = CountDownLatch(1)
        val replyLatch = CountDownLatch(1)
        val serviceRef = AtomicReference<Messenger?>(null)
        val resultRef = AtomicReference<Bundle?>(null)

        val replyHandler = object : Handler(replyThread.looper) {
            override fun handleMessage(msg: Message) {
                val payload = msg.peekData()
                resultRef.set(if (payload != null) Bundle(payload) else Bundle())
                replyLatch.countDown()
            }
        }
        val replyMessenger = Messenger(replyHandler)

        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                serviceRef.set(service?.let { Messenger(it) })
                connectedLatch.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                connectedLatch.countDown()
                replyLatch.countDown()
            }

            override fun onBindingDied(name: ComponentName?) {
                connectedLatch.countDown()
                replyLatch.countDown()
            }

            override fun onNullBinding(name: ComponentName?) {
                connectedLatch.countDown()
                replyLatch.countDown()
            }
        }

        val intent = Intent(appContext, CashDriveQuarantineService::class.java)
        var bound = false
        return try {
            bound = appContext.bindService(intent, conn, Context.BIND_AUTO_CREATE)
            if (!bound || !connectedLatch.await(safeTimeout / 2, TimeUnit.MILLISECONDS)) {
                return QuarantineVerdict(false, error = "ISOLATED_QUARANTINE_BIND_FAILED")
            }
            val remote = serviceRef.get()
                ?: return QuarantineVerdict(false, error = "ISOLATED_QUARANTINE_NO_BINDER")
            val msg = Message.obtain(null, CashDriveQuarantineService.MSG_INSPECT_CDSAVE).apply {
                data = Bundle().apply {
                    putParcelable(CashDriveQuarantineService.EXTRA_INPUT_FD, readOnlyFd)
                }
                replyTo = replyMessenger
            }
            remote.send(msg)
            if (!replyLatch.await(safeTimeout, TimeUnit.MILLISECONDS)) {
                return QuarantineVerdict(false, error = "ISOLATED_QUARANTINE_TIMEOUT")
            }
            val res = resultRef.get()
                ?: return QuarantineVerdict(false, error = "ISOLATED_QUARANTINE_EMPTY_REPLY")
            val allowed = res.getBoolean(CashDriveQuarantineService.RESULT_VALID, false)
            val entryId = res.getString(CashDriveQuarantineService.RESULT_ENTRY_ID, "").orEmpty()
            val sizeBytes = res.getInt(CashDriveQuarantineService.RESULT_SIZE_BYTES, 0)
            val sha256 = res.getString(CashDriveQuarantineService.RESULT_SHA256, "").orEmpty()
                .lowercase(java.util.Locale.ROOT)
            val error = res.getString(CashDriveQuarantineService.RESULT_ERROR, "").orEmpty()
            if (allowed && (!CashDriveGatePolicy.isValidEntryId(entryId) ||
                    sha256.length != 64 || !sha256.all { it in '0'..'9' || it in 'a'..'f' } ||
                    sizeBytes <= 0 || sizeBytes > CashDriveSnapshotCodec.MAX_CONTAINER_BYTES)
            ) {
                return QuarantineVerdict(false, error = "ISOLATED_QUARANTINE_INVALID_VERDICT")
            }
            QuarantineVerdict(
                allowed = allowed,
                entryId = entryId,
                sizeBytes = sizeBytes,
                sha256 = sha256,
                error = error,
            )
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            QuarantineVerdict(false, error = "ISOLATED_QUARANTINE_INTERRUPTED")
        } catch (_: Exception) {
            QuarantineVerdict(false, error = "ISOLATED_QUARANTINE_EXCEPTION")
        } finally {
            if (bound) {
                runCatching { appContext.unbindService(conn) }
            }
            replyHandler.removeCallbacksAndMessages(null)
            replyThread.quitSafely()
        }
    }
}
