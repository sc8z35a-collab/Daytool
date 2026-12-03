package io.github.sc8z35a.daytool.mangan

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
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
 * Idea #4: Zero-privilege `android:isolatedProcess="true"` pre-quarantine service for
 * untrusted external responses (search JSON, Airlock raw HTML, blocklist delta feeds).
 *
 * Receives ONLY a read-only [ParcelFileDescriptor] pipe, validates size ceilings, NUL absence,
 * and JSON nesting depth inside a zero-network, zero-storage disposable process, and returns
 * a SHA-256 digest for constant-time TOCTOU comparison by the caller.
 */
class SsManganQuarantineService : Service() {

    companion object {
        const val MSG_INSPECT_PAYLOAD = 3101
        const val EXTRA_INPUT_FD = "input_fd"
        const val EXTRA_KIND = "kind"
        const val RESULT_VALID = "valid"
        const val RESULT_SHA256 = "sha256"
        const val RESULT_SIZE_BYTES = "size_bytes"
        const val RESULT_ERROR = "error"
        private const val READ_DEADLINE_MS = 4_000L
    }

    private lateinit var workerThread: HandlerThread
    private lateinit var workerHandler: Handler
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        workerThread = HandlerThread("mangan-quarantine").apply {
            isDaemon = true
            start()
        }
        workerHandler = object : Handler(workerThread.looper) {
            override fun handleMessage(msg: Message) {
                if (msg.what != MSG_INSPECT_PAYLOAD) return
                val reply = msg.replyTo ?: return
                val out = Bundle()
                val reqData = msg.peekData()
                val kind = reqData?.getString(EXTRA_KIND, "").orEmpty()
                val pfd = if (reqData != null) {
                    reqData.classLoader = ParcelFileDescriptor::class.java.classLoader
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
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
                    val maxAllowed = when (kind) {
                        "json" -> SsManganGatePolicy.MAX_JSON_BYTES
                        "html" -> SsManganGatePolicy.MAX_HTML_BYTES
                        "blocklist" -> SsManganGatePolicy.MAX_BLOCKLIST_BYTES
                        else -> 0
                    }
                    if (maxAllowed <= 0) {
                        runCatching { pfd.close() }
                        out.putBoolean(RESULT_VALID, false)
                        out.putString(RESULT_ERROR, "UNSUPPORTED_KIND")
                    } else {
                        try {
                            pfd.use { fd ->
                                val bytes = readBounded(fd, maxAllowed + 1)
                                try {
                                    val inspection = SsManganGatePolicy.inspectQuarantinePayload(kind, bytes)
                                    out.putBoolean(RESULT_VALID, inspection.valid)
                                    out.putInt(RESULT_SIZE_BYTES, inspection.sizeBytes)
                                    out.putString(RESULT_SHA256, inspection.sha256Hex)
                                    out.putString(RESULT_ERROR, inspection.errorCode)
                                } finally {
                                    bytes.fill(0)
                                }
                            }
                        } catch (_: Exception) {
                            out.putBoolean(RESULT_VALID, false)
                            out.putString(RESULT_ERROR, "QUARANTINE_READ_FAILED")
                        }
                    }
                }

                runCatching {
                    reply.send(Message.obtain(null, MSG_INSPECT_PAYLOAD).apply { data = out })
                }
            }
        }
        messenger = Messenger(workerHandler)
    }

    private fun readBounded(pfd: ParcelFileDescriptor, maxBytes: Int): ByteArray {
        val bos = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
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
                    bos.write(buf, 0, n)
                    total += n
                }
            }
        } finally {
            buf.fill(0)
        }
        return bos.toByteArray()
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
 * Fail-Close IPC coordinator for [SsManganQuarantineService].
 * Streams raw untrusted bytes through an anonymous pipe (`ParcelFileDescriptor.createPipe()`)
 * into the zero-privilege isolated process and verifies constant-time SHA-256 parity.
 */
object SsManganQuarantineCoordinator {

    data class Verdict(
        val allowed: Boolean,
        val sha256: String = "",
        val sizeBytes: Int = 0,
        val error: String = "",
    )

    fun inspectBytesFailClosed(
        context: Context,
        kind: String,
        rawBytes: ByteArray,
        timeoutMs: Long = 5_000L,
    ): Verdict {
        val maxAllowed = when (kind) {
            "json" -> SsManganGatePolicy.MAX_JSON_BYTES
            "html" -> SsManganGatePolicy.MAX_HTML_BYTES
            "blocklist" -> SsManganGatePolicy.MAX_BLOCKLIST_BYTES
            else -> return Verdict(false, error = "UNSUPPORTED_KIND")
        }
        if (rawBytes.isEmpty()) return Verdict(false, error = "EMPTY_PAYLOAD")
        if (rawBytes.size > maxAllowed) return Verdict(false, error = "PAYLOAD_EXCEEDS_LIMIT")

        val safeTimeout = timeoutMs.coerceIn(1_000L, 60_000L)
        val localSha = SsManganGatePolicy.sha256Hex(rawBytes)
        val appContext = context.applicationContext
        val replyThread = HandlerThread("mangan-quarantine-reply").apply {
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

        var bound = false
        var pipe: Array<ParcelFileDescriptor>? = null
        var writer: Thread? = null
        return try {
            val intent = Intent(appContext, SsManganQuarantineService::class.java)
            bound = appContext.bindService(intent, conn, Context.BIND_AUTO_CREATE)
            if (!bound || !connectedLatch.await(safeTimeout / 2, TimeUnit.MILLISECONDS)) {
                return Verdict(false, error = "QUARANTINE_BIND_FAILED")
            }
            val remote = serviceRef.get() ?: return Verdict(false, error = "QUARANTINE_NO_BINDER")
            pipe = ParcelFileDescriptor.createPipe()
            val readEnd = pipe[0]
            val writeEnd = pipe[1]

            val writerThread = Thread({
                runCatching {
                    ParcelFileDescriptor.AutoCloseOutputStream(writeEnd).use { os ->
                        os.write(rawBytes)
                        os.flush()
                    }
                }
            }, "mangan-quarantine-pipe-writer").apply { isDaemon = true }
            writer = writerThread
            writerThread.start()

            val msg = Message.obtain(null, SsManganQuarantineService.MSG_INSPECT_PAYLOAD).apply {
                data = Bundle().apply {
                    putString(SsManganQuarantineService.EXTRA_KIND, kind)
                    putParcelable(SsManganQuarantineService.EXTRA_INPUT_FD, readEnd)
                }
                replyTo = replyMessenger
            }
            remote.send(msg)
            runCatching { readEnd.close() }

            if (!replyLatch.await(safeTimeout, TimeUnit.MILLISECONDS)) {
                return Verdict(false, error = "QUARANTINE_TIMEOUT")
            }
            val res = resultRef.get() ?: return Verdict(false, error = "QUARANTINE_EMPTY_REPLY")
            val valid = res.getBoolean(SsManganQuarantineService.RESULT_VALID, false)
            val remoteSha = res.getString(SsManganQuarantineService.RESULT_SHA256, "").orEmpty()
            val err = res.getString(SsManganQuarantineService.RESULT_ERROR, "").orEmpty()
            val size = res.getInt(SsManganQuarantineService.RESULT_SIZE_BYTES, 0)

            if (!valid ||
                size != rawBytes.size ||
                !SsManganGatePolicy.constantTimeSha256Equals(localSha, remoteSha)
            ) {
                return Verdict(
                    allowed = false,
                    error = if (err.isNotEmpty()) err else "QUARANTINE_TOCTOU_SHA_MISMATCH",
                )
            }
            Verdict(allowed = true, sha256 = remoteSha, sizeBytes = size)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            Verdict(false, error = "QUARANTINE_INTERRUPTED")
        } catch (_: Exception) {
            Verdict(false, error = "QUARANTINE_EXCEPTION")
        } finally {
            pipe?.forEach { p -> runCatching { p.close() } }
            writer?.let { t ->
                t.interrupt()
                runCatching { t.join(500L) }
            }
            if (bound) {
                runCatching { appContext.unbindService(conn) }
            }
            replyHandler.removeCallbacksAndMessages(null)
            replyThread.quitSafely()
        }
    }
}
