package io.github.sc8z35a.daytool.simbench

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
 * Zero-privilege `android:isolatedProcess="true"` pre-quarantine service for untrusted
 * external `.simbench.json` blueprint imports (`Q3:A`, `Q22:A`).
 *
 * Receives ONLY a read-only [ParcelFileDescriptor] pipe, enforces size <= 2 MiB, NUL absence,
 * nesting depth <= 24, custom-shader prohibition, and (when `libsim_codec.so` is present)
 * strict Rust schema + ML-DSA-65 verification + `SBIR1` binary compilation.
 */
class SimQuarantineService : Service() {

    companion object {
        const val MSG_QUARANTINE_BLUEPRINT = 4101
        const val EXTRA_INPUT_FD = "input_fd"
        const val RESULT_VALID = "valid"
        const val RESULT_SHA256 = "sha256"
        const val RESULT_SIZE_BYTES = "size_bytes"
        const val RESULT_SIGNED_VERIFIED = "signed_verified"
        const val RESULT_SBIR_BYTES = "sbir_bytes"
        const val RESULT_ERROR = "error"
        private const val READ_DEADLINE_MS = 4_000L
    }

    private lateinit var workerThread: HandlerThread
    private lateinit var workerHandler: Handler
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        workerThread = HandlerThread("simbench-quarantine").apply {
            isDaemon = true
            start()
        }
        workerHandler = object : Handler(workerThread.looper) {
            override fun handleMessage(msg: Message) {
                if (msg.what != MSG_QUARANTINE_BLUEPRINT) return
                val reply = msg.replyTo ?: return
                val out = Bundle()
                val reqData = msg.peekData()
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
                    try {
                        pfd.use { fd ->
                            val raw = readBounded(fd, SimBenchGatePolicy.MAX_BLUEPRINT_JSON_BYTES + 1)
                            try {
                                val pre = SimBenchGatePolicy.inspectQuarantineBlueprint(raw)
                                if (!pre.valid) {
                                    out.putBoolean(RESULT_VALID, false)
                                    out.putString(RESULT_SHA256, pre.sha256Hex)
                                    out.putInt(RESULT_SIZE_BYTES, pre.sizeBytes)
                                    out.putString(RESULT_ERROR, pre.errorCode)
                                } else if (SimNativeBridge.isCodecAvailable) {
                                    val packed = SimNativeBridge.safeQuarantineBlueprintJson(raw)
                                    try {
                                        if (packed == null || packed.size <= 65) {
                                            out.putBoolean(RESULT_VALID, false)
                                            out.putString(RESULT_SHA256, pre.sha256Hex)
                                            out.putInt(RESULT_SIZE_BYTES, pre.sizeBytes)
                                            out.putString(RESULT_ERROR, "RUST_CODEC_REJECTED")
                                        } else {
                                            val signed = packed[0].toInt() != 0
                                            val rustSha = String(packed, 1, 64, Charsets.US_ASCII)
                                            val sbir = packed.copyOfRange(65, packed.size)
                                            if (!SimBenchGatePolicy.constantTimeSha256Equals(pre.sha256Hex, rustSha)) {
                                                sbir.fill(0)
                                                out.putBoolean(RESULT_VALID, false)
                                                out.putString(RESULT_SHA256, pre.sha256Hex)
                                                out.putInt(RESULT_SIZE_BYTES, pre.sizeBytes)
                                                out.putString(RESULT_ERROR, "RUST_SHA_PARITY_MISMATCH")
                                            } else if (sbir.isEmpty() || sbir.size > 450 * 1024) {
                                                // Fail closed if compiled SBIR exceeds safe Binder parcel budget
                                                sbir.fill(0)
                                                out.putBoolean(RESULT_VALID, false)
                                                out.putString(RESULT_SHA256, rustSha)
                                                out.putInt(RESULT_SIZE_BYTES, pre.sizeBytes)
                                                out.putString(RESULT_ERROR, "SBIR_EXCEEDS_BINDER_LIMIT")
                                            } else {
                                                out.putBoolean(RESULT_VALID, true)
                                                out.putBoolean(RESULT_SIGNED_VERIFIED, signed)
                                                out.putString(RESULT_SHA256, rustSha)
                                                out.putInt(RESULT_SIZE_BYTES, pre.sizeBytes)
                                                out.putByteArray(RESULT_SBIR_BYTES, sbir)
                                                out.putString(RESULT_ERROR, "")
                                            }
                                        }
                                    } finally {
                                        packed?.fill(0)
                                    }
                                } else {
                                    out.putBoolean(RESULT_VALID, false)
                                    out.putBoolean(RESULT_SIGNED_VERIFIED, false)
                                    out.putString(RESULT_SHA256, pre.sha256Hex)
                                    out.putInt(RESULT_SIZE_BYTES, pre.sizeBytes)
                                    out.putString(RESULT_ERROR, "RUST_CODEC_UNAVAILABLE")
                                }
                            } finally {
                                raw.fill(0)
                            }
                        }
                    } catch (_: Exception) {
                        out.putBoolean(RESULT_VALID, false)
                        out.putString(RESULT_ERROR, "QUARANTINE_READ_FAILED")
                    }
                }

                runCatching {
                    reply.send(Message.obtain(null, MSG_QUARANTINE_BLUEPRINT).apply { data = out })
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
 * Fail-Close IPC coordinator for [SimQuarantineService] with constant-time SHA-256 TOCTOU check.
 */
object SimQuarantineCoordinator {

    data class Verdict(
        val allowed: Boolean,
        val sha256: String = "",
        val sizeBytes: Int = 0,
        val signedVerified: Boolean = false,
        val sbirBytes: ByteArray? = null,
        val error: String = "",
    )

    fun inspectBlueprintFailClosed(
        context: Context,
        rawBytes: ByteArray,
        timeoutMs: Long = 5_000L,
    ): Verdict {
        if (rawBytes.isEmpty()) return Verdict(false, error = "EMPTY_BLUEPRINT")
        if (rawBytes.size > SimBenchGatePolicy.MAX_BLUEPRINT_JSON_BYTES) {
            return Verdict(false, error = "BLUEPRINT_EXCEEDS_2MIB")
        }

        val safeTimeout = timeoutMs.coerceIn(1_000L, 60_000L)
        val localSha = SimBenchGatePolicy.sha256Hex(rawBytes)
        val appContext = context.applicationContext
        val replyThread = HandlerThread("simbench-quarantine-reply").apply {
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
            val intent = Intent(appContext, SimQuarantineService::class.java)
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
            }, "simbench-quarantine-pipe-writer").apply { isDaemon = true }
            writer = writerThread
            writerThread.start()

            val msg = Message.obtain(null, SimQuarantineService.MSG_QUARANTINE_BLUEPRINT).apply {
                data = Bundle().apply {
                    putParcelable(SimQuarantineService.EXTRA_INPUT_FD, readEnd)
                }
                replyTo = replyMessenger
            }
            remote.send(msg)
            runCatching { readEnd.close() }

            if (!replyLatch.await(safeTimeout, TimeUnit.MILLISECONDS)) {
                return Verdict(false, error = "QUARANTINE_TIMEOUT")
            }
            val res = resultRef.get() ?: return Verdict(false, error = "QUARANTINE_EMPTY_REPLY")
            val valid = res.getBoolean(SimQuarantineService.RESULT_VALID, false)
            val remoteSha = res.getString(SimQuarantineService.RESULT_SHA256, "").orEmpty()
            val sizeBytes = res.getInt(SimQuarantineService.RESULT_SIZE_BYTES, 0)
            val signedVerified = res.getBoolean(SimQuarantineService.RESULT_SIGNED_VERIFIED, false)
            val sbirBytes = res.getByteArray(SimQuarantineService.RESULT_SBIR_BYTES)
            val err = res.getString(SimQuarantineService.RESULT_ERROR, "").orEmpty()

            if (!valid) {
                return Verdict(false, sha256 = remoteSha, sizeBytes = sizeBytes, error = err.ifEmpty { "QUARANTINE_REJECTED" })
            }
            if (sbirBytes == null || sbirBytes.isEmpty()) {
                return Verdict(false, sha256 = remoteSha, sizeBytes = sizeBytes, error = "MISSING_COMPILED_SBIR")
            }
            if (sizeBytes != rawBytes.size || !SimBenchGatePolicy.constantTimeSha256Equals(localSha, remoteSha)) {
                sbirBytes.fill(0)
                return Verdict(false, sha256 = remoteSha, sizeBytes = sizeBytes, error = "SHA256_TOCTOU_MISMATCH")
            }
            Verdict(
                allowed = true,
                sha256 = remoteSha,
                sizeBytes = sizeBytes,
                signedVerified = signedVerified,
                sbirBytes = sbirBytes,
            )
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            Verdict(false, error = "QUARANTINE_INTERRUPTED")
        } catch (_: Exception) {
            Verdict(false, error = "QUARANTINE_IPC_ERROR")
        } finally {
            pipe?.forEach { runCatching { it.close() } }
            writer?.let { t ->
                t.interrupt()
                runCatching { t.join(500L) }
            }
            if (bound) runCatching { appContext.unbindService(conn) }
            replyHandler.removeCallbacksAndMessages(null)
            replyThread.quitSafely()
        }
    }
}
