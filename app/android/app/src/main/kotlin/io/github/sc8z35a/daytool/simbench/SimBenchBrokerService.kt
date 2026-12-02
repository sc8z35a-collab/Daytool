package io.github.sc8z35a.daytool.simbench

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Minimal schema-validated IPC broker in the main DAYTOOL process (`exported="false"`).
 *
 * Manages single-use 15-second 128-bit session nonces for `:sim_worker` handshake,
 * maintains the 256-entry zero-PII diagnostic ring buffer, and coordinates Secua Z2 L21
 * instant kill-switch termination of active `:sim_worker` sessions.
 */
class SimBenchBrokerService : Service() {

    companion object {
        const val MSG_HANDSHAKE = 4201
        const val MSG_HEARTBEAT_DIAG = 4202
        const val MSG_TERMINATE_SESSION = 4299

        const val EXTRA_NONCE = "nonce"
        const val EXTRA_EVENT_CODE = "event_code"
        const val EXTRA_EVENT_DETAIL = "event_detail"
        const val RESULT_ACCEPTED = "accepted"
        const val RESULT_REASON = "reason"

        private data class IssuedNonce(val nonce: String, val expiresAtMs: Long)

        private val pendingNonces = ConcurrentHashMap<String, IssuedNonce>()
        private val activeWorkerMessengers = CopyOnWriteArraySet<Messenger>()
        private val stateListeners = CopyOnWriteArraySet<() -> Unit>()
        private val rng = SecureRandom()

        val diagBuffer = SimBenchGatePolicy.ZeroPiiDiagBuffer(256)

        fun issueSessionNonce(): String {
            val now = System.currentTimeMillis()
            pendingNonces.entries.removeIf { it.value.expiresAtMs < now }
            val raw = ByteArray(16).also { rng.nextBytes(it) }
            val hex = raw.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
            pendingNonces[hex] = IssuedNonce(hex, now + SimBenchGatePolicy.SESSION_NONCE_TTL_MS)
            diagBuffer.record("NONCE_ISSUED", "ttl_15s")
            return hex
        }

        fun consumeSessionNonce(nonce: String?): Boolean {
            if (nonce.isNullOrBlank() || nonce.length != 32) return false
            val entry = pendingNonces.remove(nonce) ?: return false
            val ok = System.currentTimeMillis() <= entry.expiresAtMs
            diagBuffer.record(if (ok) "NONCE_ACCEPTED" else "NONCE_EXPIRED")
            return ok
        }

        fun registerStateChangeListener(listener: () -> Unit) {
            stateListeners.add(listener)
        }

        fun unregisterStateChangeListener(listener: () -> Unit) {
            stateListeners.remove(listener)
        }

        fun notifyStateChanged() {
            stateListeners.forEach { runCatching { it.invoke() } }
        }

        fun terminateAllActiveSessions(reason: String) {
            pendingNonces.clear()
            diagBuffer.record("KILL_SWITCH", reason.take(64))
            val msgBundle = Bundle().apply { putString(RESULT_REASON, reason) }
            activeWorkerMessengers.forEach { remote ->
                runCatching {
                    remote.send(Message.obtain(null, MSG_TERMINATE_SESSION).apply { data = msgBundle })
                }
            }
            activeWorkerMessengers.clear()
            notifyStateChanged()
        }
    }

    private lateinit var workerThread: HandlerThread
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        workerThread = HandlerThread("simbench-broker").apply { start() }
        messenger = Messenger(
            object : Handler(workerThread.looper) {
                override fun handleMessage(msg: Message) {
                    when (msg.what) {
                        MSG_HANDSHAKE -> {
                            val nonce = msg.data.getString(EXTRA_NONCE)
                            val ok = consumeSessionNonce(nonce)
                            val reply = msg.replyTo
                            if (ok && reply != null) {
                                activeWorkerMessengers.add(reply)
                            }
                            reply?.let {
                                runCatching {
                                    it.send(
                                        Message.obtain(null, MSG_HANDSHAKE).apply {
                                            data = Bundle().apply {
                                                putBoolean(RESULT_ACCEPTED, ok)
                                                putString(RESULT_REASON, if (ok) "OK" else "INVALID_OR_EXPIRED_NONCE")
                                            }
                                        },
                                    )
                                }
                            }
                            notifyStateChanged()
                        }
                        MSG_HEARTBEAT_DIAG -> {
                            val code = msg.data.getString(EXTRA_EVENT_CODE).orEmpty()
                            val detail = msg.data.getString(EXTRA_EVENT_DETAIL).orEmpty()
                            if (code.isNotEmpty()) {
                                diagBuffer.record(code, detail)
                                notifyStateChanged()
                            }
                        }
                    }
                }
            },
        )
    }

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        workerThread.quitSafely()
        super.onDestroy()
    }
}
