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

        private const val MAX_PENDING_NONCES = 64

        private data class IssuedNonce(val nonce: String, val expiresAtElapsedMs: Long)

        private data class ActiveWorker(
            val messenger: Messenger,
            val deathRecipient: IBinder.DeathRecipient?,
        )

        private val pendingNonces = ConcurrentHashMap<String, IssuedNonce>()
        private val activeWorkers = ConcurrentHashMap<IBinder, ActiveWorker>()
        private val stateListeners = CopyOnWriteArraySet<() -> Unit>()
        private val rng = SecureRandom()

        val diagBuffer = SimBenchGatePolicy.ZeroPiiDiagBuffer(256)

        fun issueSessionNonce(): String {
            val nowElapsed = android.os.SystemClock.elapsedRealtime()
            pendingNonces.entries.removeIf { it.value.expiresAtElapsedMs < nowElapsed }
            if (pendingNonces.size >= MAX_PENDING_NONCES) {
                pendingNonces.clear()
            }
            val raw = ByteArray(16).also { rng.nextBytes(it) }
            val hex = raw.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
            raw.fill(0)
            pendingNonces[hex] = IssuedNonce(hex, nowElapsed + SimBenchGatePolicy.SESSION_NONCE_TTL_MS)
            diagBuffer.record("NONCE_ISSUED", "ttl_15s")
            return hex
        }

        fun consumeSessionNonce(nonce: String?): Boolean {
            if (nonce.isNullOrBlank() || nonce.length != 32) return false
            val entry = pendingNonces.remove(nonce) ?: return false
            val ok = android.os.SystemClock.elapsedRealtime() <= entry.expiresAtElapsedMs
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
            for ((binder, worker) in activeWorkers.entries.toList()) {
                runCatching {
                    val payload = Bundle().apply { putString(RESULT_REASON, reason) }
                    worker.messenger.send(Message.obtain(null, MSG_TERMINATE_SESSION).apply { data = payload })
                }
                worker.deathRecipient?.let { dr -> runCatching { binder.unlinkToDeath(dr, 0) } }
                activeWorkers.remove(binder)
            }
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
                    if (msg.sendingUid != -1 && msg.sendingUid != android.os.Process.myUid()) return
                    val payload = msg.peekData() ?: return
                    when (msg.what) {
                        MSG_HANDSHAKE -> {
                            val nonce = payload.getString(EXTRA_NONCE)
                            val ok = consumeSessionNonce(nonce)
                            val reply = msg.replyTo
                            if (ok && reply != null) {
                                val binder = reply.binder
                                val dr = IBinder.DeathRecipient {
                                    activeWorkers.remove(binder)
                                    notifyStateChanged()
                                }
                                val linked = runCatching {
                                    binder.linkToDeath(dr, 0)
                                    true
                                }.getOrDefault(false)
                                activeWorkers[binder] = ActiveWorker(reply, if (linked) dr else null)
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
                            val code = payload.getString(EXTRA_EVENT_CODE).orEmpty()
                            val detail = payload.getString(EXTRA_EVENT_DETAIL).orEmpty()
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
