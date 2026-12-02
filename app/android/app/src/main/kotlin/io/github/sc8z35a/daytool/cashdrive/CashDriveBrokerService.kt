package io.github.sc8z35a.daytool.cashdrive

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import io.github.sc8z35a.daytool.security.SecurityEngine
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Main-process minimal IPC broker (`exported="false"`) for `:cash_drive` runner sessions.
 *
 * Security invariants:
 * - Issues 128-bit single-use `session_nonce` tokens (15-second launch TTL, memory-only).
 * - Exposes only schema-validated KV operations (`kv.get`/`kv.put`/`kv.delete`), failure
 *   capsule commit, and exit telemetry.
 * - Hooks into Secua Z2 L21 `onCriticalDetected`: calling [terminateAllActiveRunners]
 *   pushes an immediate shutdown command to every connected `:cash_drive` Activity.
 */
class CashDriveBrokerService : Service() {

    companion object {
        const val MSG_HANDSHAKE = 2001
        const val MSG_KV_GET = 2002
        const val MSG_KV_PUT = 2003
        const val MSG_KV_DELETE = 2004
        const val MSG_SAVE_CAPSULE = 2005
        const val MSG_REPORT_EXIT = 2006
        const val MSG_FORCE_TERMINATE = 2099

        const val KEY_NONCE = "nonce"
        const val KEY_ENTRY_ID = "entry_id"
        const val KEY_KV_KEY = "kv_key"
        const val KEY_KV_VALUE = "kv_value"
        const val KEY_OK = "ok"
        const val KEY_ERROR = "error"
        const val KEY_SURVIVAL_MS = "survival_ms"
        const val KEY_ABNORMAL = "abnormal"
        const val KEY_REASON = "reason"
        const val KEY_PEAK_RSS_KB = "peak_rss_kb"
        const val KEY_THERMAL_HITS = "thermal_hits"
        const val KEY_CAPSULE_ENABLED = "capsule_enabled"
        const val KEY_CAPSULE_JSON = "capsule_json"

        private const val MAX_PENDING_NONCES = 64

        private data class PendingSession(
            val entryId: String,
            val expiresAtElapsedMs: Long,
            val failureCapsuleEnabled: Boolean,
        )

        private data class ActiveSession(
            val entryId: String,
            val failureCapsuleEnabled: Boolean,
            val clientMessenger: Messenger,
            val deathRecipient: IBinder.DeathRecipient?,
        )

        private val rng = SecureRandom()
        private val pendingNonces = ConcurrentHashMap<String, PendingSession>()
        private val activeSessions = ConcurrentHashMap<String, ActiveSession>()
        private val listeners = CopyOnWriteArraySet<() -> Unit>()

        /** Issues a single-use 128-bit session nonce valid for 15 seconds. */
        fun issueLaunchNonce(entryId: String, failureCapsuleEnabled: Boolean): String {
            require(CashDriveGatePolicy.isValidEntryId(entryId))
            val nowElapsed = android.os.SystemClock.elapsedRealtime()
            pendingNonces.entries.removeIf { it.value.expiresAtElapsedMs < nowElapsed }
            if (pendingNonces.size >= MAX_PENDING_NONCES) {
                pendingNonces.clear()
            }
            val bytes = ByteArray(16).also(rng::nextBytes)
            val nonce = bytes.joinToString("") { "%02x".format(it) }
            bytes.fill(0)
            pendingNonces[nonce] = PendingSession(
                entryId = entryId,
                expiresAtElapsedMs = nowElapsed + CashDriveGatePolicy.SESSION_NONCE_TTL_MS,
                failureCapsuleEnabled = failureCapsuleEnabled,
            )
            return nonce
        }

        private fun unlinkSessionDeath(session: ActiveSession) {
            val dr = session.deathRecipient ?: return
            runCatching { session.clientMessenger.binder.unlinkToDeath(dr, 0) }
        }

        /** Secua Z2 L21 active kill-switch: instructs all connected `:cash_drive` runners to exit immediately. */
        fun terminateAllActiveRunners(reason: String) {
            pendingNonces.clear()
            for ((nonce, session) in activeSessions.entries.toList()) {
                runCatching {
                    val killMsg = Message.obtain(null, MSG_FORCE_TERMINATE).apply {
                        data = Bundle().apply { putString(KEY_REASON, reason) }
                    }
                    session.clientMessenger.send(killMsg)
                }
                activeSessions.remove(nonce)?.let(::unlinkSessionDeath)
            }
        }

        fun registerStateChangeListener(cb: () -> Unit) {
            listeners.add(cb)
        }

        fun unregisterStateChangeListener(cb: () -> Unit) {
            listeners.remove(cb)
        }

        private fun notifyStateChanged() {
            listeners.forEach { runCatching { it() } }
        }
    }

    private lateinit var workerThread: HandlerThread
    private lateinit var serviceMessenger: Messenger
    private lateinit var securityEngine: SecurityEngine
    private lateinit var vaultStore: CashDriveVaultStore

    override fun onCreate() {
        super.onCreate()
        securityEngine = SecurityEngine(applicationContext)
        vaultStore = CashDriveVaultStore(applicationContext, securityEngine)
        workerThread = HandlerThread("cashdrive-broker").apply { start() }
        serviceMessenger = Messenger(
            object : Handler(workerThread.looper) {
                override fun handleMessage(msg: Message) {
                    handleBrokerMessage(msg)
                }
            },
        )
    }

    private fun handleBrokerMessage(msg: Message) {
        if (msg.sendingUid != -1 && msg.sendingUid != android.os.Process.myUid()) return
        val data = msg.peekData() ?: return
        val replyTo = msg.replyTo
        val nonce = data.getString(KEY_NONCE, "").orEmpty()

        when (msg.what) {
            MSG_HANDSHAKE -> {
                val entryId = data.getString(KEY_ENTRY_ID, "").orEmpty()
                val pending = pendingNonces.remove(nonce)
                val nowElapsed = android.os.SystemClock.elapsedRealtime()
                val nowWall = System.currentTimeMillis()
                if (pending != null &&
                    replyTo != null &&
                    pending.entryId == entryId &&
                    pending.expiresAtElapsedMs >= nowElapsed
                ) {
                    val deathRecipient = IBinder.DeathRecipient {
                        activeSessions.remove(nonce)
                        notifyStateChanged()
                    }
                    val linked = runCatching {
                        replyTo.binder.linkToDeath(deathRecipient, 0)
                        true
                    }.getOrDefault(false)
                    val active = ActiveSession(
                        entryId = entryId,
                        failureCapsuleEnabled = pending.failureCapsuleEnabled,
                        clientMessenger = replyTo,
                        deathRecipient = if (linked) deathRecipient else null,
                    )
                    activeSessions[nonce] = active
                    try {
                        vaultStore.recordLaunchStart(entryId, nowWall)
                    } catch (t: Throwable) {
                        activeSessions.remove(nonce)?.let(::unlinkSessionDeath)
                        sendReply(
                            replyTo,
                            MSG_HANDSHAKE,
                            Bundle().apply {
                                putBoolean(KEY_OK, false)
                                putString(KEY_ERROR, "BROKER_STORAGE_ERROR")
                            },
                        )
                        return
                    }
                    runCatching {
                        securityEngine.appendSecuaAuditEvent(
                            eventCode = "CASH_DRIVE_ENTRY_LAUNCHED",
                            severity = "safe",
                            layer = "L13",
                            detail = "entry=$entryId",
                        )
                    }
                    notifyStateChanged()
                    sendReply(replyTo, MSG_HANDSHAKE, Bundle().apply { putBoolean(KEY_OK, true) })
                } else {
                    sendReply(
                        replyTo,
                        MSG_HANDSHAKE,
                        Bundle().apply {
                            putBoolean(KEY_OK, false)
                            putString(KEY_ERROR, "INVALID_OR_EXPIRED_NONCE")
                        },
                    )
                }
            }

            MSG_KV_GET, MSG_KV_PUT, MSG_KV_DELETE -> {
                val session = activeSessions[nonce]
                if (session == null) {
                    sendReply(replyTo, msg.what, Bundle().apply {
                        putBoolean(KEY_OK, false)
                        putString(KEY_ERROR, "SESSION_NOT_AUTHENTICATED")
                    })
                    return
                }
                val key = data.getString(KEY_KV_KEY, "").orEmpty()
                if (key.isEmpty() || key.length > 64 || !Regex("^[A-Za-z0-9_.:-]{1,64}$").matches(key)) {
                    sendReply(replyTo, msg.what, Bundle().apply {
                        putBoolean(KEY_OK, false)
                        putString(KEY_ERROR, "INVALID_KEY")
                    })
                    return
                }
                try {
                    val map = vaultStore.readEntryKv(session.entryId)
                    when (msg.what) {
                        MSG_KV_GET -> sendReply(replyTo, msg.what, Bundle().apply {
                            putBoolean(KEY_OK, true)
                            putString(KEY_KV_VALUE, map[key])
                        })
                        MSG_KV_PUT -> {
                            val value = data.getString(KEY_KV_VALUE, "").orEmpty()
                            if (value.toByteArray(Charsets.UTF_8).size > CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES) {
                                sendReply(replyTo, msg.what, Bundle().apply {
                                    putBoolean(KEY_OK, false)
                                    putString(KEY_ERROR, "VALUE_TOO_LARGE")
                                })
                                return
                            }
                            map[key] = value
                            vaultStore.writeEntryKv(session.entryId, map)
                            sendReply(replyTo, msg.what, Bundle().apply { putBoolean(KEY_OK, true) })
                        }
                        MSG_KV_DELETE -> {
                            map.remove(key)
                            vaultStore.writeEntryKv(session.entryId, map)
                            sendReply(replyTo, msg.what, Bundle().apply { putBoolean(KEY_OK, true) })
                        }
                    }
                } catch (t: Throwable) {
                    sendReply(replyTo, msg.what, Bundle().apply {
                        putBoolean(KEY_OK, false)
                        putString(KEY_ERROR, t.message ?: "KV_ERROR")
                    })
                }
            }

            MSG_SAVE_CAPSULE -> {
                val session = activeSessions[nonce] ?: return
                if (!session.failureCapsuleEnabled) return
                val rawJson = data.getString(KEY_CAPSULE_JSON, "").orEmpty()
                if (rawJson.isEmpty() || rawJson.toByteArray(Charsets.UTF_8).size > CashDriveFailureCapsulePolicy.MAX_CAPSULE_BYTES) {
                    return
                }
                runCatching {
                    val obj = org.json.JSONObject(rawJson)
                    val arr = obj.optJSONArray("events") ?: org.json.JSONArray()
                    val samples = mutableListOf<CashDriveFailureCapsulePolicy.PointerTickSample>()
                    val capCount = minOf(arr.length(), CashDriveFailureCapsulePolicy.MAX_RING_EVENTS)
                    for (i in 0 until capCount) {
                        val e = arr.optJSONObject(i) ?: continue
                        samples.add(
                            CashDriveFailureCapsulePolicy.PointerTickSample(
                                relMs = e.optLong("t", 0L),
                                action = e.optString("a", ""),
                                nx = e.optDouble("x", 0.0),
                                ny = e.optDouble("y", 0.0),
                                frameMs = e.optDouble("f", 16.67),
                            ),
                        )
                    }
                    vaultStore.saveFailureCapsule(
                        CashDriveFailureCapsulePolicy.CapsuleRecord(
                            capsuleId = obj.optString("capsuleId", "cap_${System.currentTimeMillis()}"),
                            entryId = session.entryId,
                            createdAtMs = obj.optLong("createdAtMs", System.currentTimeMillis()),
                            seedHex = obj.optString("seedHex", ""),
                            exitReason = obj.optString("exitReason", "abnormal"),
                            effectiveFps = obj.optInt("effectiveFps", 60),
                            events = samples,
                        ),
                        failureCapsuleEnabled = true,
                    )
                }
            }

            MSG_REPORT_EXIT -> {
                val session = activeSessions.remove(nonce) ?: return
                unlinkSessionDeath(session)
                val survivalMs = data.getLong(KEY_SURVIVAL_MS, 0L).coerceAtLeast(0L)
                val abnormal = data.getBoolean(KEY_ABNORMAL, false)
                val reason = data.getString(KEY_REASON, "normal").orEmpty()
                val peakRssKb = data.getLong(KEY_PEAK_RSS_KB, 0L).coerceAtLeast(0L)
                val thermalHits = data.getInt(KEY_THERMAL_HITS, 0).coerceAtLeast(0)
                val newlyQuarantined = runCatching {
                    vaultStore.recordExitTelemetry(
                        entryId = session.entryId,
                        survivalMs = survivalMs,
                        abnormal = abnormal,
                        reason = reason,
                        isMemoryLimiter = false,
                        peakRssKb = peakRssKb,
                        thermalHitsDelta = thermalHits,
                    )
                }.getOrDefault(false)
                if (newlyQuarantined) {
                    runCatching {
                        securityEngine.appendSecuaAuditEvent(
                            eventCode = "CASH_DRIVE_AUTO_QUARANTINE",
                            severity = "warning",
                            layer = "L22",
                            detail = "entry=${session.entryId};reason=$reason",
                        )
                    }
                }
                notifyStateChanged()
            }
        }
    }

    private fun sendReply(replyTo: Messenger?, what: Int, payload: Bundle) {
        if (replyTo == null) return
        runCatching {
            replyTo.send(Message.obtain(null, what).apply { data = payload })
        }
    }

    override fun onBind(intent: Intent?): IBinder = serviceMessenger.binder

    override fun onDestroy() {
        workerThread.quitSafely()
        super.onDestroy()
    }
}
