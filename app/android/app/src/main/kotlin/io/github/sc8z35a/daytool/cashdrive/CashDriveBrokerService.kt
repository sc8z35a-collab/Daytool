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

        const val KEY_REQ_ID = "req_id"
        const val KEY_KV_VALUE_BYTES = "kv_value_bytes"
        const val KEY_KV_VALUE_FD = "kv_value_fd"
        private const val INLINE_KV_BYTES_LIMIT = 128 * 1024

        private data class PendingSession(
            val entryId: String,
            val expiresAtElapsedMs: Long,
            val failureCapsuleEnabled: Boolean,
            val epoch: Long,
        )

        private data class ActiveSession(
            val entryId: String,
            val failureCapsuleEnabled: Boolean,
            val clientMessenger: Messenger,
            val deathRecipient: IBinder.DeathRecipient?,
        )

        private val sessionLock = Any()
        private val killEpoch = java.util.concurrent.atomic.AtomicLong(0L)
        private val rng = SecureRandom()
        private val pendingNonces = ConcurrentHashMap<String, PendingSession>()
        private val activeSessions = ConcurrentHashMap<String, ActiveSession>()
        private val listeners = CopyOnWriteArraySet<() -> Unit>()
        private val KV_KEY_REGEX = Regex("^[A-Za-z0-9_.:-]{1,64}$")

        /** Issues a single-use 128-bit session nonce valid for 15 seconds. */
        fun issueLaunchNonce(entryId: String, failureCapsuleEnabled: Boolean): String {
            require(CashDriveGatePolicy.isValidEntryId(entryId))
            if (SecurityEngine.isCriticalLockdownActive()) {
                throw SecurityException("CRITICAL_LOCKDOWN_ACTIVE")
            }
            val nowElapsed = android.os.SystemClock.elapsedRealtime()
            val bytes = ByteArray(16).also(rng::nextBytes)
            val nonce = bytes.joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
            bytes.fill(0)
            synchronized(sessionLock) {
                if (SecurityEngine.isCriticalLockdownActive()) {
                    throw SecurityException("CRITICAL_LOCKDOWN_ACTIVE")
                }
                pendingNonces.entries.removeIf { it.value.expiresAtElapsedMs < nowElapsed }
                while (pendingNonces.size >= MAX_PENDING_NONCES) {
                    val oldestKey = pendingNonces.entries.minByOrNull { it.value.expiresAtElapsedMs }?.key
                        ?: break
                    pendingNonces.remove(oldestKey)
                }
                pendingNonces[nonce] = PendingSession(
                    entryId = entryId,
                    expiresAtElapsedMs = nowElapsed + CashDriveGatePolicy.SESSION_NONCE_TTL_MS,
                    failureCapsuleEnabled = failureCapsuleEnabled,
                    epoch = killEpoch.get(),
                )
            }
            return nonce
        }

        private fun unlinkSessionDeath(session: ActiveSession) {
            val dr = session.deathRecipient ?: return
            runCatching { session.clientMessenger.binder.unlinkToDeath(dr, 0) }
        }

        /** Secua Z2 L21 active kill-switch: instructs all connected `:cash_drive` runners to exit immediately. */
        fun terminateAllActiveRunners(reason: String) {
            val snapshot: List<ActiveSession>
            synchronized(sessionLock) {
                killEpoch.incrementAndGet()
                pendingNonces.clear()
                snapshot = activeSessions.values.toList()
                activeSessions.clear()
            }
            for (session in snapshot) {
                runCatching {
                    val killMsg = Message.obtain(null, MSG_FORCE_TERMINATE).apply {
                        data = Bundle().apply { putString(KEY_REASON, reason) }
                    }
                    session.clientMessenger.send(killMsg)
                }
                unlinkSessionDeath(session)
            }
            notifyStateChanged()
        }

        /** Terminates any pending or active `:cash_drive` runners bound to [entryId] prior to wipe or snapshot import. */
        fun terminateSessionsForEntry(entryId: String, reason: String) {
            val snapshot: List<ActiveSession>
            synchronized(sessionLock) {
                pendingNonces.entries.removeIf { it.value.entryId == entryId }
                val matchedKeys = activeSessions.entries
                    .filter { it.value.entryId == entryId }
                    .map { it.key }
                snapshot = matchedKeys.mapNotNull { activeSessions.remove(it) }
            }
            for (session in snapshot) {
                runCatching {
                    val killMsg = Message.obtain(null, MSG_FORCE_TERMINATE).apply {
                        data = Bundle().apply { putString(KEY_REASON, reason) }
                    }
                    session.clientMessenger.send(killMsg)
                }
                unlinkSessionDeath(session)
            }
            if (snapshot.isNotEmpty()) {
                notifyStateChanged()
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
    private lateinit var workerHandler: Handler
    private lateinit var serviceMessenger: Messenger
    private lateinit var securityEngine: SecurityEngine
    private lateinit var vaultStore: CashDriveVaultStore

    override fun onCreate() {
        super.onCreate()
        securityEngine = SecurityEngine(applicationContext)
        vaultStore = CashDriveVaultStore(applicationContext, securityEngine)
        workerThread = HandlerThread("cashdrive-broker").apply {
            isDaemon = true
            start()
        }
        workerHandler = object : Handler(workerThread.looper) {
            override fun handleMessage(msg: Message) {
                handleBrokerMessage(msg)
            }
        }
        serviceMessenger = Messenger(workerHandler)
    }

    private fun readKvValueFromBundle(data: Bundle): String? {
        data.classLoader = android.os.ParcelFileDescriptor::class.java.classLoader
        val pfd = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            data.getParcelable(KEY_KV_VALUE_FD, android.os.ParcelFileDescriptor::class.java)
        } else {
            @Suppress("DEPRECATION")
            data.getParcelable(KEY_KV_VALUE_FD)
        }
        if (pfd != null) {
            pfd.use { fd ->
                val bos = java.io.ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                val max = CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES
                try {
                    java.io.FileInputStream(fd.fileDescriptor).use { fis ->
                        while (true) {
                            val n = fis.read(buf)
                            if (n < 0) break
                            if (n == 0) continue
                            total += n
                            if (total > max) return null
                            bos.write(buf, 0, n)
                        }
                    }
                } finally {
                    buf.fill(0)
                }
                return String(bos.toByteArray(), Charsets.UTF_8)
            }
        }
        val rawBytes = data.getByteArray(KEY_KV_VALUE_BYTES)
        if (rawBytes != null) {
            if (rawBytes.size > CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES) return null
            return String(rawBytes, Charsets.UTF_8)
        }
        val str = data.getString(KEY_KV_VALUE, "").orEmpty()
        if (str.length > CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES ||
            str.toByteArray(Charsets.UTF_8).size > CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES
        ) {
            return null
        }
        return str
    }

    private fun attachKvValueToBundle(bundle: Bundle, value: String?): android.os.ParcelFileDescriptor? {
        if (value == null) return null
        val bytes = value.toByteArray(Charsets.UTF_8)
        if (bytes.size <= INLINE_KV_BYTES_LIMIT) {
            bundle.putByteArray(KEY_KV_VALUE_BYTES, bytes)
            return null
        }
        val pipe = android.os.ParcelFileDescriptor.createPipe()
        val readEnd = pipe[0]
        val writeEnd = pipe[1]
        bundle.putParcelable(KEY_KV_VALUE_FD, readEnd)
        Thread({
            try {
                android.os.ParcelFileDescriptor.AutoCloseOutputStream(writeEnd).use { os ->
                    os.write(bytes)
                    os.flush()
                }
            } catch (_: Throwable) {
            } finally {
                bytes.fill(0)
            }
        }, "cashdrive-kv-pipe").apply {
            isDaemon = true
            start()
        }
        return readEnd
    }

    private fun handleBrokerMessage(msg: Message) {
        if (msg.sendingUid != android.os.Process.myUid()) return
        val data = msg.peekData() ?: return
        val replyTo = msg.replyTo
        val nonce = data.getString(KEY_NONCE, "").orEmpty()

        when (msg.what) {
            MSG_HANDSHAKE -> {
                val entryId = data.getString(KEY_ENTRY_ID, "").orEmpty()
                val nowElapsed = android.os.SystemClock.elapsedRealtime()
                val nowWall = System.currentTimeMillis()
                val pending = synchronized(sessionLock) {
                    if (SecurityEngine.isCriticalLockdownActive()) {
                        null
                    } else {
                        pendingNonces.remove(nonce)?.takeIf {
                            it.entryId == entryId &&
                                it.expiresAtElapsedMs >= nowElapsed &&
                                it.epoch == killEpoch.get()
                        }
                    }
                }
                if (pending != null && replyTo != null) {
                    val deathRecipient = IBinder.DeathRecipient {
                        synchronized(sessionLock) { activeSessions.remove(nonce) }
                        notifyStateChanged()
                    }
                    val linked = runCatching {
                        replyTo.binder.linkToDeath(deathRecipient, 0)
                        true
                    }.getOrDefault(false)
                    if (!linked) {
                        sendReply(
                            replyTo,
                            MSG_HANDSHAKE,
                            Bundle().apply {
                                putBoolean(KEY_OK, false)
                                putString(KEY_ERROR, "DEATH_LINK_FAILED")
                            },
                        )
                        return
                    }
                    val active = ActiveSession(
                        entryId = entryId,
                        failureCapsuleEnabled = pending.failureCapsuleEnabled,
                        clientMessenger = replyTo,
                        deathRecipient = deathRecipient,
                    )
                    val registered = synchronized(sessionLock) {
                        if (pending.epoch == killEpoch.get() && !SecurityEngine.isCriticalLockdownActive()) {
                            activeSessions[nonce] = active
                            true
                        } else {
                            false
                        }
                    }
                    if (!registered) {
                        unlinkSessionDeath(active)
                        sendReply(
                            replyTo,
                            MSG_HANDSHAKE,
                            Bundle().apply {
                                putBoolean(KEY_OK, false)
                                putString(KEY_ERROR, "SECURITY_LOCKDOWN_RACE")
                            },
                        )
                        return
                    }
                    try {
                        vaultStore.recordLaunchStart(entryId, nowWall)
                    } catch (_: Exception) {
                        synchronized(sessionLock) { activeSessions.remove(nonce) }?.let(::unlinkSessionDeath)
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
                val reqId = data.getLong(KEY_REQ_ID, -1L)
                fun replyBundle(ok: Boolean, error: String? = null) = Bundle().apply {
                    putLong(KEY_REQ_ID, reqId)
                    putBoolean(KEY_OK, ok)
                    if (error != null) putString(KEY_ERROR, error)
                }
                val session = synchronized(sessionLock) { activeSessions[nonce] }
                if (session == null) {
                    sendReply(replyTo, msg.what, replyBundle(false, "SESSION_NOT_AUTHENTICATED"))
                    return
                }
                val key = data.getString(KEY_KV_KEY, "").orEmpty()
                if (key.isEmpty() || key.length > 64 || !KV_KEY_REGEX.matches(key)) {
                    sendReply(replyTo, msg.what, replyBundle(false, "INVALID_KEY"))
                    return
                }
                try {
                    when (msg.what) {
                        MSG_KV_GET -> {
                            val map = vaultStore.readEntryKv(session.entryId)
                            val out = replyBundle(true)
                            val readEnd = attachKvValueToBundle(out, map[key])
                            try {
                                sendReply(replyTo, msg.what, out)
                            } finally {
                                runCatching { readEnd?.close() }
                            }
                        }
                        MSG_KV_PUT -> {
                            val value = readKvValueFromBundle(data)
                            if (value == null) {
                                sendReply(replyTo, msg.what, replyBundle(false, "VALUE_TOO_LARGE"))
                                return
                            }
                            vaultStore.mutateEntryKv(session.entryId) { map ->
                                map[key] = value
                                true
                            }
                            sendReply(replyTo, msg.what, replyBundle(true))
                        }
                        MSG_KV_DELETE -> {
                            vaultStore.mutateEntryKv(session.entryId) { map ->
                                map.remove(key) != null
                            }
                            sendReply(replyTo, msg.what, replyBundle(true))
                        }
                    }
                } catch (_: SecurityException) {
                    sendReply(replyTo, msg.what, replyBundle(false, "KV_QUOTA_OR_SECURITY_ERROR"))
                } catch (_: IllegalArgumentException) {
                    sendReply(replyTo, msg.what, replyBundle(false, "KV_LIMIT_EXCEEDED"))
                } catch (_: Exception) {
                    sendReply(replyTo, msg.what, replyBundle(false, "KV_ERROR"))
                }
            }

            MSG_SAVE_CAPSULE -> {
                val session = activeSessions[nonce] ?: return
                if (!session.failureCapsuleEnabled) return
                val rawJson = data.getString(KEY_CAPSULE_JSON, "").orEmpty()
                if (rawJson.isEmpty() ||
                    rawJson.length > CashDriveFailureCapsulePolicy.MAX_CAPSULE_BYTES ||
                    rawJson.toByteArray(Charsets.UTF_8).size > CashDriveFailureCapsulePolicy.MAX_CAPSULE_BYTES
                ) {
                    return
                }
                runCatching {
                    val obj = CashDriveJson.parseObject(rawJson)
                    val arr = obj["events"] as? List<*> ?: emptyList<Any?>()
                    val samples = mutableListOf<CashDriveFailureCapsulePolicy.PointerTickSample>()
                    val capCount = minOf(arr.size, CashDriveFailureCapsulePolicy.MAX_RING_EVENTS)
                    for (i in 0 until capCount) {
                        val e = arr[i] as? Map<*, *> ?: continue
                        samples.add(
                            CashDriveFailureCapsulePolicy.PointerTickSample(
                                relMs = (e["t"] as? Number)?.toLong() ?: 0L,
                                action = (e["a"] as? String).orEmpty(),
                                nx = (e["x"] as? Number)?.toDouble() ?: 0.0,
                                ny = (e["y"] as? Number)?.toDouble() ?: 0.0,
                                frameMs = (e["f"] as? Number)?.toDouble() ?: 16.67,
                            ),
                        )
                    }
                    vaultStore.saveFailureCapsule(
                        CashDriveFailureCapsulePolicy.CapsuleRecord(
                            capsuleId = (obj["capsuleId"] as? String)
                                ?.ifBlank { null }
                                ?: "cap_${System.currentTimeMillis()}",
                            entryId = session.entryId,
                            createdAtMs = (obj["createdAtMs"] as? Number)?.toLong() ?: System.currentTimeMillis(),
                            seedHex = (obj["seedHex"] as? String).orEmpty(),
                            exitReason = (obj["exitReason"] as? String)?.ifBlank { null } ?: "abnormal",
                            effectiveFps = (obj["effectiveFps"] as? Number)?.toInt() ?: 60,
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
                            detail = "entry=${session.entryId};reason=${reason.filter { it.code >= 0x20 && it.code != 0x7F }.take(64)}",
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
        for ((nonce, _) in activeSessions.entries.toList()) {
            activeSessions.remove(nonce)?.let(::unlinkSessionDeath)
        }
        pendingNonces.clear()
        if (::workerHandler.isInitialized) {
            workerHandler.removeCallbacksAndMessages(null)
        }
        if (::workerThread.isInitialized) {
            workerThread.quitSafely()
        }
        super.onDestroy()
    }
}
