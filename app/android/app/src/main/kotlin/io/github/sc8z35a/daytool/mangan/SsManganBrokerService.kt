package io.github.sc8z35a.daytool.mangan

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import io.github.sc8z35a.daytool.security.SecurityEngine
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Main-process minimal IPC broker (`exported="false"`) for `:ss_mangan` ephemeral sessions.
 *
 * Security invariants:
 * - Issues 128-bit single-use `session_nonce` tokens (15-second launch TTL, memory-only).
 * - Sweeps any residual `app_webview_ss_mangan/` files on disk BEFORE launch (fail-safe wipe
 *   against abrupt HyperOS 3 / Android 17 `REASON_MEMORY_LIMITER` kills).
 * - Delivers transient configuration (BYOK key / proxy / SearXNG / uBlacklist) strictly over
 *   verified Binder handshake and never writes query/URL/history data anywhere.
 * - Hooks into Secua Z2 L21 `onCriticalDetected` via [terminateAllActiveSessions].
 */
class SsManganBrokerService : Service() {

    companion object {
        const val MSG_HANDSHAKE = 3001
        const val MSG_REPORT_DIAG = 3002
        const val MSG_SESSION_CLOSED = 3003
        const val MSG_FORCE_TERMINATE = 3099

        const val KEY_NONCE = "nonce"
        const val KEY_OK = "ok"
        const val KEY_ERROR = "error"
        const val KEY_REASON = "reason"
        const val KEY_DIAG_CODE = "diag_code"
        const val KEY_DIAG_LATENCY_MS = "diag_latency_ms"
        const val KEY_DIAG_METRIC = "diag_metric"

        const val KEY_CFG_WEB_PRESET = "cfg_web_preset"
        const val KEY_CFG_DOH_PRESET = "cfg_doh_preset"
        const val KEY_CFG_BRAVE_KEY = "cfg_brave_key"
        const val KEY_CFG_SEARXNG_URL = "cfg_searxng_url"
        const val KEY_CFG_PROXY_TYPE = "cfg_proxy_type"
        const val KEY_CFG_PROXY_HOST = "cfg_proxy_host"
        const val KEY_CFG_PROXY_PORT = "cfg_proxy_port"
        const val KEY_CFG_AIRLOCK = "cfg_airlock"
        const val KEY_CFG_FP_OBSERVER = "cfg_fp_observer"
        const val KEY_CFG_UBLACKLIST = "cfg_ublacklist"

        private const val MAX_PENDING_NONCES = 64

        private data class PendingLaunch(
            val expiresAtElapsedMs: Long,
            val config: SsManganConfigStore.Config,
            val issuedKillEpoch: Long,
        )

        private data class ActiveSession(
            val clientMessenger: Messenger,
            val deathRecipient: IBinder.DeathRecipient?,
        )

        private val sessionLock = Any()
        @Volatile
        private var killEpoch: Long = 0L
        private val rng = SecureRandom()
        private val pendingNonces = ConcurrentHashMap<String, PendingLaunch>()
        private val activeSessions = ConcurrentHashMap<String, ActiveSession>()
        private val listeners = CopyOnWriteArraySet<() -> Unit>()

        /** Q16:A Zero-PII in-memory diagnostic ring buffer shared in main process for UI display. */
        val diagBuffer = SsManganGatePolicy.ZeroPiiDiagRingBuffer()

        /** Issues a single-use 128-bit launch nonce valid for 15 seconds. */
        fun issueLaunchNonce(config: SsManganConfigStore.Config): String = synchronized(sessionLock) {
            if (SecurityEngine.isCriticalLockdownActive()) {
                throw SecurityException("SECURITY_LOCKDOWN_ACTIVE")
            }
            val nowElapsed = android.os.SystemClock.elapsedRealtime()
            pendingNonces.entries.removeIf { it.value.expiresAtElapsedMs < nowElapsed }
            while (pendingNonces.size >= MAX_PENDING_NONCES) {
                val oldestKey = pendingNonces.entries.minByOrNull { it.value.expiresAtElapsedMs }?.key
                    ?: break
                pendingNonces.remove(oldestKey)
            }
            val bytes = ByteArray(16).also(rng::nextBytes)
            val nonce = bytes.joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
            bytes.fill(0)
            pendingNonces[nonce] = PendingLaunch(
                expiresAtElapsedMs = nowElapsed + SsManganGatePolicy.SESSION_NONCE_TTL_MS,
                config = config,
                issuedKillEpoch = killEpoch,
            )
            nonce
        }

        private fun unlinkSessionDeath(session: ActiveSession) {
            val dr = session.deathRecipient ?: return
            runCatching { session.clientMessenger.binder.unlinkToDeath(dr, 0) }
        }

        private fun isSymlink(file: File): Boolean =
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                runCatching { java.nio.file.Files.isSymbolicLink(file.toPath()) }.getOrDefault(false)
            } else {
                runCatching {
                    val parent = file.parentFile ?: return@runCatching false
                    val expected = File(parent.canonicalFile, file.name)
                    expected.canonicalPath != expected.absolutePath
                }.getOrDefault(false)
            }

        private fun deleteRecursivelyNoFollow(target: File): Boolean {
            if (!target.exists() && !isSymlink(target)) return false
            if (isSymlink(target)) {
                return runCatching { target.delete() }.getOrDefault(false)
            }
            if (target.isDirectory) {
                target.listFiles()?.forEach { child -> deleteRecursivelyNoFollow(child) }
            }
            return runCatching { target.delete() }.getOrDefault(false)
        }

        /**
         * Fail-safe disk sweep of `:ss_mangan` WebView data & cache directories before initializing
         * and after tearing down a session (guards against leftover Chromium files after abrupt OS process kills).
         */
        fun sweepResidualWebViewDataDir(context: Context): Int {
            val dataRoot = context.applicationContext.dataDir ?: return 0
            var deletedDirs = 0
            val candidates = listOf(
                File(dataRoot, "app_webview_ss_mangan"),
                File(context.applicationContext.cacheDir, "WebView_ss_mangan"),
            )
            for (dir in candidates) {
                if (dir.exists() || isSymlink(dir)) {
                    if (deleteRecursivelyNoFollow(dir)) {
                        deletedDirs++
                    }
                }
            }
            return deletedDirs
        }

        /** Secua Z2 L21 active kill-switch: instructs all connected `:ss_mangan` Activities to wipe & exit. */
        fun terminateAllActiveSessions(reason: String) {
            val sessionsToKill: List<ActiveSession> = synchronized(sessionLock) {
                killEpoch++
                pendingNonces.clear()
                val snapshot = activeSessions.values.toList()
                activeSessions.clear()
                snapshot
            }
            diagBuffer.record(SsManganGatePolicy.DiagEventCode.SECURITY_L21_KILLED)
            for (session in sessionsToKill) {
                // Keep DeathRecipient linked until `:ss_mangan` exits so post-death disk sweep runs after Chromium halts.
                runCatching {
                    val killMsg = Message.obtain(null, MSG_FORCE_TERMINATE).apply {
                        data = Bundle().apply { putString(KEY_REASON, reason) }
                    }
                    session.clientMessenger.send(killMsg)
                }
            }
            notifyStateChanged()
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

    override fun onCreate() {
        super.onCreate()
        securityEngine = SecurityEngine(applicationContext)
        workerThread = HandlerThread("mangan-broker").apply {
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

    private fun handleBrokerMessage(msg: Message) {
        if (msg.sendingUid != android.os.Process.myUid()) return
        val data = msg.peekData() ?: return
        val replyTo = msg.replyTo
        val nonce = data.getString(KEY_NONCE, "").orEmpty()

        when (msg.what) {
            MSG_HANDSHAKE -> {
                val nowElapsed = android.os.SystemClock.elapsedRealtime()
                val pending: PendingLaunch? = synchronized(sessionLock) {
                    if (SecurityEngine.isCriticalLockdownActive()) {
                        pendingNonces.remove(nonce)
                        null
                    } else {
                        val candidate = pendingNonces.remove(nonce)
                        if (candidate != null &&
                            candidate.expiresAtElapsedMs >= nowElapsed &&
                            candidate.issuedKillEpoch == killEpoch
                        ) {
                            candidate
                        } else {
                            null
                        }
                    }
                }
                if (pending != null && replyTo != null) {
                    val appCtx = applicationContext
                    val deathRecipient = IBinder.DeathRecipient {
                        val shouldSweep = synchronized(sessionLock) {
                            activeSessions.remove(nonce)
                            activeSessions.isEmpty()
                        }
                        if (shouldSweep) {
                            runCatching { sweepResidualWebViewDataDir(appCtx) }
                        }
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
                    val registered = synchronized(sessionLock) {
                        if (SecurityEngine.isCriticalLockdownActive() || pending.issuedKillEpoch != killEpoch) {
                            false
                        } else {
                            activeSessions[nonce] = ActiveSession(replyTo, deathRecipient)
                            true
                        }
                    }
                    if (!registered) {
                        runCatching { replyTo.binder.unlinkToDeath(deathRecipient, 0) }
                        sendReply(
                            replyTo,
                            MSG_HANDSHAKE,
                            Bundle().apply {
                                putBoolean(KEY_OK, false)
                                putString(KEY_ERROR, "SECURITY_LOCKDOWN_ACTIVE")
                            },
                        )
                        return
                    }
                    diagBuffer.record(SsManganGatePolicy.DiagEventCode.SESSION_STARTED)
                    runCatching {
                        securityEngine.appendSecuaAuditEvent(
                            eventCode = "SS_MANGAN_SESSION_LAUNCHED",
                            severity = "safe",
                            layer = "L13",
                            detail = "ephemeral_session_started",
                        )
                    }
                    val cfg = pending.config
                    sendReply(
                        replyTo,
                        MSG_HANDSHAKE,
                        Bundle().apply {
                            putBoolean(KEY_OK, true)
                            putString(KEY_CFG_WEB_PRESET, cfg.webSearchPresetId)
                            putString(KEY_CFG_DOH_PRESET, cfg.dohResolverId)
                            putString(KEY_CFG_BRAVE_KEY, cfg.braveApiKey)
                            putString(KEY_CFG_SEARXNG_URL, cfg.customSearxngUrl)
                            putString(KEY_CFG_PROXY_TYPE, cfg.externalProxyType)
                            putString(KEY_CFG_PROXY_HOST, cfg.externalProxyHost)
                            putInt(KEY_CFG_PROXY_PORT, cfg.externalProxyPort)
                            putBoolean(KEY_CFG_AIRLOCK, cfg.airlockDefaultEnabled)
                            putBoolean(KEY_CFG_FP_OBSERVER, cfg.fingerprintObserverEnabled)
                            putString(KEY_CFG_UBLACKLIST, cfg.uBlacklistRules)
                        },
                    )
                    notifyStateChanged()
                } else {
                    sendReply(
                        replyTo,
                        MSG_HANDSHAKE,
                        Bundle().apply {
                            putBoolean(KEY_OK, false)
                            putString(
                                KEY_ERROR,
                                if (SecurityEngine.isCriticalLockdownActive()) {
                                    "SECURITY_LOCKDOWN_ACTIVE"
                                } else {
                                    "INVALID_OR_EXPIRED_NONCE"
                                },
                            )
                        },
                    )
                }
            }

            MSG_REPORT_DIAG -> {
                if (!activeSessions.containsKey(nonce)) return
                val codeName = data.getString(KEY_DIAG_CODE, "").orEmpty()
                val code = runCatching { SsManganGatePolicy.DiagEventCode.valueOf(codeName) }.getOrNull()
                    ?: return
                val latency = data.getInt(KEY_DIAG_LATENCY_MS, 0)
                val metric = data.getInt(KEY_DIAG_METRIC, 1)
                diagBuffer.record(code, latencyMs = latency, metricValue = metric)
                notifyStateChanged()
            }

            MSG_SESSION_CLOSED -> {
                val (removed, emptyNow) = synchronized(sessionLock) {
                    val r = activeSessions.remove(nonce)
                    r to activeSessions.isEmpty()
                }
                if (removed == null) return
                // Keep DeathRecipient linked briefly so post-exit sweep runs AFTER `:ss_mangan` terminates;
                // schedule bounded fallback sweep + unlink in case binder survives.
                val appCtx = applicationContext
                if (emptyNow) {
                    runCatching { sweepResidualWebViewDataDir(appCtx) }
                    workerHandler.postDelayed(
                        {
                            val stillEmpty = synchronized(sessionLock) { activeSessions.isEmpty() }
                            if (stillEmpty) {
                                runCatching { sweepResidualWebViewDataDir(appCtx) }
                            }
                            unlinkSessionDeath(removed)
                        },
                        500L,
                    )
                } else {
                    unlinkSessionDeath(removed)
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
        val leftover = synchronized(sessionLock) {
            val s = activeSessions.values.toList()
            activeSessions.clear()
            pendingNonces.clear()
            s
        }
        leftover.forEach(::unlinkSessionDeath)
        if (::workerHandler.isInitialized) {
            workerHandler.removeCallbacksAndMessages(null)
        }
        if (::workerThread.isInitialized) {
            workerThread.quitSafely()
        }
        super.onDestroy()
    }
}
