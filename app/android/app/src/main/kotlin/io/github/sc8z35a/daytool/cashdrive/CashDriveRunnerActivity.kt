package io.github.sc8z35a.daytool.cashdrive

import android.app.Activity
import android.app.ActivityManager
import android.app.AlertDialog
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.Debug
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.PowerManager
import android.os.Process
import android.view.Gravity
import android.view.MotionEvent
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONObject
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Unified isolated runner Activity running inside `android:process=":cash_drive"` (Q2:A, Q15:A).
 *
 * Security & resilience invariants:
 * - Always `FLAG_SECURE`, `HIDE_OVERLAY_WINDOWS`, `filterTouchesWhenObscured`, zero network.
 * - Authenticates launch against main-process [CashDriveBrokerService] using single-use 15s nonce.
 * - Registers Android 16+ `OnBackInvokedCallback` so accidental edge-back swipes open a
 *   Pause / Kill-Switch guard instead of dropping progress.
 * - Monitors `PowerManager` thermal status and applies [CashDriveFrameGovernor] (Idea #4).
 * - Tags process with `ActivityManager.setProcessStateSummary(entryId)` so OS/Android 17
 *   `REASON_MEMORY_LIMITER` kills map cleanly to the entry's Auto-Epitaph & quarantine counter.
 * - Collects opt-in zero-PII normalized touch/frame ring buffer for Failure Capsules (Idea #1).
 */
class CashDriveRunnerActivity : Activity() {

    companion object {
        const val EXTRA_ENTRY_ID = "cd_entry_id"
        const val EXTRA_TITLE = "cd_title"
        const val EXTRA_RUNTIME = "cd_runtime"
        const val EXTRA_ENTRYPOINT = "cd_entrypoint"
        const val EXTRA_CDPAK_ASSET = "cd_cdpak_asset"
        const val EXTRA_CDPAK_SHA256 = "cd_cdpak_sha256"
        const val EXTRA_NEEDS_WASM = "cd_needs_wasm"
        const val EXTRA_FAILURE_CAPSULE = "cd_failure_capsule"
        const val EXTRA_TARGET_FPS = "cd_target_fps"
        const val EXTRA_PACING_MODE = "cd_pacing_mode"
        const val EXTRA_SESSION_NONCE = "cd_session_nonce"
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val exitReported = AtomicBoolean(false)
    private val thermalHits = AtomicInteger(0)

    private var entryId: String = ""
    private var entryTitle: String = ""
    private var sessionNonce: String = ""
    private var failureCapsuleEnabled: Boolean = false
    private var entryDefaultFps: Int = 60
    private var pacingMode = CashDriveFrameGovernor.PacingMode.AUTO
    @Volatile
    private var effectiveFps: Int = 60
    private var startedAtElapsedMs: Long = 0L
    private var deterministicSeedHex: String = ""
    private val runtimeMounted = AtomicBoolean(false)
    private var handshakeTimeoutRunnable: Runnable? = null

    @Volatile
    private var brokerMessenger: Messenger? = null
    private var brokerBindAttempted = false
    private var webRunner: SandboxedWebRunner? = null
    private var contentContainer: FrameLayout? = null
    private var statusBadge: TextView? = null
    private var backCallback: OnBackInvokedCallback? = null
    private var thermalListener: PowerManager.OnThermalStatusChangedListener? = null
    private var pauseDialog: AlertDialog? = null
    @Volatile
    private var pendingKillProcess: Boolean = false

    // Novel Idea #1: opt-in zero-PII ring buffer (normalized pointer coords + relative ms only)
    private val ringLock = Any()
    private val ringEvents = ArrayDeque<CashDriveFailureCapsulePolicy.PointerTickSample>(
        CashDriveFailureCapsulePolicy.MAX_RING_EVENTS,
    )

    private val clientMessenger = Messenger(
        object : Handler(Looper.getMainLooper()) {
            override fun handleMessage(msg: Message) {
                val payload = msg.peekData() ?: Bundle()
                when (msg.what) {
                    CashDriveBrokerService.MSG_HANDSHAKE -> {
                        handshakeTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
                        handshakeTimeoutRunnable = null
                        val ok = payload.getBoolean(CashDriveBrokerService.KEY_OK, false)
                        if (!ok) {
                            finishWithExit(abnormal = true, reason = "HANDSHAKE_REJECTED")
                        } else if (!isFinishing && !isDestroyed && runtimeMounted.compareAndSet(false, true)) {
                            mountRequestedRuntime()
                        }
                    }
                    CashDriveBrokerService.MSG_FORCE_TERMINATE -> {
                        val reason = payload.getString(CashDriveBrokerService.KEY_REASON, "security_lockdown")
                        finishWithExit(abnormal = true, reason = "L21_KILL:$reason", killProcessAfter = true)
                    }
                }
            }
        },
    )

    private val brokerConn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val messenger = service?.let { Messenger(it) }
            brokerMessenger = messenger
            if (messenger == null) {
                finishWithExit(abnormal = true, reason = "BROKER_NULL_BINDER")
                return
            }
            val handshake = Message.obtain(null, CashDriveBrokerService.MSG_HANDSHAKE).apply {
                data = Bundle().apply {
                    putString(CashDriveBrokerService.KEY_NONCE, sessionNonce)
                    putString(CashDriveBrokerService.KEY_ENTRY_ID, entryId)
                }
                replyTo = clientMessenger
            }
            runCatching { messenger.send(handshake) }.onFailure {
                finishWithExit(abnormal = true, reason = "HANDSHAKE_SEND_FAILED")
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            brokerMessenger = null
        }

        override fun onBindingDied(name: ComponentName?) {
            brokerMessenger = null
            finishWithExit(abnormal = true, reason = "BROKER_BINDING_DIED")
        }

        override fun onNullBinding(name: ComponentName?) {
            brokerMessenger = null
            finishWithExit(abnormal = true, reason = "BROKER_NULL_BINDING")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Secua Z2 L16 + Android 17 Content Capture protection
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        SecurityEngine.applyTapjackingDefense(this)
        SecurityEngine.applyOverlayHiding(this)

        entryId = intent.getStringExtra(EXTRA_ENTRY_ID).orEmpty()
        entryTitle = intent.getStringExtra(EXTRA_TITLE).orEmpty()
        sessionNonce = intent.getStringExtra(EXTRA_SESSION_NONCE).orEmpty()
        failureCapsuleEnabled = intent.getBooleanExtra(EXTRA_FAILURE_CAPSULE, false)
        entryDefaultFps = intent.getIntExtra(EXTRA_TARGET_FPS, 60)
        pacingMode = CashDriveFrameGovernor.PacingMode.fromId(intent.getStringExtra(EXTRA_PACING_MODE))

        if (!CashDriveGatePolicy.isValidEntryId(entryId) || sessionNonce.length < 32) {
            finish()
            return
        }

        startedAtElapsedMs = android.os.SystemClock.elapsedRealtime()
        val seedBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
        deterministicSeedHex = seedBytes.joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
        seedBytes.fill(0)

        // Tag process state summary so Android 11+/17 ApplicationExitInfo maps kills to this entryId
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                am?.setProcessStateSummary(entryId.toByteArray(Charsets.UTF_8))
            }
        }

        setupThermalAndFrameGovernor()
        buildRunnerChrome()
        registerPredictiveBackGuard()

        // Bind to main-process Broker Service (Fail-Close if bind or handshake fails/times out)
        val bound = runCatching {
            bindService(
                Intent(this, CashDriveBrokerService::class.java),
                brokerConn,
                Context.BIND_AUTO_CREATE,
            )
        }.getOrDefault(false)
        brokerBindAttempted = bound
        if (!bound) {
            finishWithExit(abnormal = true, reason = "BROKER_BIND_FAILED")
            return
        }
        val timeout = Runnable {
            if (!runtimeMounted.get() && !isFinishing && !isDestroyed) {
                finishWithExit(abnormal = true, reason = "HANDSHAKE_TIMEOUT")
            }
        }
        handshakeTimeoutRunnable = timeout
        mainHandler.postDelayed(timeout, 5_000L)
    }

    private fun setupThermalAndFrameGovernor() {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val initialThermal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && pm != null) {
            pm.currentThermalStatus
        } else {
            PowerManager.THERMAL_STATUS_NONE
        }
        effectiveFps = CashDriveFrameGovernor.resolveEffectiveFps(pacingMode, entryDefaultFps, initialThermal)
        CashDriveFrameGovernor.applyNativeFrameRateHint(this, null, effectiveFps)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && pm != null) {
            val listener = PowerManager.OnThermalStatusChangedListener { status ->
                if (status >= PowerManager.THERMAL_STATUS_MODERATE) {
                    thermalHits.incrementAndGet()
                }
                val nextFps = CashDriveFrameGovernor.resolveEffectiveFps(pacingMode, entryDefaultFps, status)
                effectiveFps = nextFps
                mainHandler.post {
                    if (isFinishing || isDestroyed) return@post
                    CashDriveFrameGovernor.applyNativeFrameRateHint(this, null, nextFps)
                    statusBadge?.text = "$entryTitle · ${nextFps}Hz · :cash_drive"
                }
            }
            thermalListener = listener
            runCatching { pm.addThermalStatusListener(listener) }
        }
    }

    private fun buildRunnerChrome() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.BLACK)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }

        // Always-reachable native Kill-Switch bar (Q8:A fault containment)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(Color.parseColor("#111111"))
            setPadding(24, 16, 24, 16)
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleView = TextView(this).apply {
            text = "$entryTitle · ${effectiveFps}Hz · :cash_drive"
            setTextColor(Color.WHITE)
            textSize = 12f
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        statusBadge = titleView

        val killBtn = Button(this).apply {
            text = "緊急終了"
            textSize = 11f
            setOnClickListener {
                finishWithExit(abnormal = false, reason = "USER_KILL_SWITCH", killProcessAfter = true)
            }
        }
        topBar.addView(titleView)
        topBar.addView(killBtn)

        val container = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }
        contentContainer = container

        root.addView(topBar)
        root.addView(container)
        setContentView(root)
    }

    private fun mountRequestedRuntime() {
        val runtime = intent.getStringExtra(EXTRA_RUNTIME).orEmpty()
        val container = contentContainer ?: return

        if (runtime == "web_sandbox") {
            val entrypoint = intent.getStringExtra(EXTRA_ENTRYPOINT).orEmpty()
            val cdpakAsset = intent.getStringExtra(EXTRA_CDPAK_ASSET).orEmpty()
            val cdpakSha = intent.getStringExtra(EXTRA_CDPAK_SHA256).orEmpty()
            val needsWasm = intent.getBooleanExtra(EXTRA_NEEDS_WASM, false)
            try {
                val runner = SandboxedWebRunner(
                    context = this,
                    entryId = entryId,
                    entrypoint = entrypoint,
                    cdpakAssetPath = cdpakAsset,
                    expectedCdpakSha256 = cdpakSha,
                    needsWasm = needsWasm,
                    effectiveFps = effectiveFps,
                    onRpcRequest = { method, key, value, reply ->
                        handleWebRpc(method, key, value, reply)
                    },
                    onRendererTerminated = { didCrash ->
                        finishWithExit(
                            abnormal = true,
                            reason = if (didCrash) "RENDERER_CRASH" else "RENDERER_OOM_KILLED",
                        )
                    },
                )
                webRunner = runner
                val wv = runner.createView()
                container.addView(
                    wv,
                    FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT,
                    ),
                )
            } catch (t: Exception) {
                finishWithExit(abnormal = true, reason = "WEB_SANDBOX_INIT_ERROR:${t.javaClass.simpleName}")
            }
        } else {
            // Flutter native module runner slot (0 entries initially; future Flutter modules mount here)
            val placeholder = TextView(this).apply {
                text = "Flutter ネイティブランナー枠 (:cash_drive)\nentry=$entryId / seed=$deterministicSeedHex"
                setTextColor(Color.WHITE)
                gravity = Gravity.CENTER
                setPadding(32, 32, 32, 32)
            }
            container.addView(placeholder)
        }
    }

    private fun handleWebRpc(
        method: String,
        key: String,
        value: String,
        reply: (String) -> Unit,
    ) {
        when (method) {
            "runtime.heartbeat" -> {
                reply(
                    JSONObject()
                        .put("ok", true)
                        .put("seedHex", deterministicSeedHex)
                        .put("effectiveFps", effectiveFps)
                        .toString(),
                )
            }
            "runtime.requestExit" -> {
                reply(JSONObject().put("ok", true).toString())
                mainHandler.post { finishWithExit(abnormal = false, reason = "ENTRY_REQUEST_EXIT") }
            }
            "kv.get", "kv.put", "kv.delete" -> {
                val broker = brokerMessenger
                if (broker == null) {
                    reply(JSONObject().put("ok", false).put("error", "BROKER_DISCONNECTED").toString())
                    return
                }
                val what = when (method) {
                    "kv.get" -> CashDriveBrokerService.MSG_KV_GET
                    "kv.put" -> CashDriveBrokerService.MSG_KV_PUT
                    else -> CashDriveBrokerService.MSG_KV_DELETE
                }
                val replied = AtomicBoolean(false)
                val replyTimeout = Runnable {
                    if (replied.compareAndSet(false, true) && !isFinishing && !isDestroyed) {
                        reply(JSONObject().put("ok", false).put("error", "IPC_TIMEOUT").toString())
                    }
                }
                val oneShotReply = Messenger(
                    object : Handler(Looper.getMainLooper()) {
                        override fun handleMessage(resp: Message) {
                            mainHandler.removeCallbacks(replyTimeout)
                            if (!replied.compareAndSet(false, true) || isFinishing || isDestroyed) return
                            val payload = resp.peekData() ?: Bundle()
                            val ok = payload.getBoolean(CashDriveBrokerService.KEY_OK, false)
                            val obj = JSONObject().put("ok", ok)
                            if (ok && method == "kv.get") {
                                obj.put("value", payload.getString(CashDriveBrokerService.KEY_KV_VALUE))
                            } else if (!ok) {
                                obj.put("error", payload.getString(CashDriveBrokerService.KEY_ERROR, "ERR"))
                            }
                            reply(obj.toString())
                        }
                    },
                )
                val msg = Message.obtain(null, what).apply {
                    data = Bundle().apply {
                        putString(CashDriveBrokerService.KEY_NONCE, sessionNonce)
                        putString(CashDriveBrokerService.KEY_KV_KEY, key)
                        if (method == "kv.put") putString(CashDriveBrokerService.KEY_KV_VALUE, value)
                    }
                    replyTo = oneShotReply
                }
                mainHandler.postDelayed(replyTimeout, 10_000L)
                runCatching { broker.send(msg) }.onFailure {
                    mainHandler.removeCallbacks(replyTimeout)
                    if (replied.compareAndSet(false, true)) {
                        reply(JSONObject().put("ok", false).put("error", "IPC_SEND_FAILED").toString())
                    }
                }
            }
        }
    }

    /** Android 16+ Predictive Back accidental-exit guard (Q20:A). */
    private fun registerPredictiveBackGuard() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val cb = OnBackInvokedCallback { showPauseExitDialog() }
            backCallback = cb
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                cb,
            )
        }
    }

    @Suppress("OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        showPauseExitDialog()
    }

    private fun showPauseExitDialog() {
        if (isFinishing || isDestroyed) return
        if (pauseDialog?.isShowing == true) return
        pauseDialog = AlertDialog.Builder(this)
            .setTitle("$entryTitle — 一時停止")
            .setMessage("作品実行を終了して Cash Drive カタログへ戻りますか？")
            .setNegativeButton("続行", null)
            .setPositiveButton("終了して戻る") { _, _ ->
                finishWithExit(abnormal = false, reason = "USER_BACK_EXIT")
            }
            .show()
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (failureCapsuleEnabled) {
            val actionName = when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> "down"
                MotionEvent.ACTION_MOVE -> "move"
                MotionEvent.ACTION_UP -> "up"
                else -> null
            }
            if (actionName != null) {
                val w = maxOf(1, window.decorView.width).toDouble()
                val h = maxOf(1, window.decorView.height).toDouble()
                val sample = CashDriveFailureCapsulePolicy.sanitizeSample(
                    CashDriveFailureCapsulePolicy.PointerTickSample(
                        relMs = (android.os.SystemClock.elapsedRealtime() - startedAtElapsedMs).coerceAtLeast(0L),
                        action = actionName,
                        nx = ev.x / w,
                        ny = ev.y / h,
                        frameMs = 1000.0 / maxOf(1, effectiveFps),
                    ),
                )
                if (sample != null) {
                    synchronized(ringLock) {
                        if (ringEvents.size >= CashDriveFailureCapsulePolicy.MAX_RING_EVENTS) {
                            ringEvents.removeFirst()
                        }
                        ringEvents.addLast(sample)
                    }
                }
            }
        }
        return super.dispatchTouchEvent(ev)
    }

    override fun onPause() {
        // Android 17 Background audio hardening: stop WebView timers & audio immediately on pause.
        webRunner?.onPause()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        webRunner?.onResume()
    }

    private fun finishWithExit(
        abnormal: Boolean,
        reason: String,
        killProcessAfter: Boolean = false,
        fromOnDestroy: Boolean = false,
    ) {
        if (exitReported.compareAndSet(false, true)) {
            val capturedEvents = synchronized(ringLock) { ringEvents.toList() }
            if (abnormal && failureCapsuleEnabled && capturedEvents.isNotEmpty()) {
                val capBytes = CashDriveFailureCapsulePolicy.serializeCappedJson(
                    CashDriveFailureCapsulePolicy.CapsuleRecord(
                        capsuleId = "cap_${System.currentTimeMillis()}",
                        entryId = entryId,
                        createdAtMs = System.currentTimeMillis(),
                        seedHex = deterministicSeedHex,
                        exitReason = reason,
                        effectiveFps = effectiveFps,
                        events = capturedEvents,
                    ),
                    failureCapsuleEnabled = true,
                )
                if (capBytes != null) {
                    try {
                        runCatching {
                            val capMsg = Message.obtain(null, CashDriveBrokerService.MSG_SAVE_CAPSULE).apply {
                                data = Bundle().apply {
                                    putString(CashDriveBrokerService.KEY_NONCE, sessionNonce)
                                    putString(CashDriveBrokerService.KEY_CAPSULE_JSON, String(capBytes, Charsets.UTF_8))
                                }
                            }
                            brokerMessenger?.send(capMsg)
                        }
                    } finally {
                        capBytes.fill(0)
                    }
                }
            }
            val survivalMs = (android.os.SystemClock.elapsedRealtime() - startedAtElapsedMs).coerceAtLeast(0L)
            val memInfo = Debug.MemoryInfo().also { Debug.getMemoryInfo(it) }
            val pssKb = memInfo.totalPss.toLong().coerceAtLeast(0L)
            runCatching {
                val report = Message.obtain(null, CashDriveBrokerService.MSG_REPORT_EXIT).apply {
                    data = Bundle().apply {
                        putString(CashDriveBrokerService.KEY_NONCE, sessionNonce)
                        putLong(CashDriveBrokerService.KEY_SURVIVAL_MS, survivalMs)
                        putBoolean(CashDriveBrokerService.KEY_ABNORMAL, abnormal)
                        putString(CashDriveBrokerService.KEY_REASON, reason)
                        putLong(CashDriveBrokerService.KEY_PEAK_RSS_KB, pssKb)
                        putInt(CashDriveBrokerService.KEY_THERMAL_HITS, thermalHits.get())
                    }
                }
                brokerMessenger?.send(report)
            }
        }
        if (killProcessAfter) {
            pendingKillProcess = true
        }
        if (fromOnDestroy) {
            webRunner?.destroy()
            webRunner = null
            return
        }
        val cleanup: () -> Unit = {
            runCatching { pauseDialog?.dismiss() }
            pauseDialog = null
            webRunner?.destroy()
            webRunner = null
            if (killProcessAfter) {
                finishAndRemoveTask()
                mainHandler.postDelayed({ Process.killProcess(Process.myPid()) }, 120L)
            } else {
                finish()
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            cleanup()
        } else {
            mainHandler.post(cleanup)
        }
    }

    override fun onDestroy() {
        handshakeTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        handshakeTimeoutRunnable = null
        runCatching { pauseDialog?.dismiss() }
        pauseDialog = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            backCallback?.let { runCatching { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(it) } }
            backCallback = null
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            thermalListener?.let { runCatching { pm?.removeThermalStatusListener(it) } }
            thermalListener = null
        }
        if (!exitReported.get()) {
            finishWithExit(abnormal = false, reason = "ACTIVITY_DESTROYED", fromOnDestroy = true)
        } else {
            webRunner?.destroy()
            webRunner = null
        }
        if (brokerBindAttempted) {
            runCatching { unbindService(brokerConn) }
            brokerBindAttempted = false
        }
        brokerMessenger = null
        mainHandler.removeCallbacksAndMessages(null)
        if (pendingKillProcess) {
            mainHandler.postDelayed({ Process.killProcess(Process.myPid()) }, 120L)
        }
        super.onDestroy()
    }
}
