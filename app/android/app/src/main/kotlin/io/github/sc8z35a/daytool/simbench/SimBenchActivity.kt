package io.github.sc8z35a.daytool.simbench

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.PowerManager
import android.view.Gravity
import android.view.MotionEvent
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.cos
import kotlin.math.sin

/**
 * Isolated `:sim_worker` Activity (`exported="false"`, `excludeFromRecents="true"`).
 *
 * Enforces:
 * - `FLAG_SECURE`, `HIDE_OVERLAY_WINDOWS`, `filterTouchesWhenObscured`, `PR_SET_DUMPABLE=0`
 * - 15-second single-use 128-bit nonce handshake with [SimBenchBrokerService]
 * - Strict 4-tier Quality / Refresh-Rate switching (24 Hz Ultra / 30 Hz High / 60 Hz Balanced / 120 Hz Fluid)
 *   coupled with Android 16 ARR / `Surface.setFrameRate()`
 * - `PowerManager` Thermal Headroom observer with automatic tier step-down HUD indicator (`Q26:A`)
 * - Interactive 480 Hz-ready touch tools (Force, Water, Lava/Heat, Blast), slow-motion, 1-frame step,
 *   Idea A/B/C live controls, and Dual-Gear 24 Hz Cinema Export trigger.
 */
class SimBenchActivity : Activity(), SurfaceHolder.Callback {

    companion object {
        const val EXTRA_SESSION_NONCE = "simbench_session_nonce"
        const val EXTRA_PRESET_ID = "simbench_preset_id"
        const val EXTRA_TIER_ID = "simbench_tier_id"
        const val EXTRA_OPTO_THERMAL = "simbench_opto_thermal"
        const val EXTRA_MODAL_AUDIO = "simbench_modal_audio"
        const val EXTRA_LOCK_PHYSICS = "simbench_lock_physics"
        const val EXTRA_SBIR_BYTES = "simbench_sbir_bytes"
    }

    private lateinit var surfaceView: SurfaceView
    private lateinit var hudTitle: TextView
    private lateinit var hudTelemetry: TextView
    private lateinit var tierButtons: Map<SimBenchGatePolicy.QualityTier, Button>

    private val running = AtomicBoolean(false)
    private val paused = AtomicBoolean(false)
    private val lifecyclePaused = AtomicBoolean(false)
    private val singleStepRequested = AtomicBoolean(false)
    private val handshakeAccepted = AtomicBoolean(false)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val nativeLock = java.util.concurrent.locks.ReentrantLock()
    private var handshakeTimeoutRunnable: Runnable? = null

    @Volatile
    private var brokerMessenger: Messenger? = null
    private var brokerBindAttempted = false
    private var thermalListener: PowerManager.OnThermalStatusChangedListener? = null
    @Volatile
    private var activeSurfaceHolder: SurfaceHolder? = null
    private var pendingSbirBytes: ByteArray? = null

    @Volatile private var currentTier = SimBenchGatePolicy.QualityTier.BALANCED_60
    @Volatile private var currentThermalStatus = 0
    @Volatile private var currentPresetId = "cpl_solar_steam_turbine"
    @Volatile private var optoThermalEnabled = true
    @Volatile private var modalAudioEnabled = true
    @Volatile private var lockAuthoredPhysics = false
    @Volatile private var activeToolMode = 0 // 0=push, 1=water, 2=lava, 3=explosion
    @Volatile private var timeScale = 1.0f
    @Volatile private var nativeHandle: Long = 0L
    @Volatile private var renderThread: Thread? = null

    private var activePointerId = MotionEvent.INVALID_POINTER_ID
    private var lastTouchX = 0f
    private var lastTouchY = 0f

    private inline fun <T> withNativeEngine(default: T, block: (Long) -> T): T {
        nativeLock.lock()
        return try {
            val h = nativeHandle
            if (h != 0L && SimNativeBridge.isCoreAvailable) {
                block(h)
            } else {
                default
            }
        } finally {
            nativeLock.unlock()
        }
    }

    private val replyMessenger = Messenger(
        object : Handler(Looper.getMainLooper()) {
            override fun handleMessage(msg: Message) {
                if (isFinishing || isDestroyed) return
                val payload = msg.peekData() ?: Bundle()
                when (msg.what) {
                    SimBenchBrokerService.MSG_HANDSHAKE -> {
                        handshakeTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
                        handshakeTimeoutRunnable = null
                        val accepted = payload.getBoolean(SimBenchBrokerService.RESULT_ACCEPTED, false)
                        if (!accepted) {
                            finishAndRemoveTask()
                        } else if (handshakeAccepted.compareAndSet(false, true)) {
                            val sbir = pendingSbirBytes
                            pendingSbirBytes = null
                            try {
                                initNativeEngine(sbir)
                            } finally {
                                sbir?.fill(0)
                            }
                            activeSurfaceHolder?.let { h ->
                                if (h.surface?.isValid == true) {
                                    applySurfaceFrameRate(h.surface)
                                    startRenderLoop(h)
                                }
                            }
                        }
                    }
                    SimBenchBrokerService.MSG_TERMINATE_SESSION -> {
                        finishAndRemoveTask()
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
                finishAndRemoveTask()
                return
            }
            val nonce = intent?.getStringExtra(EXTRA_SESSION_NONCE).orEmpty()
            runCatching {
                messenger.send(
                    Message.obtain(null, SimBenchBrokerService.MSG_HANDSHAKE).apply {
                        data = Bundle().apply { putString(SimBenchBrokerService.EXTRA_NONCE, nonce) }
                        replyTo = replyMessenger
                    },
                )
            }.onFailure {
                finishAndRemoveTask()
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            brokerMessenger = null
        }

        override fun onBindingDied(name: ComponentName?) {
            brokerMessenger = null
            finishAndRemoveTask()
        }

        override fun onNullBinding(name: ComponentName?) {
            brokerMessenger = null
            finishAndRemoveTask()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Secua Z2 hardening inside `:sim_worker`
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(true) }
        }
        if (SimNativeBridge.isCoreAvailable) {
            runCatching { SimNativeBridge.nativeEnforceNonDumpable() }
        }

        val nonce = intent?.getStringExtra(EXTRA_SESSION_NONCE).orEmpty()
        if (nonce.length != 32) {
            finishAndRemoveTask()
            return
        }

        currentPresetId = intent?.getStringExtra(EXTRA_PRESET_ID).orEmpty()
            .let { if (SimBenchGatePolicy.isKnownPresetId(it)) it else "cpl_solar_steam_turbine" }
        currentTier = SimBenchGatePolicy.QualityTier.fromId(intent?.getStringExtra(EXTRA_TIER_ID))
        optoThermalEnabled = intent?.getBooleanExtra(EXTRA_OPTO_THERMAL, true) ?: true
        modalAudioEnabled = intent?.getBooleanExtra(EXTRA_MODAL_AUDIO, true) ?: true
        lockAuthoredPhysics = intent?.getBooleanExtra(EXTRA_LOCK_PHYSICS, false) ?: false
        pendingSbirBytes = intent?.getByteArrayExtra(EXTRA_SBIR_BYTES)?.copyOf()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                val am = getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager
                am?.setProcessStateSummary("sim_worker:$currentPresetId".toByteArray(Charsets.UTF_8))
            }
        }

        buildUi()
        registerThermalObserver()

        val brokerIntent = Intent(this, SimBenchBrokerService::class.java)
        val bound = runCatching {
            bindService(brokerIntent, brokerConn, Context.BIND_AUTO_CREATE)
        }.getOrDefault(false)
        brokerBindAttempted = bound
        if (!bound) {
            finishAndRemoveTask()
            return
        }
        val timeout = Runnable {
            if (!handshakeAccepted.get() && !isFinishing && !isDestroyed) {
                finishAndRemoveTask()
            }
        }
        handshakeTimeoutRunnable = timeout
        mainHandler.postDelayed(timeout, 5_000L)
    }

    private fun buildUi() {
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0B1018"))
            filterTouchesWhenObscured = true
        }

        surfaceView = SurfaceView(this).apply {
            filterTouchesWhenObscured = true
            holder.addCallback(this@SimBenchActivity)
            setOnTouchListener { view, ev ->
                handleCanvasTouch(view.width.coerceAtLeast(1), view.height.coerceAtLeast(1), ev)
                true
            }
        }
        root.addView(
            surfaceView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            ),
        )

        // Top minimalist translucent HUD bar (4-tier switcher + telemetry + exit)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.argb(190, 12, 16, 24))
            setPadding(24, 36, 24, 16)
        }

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        hudTitle = TextView(this).apply {
            setTextColor(Color.WHITE)
            textSize = 14f
            text = "SimBench v1.0 — $currentPresetId"
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val closeBtn = Button(this).apply {
            text = "閉じる"
            textSize = 12f
            setOnClickListener { finishAndRemoveTask() }
        }
        headerRow.addView(hudTitle)
        headerRow.addView(closeBtn)

        hudTelemetry = TextView(this).apply {
            setTextColor(Color.parseColor("#B6C6E0"))
            textSize = 11f
            text = "初期化中..."
        }

        // 4-tier Quality / Refresh-Rate switcher row (24 / 30 / 60 / 120 Hz)
        val tierRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 8, 0, 0)
        }
        val map = LinkedHashMap<SimBenchGatePolicy.QualityTier, Button>()
        val labels = mapOf(
            SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24 to "24Hz 最高画質",
            SimBenchGatePolicy.QualityTier.STUDIO_HIGH_30 to "30Hz 高画質",
            SimBenchGatePolicy.QualityTier.BALANCED_60 to "60Hz FPS優先",
            SimBenchGatePolicy.QualityTier.FLUID_120 to "120Hz 最優先",
        )
        for (tier in SimBenchGatePolicy.QualityTier.entries) {
            val btn = Button(this).apply {
                text = labels[tier]
                textSize = 11f
                isAllCaps = false
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener { switchQualityTier(tier) }
            }
            map[tier] = btn
            tierRow.addView(btn)
        }
        tierButtons = map

        topBar.addView(headerRow)
        topBar.addView(hudTelemetry)
        topBar.addView(tierRow)
        root.addView(
            topBar,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            ),
        )

        // Bottom control dock (Tool modes, Pause/Step, SlowMo, Idea C 24 Hz Cinema Export)
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(Color.argb(190, 12, 16, 24))
            setPadding(16, 12, 16, 28)
        }

        fun dockBtn(label: String, onClick: () -> Unit): Button = Button(this).apply {
            text = label
            textSize = 11f
            isAllCaps = false
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { onClick() }
        }

        bottomBar.addView(dockBtn("力/押") { activeToolMode = 0 })
        bottomBar.addView(dockBtn("水") { activeToolMode = 1 })
        bottomBar.addView(dockBtn("溶岩") { activeToolMode = 2 })
        bottomBar.addView(dockBtn("衝撃") { activeToolMode = 3 })
        bottomBar.addView(dockBtn("一時停止") { paused.set(!paused.get()) })
        bottomBar.addView(dockBtn("1F送り") {
            paused.set(true)
            singleStepRequested.set(true)
        })
        bottomBar.addView(dockBtn("24Hz出力") { triggerDualGearExport() })

        root.addView(
            bottomBar,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            ),
        )

        setContentView(root)
        refreshTierButtonStyles()
    }

    private fun initNativeEngine(sbirBytes: ByteArray?) {
        if (!SimNativeBridge.isCoreAvailable) return
        nativeLock.lock()
        try {
            if (nativeHandle != 0L) return
            val h = SimNativeBridge.nativeCreateEngine(currentTier.code, 48000)
            if (h != 0L) {
                nativeHandle = h
                if (sbirBytes != null && sbirBytes.isNotEmpty()) {
                    SimNativeBridge.safeLoadSbir1(h, sbirBytes)
                } else {
                    SimNativeBridge.nativeLoadPreset(h, currentPresetId)
                }
                SimNativeBridge.nativeSetIdeasConfig(h, optoThermalEnabled, modalAudioEnabled, lockAuthoredPhysics)
                SimNativeBridge.nativeSetThermalStatus(h, currentThermalStatus)
            }
        } finally {
            nativeLock.unlock()
        }
    }

    private fun switchQualityTier(tier: SimBenchGatePolicy.QualityTier) {
        currentTier = tier
        withNativeEngine(Unit) { h ->
            SimNativeBridge.nativeSetQualityTier(h, tier.code)
        }
        if (::surfaceView.isInitialized) {
            applySurfaceFrameRate(surfaceView.holder.surface)
        }
        refreshTierButtonStyles()
        reportDiag("TIER_SWITCH", tier.id)
    }

    private fun refreshTierButtonStyles() {
        if (!::tierButtons.isInitialized) return
        for ((tier, btn) in tierButtons) {
            val active = tier == currentTier
            btn.setTextColor(if (active) Color.BLACK else Color.WHITE)
            btn.setBackgroundColor(if (active) Color.parseColor("#E6F0FF") else Color.parseColor("#243044"))
        }
    }

    private fun applySurfaceFrameRate(surface: Surface?) {
        if (surface == null || !surface.isValid) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val eff = SimBenchGatePolicy.resolveEffectiveTier(currentTier, currentThermalStatus)
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    surface.setFrameRate(
                        eff.targetFps.toFloat(),
                        Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE,
                        Surface.CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS,
                    )
                } else {
                    surface.setFrameRate(eff.targetFps.toFloat(), Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE)
                }
            }
        }
    }

    private fun registerThermalObserver() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            currentThermalStatus = pm.currentThermalStatus
            val listener = PowerManager.OnThermalStatusChangedListener { status ->
                currentThermalStatus = status
                withNativeEngine(Unit) { h ->
                    SimNativeBridge.nativeSetThermalStatus(h, status)
                }
                mainHandler.post {
                    if (isFinishing || isDestroyed || !::surfaceView.isInitialized) return@post
                    applySurfaceFrameRate(surfaceView.holder.surface)
                }
                reportDiag("THERMAL_STATUS", "level=$status")
            }
            thermalListener = listener
            runCatching { pm.addThermalStatusListener(listener) }
        }
    }

    private fun handleCanvasTouch(viewW: Int, viewH: Int, ev: MotionEvent) {
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                activePointerId = ev.getPointerId(0)
                val rawX = ev.getX(0)
                val rawY = ev.getY(0)
                if (!rawX.isFinite() || !rawY.isFinite()) return
                lastTouchX = rawX
                lastTouchY = rawY
                val nx = (rawX / viewW).coerceIn(0f, 1f)
                val ny = (rawY / viewH).coerceIn(0f, 1f)
                withNativeEngine(Unit) { h ->
                    SimNativeBridge.safeApplyTouch(h, nx, ny, 0f, 0f, activeToolMode)
                }
            }
            MotionEvent.ACTION_MOVE -> {
                val idx = ev.findPointerIndex(activePointerId)
                if (idx < 0) return
                val rawX = ev.getX(idx)
                val rawY = ev.getY(idx)
                if (!rawX.isFinite() || !rawY.isFinite()) return
                val nx = (rawX / viewW).coerceIn(0f, 1f)
                val ny = (rawY / viewH).coerceIn(0f, 1f)
                val vx = ((rawX - lastTouchX) * 0.4f).coerceIn(-1000f, 1000f)
                val vy = (-(rawY - lastTouchY) * 0.4f).coerceIn(-1000f, 1000f)
                lastTouchX = rawX
                lastTouchY = rawY
                withNativeEngine(Unit) { h ->
                    SimNativeBridge.safeApplyTouch(h, nx, ny, vx, vy, activeToolMode)
                }
            }
            MotionEvent.ACTION_POINTER_UP -> {
                val liftedIdx = ev.actionIndex
                if (ev.getPointerId(liftedIdx) == activePointerId) {
                    val newIdx = if (liftedIdx == 0) 1 else 0
                    if (newIdx < ev.pointerCount) {
                        activePointerId = ev.getPointerId(newIdx)
                        lastTouchX = ev.getX(newIdx)
                        lastTouchY = ev.getY(newIdx)
                    } else {
                        activePointerId = MotionEvent.INVALID_POINTER_ID
                    }
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                activePointerId = MotionEvent.INVALID_POINTER_ID
            }
        }
    }

    private fun triggerDualGearExport() {
        if (!handshakeAccepted.get() || isFinishing || isDestroyed) return
        val intent = SimExportForegroundService.buildStartIntent(
            context = this,
            presetId = currentPresetId,
            format = "png",
            fps = 24,
            lockAuthoredPhysics = lockAuthoredPhysics,
        )
        runCatching {
            val started = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
            if (started != null) {
                reportDiag("DUAL_GEAR_TRIGGERED", currentPresetId)
            } else {
                reportDiag("DUAL_GEAR_START_FAILED", currentPresetId)
            }
        }
    }

    private fun reportDiag(code: String, detail: String) {
        runCatching {
            brokerMessenger?.send(
                Message.obtain(null, SimBenchBrokerService.MSG_HEARTBEAT_DIAG).apply {
                    data = Bundle().apply {
                        putString(SimBenchBrokerService.EXTRA_EVENT_CODE, code)
                        putString(SimBenchBrokerService.EXTRA_EVENT_DETAIL, detail)
                    }
                    replyTo = replyMessenger
                },
            )
        }
    }

    override fun onPause() {
        lifecyclePaused.set(true)
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        lifecyclePaused.set(false)
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        activeSurfaceHolder = holder
        if (handshakeAccepted.get()) {
            applySurfaceFrameRate(holder.surface)
            startRenderLoop(holder)
        }
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        activeSurfaceHolder = holder
        if (handshakeAccepted.get()) {
            applySurfaceFrameRate(holder.surface)
        }
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        if (activeSurfaceHolder === holder) {
            activeSurfaceHolder = null
        }
        stopRenderLoop()
    }

    private fun startRenderLoop(holder: SurfaceHolder) {
        stopRenderLoop()
        running.set(true)
        val thread = Thread({
            val paint = Paint(Paint.ANTI_ALIAS_FLAG)
            var frameCount = 0L
            var reusableBitmap: Bitmap? = null
            try {
                while (running.get()) {
                    if (lifecyclePaused.get()) {
                        try {
                            Thread.sleep(50L)
                        } catch (_: InterruptedException) {
                            if (!running.get()) break
                        }
                        continue
                    }
                    val eff = SimBenchGatePolicy.resolveEffectiveTier(currentTier, currentThermalStatus)
                    val frameBudgetMs = (1000L / eff.targetFps.coerceAtLeast(24)).coerceAtLeast(8L)
                    val t0 = System.nanoTime()

                    val doStep = !paused.get() || singleStepRequested.getAndSet(false)
                    val rw = (480 * eff.renderScale).toInt().coerceIn(320, 720)
                    val rh = (270 * eff.renderScale).toInt().coerceIn(180, 405)
                    var telemetryText = ""

                    val nativeResult = withNativeEngine<Pair<ByteArray?, DoubleArray?>?>(null) { h ->
                        if (doStep) {
                            SimNativeBridge.safeStep(h, (1.0f / eff.targetFps.toFloat()) * timeScale)
                        }
                        val rgba = SimNativeBridge.safeRenderRgba(h, rw, rh)
                        val tel = SimNativeBridge.nativeGetTelemetry(h)
                        rgba to tel
                    }

                    if (nativeResult != null) {
                        val (rgba, tel) = nativeResult
                        val expectedLong = rw.toLong() * rh.toLong() * 4L
                        if (rgba != null && expectedLong > 0L && rgba.size.toLong() >= expectedLong) {
                            val expectedBytes = expectedLong.toInt()
                            val canvas = runCatching { holder.lockCanvas() }.getOrNull()
                            if (canvas != null) {
                                try {
                                    var bmp = reusableBitmap
                                    if (bmp == null || bmp.isRecycled || bmp.width != rw || bmp.height != rh) {
                                        runCatching { bmp?.recycle() }
                                        bmp = Bitmap.createBitmap(rw, rh, Bitmap.Config.ARGB_8888)
                                        reusableBitmap = bmp
                                    }
                                    bmp.copyPixelsFromBuffer(ByteBuffer.wrap(rgba, 0, expectedBytes))
                                    canvas.drawBitmap(bmp, null, Rect(0, 0, canvas.width, canvas.height), null)
                                } catch (_: Exception) {
                                } finally {
                                    runCatching { holder.unlockCanvasAndPost(canvas) }
                                }
                            }
                        }
                        if (tel != null && tel.size >= 14) {
                            val thermBadge = if (eff.downgraded) " [熱縮退:${eff.reasonCode}]" else ""
                            val maxT = if (tel[11].isFinite()) tel[11] else 0.0
                            val ramMb = if (tel[13].isFinite()) tel[13] / (1024.0 * 1024.0) else 0.0
                            telemetryText = "Tier: ${eff.targetFps}Hz (RC:${eff.rcCascades}) | Bodies:${tel[4].toInt()} " +
                                "Particles:${tel[5].toInt()} (Steam:${tel[6].toInt()}) | MaxT:${"%.1f".format(java.util.Locale.ROOT, maxT)}K | " +
                                "RAM:${"%.1f".format(java.util.Locale.ROOT, ramMb)}MB$thermBadge"
                        }
                    } else {
                        // Clean software preview loop when native .so is absent in host/unbuilt debug builds
                        val canvas = runCatching { holder.lockCanvas() }.getOrNull()
                        if (canvas != null) {
                            try {
                                drawFallbackPreview(canvas, paint, frameCount, eff)
                            } finally {
                                runCatching { holder.unlockCanvasAndPost(canvas) }
                            }
                        }
                        telemetryText = "Preview Mode (${eff.targetFps}Hz, RC:${eff.rcCascades}) — build libsim_core.so for full Vulkan/C++20"
                    }

                    frameCount += 1
                    if (frameCount % 6L == 0L && telemetryText.isNotEmpty()) {
                        val textToPost = telemetryText
                        mainHandler.post {
                            if (!isFinishing && !isDestroyed && ::hudTelemetry.isInitialized) {
                                hudTelemetry.text = textToPost
                            }
                        }
                    }

                    val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
                    val sleepMs = frameBudgetMs - elapsedMs
                    if (sleepMs > 0L) {
                        try {
                            Thread.sleep(sleepMs)
                        } catch (_: InterruptedException) {
                            if (!running.get()) break
                        }
                    }
                }
            } finally {
                runCatching { reusableBitmap?.recycle() }
                reusableBitmap = null
            }
        }, "simbench-render-loop").apply { isDaemon = true }
        renderThread = thread
        thread.start()
    }

    private fun drawFallbackPreview(
        canvas: Canvas,
        paint: Paint,
        frame: Long,
        eff: SimBenchGatePolicy.EffectiveTierResolution,
    ) {
        canvas.drawColor(Color.parseColor("#0C121E"))
        val cx = canvas.width * 0.5f
        val cy = canvas.height * 0.52f
        val rad = minOf(canvas.width, canvas.height) * 0.16f
        val ang = frame * 0.04f

        // Simulated Opto-Thermal laser beam & refracted RGB dispersion rays
        paint.strokeWidth = 6f
        paint.color = Color.parseColor("#FFD24D")
        canvas.drawLine(0f, cy, cx - rad * 0.5f, cy, paint)
        paint.color = Color.parseColor("#FF5252")
        canvas.drawLine(cx + rad * 0.5f, cy, canvas.width.toFloat(), cy - rad * 0.6f, paint)
        paint.color = Color.parseColor("#4CAF50")
        canvas.drawLine(cx + rad * 0.5f, cy, canvas.width.toFloat(), cy, paint)
        paint.color = Color.parseColor("#40C4FF")
        canvas.drawLine(cx + rad * 0.5f, cy, canvas.width.toFloat(), cy + rad * 0.6f, paint)

        // Optical lens circle & orbiting rigid body
        paint.color = Color.argb(140, 120, 215, 255)
        canvas.drawCircle(cx, cy, rad, paint)
        paint.color = Color.parseColor("#E0E6F0")
        canvas.drawCircle(cx + cos(ang) * rad * 1.6f, cy + sin(ang) * rad * 1.1f, 24f, paint)
        paint.color = Color.WHITE
        paint.textSize = 28f
        canvas.drawText("SimBench ${eff.targetFps}Hz", 36f, canvas.height - 140f, paint)
    }

    private fun stopRenderLoop() {
        running.set(false)
        renderThread?.let {
            it.interrupt()
            runCatching { it.join(600) }
        }
        renderThread = null
    }

    override fun onDestroy() {
        handshakeTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        handshakeTimeoutRunnable = null
        pendingSbirBytes?.fill(0)
        pendingSbirBytes = null
        activeSurfaceHolder = null
        stopRenderLoop()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            thermalListener?.let { l ->
                runCatching {
                    (getSystemService(Context.POWER_SERVICE) as? PowerManager)?.removeThermalStatusListener(l)
                }
            }
            thermalListener = null
        }
        nativeLock.lock()
        try {
            val h = nativeHandle
            nativeHandle = 0L
            if (h != 0L && SimNativeBridge.isCoreAvailable) {
                SimNativeBridge.nativeDestroyEngine(h)
            }
        } finally {
            nativeLock.unlock()
        }
        if (brokerBindAttempted) {
            runCatching { unbindService(brokerConn) }
            brokerBindAttempted = false
        }
        brokerMessenger = null
        mainHandler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }
}
