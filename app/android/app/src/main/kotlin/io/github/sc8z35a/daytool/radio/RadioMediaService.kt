package io.github.sc8z35a.daytool.radio

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.os.Binder
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.PowerManager
import android.os.Process
import android.os.RemoteCallbackList
import android.os.SystemClock
import androidx.annotation.OptIn
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.MediaMetadata
import androidx.media3.common.Player
import androidx.media3.common.SimpleBasePlayer
import androidx.media3.common.util.UnstableApi
import androidx.media3.session.MediaSession
import androidx.media3.session.MediaSessionService
import com.google.common.util.concurrent.ListenableFuture
import com.google.common.util.concurrent.SettableFuture
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.radio.jni.RadioNativeBridge
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Isolated `:radio_engine` Media3 `MediaSessionService` hosting `libradio_core.so`.
 *
 * Key guarantees:
 * - Process isolation (`android:process=":radio_engine"`) protecting the main DAYTOOL UI
 *   from 3.5 GB sampler working-set memory pressure and Android 17 `MemoryLimiter:AnonSwap`.
 * - Non-rewindable live radio contract: Media3 `SimpleBasePlayer` explicitly omits all
 *   `COMMAND_SEEK_*` commands so neither lockscreen, notification, nor Bluetooth can rewind.
 * - Android 17 Background Audio Hardening compliance: WIU `mediaPlayback` FGS, transient
 *   focus hold (<10 min) with smooth mute, permanent focus loss -> `stopAndPurge()`.
 * - 4-tier `PowerManager` thermal status & `getThermalHeadroom(30)` hysteresis scaling.
 * - Real-time forward-only 24-bit lossless FLAC aircheck recording to `MediaStore.Audio`.
 */
@OptIn(UnstableApi::class)
class RadioMediaService : MediaSessionService() {

    companion object {
        const val ACTION_BIND_RADIO_AIDL = "io.github.sc8z35a.daytool.radio.BIND_ENGINE"
        const val EXTRA_START_FOREGROUND = "io.github.sc8z35a.daytool.radio.START_FOREGROUND"
        private const val BOOTSTRAP_CHANNEL_ID = "daytool_radio_playback_bootstrap"
        private const val BOOTSTRAP_NOTIF_ID = 46091
        private const val BOOTSTRAP_WATCHDOG_MS = 8_000L
        private const val TRANSIENT_HOLD_MAX_MS = 9L * 60L * 1000L + 30L * 1000L // < 10 min Android 17 limit
        private const val THERMAL_HEADROOM_POLL_INTERVAL_MS = 15_000L
        private val TRUSTED_MEDIA_PACKAGES = setOf(
            "com.android.systemui",
            "com.android.bluetooth",
            "com.google.android.bluetooth",
            "com.android.car",
            "com.google.android.projection.gearhead",
            "com.google.android.wearable.app",
        )
        private val STATION_NAMES = arrayOf(
            "Nocturne Piano & Strings",
            "Chamber Orchestra",
            "Midnight Jazz Lounge",
            "Acoustic World & Winds",
            "Cinematic Horizon",
        )

        internal fun isNativeRecordingStillActive(telemetryJson: String): Boolean = runCatching {
            val obj = JSONObject(telemetryJson)
            when {
                obj.has("recordingActive") -> obj.optBoolean("recordingActive", true)
                obj.has("recording") -> obj.optBoolean("recording", true)
                else -> true
            }
        }.getOrDefault(true)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val bootstrapWatchdog = Runnable { releaseBootstrapForegroundAndStopIfIdle() }
    private val controlExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "radio-control-io").apply { isDaemon = true }
    }
    private val telemetryExecutor = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "radio-telemetry").apply { isDaemon = true }
    }
    private val callbacks = RemoteCallbackList<IRadioEngineCallback>()
    private val callbackLock = Any()
    private val playbackLock = Any()
    private val thermalLock = Any()
    private val nativeLock = java.util.concurrent.locks.ReentrantReadWriteLock()
    private val timeoutLock = Any()
    private val shuttingDown = AtomicBoolean(false)
    private val destroyed = AtomicBoolean(false)

    private val engineHandle = AtomicLong(0L)
    private val playing = AtomicBoolean(false)
    private val recording = AtomicBoolean(false)
    private val currentStationId = AtomicInteger(0)
    private val currentQualityTier = AtomicInteger(RadioGatePolicy.QUALITY_STANDARD)
    private val currentThermalTier = AtomicInteger(RadioGatePolicy.THERMAL_NORMAL)

    @Volatile private var lastThermalHeadroomPollMs: Long = -THERMAL_HEADROOM_POLL_INTERVAL_MS
    @Volatile private var cachedThermalHeadroom: Float = Float.NaN

    private lateinit var audioManager: AudioManager
    private lateinit var aircheckStore: RadioAircheckStore
    private var audioFocusRequest: AudioFocusRequest? = null
    private var activePendingAircheck: RadioAircheckStore.PendingAircheck? = null

    private var mediaSession: MediaSession? = null
    private var radioPlayer: EphemeralRadioPlayer? = null
    private var telemetryFuture: ScheduledFuture<*>? = null
    private var transientTimeoutRunnable: Runnable? = null
    private var thermalListener: PowerManager.OnThermalStatusChangedListener? = null
    private var noisyReceiverRegistered: Boolean = false

    private inline fun <T> withNativeHandle(default: T, block: (Long) -> T): T {
        val lock = nativeLock.readLock()
        lock.lock()
        return try {
            val h = engineHandle.get()
            if (h != 0L && !destroyed.get() && RadioNativeBridge.isAvailable) {
                block(h)
            } else {
                default
            }
        } finally {
            lock.unlock()
        }
    }

    private val noisyReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == AudioManager.ACTION_AUDIO_BECOMING_NOISY && playing.get() && !shuttingDown.get()) {
                runCatching {
                    controlExecutor.execute {
                        stopAndPurgeInternal("イヤホン / Bluetooth 切断により停止")
                    }
                }
            }
        }
    }

    private val focusChangeListener = AudioManager.OnAudioFocusChangeListener { focusChange ->
        if (destroyed.get() || shuttingDown.get()) return@OnAudioFocusChangeListener
        when (focusChange) {
            AudioManager.AUDIOFOCUS_GAIN -> {
                if (!playing.get()) return@OnAudioFocusChangeListener
                cancelTransientTimeout()
                withNativeHandle(Unit) { h ->
                    runCatching {
                        RadioNativeBridge.nativeSetTransientHold(h, false)
                        RadioNativeBridge.nativeSetDucking(h, 1.0f)
                    }
                }
                broadcastState("ライブ再生中")
            }
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> {
                if (!playing.get()) return@OnAudioFocusChangeListener
                // Android 17 Background Audio Hardening: hold FGS smoothly muted (<10 min)
                withNativeHandle(Unit) { h ->
                    runCatching { RadioNativeBridge.nativeSetTransientHold(h, true) }
                }
                scheduleTransientTimeout()
                broadcastState("一時中断中（他アプリ音声）")
            }
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> {
                if (!playing.get()) return@OnAudioFocusChangeListener
                withNativeHandle(Unit) { h ->
                    runCatching { RadioNativeBridge.nativeSetDucking(h, 0.25f) }
                }
            }
            AudioManager.AUDIOFOCUS_LOSS -> {
                // Permanent loss: stop & purge ephemeral buffer, release FGS/MediaSession
                runCatching {
                    controlExecutor.execute {
                        stopAndPurgeInternal("オーディオフォーカス終了により停止")
                    }
                }
            }
        }
    }

    private val aidlBinder = object : IRadioEngineService.Stub() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (Binder.getCallingUid() != Process.myUid()) {
                throw SecurityException("IRadioEngineService is internal to DAYTOOL")
            }
            return super.onTransact(code, data, reply, flags)
        }

        override fun isNativeAvailable(): Boolean = RadioNativeBridge.isAvailable

        override fun isPlaying(): Boolean = playing.get()

        override fun isRecording(): Boolean = recording.get()

        override fun startPlayback(stationId: Int, qualityTier: Int): Int {
            return startPlaybackInternal(stationId, qualityTier)
        }

        override fun stopAndPurge(): Int {
            return stopAndPurgeInternal("停止・バッファ破棄完了")
        }

        override fun selectStation(stationId: Int): Int = synchronized(playbackLock) {
            if (shuttingDown.get() || destroyed.get()) return -4
            val safeId = ((stationId % STATION_NAMES.size) + STATION_NAMES.size) % STATION_NAMES.size
            currentStationId.set(safeId)
            val rc = withNativeHandle(0) { h ->
                runCatching { RadioNativeBridge.nativeSelectStation(h, safeId) }.getOrDefault(-1)
            }
            mainHandler.post { radioPlayer?.refreshLiveState() }
            rc
        }

        override fun setQualityTier(qualityTier: Int): Int = synchronized(playbackLock) {
            if (shuttingDown.get() || destroyed.get()) return -4
            val safeTier = if (qualityTier == RadioGatePolicy.QUALITY_ULTRA) {
                RadioGatePolicy.QUALITY_ULTRA
            } else {
                RadioGatePolicy.QUALITY_STANDARD
            }
            currentQualityTier.set(safeTier)
            withNativeHandle(0) { h ->
                runCatching { RadioNativeBridge.nativeSetQuality(h, safeTier) }.getOrDefault(-1)
            }
        }

        override fun startAircheckRecording(stationLabel: String?): Int {
            return startAircheckInternal(stationLabel)
        }

        override fun stopAircheckRecording(): Int {
            return stopAircheckInternal()
        }

        override fun notifyPacksChanged(): Int {
            return withNativeHandle(0) { h ->
                runCatching { RadioNativeBridge.nativeNotifyPacksChanged(h) }.getOrDefault(-1)
            }
        }

        override fun pollTelemetryJson(): String {
            return withNativeHandle("{}") { h ->
                runCatching { RadioNativeBridge.nativePollTelemetryJson(h) }.getOrNull() ?: "{}"
            }
        }

        override fun registerCallback(callback: IRadioEngineCallback?) {
            if (callback != null && !destroyed.get()) callbacks.register(callback)
        }

        override fun unregisterCallback(callback: IRadioEngineCallback?) {
            if (callback != null) callbacks.unregister(callback)
        }
    }

    private fun isTrustedSystemMediaPackage(pkg: String): Boolean {
        if (pkg !in TRUSTED_MEDIA_PACKAGES) return false
        return runCatching {
            val ai = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getApplicationInfo(pkg, android.content.pm.PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(pkg, 0)
            }
            (ai.flags and (android.content.pm.ApplicationInfo.FLAG_SYSTEM or android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
        }.getOrDefault(false)
    }

    private val sessionCallback = object : MediaSession.Callback {
        override fun onConnect(
            session: MediaSession,
            controller: MediaSession.ControllerInfo,
        ): MediaSession.ConnectionResult {
            val osTrusted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching {
                    val msm = getSystemService(Context.MEDIA_SESSION_SERVICE) as? android.media.session.MediaSessionManager
                    val remote = android.media.session.MediaSessionManager.RemoteUserInfo(
                        controller.packageName,
                        -1,
                        controller.uid,
                    )
                    msm != null && msm.isTrustedForMediaControl(remote)
                }.getOrDefault(false)
            } else {
                false
            }
            val trusted = session.isMediaNotificationController(controller) ||
                session.isAutoCompanionController(controller) ||
                session.isAutomotiveController(controller) ||
                controller.uid == Process.myUid() ||
                controller.uid == Process.SYSTEM_UID ||
                controller.packageName == applicationContext.packageName ||
                osTrusted ||
                isTrustedSystemMediaPackage(controller.packageName)
            return if (trusted) {
                super.onConnect(session, controller)
            } else {
                MediaSession.ConnectionResult.reject()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        shuttingDown.set(false)
        destroyed.set(false)
        audioManager = getSystemService(Context.AUDIO_SERVICE) as AudioManager
        aircheckStore = RadioAircheckStore(applicationContext)

        // Recover any orphaned IS_PENDING FLAC airchecks and pre-extract bundled .rdpk/.onnx
        // assets on dedicated I/O executor (never blocking 1Hz telemetry).
        runCatching {
            controlExecutor.execute {
                val activeUri = synchronized(playbackLock) { activePendingAircheck?.uri }
                runCatching { aircheckStore.recoverOrphanedPendingRecordings(excludeUri = activeUri) }
                runCatching { RadioPackTransferService.ensureBundledAssetsExtracted(applicationContext) }
            }
        }

        val player = EphemeralRadioPlayer(Looper.getMainLooper())
        radioPlayer = player
        mediaSession = MediaSession.Builder(this, player)
            .setId("daytool_radio_live")
            .setCallback(sessionCallback)
            .build()

        registerThermalMonitoring()
        runCatching {
            ContextCompat.registerReceiver(
                this,
                noisyReceiver,
                IntentFilter(AudioManager.ACTION_AUDIO_BECOMING_NOISY),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            noisyReceiverRegistered = true
        }
        startTelemetryLoop()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
        } else {
            0
        }
        val wantsBootstrap = intent?.getBooleanExtra(EXTRA_START_FOREGROUND, false) == true
        if (wantsBootstrap && !playing.get()) {
            // Immediately satisfy startForegroundService() 5-second FGS contract before AIDL startPlayback arrives.
            runCatching {
                ensureBootstrapChannel()
                val notif = buildBootstrapNotification()
                ServiceCompat.startForeground(this, BOOTSTRAP_NOTIF_ID, notif, fgsType)
            }
            mainHandler.removeCallbacks(bootstrapWatchdog)
            mainHandler.postDelayed(bootstrapWatchdog, BOOTSTRAP_WATCHDOG_MS)
        } else if (!playing.get() && !recording.get() && intent?.action != Intent.ACTION_MEDIA_BUTTON) {
            // Unexpected external startForegroundService() while idle: satisfy FGS briefly if needed
            // and stop immediately so an external caller cannot trigger ForegroundServiceDidNotStartInTimeException.
            runCatching {
                ensureBootstrapChannel()
                ServiceCompat.startForeground(this, BOOTSTRAP_NOTIF_ID, buildBootstrapNotification(), fgsType)
            }
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            runCatching { stopSelf(startId) }
            return START_NOT_STICKY
        }
        return super.onStartCommand(intent, flags, startId)
    }

    private fun ensureBootstrapChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            if (nm.getNotificationChannel(BOOTSTRAP_CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    BOOTSTRAP_CHANNEL_ID,
                    "DAYTOOL Radio ライブ再生",
                    NotificationManager.IMPORTANCE_LOW,
                )
                nm.createNotificationChannel(ch)
            }
        }
    }

    private fun buildBootstrapNotification(): Notification =
        NotificationCompat.Builder(this, BOOTSTRAP_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_media_play)
            .setContentTitle("DAYTOOL Radio")
            .setContentText("音響エンジンを準備しています...")
            .setOngoing(true)
            .setSilent(true)
            .build()

    override fun onBind(intent: Intent?): IBinder? {
        if (destroyed.get() || shuttingDown.get()) return null
        if (intent?.action == ACTION_BIND_RADIO_AIDL) {
            return aidlBinder
        }
        return super.onBind(intent)
    }

    override fun onGetSession(controllerInfo: MediaSession.ControllerInfo): MediaSession? {
        return mediaSession
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Keep live radio alive in background if actively playing; stop cleanly if idle.
        if (!playing.get()) {
            stopSelf()
        }
    }

    override fun onDestroy() {
        shuttingDown.set(true)
        // Finalize any active aircheck & stop native audio BEFORE marking destroyed=true
        // so withNativeHandle() actually invokes nativeStopAircheck() and nativeStopAndPurge().
        runCatching { stopAndPurgeInternal("サービス終了") }
        destroyed.set(true)

        if (noisyReceiverRegistered) {
            runCatching { unregisterReceiver(noisyReceiver) }
            noisyReceiverRegistered = false
        }
        runCatching { unregisterThermalMonitoring() }
        runCatching { telemetryFuture?.cancel(true) }
        runCatching { telemetryExecutor.shutdownNow() }
        runCatching { controlExecutor.shutdownNow() }
        runCatching { mainHandler.removeCallbacksAndMessages(null) }

        val writeLock = nativeLock.writeLock()
        writeLock.lock()
        try {
            val h = engineHandle.getAndSet(0L)
            if (h != 0L && RadioNativeBridge.isAvailable) {
                runCatching { RadioNativeBridge.nativeDestroy(h) }
            }
        } finally {
            writeLock.unlock()
        }

        runCatching { mediaSession?.release() }
        mediaSession = null
        radioPlayer = null
        synchronized(callbackLock) {
            runCatching { callbacks.kill() }
        }
        super.onDestroy()
    }

    private fun ensureEngineCreated(qualityTier: Int): Long {
        if (shuttingDown.get() || destroyed.get() || !RadioNativeBridge.isAvailable) return 0L
        val existing = engineHandle.get()
        if (existing != 0L) return existing

        // Perform heavy asset extraction OUTSIDE nativeLock.writeLock() so AIDL/telemetry never stall.
        val totalRamMb = queryDeviceTotalRamMb()
        val budget = RadioGatePolicy.memoryBudgetFor(qualityTier, totalRamMb)
        val packDir = RadioPackTransferService.ensureBundledAssetsExtracted(applicationContext).absolutePath

        val writeLock = nativeLock.writeLock()
        writeLock.lock()
        return try {
            if (shuttingDown.get() || destroyed.get()) return 0L
            val doubleCheck = engineHandle.get()
            if (doubleCheck != 0L) return doubleCheck

            val created = runCatching {
                RadioNativeBridge.nativeCreate(
                    packRootDir = packDir,
                    sampleRateHz = 48000,
                    maxAnonMb = budget.maxAnonMb,
                    maxMmapWsMb = budget.maxMmapWsMb,
                    initialQuality = qualityTier,
                    preferPcmOffload = true,
                )
            }.getOrDefault(0L)
            if (created != 0L) {
                engineHandle.set(created)
                runCatching { RadioNativeBridge.nativeSetThermalTier(created, currentThermalTier.get()) }
            }
            created
        } finally {
            writeLock.unlock()
        }
    }

    private fun startPlaybackInternal(stationId: Int, qualityTier: Int): Int = synchronized(playbackLock) {
        if (shuttingDown.get() || destroyed.get()) return -4
        cancelTransientTimeout()

        val is64Bit = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Process.is64Bit()
        } else {
            Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        }
        val gate = RadioGatePolicy.evaluate(
            RadioGatePolicy.GateInput(
                apiLevel = Build.VERSION.SDK_INT,
                is64Bit = is64Bit,
                nativeAvailable = RadioNativeBridge.isAvailable,
                deviceTotalRamMb = queryDeviceTotalRamMb(),
            ),
        )
        if (!gate.allowed) {
            val msg = gate.reasons.firstOrNull() ?: RadioNativeBridge.loadError ?: "Radio 実行環境ゲート未充足"
            broadcastError("GATE_BLOCKED", msg)
            releaseBootstrapForegroundAndStopIfIdle()
            return -1
        }

        val safeStation = ((stationId % STATION_NAMES.size) + STATION_NAMES.size) % STATION_NAMES.size
        val safeQuality = if (qualityTier == RadioGatePolicy.QUALITY_ULTRA) {
            RadioGatePolicy.QUALITY_ULTRA
        } else {
            RadioGatePolicy.QUALITY_STANDARD
        }
        currentStationId.set(safeStation)
        currentQualityTier.set(safeQuality)

        val handle = ensureEngineCreated(safeQuality)
        if (handle == 0L) {
            broadcastError("ENGINE_INIT_FAILED", "Radio ネイティブエンジンの初期化に失敗しました")
            releaseBootstrapForegroundAndStopIfIdle()
            return -2
        }

        if (!requestAudioFocus()) {
            broadcastError("AUDIO_FOCUS_DENIED", "オーディオフォーカスを取得できませんでした")
            releaseBootstrapForegroundAndStopIfIdle()
            return -3
        }

        val rc = withNativeHandle(-4) { h ->
            runCatching {
                RadioNativeBridge.nativeSetQuality(h, safeQuality)
                RadioNativeBridge.nativeSelectStation(h, safeStation)
                RadioNativeBridge.nativeSetTransientHold(h, false)
                RadioNativeBridge.nativeSetDucking(h, 1.0f)
                RadioNativeBridge.nativeStart(h)
            }.getOrDefault(-4)
        }
        if (rc != 0) {
            abandonAudioFocus()
            broadcastError("STREAM_START_FAILED", "音声出力ストリームを開始できませんでした (rc=$rc)")
            releaseBootstrapForegroundAndStopIfIdle()
            return rc
        }

        playing.set(true)
        mainHandler.removeCallbacks(bootstrapWatchdog)
        mainHandler.post { radioPlayer?.refreshLiveState() }
        broadcastState("ライブ再生中（巻き戻し不可）")
        return 0
    }

    private fun releaseBootstrapForegroundAndStopIfIdle() {
        mainHandler.removeCallbacks(bootstrapWatchdog)
        if (!playing.get() && !recording.get()) {
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            runCatching { stopSelf() }
        }
    }

    private fun stopAndPurgeInternal(reason: String): Int = synchronized(playbackLock) {
        cancelTransientTimeout()
        if (recording.get()) {
            stopAircheckInternal()
        }
        withNativeHandle(Unit) { h ->
            runCatching { RadioNativeBridge.nativeStopAndPurge(h) }
        }
        playing.set(false)
        abandonAudioFocus()
        if (!destroyed.get()) {
            mainHandler.post { radioPlayer?.refreshLiveState() }
            broadcastState(reason)
        }
        if (!shuttingDown.get()) {
            releaseBootstrapForegroundAndStopIfIdle()
        }
        return 0
    }

    private fun startAircheckInternal(stationLabel: String?): Int = synchronized(playbackLock) {
        if (shuttingDown.get() || destroyed.get()) return -4
        if (!playing.get()) {
            broadcastError("NOT_PLAYING", "再生中のみエアチェック録音を開始できます")
            return -1
        }
        if (recording.get()) {
            return 0
        }
        if (engineHandle.get() == 0L || !RadioNativeBridge.isAvailable) {
            return -2
        }

        val label = stationLabel?.takeIf { it.isNotBlank() }
            ?: STATION_NAMES[currentStationId.get().coerceIn(0, STATION_NAMES.lastIndex)]
        val pending = try {
            aircheckStore.createPendingFlac(label)
        } catch (t: Exception) {
            CrashRecorder.recordNonFatal(applicationContext, "radio_aircheck_create_failed", t)
            broadcastError("AIRCHECK_CREATE_FAILED", t.message ?: "FLAC 出力先の作成に失敗しました")
            return -3
        }

        val rc = try {
            withNativeHandle(-2) { h ->
                RadioNativeBridge.nativeStartAircheckFd(h, pending.pfd.fd, label)
            }
        } catch (t: Exception) {
            aircheckStore.abortPending(pending)
            CrashRecorder.recordNonFatal(applicationContext, "radio_aircheck_start_failed", t)
            broadcastError("AIRCHECK_START_FAILED", t.message ?: "FLAC 録音開始に失敗しました")
            return -4
        }
        if (rc != 0) {
            aircheckStore.abortPending(pending)
            broadcastError("AIRCHECK_START_FAILED", "FLAC 録音開始に失敗しました (rc=$rc)")
            return rc
        }

        activePendingAircheck = pending
        recording.set(true)
        broadcastState("FLAC 24-bit エアチェック録音中")
        return 0
    }

    private fun stopAircheckInternal(): Int = synchronized(playbackLock) {
        if (!recording.get()) return 0
        var durationSec = 0
        var chapterCount = 0

        val stopRc = withNativeHandle(-1) { h ->
            runCatching {
                val snapJson = RadioNativeBridge.nativePollTelemetryJson(h)
                if (!snapJson.isNullOrEmpty()) {
                    val obj = JSONObject(snapJson)
                    durationSec = obj.optInt("recordedSeconds", 0)
                    chapterCount = obj.optInt("recordedChapters", 0)
                }
            }
            runCatching { RadioNativeBridge.nativeStopAircheck(h) }.getOrDefault(-1)
        }

        val pending = activePendingAircheck
        activePendingAircheck = null
        recording.set(false)

        if (pending != null) {
            if (stopRc == 0) {
                val uriStr = aircheckStore.finalizePending(pending)
                if (uriStr.isNotEmpty()) {
                    broadcastAircheckFinalized(pending.displayName, uriStr, durationSec, chapterCount)
                } else {
                    broadcastError("AIRCHECK_FINALIZE_FAILED", "FLAC 録音の保存確定に失敗しました")
                }
            } else {
                aircheckStore.abortPending(pending)
                broadcastError("AIRCHECK_STOP_FAILED", "FLAC 録音の終了処理に失敗しました (rc=$stopRc)")
            }
        }
        if (!destroyed.get()) {
            broadcastState(if (playing.get()) "ライブ再生中（録音保存完了）" else "停止")
        }
        return stopRc
    }

    private fun handleNativeRecordingAborted(): Unit = synchronized(playbackLock) {
        if (!recording.get()) return
        val pending = activePendingAircheck
        activePendingAircheck = null
        recording.set(false)
        if (pending != null) {
            aircheckStore.abortPending(pending)
        }
        broadcastError("AIRCHECK_ABORTED", "FLAC 録音がネイティブ側で中断されました")
        broadcastState(if (playing.get()) "ライブ再生中（録音中断）" else "停止")
    }

    private fun requestAudioFocus(): Boolean {
        if (!::audioManager.isInitialized) return false
        abandonAudioFocus()
        val attrs = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_MEDIA)
            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
            .build()
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                .setAudioAttributes(attrs)
                .setWillPauseWhenDucked(false)
                .setOnAudioFocusChangeListener(focusChangeListener, mainHandler)
                .build()
            val granted = runCatching {
                audioManager.requestAudioFocus(req) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
            }.getOrDefault(false)
            if (granted) {
                audioFocusRequest = req
            }
            granted
        } else {
            @Suppress("DEPRECATION")
            runCatching {
                audioManager.requestAudioFocus(
                    focusChangeListener,
                    AudioManager.STREAM_MUSIC,
                    AudioManager.AUDIOFOCUS_GAIN,
                ) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
            }.getOrDefault(false)
        }
    }

    private fun abandonAudioFocus() {
        if (!::audioManager.isInitialized) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            audioFocusRequest?.let { runCatching { audioManager.abandonAudioFocusRequest(it) } }
            audioFocusRequest = null
        } else {
            @Suppress("DEPRECATION")
            runCatching { audioManager.abandonAudioFocus(focusChangeListener) }
        }
    }

    private fun scheduleTransientTimeout() {
        synchronized(timeoutLock) {
            transientTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
            val r = Runnable {
                if (playing.get() && !shuttingDown.get() && !destroyed.get()) {
                    runCatching {
                        controlExecutor.execute {
                            stopAndPurgeInternal("一時中断が10分に達したため停止しました")
                        }
                    }
                }
            }
            transientTimeoutRunnable = r
            mainHandler.postDelayed(r, TRANSIENT_HOLD_MAX_MS)
        }
    }

    private fun cancelTransientTimeout() {
        synchronized(timeoutLock) {
            transientTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
            transientTimeoutRunnable = null
        }
    }

    private fun registerThermalMonitoring() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        val listener = PowerManager.OnThermalStatusChangedListener { status ->
            updateThermalTier(status)
        }
        val added = runCatching { pm.addThermalStatusListener(listener) }.isSuccess
        if (added) {
            thermalListener = listener
        }
    }

    private fun unregisterThermalMonitoring() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        thermalListener?.let { runCatching { pm.removeThermalStatusListener(it) } }
        thermalListener = null
    }

    private fun updateThermalTier(explicitStatus: Int? = null): Unit = synchronized(thermalLock) {
        if (destroyed.get()) return
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        val status = explicitStatus ?: if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { pm.currentThermalStatus }.getOrDefault(0)
        } else {
            0
        }
        // Throttle getThermalHeadroom(30) to >= 15s (Android rate-limits < 10s calls by returning NaN)
        val nowMs = SystemClock.elapsedRealtime()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            (nowMs - lastThermalHeadroomPollMs) >= THERMAL_HEADROOM_POLL_INTERVAL_MS
        ) {
            lastThermalHeadroomPollMs = nowMs
            val polled = runCatching { pm.getThermalHeadroom(30) }.getOrDefault(Float.NaN)
            if (polled.isFinite() && polled >= 0f) {
                cachedThermalHeadroom = polled
            }
        }
        val headroom = cachedThermalHeadroom
        val next = RadioGatePolicy.evaluateThermalTier(currentThermalTier.get(), headroom, status)
        if (next != currentThermalTier.getAndSet(next)) {
            withNativeHandle(Unit) { h ->
                runCatching { RadioNativeBridge.nativeSetThermalTier(h, next) }
            }
        }
    }

    private fun startTelemetryLoop() {
        telemetryFuture = telemetryExecutor.scheduleAtFixedRate(
            {
                if (destroyed.get() || shuttingDown.get()) return@scheduleAtFixedRate
                runCatching { updateThermalTier() }
                if (playing.get() || recording.get()) {
                    val json = withNativeHandle<String?>(null) { h ->
                        runCatching { RadioNativeBridge.nativePollTelemetryJson(h) }.getOrNull()
                    }
                    if (!json.isNullOrEmpty()) {
                        if (recording.get() && !isNativeRecordingStillActive(json)) {
                            runCatching { controlExecutor.execute { handleNativeRecordingAborted() } }
                        }
                        broadcastTelemetry(json)
                    }
                }
            },
            1000L,
            1000L,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun queryDeviceTotalRamMb(): Int {
        return runCatching {
            val am = getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val mi = ActivityManager.MemoryInfo()
            am.getMemoryInfo(mi)
            (mi.totalMem / (1024L * 1024L)).toInt().coerceAtLeast(2048)
        }.getOrDefault(2048) // Fail-closed conservative RAM budget when MemoryInfo is unreadable
    }

    private fun broadcastTelemetry(json: String) {
        synchronized(callbackLock) {
            val n = callbacks.beginBroadcast()
            try {
                for (i in 0 until n) {
                    runCatching { callbacks.getBroadcastItem(i).onTelemetryJson(json) }
                }
            } finally {
                callbacks.finishBroadcast()
            }
        }
    }

    private fun broadcastState(statusMessage: String) {
        val isPlay = playing.get()
        val isRec = recording.get()
        synchronized(callbackLock) {
            val n = callbacks.beginBroadcast()
            try {
                for (i in 0 until n) {
                    runCatching {
                        callbacks.getBroadcastItem(i).onPlaybackStateChanged(isPlay, isRec, statusMessage)
                    }
                }
            } finally {
                callbacks.finishBroadcast()
            }
        }
    }

    private fun broadcastAircheckFinalized(
        displayName: String,
        contentUri: String,
        durationSec: Int,
        chapterCount: Int,
    ) {
        synchronized(callbackLock) {
            val n = callbacks.beginBroadcast()
            try {
                for (i in 0 until n) {
                    runCatching {
                        callbacks.getBroadcastItem(i).onAircheckFinalized(
                            displayName,
                            contentUri,
                            durationSec,
                            chapterCount,
                        )
                    }
                }
            } finally {
                callbacks.finishBroadcast()
            }
        }
    }

    private fun broadcastError(code: String, message: String) {
        synchronized(callbackLock) {
            val n = callbacks.beginBroadcast()
            try {
                for (i in 0 until n) {
                    runCatching { callbacks.getBroadcastItem(i).onError(code, message) }
                }
            } finally {
                callbacks.finishBroadcast()
            }
        }
    }

    /**
     * Non-rewindable live Media3 `SimpleBasePlayer` backing the Android 16/17 lockscreen,
     * SystemUI media controls, and Bluetooth AVRCP without exposing any seek/rewind commands.
     */
    private inner class EphemeralRadioPlayer(looper: Looper) : SimpleBasePlayer(looper) {

        private val liveCommands = Player.Commands.Builder()
            .addAll(
                Player.COMMAND_PLAY_PAUSE,
                Player.COMMAND_STOP,
                Player.COMMAND_GET_CURRENT_MEDIA_ITEM,
                Player.COMMAND_GET_METADATA,
                Player.COMMAND_GET_TIMELINE,
            )
            .build()

        fun refreshLiveState() {
            invalidateState()
        }

        override fun getState(): State {
            val stationName = STATION_NAMES[currentStationId.get().coerceIn(0, STATION_NAMES.lastIndex)]
            val isPlay = playing.get()
            val item = MediaItemData.Builder("daytool_radio_live")
                .setMediaItem(
                    MediaItem.Builder()
                        .setMediaId("daytool_radio_live")
                        .setMediaMetadata(
                            MediaMetadata.Builder()
                                .setTitle(stationName)
                                .setArtist("DAYTOOL Radio (Live Ephemeral)")
                                .build(),
                        )
                        .build(),
                )
                .setIsSeekable(false)
                .setIsDynamic(true)
                .setDurationUs(C.TIME_UNSET)
                .build()

            return State.Builder()
                .setAvailableCommands(liveCommands)
                .setPlayWhenReady(isPlay, PLAY_WHEN_READY_CHANGE_REASON_USER_REQUEST)
                .setPlaybackState(if (isPlay) STATE_READY else STATE_IDLE)
                .setPlaylist(listOf(item))
                .build()
        }

        override fun handleSetPlayWhenReady(playWhenReady: Boolean): ListenableFuture<*> {
            val future = SettableFuture.create<Void>()
            try {
                controlExecutor.execute {
                    try {
                        if (playWhenReady) {
                            startPlaybackInternal(currentStationId.get(), currentQualityTier.get())
                        } else {
                            // Non-rewindable broadcast: pause/stop from lockscreen or headset stops & purges
                            stopAndPurgeInternal("メディア操作により停止")
                        }
                    } finally {
                        future.set(null)
                    }
                }
            } catch (_: Exception) {
                future.set(null)
            }
            return future
        }

        override fun handleStop(): ListenableFuture<*> {
            val future = SettableFuture.create<Void>()
            try {
                controlExecutor.execute {
                    try {
                        stopAndPurgeInternal("停止")
                    } finally {
                        future.set(null)
                    }
                }
            } catch (_: Exception) {
                future.set(null)
            }
            return future
        }
    }
}
