package io.github.sc8z35a.daytool.radio

import android.app.ActivityManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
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
import androidx.annotation.OptIn
import androidx.core.content.ContextCompat
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.MediaMetadata
import androidx.media3.common.Player
import androidx.media3.common.SimpleBasePlayer
import androidx.media3.common.util.UnstableApi
import androidx.media3.session.MediaSession
import androidx.media3.session.MediaSessionService
import com.google.common.util.concurrent.Futures
import com.google.common.util.concurrent.ListenableFuture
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
        private const val TRANSIENT_HOLD_MAX_MS = 9L * 60L * 1000L + 30L * 1000L // < 10 min Android 17 limit
        private val STATION_NAMES = arrayOf(
            "Nocturne Piano & Strings",
            "Chamber Orchestra",
            "Midnight Jazz Lounge",
            "Acoustic World & Winds",
            "Cinematic Horizon",
        )
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val telemetryExecutor = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "radio-telemetry")
    }
    private val callbacks = RemoteCallbackList<IRadioEngineCallback>()
    private val callbackLock = Any()
    private val nativeLock = java.util.concurrent.locks.ReentrantReadWriteLock()
    private val timeoutLock = Any()
    private val destroyed = AtomicBoolean(false)

    private val engineHandle = AtomicLong(0L)
    private val playing = AtomicBoolean(false)
    private val recording = AtomicBoolean(false)
    private val currentStationId = AtomicInteger(0)
    private val currentQualityTier = AtomicInteger(RadioGatePolicy.QUALITY_STANDARD)
    private val currentThermalTier = AtomicInteger(RadioGatePolicy.THERMAL_NORMAL)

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
            if (intent?.action == AudioManager.ACTION_AUDIO_BECOMING_NOISY && playing.get()) {
                stopAndPurgeInternal("イヤホン / Bluetooth 切断により停止")
            }
        }
    }

    private val focusChangeListener = AudioManager.OnAudioFocusChangeListener { focusChange ->
        when (focusChange) {
            AudioManager.AUDIOFOCUS_GAIN -> {
                cancelTransientTimeout()
                withNativeHandle(Unit) { h ->
                    RadioNativeBridge.nativeSetTransientHold(h, false)
                    RadioNativeBridge.nativeSetDucking(h, 1.0f)
                }
                broadcastState("ライブ再生中")
            }
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> {
                // Android 17 Background Audio Hardening: hold FGS smoothly muted (<10 min)
                withNativeHandle(Unit) { h ->
                    RadioNativeBridge.nativeSetTransientHold(h, true)
                }
                scheduleTransientTimeout()
                broadcastState("一時中断中（他アプリ音声）")
            }
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> {
                withNativeHandle(Unit) { h ->
                    RadioNativeBridge.nativeSetDucking(h, 0.25f)
                }
            }
            AudioManager.AUDIOFOCUS_LOSS -> {
                // Permanent loss: stop & purge ephemeral buffer, release FGS/MediaSession
                stopAndPurgeInternal("オーディオフォーカス終了により停止")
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

        override fun selectStation(stationId: Int): Int {
            val safeId = ((stationId % STATION_NAMES.size) + STATION_NAMES.size) % STATION_NAMES.size
            currentStationId.set(safeId)
            val rc = withNativeHandle(0) { h ->
                RadioNativeBridge.nativeSelectStation(h, safeId)
            }
            mainHandler.post { radioPlayer?.refreshLiveState() }
            return rc
        }

        override fun setQualityTier(qualityTier: Int): Int {
            val safeTier = if (qualityTier == RadioGatePolicy.QUALITY_ULTRA) {
                RadioGatePolicy.QUALITY_ULTRA
            } else {
                RadioGatePolicy.QUALITY_STANDARD
            }
            currentQualityTier.set(safeTier)
            return withNativeHandle(0) { h ->
                RadioNativeBridge.nativeSetQuality(h, safeTier)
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
                RadioNativeBridge.nativeNotifyPacksChanged(h)
            }
        }

        override fun pollTelemetryJson(): String {
            return withNativeHandle("{}") { h ->
                RadioNativeBridge.nativePollTelemetryJson(h)
            }
        }

        override fun registerCallback(callback: IRadioEngineCallback?) {
            if (callback != null) callbacks.register(callback)
        }

        override fun unregisterCallback(callback: IRadioEngineCallback?) {
            if (callback != null) callbacks.unregister(callback)
        }
    }

    override fun onCreate() {
        super.onCreate()
        destroyed.set(false)
        audioManager = getSystemService(Context.AUDIO_SERVICE) as AudioManager
        aircheckStore = RadioAircheckStore(applicationContext)

        // Recover any orphaned IS_PENDING FLAC airchecks and pre-extract bundled .rdpk/.onnx
        // assets asynchronously so first playback starts cleanly even with full studio packs.
        telemetryExecutor.execute {
            runCatching { aircheckStore.recoverOrphanedPendingRecordings() }
            runCatching { RadioPackTransferService.ensureBundledAssetsExtracted(applicationContext) }
        }

        val player = EphemeralRadioPlayer(Looper.getMainLooper())
        radioPlayer = player
        mediaSession = MediaSession.Builder(this, player)
            .setId("daytool_radio_live")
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

    override fun onBind(intent: Intent?): IBinder? {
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
        destroyed.set(true)
        stopAndPurgeInternal("サービス終了")
        if (noisyReceiverRegistered) {
            runCatching { unregisterReceiver(noisyReceiver) }
            noisyReceiverRegistered = false
        }
        unregisterThermalMonitoring()
        telemetryFuture?.cancel(true)
        telemetryExecutor.shutdownNow()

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

        mediaSession?.release()
        mediaSession = null
        radioPlayer = null
        synchronized(callbackLock) {
            callbacks.kill()
        }
        super.onDestroy()
    }

    private fun ensureEngineCreated(qualityTier: Int): Long {
        if (destroyed.get() || !RadioNativeBridge.isAvailable) return 0L
        val existing = engineHandle.get()
        if (existing != 0L) return existing

        val writeLock = nativeLock.writeLock()
        writeLock.lock()
        return try {
            if (destroyed.get()) return 0L
            val doubleCheck = engineHandle.get()
            if (doubleCheck != 0L) return doubleCheck

            val totalRamMb = queryDeviceTotalRamMb()
            val budget = RadioGatePolicy.memoryBudgetFor(qualityTier, totalRamMb)
            val packDir = RadioPackTransferService.ensureBundledAssetsExtracted(applicationContext).absolutePath

            val created = RadioNativeBridge.nativeCreate(
                packRootDir = packDir,
                sampleRateHz = 48000,
                maxAnonMb = budget.maxAnonMb,
                maxMmapWsMb = budget.maxMmapWsMb,
                initialQuality = qualityTier,
                preferPcmOffload = true,
            )
            if (created != 0L) {
                engineHandle.set(created)
                RadioNativeBridge.nativeSetThermalTier(created, currentThermalTier.get())
            }
            created
        } finally {
            writeLock.unlock()
        }
    }

    @Synchronized
    private fun startPlaybackInternal(stationId: Int, qualityTier: Int): Int {
        if (destroyed.get()) return -4
        cancelTransientTimeout()
        if (!RadioNativeBridge.isAvailable) {
            broadcastError("NATIVE_UNAVAILABLE", RadioNativeBridge.loadError ?: "libradio_core.so not loaded")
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
            return -2
        }

        if (!requestAudioFocus()) {
            broadcastError("AUDIO_FOCUS_DENIED", "オーディオフォーカスを取得できませんでした")
            return -3
        }

        val rc = withNativeHandle(-4) { h ->
            RadioNativeBridge.nativeSetQuality(h, safeQuality)
            RadioNativeBridge.nativeSelectStation(h, safeStation)
            RadioNativeBridge.nativeSetTransientHold(h, false)
            RadioNativeBridge.nativeSetDucking(h, 1.0f)
            RadioNativeBridge.nativeStart(h)
        }
        if (rc != 0) {
            abandonAudioFocus()
            broadcastError("STREAM_START_FAILED", "音声出力ストリームを開始できませんでした (rc=$rc)")
            return rc
        }

        playing.set(true)
        mainHandler.post { radioPlayer?.refreshLiveState() }
        broadcastState("ライブ再生中（巻き戻し不可）")
        return 0
    }

    @Synchronized
    private fun stopAndPurgeInternal(reason: String): Int {
        cancelTransientTimeout()
        if (recording.get()) {
            stopAircheckInternal()
        }
        withNativeHandle(Unit) { h ->
            runCatching { RadioNativeBridge.nativeStopAndPurge(h) }
        }
        playing.set(false)
        abandonAudioFocus()
        mainHandler.post { radioPlayer?.refreshLiveState() }
        broadcastState(reason)
        return 0
    }

    @Synchronized
    private fun startAircheckInternal(stationLabel: String?): Int {
        if (destroyed.get()) return -4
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
        } catch (t: Throwable) {
            CrashRecorder.recordNonFatal(applicationContext, "radio_aircheck_create_failed", t)
            broadcastError("AIRCHECK_CREATE_FAILED", t.message ?: "FLAC 出力先の作成に失敗しました")
            return -3
        }

        val rc = try {
            withNativeHandle(-2) { h ->
                RadioNativeBridge.nativeStartAircheckFd(h, pending.pfd.fd, label)
            }
        } catch (t: Throwable) {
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

    @Synchronized
    private fun stopAircheckInternal(): Int {
        if (!recording.get()) return 0
        var durationSec = 0
        var chapterCount = 0

        withNativeHandle(Unit) { h ->
            runCatching {
                val snapJson = RadioNativeBridge.nativePollTelemetryJson(h)
                val obj = JSONObject(snapJson)
                durationSec = obj.optInt("recordedSeconds", 0)
                chapterCount = obj.optInt("recordedChapters", 0)
            }
            runCatching { RadioNativeBridge.nativeStopAircheck(h) }
        }

        val pending = activePendingAircheck
        activePendingAircheck = null
        recording.set(false)

        if (pending != null) {
            val uriStr = aircheckStore.finalizePending(pending)
            broadcastAircheckFinalized(pending.displayName, uriStr, durationSec, chapterCount)
        }
        broadcastState(if (playing.get()) "ライブ再生中（録音保存完了）" else "停止")
        return 0
    }

    private fun requestAudioFocus(): Boolean {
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
            val granted = audioManager.requestAudioFocus(req) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
            if (granted) {
                audioFocusRequest = req
            }
            granted
        } else {
            @Suppress("DEPRECATION")
            audioManager.requestAudioFocus(
                focusChangeListener,
                AudioManager.STREAM_MUSIC,
                AudioManager.AUDIOFOCUS_GAIN,
            ) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
        }
    }

    private fun abandonAudioFocus() {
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
                if (playing.get()) {
                    stopAndPurgeInternal("一時中断が10分に達したため停止しました")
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

    private fun updateThermalTier(explicitStatus: Int? = null) {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        val status = explicitStatus ?: if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { pm.currentThermalStatus }.getOrDefault(0)
        } else {
            0
        }
        val headroom = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { pm.getThermalHeadroom(30) }.getOrDefault(Float.NaN)
        } else {
            Float.NaN
        }
        val next = RadioGatePolicy.evaluateThermalTier(currentThermalTier.get(), headroom, status)
        if (next != currentThermalTier.getAndSet(next)) {
            withNativeHandle(Unit) { h ->
                RadioNativeBridge.nativeSetThermalTier(h, next)
            }
        }
    }

    private fun startTelemetryLoop() {
        telemetryFuture = telemetryExecutor.scheduleAtFixedRate(
            {
                runCatching { updateThermalTier() }
                if (playing.get() || recording.get()) {
                    val json = withNativeHandle<String?>(null) { h ->
                        runCatching { RadioNativeBridge.nativePollTelemetryJson(h) }.getOrNull()
                    }
                    if (!json.isNullOrEmpty()) {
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
        }.getOrDefault(12288)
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
            if (playWhenReady) {
                startPlaybackInternal(currentStationId.get(), currentQualityTier.get())
            } else {
                // Non-rewindable broadcast: pause/stop from lockscreen or headset stops & purges
                stopAndPurgeInternal("メディア操作により停止")
            }
            return Futures.immediateVoidFuture()
        }

        override fun handleStop(): ListenableFuture<*> {
            stopAndPurgeInternal("停止")
            return Futures.immediateVoidFuture()
        }
    }
}
