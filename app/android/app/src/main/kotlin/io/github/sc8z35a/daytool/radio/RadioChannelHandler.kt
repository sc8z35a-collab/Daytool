package io.github.sc8z35a.daytool.radio

import android.app.Activity
import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Flutter MethodChannel (`io.github.sc8z35a.daytool/radio`) and EventChannel
 * (`io.github.sc8z35a.daytool/radio_events`) bridge running in the main UI process.
 *
 * Communicates with the isolated `android:process=":radio_engine"` [RadioMediaService]
 * strictly over AIDL control commands and 1 Hz telemetry snapshots (zero PCM over IPC).
 */
class RadioChannelHandler(
    private val activity: Activity,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler {

    companion object {
        const val CH_METHODS = "io.github.sc8z35a.daytool/radio"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/radio_events"
    }

    private class CancelableTask(
        private val onCancel: () -> Unit,
        private val action: () -> Unit,
    ) : Runnable {
        override fun run() = action()
        fun cancel() = onCancel()
    }

    private val context: Context = activity.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "radio-ui-bridge").apply { isDaemon = true }
    }
    private val methodChannel = MethodChannel(messenger, CH_METHODS)
    private val eventChannel = EventChannel(messenger, CH_EVENTS)
    private val aircheckStore = RadioAircheckStore(context)
    private val disposed = AtomicBoolean(false)
    private val serviceWaitLock = Object()

    @Volatile
    private var eventSink: EventChannel.EventSink? = null
    @Volatile
    private var engineService: IRadioEngineService? = null
    @Volatile
    private var bound: Boolean = false

    private val engineCallback = object : IRadioEngineCallback.Stub() {
        override fun onTelemetryJson(json: String?) {
            if (json.isNullOrEmpty()) return
            emitEvent(mapOf("type" to "telemetry", "json" to json))
        }

        override fun onPlaybackStateChanged(playing: Boolean, recording: Boolean, statusMessage: String?) {
            emitEvent(
                mapOf(
                    "type" to "state",
                    "playing" to playing,
                    "recording" to recording,
                    "statusMessage" to (statusMessage ?: ""),
                ),
            )
        }

        override fun onAircheckFinalized(
            displayName: String?,
            contentUri: String?,
            durationSec: Int,
            chapterCount: Int,
        ) {
            emitEvent(
                mapOf(
                    "type" to "aircheck_saved",
                    "displayName" to (displayName ?: ""),
                    "contentUri" to (contentUri ?: ""),
                    "durationSec" to durationSec,
                    "chapterCount" to chapterCount,
                ),
            )
        }

        override fun onError(code: String?, message: String?) {
            emitEvent(
                mapOf(
                    "type" to "error",
                    "code" to (code ?: "RADIO_ERROR"),
                    "message" to (message ?: ""),
                ),
            )
        }
    }

    @Volatile
    private var callbackRegisteredFor: IRadioEngineService? = null
    @Volatile
    private var bindFailed: Boolean = false
    private val callbackRegLock = Any()

    private fun ensureCallbackRegistered(proxy: IRadioEngineService) {
        synchronized(callbackRegLock) {
            if (disposed.get() || callbackRegisteredFor === proxy) return
            val ok = runCatching {
                proxy.registerCallback(engineCallback)
                true
            }.getOrDefault(false)
            if (ok) {
                callbackRegisteredFor = proxy
            }
        }
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val proxy = IRadioEngineService.Stub.asInterface(service)
            if (proxy == null || disposed.get()) {
                engineService = null
                callbackRegisteredFor = null
                bindFailed = true
                unbindSafely()
                synchronized(serviceWaitLock) { serviceWaitLock.notifyAll() }
                return
            }
            bindFailed = false
            engineService = proxy
            synchronized(serviceWaitLock) { serviceWaitLock.notifyAll() }
            runCatching {
                ioExecutor.execute {
                    if (disposed.get()) return@execute
                    ensureCallbackRegistered(proxy)
                    val nativeAvail = runCatching { proxy.isNativeAvailable() }.getOrDefault(false)
                    val isPlaying = runCatching { proxy.isPlaying() }.getOrDefault(false)
                    val isRecording = runCatching { proxy.isRecording() }.getOrDefault(false)
                    emitEvent(
                        mapOf(
                            "type" to "engine_connected",
                            "nativeAvailable" to nativeAvail,
                            "playing" to isPlaying,
                            "recording" to isRecording,
                        ),
                    )
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            engineService = null
            callbackRegisteredFor = null
            synchronized(serviceWaitLock) { serviceWaitLock.notifyAll() }
            emitEvent(mapOf("type" to "engine_disconnected"))
        }

        override fun onBindingDied(name: ComponentName?) {
            engineService = null
            callbackRegisteredFor = null
            bindFailed = true
            unbindSafely()
            synchronized(serviceWaitLock) { serviceWaitLock.notifyAll() }
            emitEvent(mapOf("type" to "engine_disconnected"))
        }

        override fun onNullBinding(name: ComponentName?) {
            engineService = null
            callbackRegisteredFor = null
            bindFailed = true
            unbindSafely()
            synchronized(serviceWaitLock) { serviceWaitLock.notifyAll() }
            emitEvent(mapOf("type" to "engine_disconnected"))
        }
    }

    private val bindLock = Any()

    init {
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                if (disposed.get()) return
                eventSink = events
                bindEngineIfNeeded()
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
    }

    private fun singleShot(raw: MethodChannel.Result): MethodChannel.Result {
        val replied = AtomicBoolean(false)
        return object : MethodChannel.Result {
            override fun success(result: Any?) {
                if (replied.compareAndSet(false, true)) {
                    runCatching { raw.success(result) }
                }
            }
            override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                if (replied.compareAndSet(false, true)) {
                    runCatching { raw.error(errorCode, errorMessage, errorDetails) }
                }
            }
            override fun notImplemented() {
                if (replied.compareAndSet(false, true)) {
                    runCatching { raw.notImplemented() }
                }
            }
        }
    }

    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
        eventSink = null
        val svc = engineService
        engineService = null
        synchronized(serviceWaitLock) { serviceWaitLock.notifyAll() }
        if (svc != null) {
            // Unregister off main thread to avoid UI ANR if :radio_engine is busy
            Thread({
                runCatching { svc.unregisterCallback(engineCallback) }
            }, "radio-unregister-cb").apply {
                isDaemon = true
                start()
            }
        }
        unbindSafely()
        mainHandler.removeCallbacksAndMessages(null)
        val dropped = ioExecutor.shutdownNow()
        for (task in dropped) {
            if (task is CancelableTask) task.cancel()
        }
    }

    private fun unbindSafely() {
        synchronized(bindLock) {
            if (bound) {
                bound = false
                runCatching { context.unbindService(serviceConnection) }
            }
        }
    }

    private fun bindEngineIfNeeded() {
        synchronized(bindLock) {
            if (bound || disposed.get()) return
            val intent = Intent(context, RadioMediaService::class.java).apply {
                action = RadioMediaService.ACTION_BIND_RADIO_AIDL
            }
            val ok = runCatching {
                context.bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
            }.getOrDefault(false)
            if (ok) {
                bound = true
            } else {
                runCatching { context.unbindService(serviceConnection) }
                bound = false
            }
        }
    }

    private fun emitEvent(payload: Map<String, Any?>) {
        if (disposed.get()) return
        mainHandler.post {
            if (!disposed.get()) {
                runCatching { eventSink?.success(payload) }
            }
        }
    }

    private fun runIo(result: MethodChannel.Result, block: () -> Any?) {
        if (disposed.get()) {
            mainHandler.post { result.error("DISPOSED", "Radio handler disposed", null) }
            return
        }
        val task = CancelableTask(
            onCancel = {
                mainHandler.post { result.error("DISPOSED", "Radio handler disposed", null) }
            },
            action = {
                if (disposed.get()) {
                    mainHandler.post { result.error("DISPOSED", "Radio handler disposed", null) }
                    return@CancelableTask
                }
                try {
                    val value = block()
                    mainHandler.post { result.success(value) }
                } catch (t: Exception) {
                    mainHandler.post { result.error("RADIO_ERROR", t.message ?: t.javaClass.simpleName, null) }
                }
            },
        )
        try {
            ioExecutor.execute(task)
        } catch (_: RejectedExecutionException) {
            task.cancel()
        }
    }

    override fun onMethodCall(call: MethodCall, rawResult: MethodChannel.Result) {
        val result = singleShot(rawResult)
        if (disposed.get()) {
            result.error("DISPOSED", "Radio handler disposed", null)
            return
        }
        when (call.method) {
            "checkEnvironment" -> {
                bindEngineIfNeeded()
                runIo(result) { buildEnvironmentReport() }
            }
            "startRadio" -> {
                val stationId = call.argument<Number>("stationId")?.toInt() ?: 0
                val qualityTier = call.argument<Number>("qualityTier")?.toInt() ?: RadioGatePolicy.QUALITY_STANDARD
                val is64Bit = is64BitProcess()
                val preGate = RadioGatePolicy.evaluate(
                    RadioGatePolicy.GateInput(
                        apiLevel = Build.VERSION.SDK_INT,
                        is64Bit = is64Bit,
                        nativeAvailable = true,
                        deviceTotalRamMb = queryDeviceTotalRamMb(),
                    ),
                )
                if (!preGate.platformSupported) {
                    result.success(-1)
                    return
                }
                bindFailed = false
                bindEngineIfNeeded()
                runIo(result) {
                    // Promote service with explicit startForegroundService from WIU UI action
                    val svcIntent = Intent(context, RadioMediaService::class.java).apply {
                        putExtra(RadioMediaService.EXTRA_START_FOREGROUND, true)
                    }
                    val fgsStarted = runCatching {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            context.startForegroundService(svcIntent) != null
                        } else {
                            context.startService(svcIntent) != null
                        }
                    }.getOrDefault(false)
                    if (!fgsStarted) {
                        return@runIo -97
                    }
                    val svc = waitForService()
                    if (svc != null) {
                        ensureCallbackRegistered(svc)
                        runCatching { svc.startPlayback(stationId, qualityTier) }.getOrDefault(-99)
                    } else {
                        -98
                    }
                }
            }
            "stopRadio" -> {
                runIo(result) {
                    runCatching { engineService?.stopAndPurge() ?: 0 }.getOrDefault(-1)
                }
            }
            "selectStation" -> {
                val stationId = call.argument<Number>("stationId")?.toInt() ?: 0
                runIo(result) {
                    runCatching { engineService?.selectStation(stationId) ?: 0 }.getOrDefault(-1)
                }
            }
            "setQualityTier" -> {
                val tier = call.argument<Number>("qualityTier")?.toInt() ?: RadioGatePolicy.QUALITY_STANDARD
                runIo(result) {
                    runCatching { engineService?.setQualityTier(tier) ?: 0 }.getOrDefault(-1)
                }
            }
            "startAircheck" -> {
                val label = call.argument<String>("stationLabel") ?: ""
                runIo(result) {
                    runCatching {
                        engineService?.startAircheckRecording(label) ?: -1
                    }.getOrDefault(-1)
                }
            }
            "stopAircheck" -> {
                runIo(result) {
                    runCatching { engineService?.stopAircheckRecording() ?: 0 }.getOrDefault(-1)
                }
            }
            "pollTelemetry" -> {
                runIo(result) {
                    runCatching { engineService?.pollTelemetryJson() ?: "{}" }.getOrDefault("{}")
                }
            }
            "listAirchecks" -> {
                runIo(result) {
                    aircheckStore.listSavedAirchecks().map { item ->
                        mapOf(
                            "displayName" to item.displayName,
                            "uri" to item.uriString,
                            "sizeBytes" to item.sizeBytes,
                            "dateAddedSec" to item.dateAddedSec,
                        )
                    }
                }
            }
            "listPacks" -> {
                runIo(result) {
                    RadioPackTransferService.listAvailablePacks(context).map { (name, size) ->
                        mapOf(
                            "name" to name,
                            "sizeBytes" to size,
                        )
                    }
                }
            }
            "schedulePackDownload" -> {
                val url = call.argument<String>("url") ?: ""
                val fileName = call.argument<String>("fileName") ?: ""
                val sha256 = call.argument<String>("sha256") ?: ""
                val estBytes = call.argument<Number>("estimatedBytes")?.toLong() ?: (350L * 1024L * 1024L)
                runIo(result) {
                    RadioPackTransferService.enqueuePackDownload(
                        context = context,
                        url = url,
                        fileName = fileName,
                        expectedSha256 = sha256,
                        estimatedBytes = estBytes,
                    )
                }
            }
            "openBatterySettings" -> {
                val opened = openBatteryOptimizationSettings()
                result.success(opened)
            }
            else -> result.notImplemented()
        }
    }

    private fun is64BitProcess(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Process.is64Bit()
        } else {
            Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        }

    private fun queryDeviceTotalRamMb(): Int =
        runCatching {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val mi = ActivityManager.MemoryInfo()
            am.getMemoryInfo(mi)
            (mi.totalMem / (1024L * 1024L)).toInt().coerceAtLeast(2048)
        }.getOrDefault(2048)

    private fun waitForService(): IRadioEngineService? {
        val deadlineMs = System.currentTimeMillis() + 2_500L
        synchronized(serviceWaitLock) {
            while (engineService == null && !disposed.get() && !bindFailed) {
                val remaining = deadlineMs - System.currentTimeMillis()
                if (remaining <= 0L) break
                try {
                    serviceWaitLock.wait(remaining)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return null
                }
            }
        }
        val svc = if (disposed.get()) null else engineService
        if (svc != null) ensureCallbackRegistered(svc)
        return svc
    }

    private fun buildEnvironmentReport(): Map<String, Any> {
        val is64Bit = is64BitProcess()
        val totalRamMb = queryDeviceTotalRamMb()

        val svc = waitForService()
        val nativeAvail = runCatching { svc?.isNativeAvailable() ?: false }.getOrDefault(false)
        val outcome = RadioGatePolicy.evaluate(
            RadioGatePolicy.GateInput(
                apiLevel = Build.VERSION.SDK_INT,
                is64Bit = is64Bit,
                nativeAvailable = nativeAvail,
                deviceTotalRamMb = totalRamMb,
            ),
        )

        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val ignoringBattery = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && pm != null) {
            runCatching { pm.isIgnoringBatteryOptimizations(context.packageName) }.getOrDefault(false)
        } else {
            true
        }
        val mfr = (Build.MANUFACTURER ?: "").lowercase(Locale.ROOT)
        val isHyperOsOrXiaomi = mfr.contains("xiaomi") || mfr.contains("poco") || mfr.contains("redmi")

        val installedPacks = RadioPackTransferService.listAvailablePacks(context)
            .count { (name, _) -> name.endsWith(".rdpk") }

        return mapOf(
            "apiLevel" to Build.VERSION.SDK_INT,
            "is64Bit" to is64Bit,
            "nativeAvailable" to nativeAvail,
            "platformSupported" to outcome.platformSupported,
            "allowed" to outcome.allowed,
            "reasons" to outcome.reasons,
            "recommendedUltraAllowed" to outcome.recommendedUltraAllowed,
            "deviceTotalRamMb" to totalRamMb,
            "deviceModel" to "${Build.MANUFACTURER} ${Build.MODEL}",
            "ignoringBatteryOptimizations" to ignoringBattery,
            "isHyperOsDevice" to isHyperOsOrXiaomi,
            "installedPackCount" to installedPacks,
            "isPlaying" to runCatching { svc?.isPlaying() ?: false }.getOrDefault(false),
            "isRecording" to runCatching { svc?.isRecording() ?: false }.getOrDefault(false),
        )
    }

    private fun openBatteryOptimizationSettings(): Boolean {
        if (activity.isFinishing || activity.isDestroyed) return false
        val candidates = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                add(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
            add(
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:${context.packageName}"),
                ),
            )
        }
        for (intent in candidates) {
            try {
                activity.startActivity(intent)
                return true
            } catch (_: Exception) {
            }
        }
        return false
    }
}
