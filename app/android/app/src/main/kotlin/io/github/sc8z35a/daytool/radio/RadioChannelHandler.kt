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
import android.provider.Settings
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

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

    private val context: Context = activity.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newSingleThreadExecutor { r -> Thread(r, "radio-ui-bridge") }
    private val aircheckStore = RadioAircheckStore(context)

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

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val proxy = IRadioEngineService.Stub.asInterface(service)
            engineService = proxy
            runCatching { proxy.registerCallback(engineCallback) }
            emitEvent(
                mapOf(
                    "type" to "engine_connected",
                    "nativeAvailable" to runCatching { proxy.isNativeAvailable() }.getOrDefault(false),
                    "playing" to runCatching { proxy.isPlaying() }.getOrDefault(false),
                    "recording" to runCatching { proxy.isRecording() }.getOrDefault(false),
                ),
            )
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            engineService = null
            emitEvent(mapOf("type" to "engine_disconnected"))
        }

        override fun onBindingDied(name: ComponentName?) {
            engineService = null
            unbindSafely()
            emitEvent(mapOf("type" to "engine_disconnected"))
        }

        override fun onNullBinding(name: ComponentName?) {
            engineService = null
            unbindSafely()
            emitEvent(mapOf("type" to "engine_disconnected"))
        }
    }

    private val bindLock = Any()

    init {
        MethodChannel(messenger, CH_METHODS).setMethodCallHandler(this)
        EventChannel(messenger, CH_EVENTS).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                eventSink = events
                bindEngineIfNeeded()
            }

            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
    }

    fun dispose() {
        val svc = engineService
        if (svc != null) {
            runCatching { svc.unregisterCallback(engineCallback) }
        }
        unbindSafely()
        engineService = null
        eventSink = null
        ioExecutor.shutdownNow()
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
            if (bound) return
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
        mainHandler.post {
            runCatching { eventSink?.success(payload) }
        }
    }

    private fun runIo(result: MethodChannel.Result, block: () -> Any?) {
        try {
            ioExecutor.execute {
                try {
                    val value = block()
                    mainHandler.post { result.success(value) }
                } catch (t: Throwable) {
                    mainHandler.post { result.error("RADIO_ERROR", t.message ?: t.javaClass.simpleName, null) }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            mainHandler.post { result.error("DISPOSED", "Radio handler disposed", null) }
        }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "checkEnvironment" -> {
                bindEngineIfNeeded()
                runIo(result) { buildEnvironmentReport() }
            }
            "startRadio" -> {
                val stationId = call.argument<Int>("stationId") ?: 0
                val qualityTier = call.argument<Int>("qualityTier") ?: RadioGatePolicy.QUALITY_STANDARD
                bindEngineIfNeeded()
                runIo(result) {
                    // Promote service with explicit startService from WIU UI action
                    runCatching {
                        val svcIntent = Intent(context, RadioMediaService::class.java)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            context.startForegroundService(svcIntent)
                        } else {
                            context.startService(svcIntent)
                        }
                    }
                    val svc = waitForService()
                    if (svc != null) {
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
                val stationId = call.argument<Int>("stationId") ?: 0
                runIo(result) {
                    runCatching { engineService?.selectStation(stationId) ?: 0 }.getOrDefault(-1)
                }
            }
            "setQualityTier" -> {
                val tier = call.argument<Int>("qualityTier") ?: RadioGatePolicy.QUALITY_STANDARD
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
                val ok = RadioPackTransferService.enqueuePackDownload(
                    context = context,
                    url = url,
                    fileName = fileName,
                    expectedSha256 = sha256,
                    estimatedBytes = estBytes,
                )
                result.success(ok)
            }
            "openBatterySettings" -> {
                val opened = openBatteryOptimizationSettings()
                result.success(opened)
            }
            else -> result.notImplemented()
        }
    }

    private fun waitForService(): IRadioEngineService? {
        val deadlineNs = System.nanoTime() + 2_500_000_000L
        while (engineService == null && System.nanoTime() < deadlineNs) {
            try {
                Thread.sleep(40L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        return engineService
    }

    private fun buildEnvironmentReport(): Map<String, Any> {
        val is64Bit = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
        val totalRamMb = runCatching {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val mi = ActivityManager.MemoryInfo()
            am.getMemoryInfo(mi)
            (mi.totalMem / (1024L * 1024L)).toInt()
        }.getOrDefault(12288)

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
        val mfr = (Build.MANUFACTURER ?: "").lowercase()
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
        return runCatching {
            val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
            } else {
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:${context.packageName}"),
                )
            }
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            activity.startActivity(intent)
            true
        }.getOrDefault(false)
    }
}
