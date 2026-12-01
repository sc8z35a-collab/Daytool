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
            bound = false
            emitEvent(mapOf("type" to "engine_disconnected"))
        }
    }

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
        if (bound) {
            runCatching { context.unbindService(serviceConnection) }
            bound = false
        }
        engineService = null
        eventSink = null
        ioExecutor.shutdownNow()
    }

    private fun bindEngineIfNeeded() {
        if (bound) return
        val intent = Intent(context, RadioMediaService::class.java).apply {
            action = RadioMediaService.ACTION_BIND_RADIO_AIDL
        }
        bound = runCatching {
            context.bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
        }.getOrDefault(false)
    }

    private fun emitEvent(payload: Map<String, Any?>) {
        mainHandler.post {
            runCatching { eventSink?.success(payload) }
        }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "checkEnvironment" -> {
                bindEngineIfNeeded()
                ioExecutor.execute {
                    val env = buildEnvironmentReport()
                    mainHandler.post { result.success(env) }
                }
            }
            "startRadio" -> {
                val stationId = call.argument<Int>("stationId") ?: 0
                val qualityTier = call.argument<Int>("qualityTier") ?: RadioGatePolicy.QUALITY_STANDARD
                bindEngineIfNeeded()
                ioExecutor.execute {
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
                    val rc = if (svc != null) {
                        runCatching { svc.startPlayback(stationId, qualityTier) }.getOrDefault(-99)
                    } else {
                        -98
                    }
                    mainHandler.post { result.success(rc) }
                }
            }
            "stopRadio" -> {
                ioExecutor.execute {
                    val rc = runCatching { engineService?.stopAndPurge() ?: 0 }.getOrDefault(-1)
                    mainHandler.post { result.success(rc) }
                }
            }
            "selectStation" -> {
                val stationId = call.argument<Int>("stationId") ?: 0
                ioExecutor.execute {
                    val rc = runCatching { engineService?.selectStation(stationId) ?: 0 }.getOrDefault(-1)
                    mainHandler.post { result.success(rc) }
                }
            }
            "setQualityTier" -> {
                val tier = call.argument<Int>("qualityTier") ?: RadioGatePolicy.QUALITY_STANDARD
                ioExecutor.execute {
                    val rc = runCatching { engineService?.setQualityTier(tier) ?: 0 }.getOrDefault(-1)
                    mainHandler.post { result.success(rc) }
                }
            }
            "startAircheck" -> {
                val label = call.argument<String>("stationLabel") ?: ""
                ioExecutor.execute {
                    val rc = runCatching {
                        engineService?.startAircheckRecording(label) ?: -1
                    }.getOrDefault(-1)
                    mainHandler.post { result.success(rc) }
                }
            }
            "stopAircheck" -> {
                ioExecutor.execute {
                    val rc = runCatching { engineService?.stopAircheckRecording() ?: 0 }.getOrDefault(-1)
                    mainHandler.post { result.success(rc) }
                }
            }
            "pollTelemetry" -> {
                ioExecutor.execute {
                    val json = runCatching { engineService?.pollTelemetryJson() ?: "{}" }.getOrDefault("{}")
                    mainHandler.post { result.success(json) }
                }
            }
            "listAirchecks" -> {
                ioExecutor.execute {
                    val list = aircheckStore.listSavedAirchecks().map { item ->
                        mapOf(
                            "displayName" to item.displayName,
                            "uri" to item.uriString,
                            "sizeBytes" to item.sizeBytes,
                            "dateAddedSec" to item.dateAddedSec,
                        )
                    }
                    mainHandler.post { result.success(list) }
                }
            }
            "listPacks" -> {
                ioExecutor.execute {
                    val dir = RadioPackTransferService.packDirectory(context)
                    val packs = dir.listFiles()
                        ?.filter { it.isFile && (it.name.endsWith(".rdpk") || it.name.endsWith(".onnx")) }
                        ?.sortedBy { it.name }
                        ?.map {
                            mapOf(
                                "name" to it.name,
                                "sizeBytes" to it.length(),
                            )
                        }
                        ?: emptyList()
                    mainHandler.post { result.success(packs) }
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
        val deadline = System.currentTimeMillis() + 2500L
        while (engineService == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(40L)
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

        val packDir = RadioPackTransferService.packDirectory(context)
        val installedPacks = packDir.listFiles()?.count { it.isFile && it.name.endsWith(".rdpk") } ?: 0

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
