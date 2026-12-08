package io.github.sc8z35a.experttool

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executors

/**
 * Expert Tool MainActivity — pure standalone utility workbench with ZERO security locks,
 * ZERO anti-tamper, ZERO FLAG_SECURE, and ZERO login requirements.
 */
class MainActivity : FlutterActivity() {

    companion object {
        private const val CH_HARDWARE = "io.github.sc8z35a.experttool/hardware"
        private const val CH_SENSORS = "io.github.sc8z35a.experttool/sensors"
        private const val CH_SENSOR_STREAM = "io.github.sc8z35a.experttool/sensor_stream"
        private const val CH_SIGNAL = "io.github.sc8z35a.experttool/signal_gen"
        private const val REQ_PICK_FILE = 7101
        private const val MAX_FILE_READ_BYTES = 8 * 1024 * 1024
    }

    private val ioExecutor = Executors.newCachedThreadPool()
    private val mainHandler = Handler(Looper.getMainLooper())
    private lateinit var hardwareInspector: HardwareInspector
    private lateinit var sensorHandler: SensorTelemetryHandler
    private val signalGen = SignalGeneratorEngine()
    private var pendingFileResult: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        hardwareInspector = HardwareInspector(applicationContext)
        sensorHandler = SensorTelemetryHandler(applicationContext)

        val messenger = flutterEngine.dartExecutor.binaryMessenger

        MethodChannel(messenger, CH_HARDWARE).setMethodCallHandler { call, result ->
            when (call.method) {
                "probeSystemInfo" -> ioExecutor.execute {
                    try {
                        val data = hardwareInspector.probeSystemInfo(this)
                        mainHandler.post { result.success(data) }
                    } catch (t: Throwable) {
                        mainHandler.post { result.error("PROBE_ERROR", t.message, null) }
                    }
                }
                "probeMediaCodecs" -> ioExecutor.execute {
                    try {
                        val codecs = hardwareInspector.probeMediaCodecs()
                        mainHandler.post { result.success(codecs) }
                    } catch (t: Throwable) {
                        mainHandler.post { result.error("CODEC_ERROR", t.message, null) }
                    }
                }
                "probeNetworkInterfaces" -> ioExecutor.execute {
                    try {
                        val net = hardwareInspector.probeNetworkInterfaces()
                        mainHandler.post { result.success(net) }
                    } catch (t: Throwable) {
                        mainHandler.post { result.error("NET_ERROR", t.message, null) }
                    }
                }
                "pickFileBytes" -> {
                    if (pendingFileResult != null) {
                        result.error("BUSY", "ファイル選択が既に進行中です", null)
                        return@setMethodCallHandler
                    }
                    pendingFileResult = result
                    try {
                        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                        }
                        @Suppress("DEPRECATION")
                        startActivityForResult(intent, REQ_PICK_FILE)
                    } catch (t: Throwable) {
                        pendingFileResult = null
                        result.error("PICK_FAILED", t.message, null)
                    }
                }
                else -> result.notImplemented()
            }
        }

        MethodChannel(messenger, CH_SENSORS).setMethodCallHandler { call, result ->
            when (call.method) {
                "listSensors" -> result.success(sensorHandler.listSensors())
                else -> result.notImplemented()
            }
        }

        EventChannel(messenger, CH_SENSOR_STREAM).setStreamHandler(sensorHandler)

        MethodChannel(messenger, CH_SIGNAL).setMethodCallHandler { call, result ->
            when (call.method) {
                "start" -> {
                    signalGen.start(
                        waveform = call.argument<String>("waveform") ?: "sine",
                        frequencyHz = (call.argument<Number>("frequencyHz")?.toDouble()) ?: 440.0,
                        gainDb = (call.argument<Number>("gainDb")?.toDouble()) ?: -12.0,
                        pan = (call.argument<Number>("pan")?.toDouble()) ?: 0.0,
                        invertRightPhase = call.argument<Boolean>("invertRightPhase") ?: false,
                        sweepStartHz = (call.argument<Number>("sweepStartHz")?.toDouble()) ?: 100.0,
                        sweepEndHz = (call.argument<Number>("sweepEndHz")?.toDouble()) ?: 4000.0,
                        sweepDurationSec = (call.argument<Number>("sweepDurationSec")?.toDouble()) ?: 5.0,
                    )
                    result.success(signalGen.status())
                }
                "update" -> {
                    signalGen.update(
                        waveform = call.argument<String>("waveform") ?: "sine",
                        frequencyHz = (call.argument<Number>("frequencyHz")?.toDouble()) ?: 440.0,
                        gainDb = (call.argument<Number>("gainDb")?.toDouble()) ?: -12.0,
                        pan = (call.argument<Number>("pan")?.toDouble()) ?: 0.0,
                        invertRightPhase = call.argument<Boolean>("invertRightPhase") ?: false,
                        sweepStartHz = (call.argument<Number>("sweepStartHz")?.toDouble()) ?: 100.0,
                        sweepEndHz = (call.argument<Number>("sweepEndHz")?.toDouble()) ?: 4000.0,
                        sweepDurationSec = (call.argument<Number>("sweepDurationSec")?.toDouble()) ?: 5.0,
                    )
                    result.success(signalGen.status())
                }
                "stop" -> {
                    signalGen.stop()
                    result.success(signalGen.status())
                }
                "status" -> result.success(signalGen.status())
                else -> result.notImplemented()
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_PICK_FILE) {
            val cb = pendingFileResult ?: return
            pendingFileResult = null
            if (resultCode != Activity.RESULT_OK || data?.data == null) {
                cb.success(null)
                return
            }
            val uri: Uri = data.data!!
            ioExecutor.execute {
                try {
                    val name = queryDisplayName(uri) ?: "selected_file"
                    val out = ByteArrayOutputStream()
                    var truncated = false
                    contentResolver.openInputStream(uri)?.use { stream ->
                        val buf = ByteArray(16 * 1024)
                        var total = 0
                        while (true) {
                            val n = stream.read(buf)
                            if (n <= 0) break
                            val remaining = MAX_FILE_READ_BYTES - total
                            if (remaining <= 0) {
                                truncated = true
                                break
                            }
                            val toWrite = minOf(n, remaining)
                            out.write(buf, 0, toWrite)
                            total += toWrite
                            if (toWrite < n) {
                                truncated = true
                                break
                            }
                        }
                    }
                    val bytes = out.toByteArray()
                    mainHandler.post {
                        cb.success(
                            mapOf(
                                "name" to name,
                                "bytes" to bytes,
                                "size" to bytes.size,
                                "truncated" to truncated,
                            ),
                        )
                    }
                } catch (t: Throwable) {
                    mainHandler.post { cb.error("READ_FAILED", t.message, null) }
                }
            }
        }
    }

    private fun queryDisplayName(uri: Uri): String? = try {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (_: Throwable) {
        null
    }

    override fun onPause() {
        super.onPause()
        // Keep behavior clean and predictable; audio generator keeps running unless user stops or activity destroys.
    }

    override fun onDestroy() {
        signalGen.stop()
        if (::sensorHandler.isInitialized) {
            sensorHandler.dispose()
        }
        ioExecutor.shutdownNow()
        super.onDestroy()
    }
}
