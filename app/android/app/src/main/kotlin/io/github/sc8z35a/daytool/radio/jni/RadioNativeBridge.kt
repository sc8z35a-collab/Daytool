package io.github.sc8z35a.daytool.radio.jni

import android.app.Application
import android.os.Build
import java.io.File

/**
 * JNI boundary for `libradio_core.so` (hosted exclusively inside the dedicated
 * `android:process=":radio_engine"` process).
 */
object RadioNativeBridge {
    @Volatile
    var isAvailable: Boolean = false
        private set

    @Volatile
    var loadError: String? = null
        private set

    @Volatile
    var onnxLoadError: String? = null
        private set

    private fun currentProcessName(): String? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val name = runCatching { Application.getProcessName() }.getOrNull()
            if (!name.isNullOrBlank()) return name
        }
        return runCatching {
            File("/proc/self/cmdline").readText(Charsets.US_ASCII).substringBefore('\u0000').trim()
        }.getOrNull()?.takeIf { it.isNotEmpty() }
    }

    init {
        val proc = currentProcessName()
        if (proc != null && !proc.endsWith(":radio_engine")) {
            isAvailable = false
            loadError = "Refusing to load libradio_core.so outside :radio_engine process ($proc)"
        } else {
            try {
                try {
                    System.loadLibrary("onnxruntime")
                } catch (e: UnsatisfiedLinkError) {
                    onnxLoadError = "${e::class.java.simpleName}: ${e.message}"
                } catch (e: SecurityException) {
                    onnxLoadError = "${e::class.java.simpleName}: ${e.message}"
                }
                System.loadLibrary("radio_core")
                isAvailable = true
            } catch (e: VirtualMachineError) {
                throw e
            } catch (t: Throwable) {
                isAvailable = false
                loadError = "${t::class.java.simpleName}: ${t.message}"
            }
        }
    }

    external fun nativeCreate(
        packRootDir: String?,
        sampleRateHz: Int,
        maxAnonMb: Int,
        maxMmapWsMb: Int,
        initialQuality: Int,
        preferPcmOffload: Boolean,
    ): Long

    external fun nativeSetQuality(handle: Long, tier: Int): Int
    external fun nativeSelectStation(handle: Long, stationId: Int): Int
    external fun nativeStart(handle: Long): Int
    external fun nativeStopAndPurge(handle: Long): Int
    external fun nativeStartAircheckFd(handle: Long, fd: Int, stationLabel: String): Int
    external fun nativeStopAircheck(handle: Long): Int
    external fun nativeNotifyPacksChanged(handle: Long): Int
    external fun nativeSetThermalTier(handle: Long, tier: Int)
    external fun nativeSetDucking(handle: Long, gainLinear: Float)
    external fun nativeSetTransientHold(handle: Long, holdActive: Boolean)
    external fun nativePollTelemetryJson(handle: Long): String
    external fun nativeDestroy(handle: Long)
}
