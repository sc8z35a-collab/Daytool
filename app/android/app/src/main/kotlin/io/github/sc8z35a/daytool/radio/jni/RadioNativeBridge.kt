package io.github.sc8z35a.daytool.radio.jni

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

    init {
        try {
            runCatching { System.loadLibrary("onnxruntime") }
            System.loadLibrary("radio_core")
            isAvailable = true
        } catch (t: Throwable) {
            isAvailable = false
            loadError = "${t::class.java.simpleName}: ${t.message}"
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
