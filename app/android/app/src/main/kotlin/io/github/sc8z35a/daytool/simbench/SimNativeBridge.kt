package io.github.sc8z35a.daytool.simbench

/**
 * Lazy JNI bridge for `libsim_core.so` (C++20 / Vulkan 1.3 / Oboe 1.11.2) and
 * `libsim_codec.so` (Rust quarantine / SBIR1 / ML-DSA-65 / PNG / APNG).
 *
 * Loading is deferred until SimBench `:sim_worker` or `SimQuarantineService` actually invokes
 * it so DAYTOOL main-process cold start incurs zero native-library overhead (`Q19:A`).
 */
object SimNativeBridge {

    @Volatile
    private var coreLoadAttempted = false

    @Volatile
    private var coreAvailable = false

    @Volatile
    private var codecLoadAttempted = false

    @Volatile
    private var codecAvailable = false

    @Synchronized
    fun ensureCoreLoaded(): Boolean {
        if (!coreLoadAttempted) {
            coreLoadAttempted = true
            coreAvailable = runCatching {
                System.loadLibrary("sim_core")
                true
            }.getOrDefault(false)
        }
        return coreAvailable
    }

    @Synchronized
    fun ensureCodecLoaded(): Boolean {
        if (!codecLoadAttempted) {
            codecLoadAttempted = true
            codecAvailable = runCatching {
                System.loadLibrary("sim_codec")
                true
            }.getOrDefault(false)
        }
        return codecAvailable
    }

    val isCoreAvailable: Boolean get() = ensureCoreLoaded()
    val isCodecAvailable: Boolean get() = ensureCodecLoaded()

    // --- libsim_core.so (C++20) ---
    @JvmStatic external fun nativeEnforceNonDumpable(): Boolean
    @JvmStatic external fun nativeCreateEngine(initialTier: Int, sampleRateHz: Int): Long
    @JvmStatic external fun nativeDestroyEngine(handlePtr: Long)
    @JvmStatic external fun nativeLoadPreset(handlePtr: Long, presetId: String): Boolean
    @JvmStatic external fun nativeLoadSbir1(handlePtr: Long, sbirBytes: ByteArray): Boolean
    @JvmStatic external fun nativeSetQualityTier(handlePtr: Long, tier: Int): Boolean
    @JvmStatic external fun nativeSetThermalStatus(handlePtr: Long, status: Int): Boolean
    @JvmStatic external fun nativeSetIdeasConfig(
        handlePtr: Long,
        optoThermal: Boolean,
        modalAudio: Boolean,
        lockAuthoredPhysics: Boolean,
    ): Boolean
    @JvmStatic external fun nativeStep(handlePtr: Long, dtSeconds: Float): Boolean
    @JvmStatic external fun nativeApplyTouch(
        handlePtr: Long,
        nx: Float,
        ny: Float,
        vx: Float,
        vy: Float,
        toolMode: Int,
    )
    @JvmStatic external fun nativeRenderRgba(handlePtr: Long, width: Int, height: Int): ByteArray?
    @JvmStatic external fun nativeExportDualGearCinemaFrame(
        handlePtr: Long,
        width: Int,
        height: Int,
        stepsToAdvance: Int,
        lockAuthoredPhysics: Boolean,
    ): ByteArray?
    @JvmStatic external fun nativeGetTelemetry(handlePtr: Long): DoubleArray?

    // --- libsim_codec.so (Rust) ---
    @JvmStatic external fun nativeQuarantineBlueprintJson(rawJson: ByteArray): ByteArray?
    @JvmStatic external fun nativeConstantTimeSha256Eq(a: String, b: String): Boolean
    @JvmStatic external fun nativeEncodePngRgba(width: Int, height: Int, rgba: ByteArray): ByteArray?
}
