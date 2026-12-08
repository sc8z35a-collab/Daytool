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
            coreAvailable = try {
                System.loadLibrary("sim_core")
                true
            } catch (_: UnsatisfiedLinkError) {
                false
            } catch (_: Exception) {
                false
            }
        }
        return coreAvailable
    }

    @Synchronized
    fun ensureCodecLoaded(): Boolean {
        if (!codecLoadAttempted) {
            codecLoadAttempted = true
            codecAvailable = try {
                System.loadLibrary("sim_codec")
                true
            } catch (_: UnsatisfiedLinkError) {
                false
            } catch (_: Exception) {
                false
            }
        }
        return codecAvailable
    }

    val isCoreAvailable: Boolean get() = ensureCoreLoaded()
    val isCodecAvailable: Boolean get() = ensureCodecLoaded()

    internal const val MAX_RENDER_DIM = 4096
    internal const val MAX_RENDER_BYTES = 64L * 1024L * 1024L

    fun safeLoadSbir1(handlePtr: Long, sbirBytes: ByteArray): Boolean {
        if (handlePtr == 0L || !isCoreAvailable) return false
        if (sbirBytes.isEmpty() || sbirBytes.size > SimBenchGatePolicy.MAX_BLUEPRINT_JSON_BYTES) return false
        return try {
            nativeLoadSbir1(handlePtr, sbirBytes)
        } catch (_: Exception) {
            false
        }
    }

    fun safeStep(handlePtr: Long, dtSeconds: Float): Boolean {
        if (handlePtr == 0L || !isCoreAvailable || !dtSeconds.isFinite()) return false
        val clampedDt = dtSeconds.coerceIn(1e-4f, 0.25f)
        return try {
            nativeStep(handlePtr, clampedDt)
        } catch (_: Exception) {
            false
        }
    }

    fun safeApplyTouch(handlePtr: Long, nx: Float, ny: Float, vx: Float, vy: Float, toolMode: Int) {
        if (handlePtr == 0L || !isCoreAvailable) return
        if (!nx.isFinite() || !ny.isFinite() || !vx.isFinite() || !vy.isFinite()) return
        runCatching {
            nativeApplyTouch(
                handlePtr,
                nx.coerceIn(0f, 1f),
                ny.coerceIn(0f, 1f),
                vx.coerceIn(-1000f, 1000f),
                vy.coerceIn(-1000f, 1000f),
                toolMode.coerceIn(0, 3),
            )
        }
    }

    fun safeRenderRgba(handlePtr: Long, width: Int, height: Int): ByteArray? {
        if (handlePtr == 0L || !isCoreAvailable) return null
        if (width !in 1..MAX_RENDER_DIM || height !in 1..MAX_RENDER_DIM) return null
        val expectedBytes = width.toLong() * height.toLong() * 4L
        if (expectedBytes <= 0L || expectedBytes > MAX_RENDER_BYTES) return null
        return try {
            nativeRenderRgba(handlePtr, width, height)
        } catch (_: Exception) {
            null
        }
    }

    fun safeQuarantineBlueprintJson(rawJson: ByteArray): ByteArray? {
        if (!isCodecAvailable || rawJson.isEmpty() || rawJson.size > SimBenchGatePolicy.MAX_BLUEPRINT_JSON_BYTES) {
            return null
        }
        return try {
            nativeQuarantineBlueprintJson(rawJson)
        } catch (_: Exception) {
            null
        }
    }

    fun safeEncodePngRgba(width: Int, height: Int, rgba: ByteArray): ByteArray? {
        if (!isCodecAvailable || width !in 1..MAX_RENDER_DIM || height !in 1..MAX_RENDER_DIM) return null
        val expectedBytes = width.toLong() * height.toLong() * 4L
        if (expectedBytes <= 0L || expectedBytes > MAX_RENDER_BYTES || rgba.size.toLong() < expectedBytes) {
            return null
        }
        return try {
            nativeEncodePngRgba(width, height, rgba)
        } catch (_: Exception) {
            null
        }
    }

    internal fun clampThermalStatusForNative(status: Int): Int = status.coerceIn(0, 4)

    fun safeSetThermalStatus(handlePtr: Long, status: Int): Boolean {
        if (!isCoreAvailable || handlePtr == 0L) return false
        return try {
            nativeSetThermalStatus(handlePtr, clampThermalStatusForNative(status))
        } catch (_: Exception) {
            false
        }
    }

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
