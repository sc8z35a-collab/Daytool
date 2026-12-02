package io.github.sc8z35a.daytool.simbench

import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * JVM unit & static security posture test suite for SimBench v1.0 (`P4` verification).
 */
class SimBenchSecurityAndPolicyTest {

    @Test
    fun qualityTiersExposeExact4TiersWithExpectedFpsAndDensity() {
        val tiers = SimBenchGatePolicy.QualityTier.entries
        assertEquals(4, tiers.size)
        assertEquals(24, SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24.targetFps)
        assertEquals(30, SimBenchGatePolicy.QualityTier.STUDIO_HIGH_30.targetFps)
        assertEquals(60, SimBenchGatePolicy.QualityTier.BALANCED_60.targetFps)
        assertEquals(120, SimBenchGatePolicy.QualityTier.FLUID_120.targetFps)
        assertEquals(65536, SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24.maxParticles)
        assertEquals(6, SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24.rcCascades)
        assertEquals(0, SimBenchGatePolicy.QualityTier.FLUID_120.rcCascades)
    }

    @Test
    fun thermalHeadroomAutomaticDowngradeEnforced() {
        val none = SimBenchGatePolicy.resolveEffectiveTier(SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24, 0)
        assertFalse(none.downgraded)
        assertEquals(24, none.targetFps)
        assertEquals(6, none.rcCascades)

        val mod120 = SimBenchGatePolicy.resolveEffectiveTier(SimBenchGatePolicy.QualityTier.FLUID_120, 2)
        assertTrue(mod120.downgraded)
        assertEquals(SimBenchGatePolicy.QualityTier.BALANCED_60, mod120.effective)
        assertEquals(60, mod120.targetFps)

        val mod24 = SimBenchGatePolicy.resolveEffectiveTier(SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24, 2)
        assertTrue(mod24.downgraded)
        assertEquals(5, mod24.rcCascades)
        assertTrue(mod24.renderScale <= 0.85f)

        val severe = SimBenchGatePolicy.resolveEffectiveTier(SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24, 3)
        assertTrue(severe.downgraded)
        assertEquals(30, severe.targetFps)
        assertEquals(0, severe.rcCascades)
        assertEquals(20480, severe.maxParticles)
    }

    @Test
    fun environmentGateAnd512MiBMemoryCapFailClosed() {
        val releaseOk = SimBenchGatePolicy.evaluateEnvironmentGate(
            sdkInt = 36,
            is64Bit = true,
            trustTier = "tier_a",
            deviceSecure = true,
            debugBuild = false,
        )
        assertTrue(releaseOk.allowed)

        val oldSdk = SimBenchGatePolicy.evaluateEnvironmentGate(
            sdkInt = 34,
            is64Bit = true,
            trustTier = "tier_a",
            deviceSecure = true,
            debugBuild = false,
        )
        assertFalse(oldSdk.allowed)
        assertTrue(oldSdk.reasons.contains("REQUIRES_ANDROID_16_API_36"))

        val tierD = SimBenchGatePolicy.evaluateEnvironmentGate(
            sdkInt = 36,
            is64Bit = true,
            trustTier = "tier_d",
            deviceSecure = true,
            debugBuild = false,
        )
        assertFalse(tierD.allowed)
        assertTrue(tierD.reasons.contains("SECUA_Z2_TIER_D_LOCKDOWN"))

        assertTrue(SimBenchGatePolicy.evaluateMemoryBudget(300L * 1024 * 1024).withinHardCap)
        assertFalse(SimBenchGatePolicy.evaluateMemoryBudget(300L * 1024 * 1024).softWarning)
        assertTrue(SimBenchGatePolicy.evaluateMemoryBudget(460L * 1024 * 1024).softWarning)
        assertFalse(SimBenchGatePolicy.evaluateMemoryBudget(513L * 1024 * 1024).withinHardCap)
    }

    @Test
    fun quarantineValidatorBlocksMalformedDosAndShaderPayloads() {
        val valid = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"schema_version":1,"preset_id":"test"}""".toByteArray())
        assertTrue(valid.valid)
        assertEquals(64, valid.sha256Hex.length)

        assertFalse(SimBenchGatePolicy.inspectQuarantineBlueprint(ByteArray(0)).valid)
        assertFalse(SimBenchGatePolicy.inspectQuarantineBlueprint(ByteArray(SimBenchGatePolicy.MAX_BLUEPRINT_JSON_BYTES + 1) { ' '.code.toByte() }).valid)
        assertFalse(SimBenchGatePolicy.inspectQuarantineBlueprint(byteArrayOf('{'.code.toByte(), 0, '}'.code.toByte())).valid)

        val deep = "[".repeat(30) + "]".repeat(30)
        assertFalse(SimBenchGatePolicy.inspectQuarantineBlueprint("""{"a":$deep}""".toByteArray()).valid)

        assertFalse(SimBenchGatePolicy.inspectQuarantineBlueprint("""{"shader":"glsl custom"}""".toByteArray()).valid)

        assertTrue(SimBenchGatePolicy.constantTimeSha256Equals(valid.sha256Hex, valid.sha256Hex.uppercase()))
        assertFalse(SimBenchGatePolicy.constantTimeSha256Equals(valid.sha256Hex, "0".repeat(64)))
    }

    @Test
    fun builtinCatalogContains30UniquePresetsAcross5Categories() {
        val presets = SimBenchGatePolicy.BUILTIN_PRESETS
        assertEquals(30, presets.size)
        assertEquals(30, presets.map { it.id }.toSet().size)
        val byCat = presets.groupBy { it.category }
        assertEquals(setOf("mechanics", "fluid", "optics", "coupled", "stem"), byCat.keys)
        byCat.values.forEach { assertEquals(6, it.size) }
    }

    @Test
    fun crashRecorderClassifiesSimWorkerAndMemoryLimiterSeparately() {
        val classified = CrashRecorder.classifyProcessExit(
            processName = "io.github.sc8z35a.daytool:sim_worker",
            mainPackage = "io.github.sc8z35a.daytool",
            reason = CrashRecorder.REASON_MEMORY_LIMITER_API37,
            importance = 100,
            description = "MemoryLimiter:AnonSwap",
        )
        assertEquals(CrashRecorder.ProcessExitBucket.SIM_WORKER, classified.bucket)
        assertTrue(classified.abnormal)
        assertTrue(classified.isMemoryLimiter)
        assertEquals("REASON_MEMORY_LIMITER", classified.reasonLabel)
    }

    @Test
    fun manifestAndWorkerSourcesEnforceZeroNewDangerousPermissionsAndIsolation() {
        val manifest = File("src/main/AndroidManifest.xml").readText(Charsets.UTF_8)
        assertTrue(manifest.contains("""android:name=".simbench.SimBenchActivity""""))
        assertTrue(manifest.contains("""android:process=":sim_worker""""))
        assertTrue(manifest.contains("""android:name=".simbench.SimQuarantineService""""))
        assertTrue(manifest.contains("""android:isolatedProcess="true""""))
        assertTrue(manifest.contains("""android:name=".simbench.SimBenchBrokerService""""))
        assertTrue(manifest.contains("""android:name=".simbench.SimExportForegroundService""""))
        assertFalse(manifest.contains("android.permission.CAMERA"))
        assertFalse(manifest.contains("android.permission.RECORD_AUDIO"))
        assertFalse(manifest.contains("android.permission.QUERY_ALL_PACKAGES"))

        val workerSource = File("src/main/kotlin/io/github/sc8z35a/daytool/simbench/SimBenchActivity.kt")
            .readText(Charsets.UTF_8)
        assertTrue(workerSource.contains("FLAG_SECURE"))
        assertTrue(workerSource.contains("setHideOverlayWindows(true)"))
        assertTrue(workerSource.contains("filterTouchesWhenObscured = true"))
        assertTrue(workerSource.contains("nativeEnforceNonDumpable"))
    }
}
