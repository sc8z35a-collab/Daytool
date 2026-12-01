package io.github.sc8z35a.daytool.radio

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RadioGatePolicyTest {

    @Test
    fun evaluate_allowsApi36And64BitWithNative() {
        val out = RadioGatePolicy.evaluate(
            RadioGatePolicy.GateInput(
                apiLevel = 36,
                is64Bit = true,
                nativeAvailable = true,
                deviceTotalRamMb = 12288,
            ),
        )
        assertTrue(out.platformSupported)
        assertTrue(out.allowed)
        assertTrue(out.recommendedUltraAllowed)
        assertTrue(out.reasons.isEmpty())
    }

    @Test
    fun evaluate_allowsApi37FutureAndroid17() {
        val out = RadioGatePolicy.evaluate(
            RadioGatePolicy.GateInput(
                apiLevel = 37,
                is64Bit = true,
                nativeAvailable = true,
                deviceTotalRamMb = 12288,
            ),
        )
        assertTrue(out.platformSupported)
        assertTrue(out.allowed)
    }

    @Test
    fun evaluate_blocksBelowApi36Or32Bit() {
        val api35 = RadioGatePolicy.evaluate(
            RadioGatePolicy.GateInput(apiLevel = 35, is64Bit = true, nativeAvailable = true),
        )
        assertFalse(api35.platformSupported)
        assertFalse(api35.allowed)

        val abi32 = RadioGatePolicy.evaluate(
            RadioGatePolicy.GateInput(apiLevel = 36, is64Bit = false, nativeAvailable = true),
        )
        assertFalse(abi32.platformSupported)
        assertFalse(abi32.allowed)
    }

    @Test
    fun evaluate_blocksWhenNativeCoreMissing() {
        val missing = RadioGatePolicy.evaluate(
            RadioGatePolicy.GateInput(apiLevel = 36, is64Bit = true, nativeAvailable = false),
        )
        assertTrue(missing.platformSupported)
        assertFalse(missing.allowed)
        assertTrue(missing.reasons.any { it.contains("libradio_core.so") })
    }

    @Test
    fun memoryBudget_staysWithin3500MbAndSeparatesAnonAndMmap() {
        val std = RadioGatePolicy.memoryBudgetFor(RadioGatePolicy.QUALITY_STANDARD, 12288)
        assertEquals(320, std.maxAnonMb)
        assertEquals(1600, std.maxMmapWsMb)
        assertTrue(std.maxAnonMb + std.maxMmapWsMb <= RadioGatePolicy.MAX_TOTAL_RAM_MB)

        val ultra = RadioGatePolicy.memoryBudgetFor(RadioGatePolicy.QUALITY_ULTRA, 12288)
        assertEquals(850, ultra.maxAnonMb)
        assertEquals(2500, ultra.maxMmapWsMb)
        assertTrue(ultra.maxAnonMb + ultra.maxMmapWsMb <= RadioGatePolicy.MAX_TOTAL_RAM_MB)

        // Low-RAM device must scale safely below 35% of device RAM
        val lowRam = RadioGatePolicy.memoryBudgetFor(RadioGatePolicy.QUALITY_ULTRA, 4096)
        assertTrue(lowRam.maxAnonMb + lowRam.maxMmapWsMb <= (4096 * 35) / 100 + 1)
    }

    @Test
    fun thermalHysteresis_scalesUpAndHoldsBeforeRecovering() {
        // Escalation NORMAL -> LIGHT -> MODERATE -> SEVERE
        assertEquals(
            RadioGatePolicy.THERMAL_LIGHT,
            RadioGatePolicy.evaluateThermalTier(RadioGatePolicy.THERMAL_NORMAL, 0.86f, 0),
        )
        assertEquals(
            RadioGatePolicy.THERMAL_MODERATE,
            RadioGatePolicy.evaluateThermalTier(RadioGatePolicy.THERMAL_LIGHT, 0.96f, 0),
        )
        assertEquals(
            RadioGatePolicy.THERMAL_SEVERE,
            RadioGatePolicy.evaluateThermalTier(RadioGatePolicy.THERMAL_MODERATE, 1.01f, 0),
        )

        // Hysteresis hold: 0.94 stays SEVERE until headroom < 0.92
        assertEquals(
            RadioGatePolicy.THERMAL_SEVERE,
            RadioGatePolicy.evaluateThermalTier(RadioGatePolicy.THERMAL_SEVERE, 0.94f, 0),
        )
        assertEquals(
            RadioGatePolicy.THERMAL_MODERATE,
            RadioGatePolicy.evaluateThermalTier(RadioGatePolicy.THERMAL_SEVERE, 0.90f, 0),
        )
        // Hysteresis hold: 0.81 stays LIGHT until headroom < 0.78
        assertEquals(
            RadioGatePolicy.THERMAL_LIGHT,
            RadioGatePolicy.evaluateThermalTier(RadioGatePolicy.THERMAL_LIGHT, 0.81f, 0),
        )
        assertEquals(
            RadioGatePolicy.THERMAL_NORMAL,
            RadioGatePolicy.evaluateThermalTier(RadioGatePolicy.THERMAL_LIGHT, 0.75f, 0),
        )
    }

    @Test
    fun packValidation_rejectsTraversalAndInsecureUrls() {
        assertTrue(RadioGatePolicy.isSafePackFileName("station0_nocturne.rdpk"))
        assertTrue(RadioGatePolicy.isSafePackFileName("daytool_radio_starter_40inst_16bit.rdpk"))
        assertTrue(RadioGatePolicy.isSafePackFileName("daytool_radio_standard_40inst_16bit.rdpk"))
        assertTrue(RadioGatePolicy.isSafePackFileName("daytool_radio_ultra_40inst_24bit.rdpk"))
        assertTrue(RadioGatePolicy.isSafePackFileName("radio_ultra_int8.onnx"))
        assertFalse(RadioGatePolicy.isSafePackFileName("pack_manifest.json"))
        assertFalse(RadioGatePolicy.isSafePackFileName("../evil.rdpk"))
        assertFalse(RadioGatePolicy.isSafePackFileName("dir/station0.rdpk"))
        assertFalse(RadioGatePolicy.isSafePackFileName("script.sh"))

        assertTrue(RadioGatePolicy.isAllowedPackUrl("https://github.com/sc8z35a-collab/Daytool/releases/download/radio-packs-v1/pack.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://user@github.com/pack.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("http://cdn.example.com/packs/s0.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("file:///etc/passwd"))

        assertTrue(RadioGatePolicy.isAllowedRedirectHost("github.com"))
        assertTrue(RadioGatePolicy.isAllowedRedirectHost("objects.githubusercontent.com"))
        assertTrue(RadioGatePolicy.isAllowedRedirectHost("release-assets.githubusercontent.com"))
        assertFalse(RadioGatePolicy.isAllowedRedirectHost("evil.example.com"))
        assertFalse(RadioGatePolicy.isAllowedRedirectHost("github.com.evil.test"))

        assertTrue(RadioGatePolicy.isValidSha256Hex("a".repeat(64)))
        assertFalse(RadioGatePolicy.isValidSha256Hex("a".repeat(63)))
        assertFalse(RadioGatePolicy.isValidSha256Hex("z".repeat(64)))
    }
}
