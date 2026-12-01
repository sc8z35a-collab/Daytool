package io.github.sc8z35a.daytool.pass

import io.github.sc8z35a.daytool.pass.internal.GateFacts
import io.github.sc8z35a.daytool.pass.internal.PassStrictGate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PassStrictGateTest {
    private val clean = GateFacts(isDebugBuild = false, attestationAvailable = true, attestedBootState = "VERIFIED")

    @Test
    fun cleanReleaseDeviceIsAllowed() {
        val r = PassStrictGate.evaluate(clean)
        assertTrue(r.allowed)
        assertTrue(r.reasons.isEmpty())
    }

    @Test
    fun everyTeppekiFindingIsEscalatedToABlock() {
        val cases = listOf(
            clean.copy(apkTampered = true),
            clean.copy(apkFingerprintChanged = true),
            clean.copy(debuggerAttached = true),
            clean.copy(tracerPid = 1234),
            clean.copy(usbDebugging = true),
            clean.copy(wirelessDebugging = true),
            clean.copy(hookDetected = true),
            clean.copy(nativeHookHits = listOf("frida")),
            clean.copy(nativeSuspiciousThreads = listOf("gum-js-loop")),
            clean.copy(rootDetected = true),
            clean.copy(nativeRootHits = listOf("zygisk")),
            clean.copy(selinuxPermissive = true),
            clean.copy(emulator = true),
            clean.copy(bootloaderUnlocked = true),
            clean.copy(attestedBootState = "UNVERIFIED"),
            clean.copy(attestedBootState = "SELF_SIGNED"),
            clean.copy(attestationRevoked = true),
            clean.copy(attestationTrustFailed = true, attestationTrustDetail = "forged chain"),
            clean.copy(deviceSecure = false),
            clean.copy(nativeAvailable = false),
            clean.copy(nativeAntiTamperErrors = listOf("native_empty_response")),
        )
        for (c in cases) {
            val r = PassStrictGate.evaluate(c)
            assertFalse("$c", r.allowed)
            assertEquals(1, r.reasons.size)
        }
    }

    @Test
    fun debugBuildsKeepDevelopmentPossible() {
        val r = PassStrictGate.evaluate(
            clean.copy(isDebugBuild = true, debuggerAttached = true, usbDebugging = true, emulator = true, apkFingerprintChanged = true),
        )
        assertTrue(r.reasons.toString(), r.allowed)
        // ...but root or hooks are blocked in every build
        assertFalse(PassStrictGate.evaluate(clean.copy(isDebugBuild = true, rootDetected = true)).allowed)
    }

    @Test
    fun missingAttestationOnlyWarns() {
        val r = PassStrictGate.evaluate(clean.copy(attestationAvailable = false, attestedBootState = "UNKNOWN"))
        assertTrue(r.allowed)
        assertEquals(1, r.warnings.size)
    }

    @Test
    fun revocationSnapshotMatching() {
        val set = PassStrictGate.parseRevocationSnapshot("# header\n00ab12\nFFee\n\n# x\n")
        assertTrue(PassStrictGate.isRevoked(listOf("ab12"), set))
        assertTrue(PassStrictGate.isRevoked(listOf("0000ffEE"), set))
        assertFalse(PassStrictGate.isRevoked(listOf("ab13"), set))
        assertFalse(PassStrictGate.isRevoked(emptyList(), set))
    }
}
