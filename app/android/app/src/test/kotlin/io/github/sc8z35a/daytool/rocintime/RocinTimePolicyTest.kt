package io.github.sc8z35a.daytool.rocintime

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RocinTimePolicyTest {

    private val cleanApi36 = RocinTimeGatePolicy.GateInput(
        apiLevel = 36,
        is64Bit = true,
        nativeAvailable = true,
        isDebugBuild = false,
    )

    @Test
    fun android16SixtyFourBitCleanDevicePassesGate() {
        val out = RocinTimeGatePolicy.evaluate(cleanApi36)
        assertTrue(out.platformSupported)
        assertTrue(out.allowed)
        assertTrue(out.reasons.isEmpty())
    }

    @Test
    fun android15Or32BitIsBlockedByRuntimeGate() {
        val api35 = RocinTimeGatePolicy.evaluate(cleanApi36.copy(apiLevel = 35))
        assertFalse(api35.platformSupported)
        assertFalse(api35.allowed)

        val abi32 = RocinTimeGatePolicy.evaluate(cleanApi36.copy(is64Bit = false))
        assertFalse(abi32.platformSupported)
        assertFalse(abi32.allowed)
    }

    @Test
    fun secuaZ1TamperHookAndReleaseDebuggerBlockGate() {
        assertFalse(RocinTimeGatePolicy.evaluate(cleanApi36.copy(apkTampered = true)).allowed)
        assertFalse(RocinTimeGatePolicy.evaluate(cleanApi36.copy(hookDetected = true)).allowed)
        assertFalse(RocinTimeGatePolicy.evaluate(cleanApi36.copy(debuggerAttached = true)).allowed)
        assertFalse(RocinTimeGatePolicy.evaluate(cleanApi36.copy(tracerPid = 42)).allowed)
        assertFalse(RocinTimeGatePolicy.evaluate(cleanApi36.copy(nativeAvailable = false)).allowed)
    }

    @Test
    fun relayUrlRejectsCleartextHttp() {
        assertTrue(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh"))
        assertTrue(RocinTimeGatePolicy.isAllowedRelayUrl("https://drand.cloudflare.com"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("http://api.drand.sh"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("file:///etc/passwd"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl(""))
    }
}
