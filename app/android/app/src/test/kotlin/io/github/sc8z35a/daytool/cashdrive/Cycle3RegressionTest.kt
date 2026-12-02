package io.github.sc8z35a.daytool.cashdrive

import io.github.sc8z35a.daytool.mangan.SsManganGatePolicy
import io.github.sc8z35a.daytool.mangan.SsManganTransportClient
import io.github.sc8z35a.daytool.simbench.SimBenchGatePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Regression tests for BAG 500 FIX Agent C Cycle 3 (`cashdrive`, `mangan`, `simbench`).
 */
class Cycle3RegressionTest {

    @Test
    fun cashDriveGatePolicyBlocksEncodedTraversalControlCharsAndNumericEdgeCases() {
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/%2e%2e/secret"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/%2E%2E/secret"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/a%2fb"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/a%5cb"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/index.html%00.png"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/index.html\t"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/index.html\r\n"))

        // Prevent cutoff Long underflow when nowMs is near Long.MIN_VALUE
        assertFalse(CashDriveGatePolicy.shouldQuarantine(listOf(0L, 1000L, 2000L), Long.MIN_VALUE))
        assertTrue(
            CashDriveGatePolicy.shouldQuarantine(
                listOf(Long.MIN_VALUE, Long.MIN_VALUE + 1L, Long.MIN_VALUE + 2L),
                Long.MIN_VALUE + 10L,
            ),
        )

        // Clamp negative telemetry values in Auto-Epitaph
        val epitaph = CashDriveGatePolicy.formatAutoEpitaphJa(
            CashDriveGatePolicy.EpitaphMetrics(
                launchCount = 2,
                totalSurvivalMs = -5000L,
                abnormalExitCount = -1,
                memoryLimiterKills = 0,
                thermalThrottleHits = 0,
                quarantineCount = -3,
                peakRssKb = -4096L,
                lastExitReason = "",
            ),
        )
        assertTrue(epitaph.contains("平均稼働 0秒"))
        assertTrue(epitaph.contains("ピークRSS 0MB"))
        assertTrue(epitaph.contains("隔離歴 0回"))
    }

    @Test
    fun cashDriveJsonEnforcesStrictRfc8259UnicodeAndNumbers() {
        val valid = CashDriveJson.parseObject("""{"u":"\u0041","i":0,"n":-42,"f":3.14e-2}""")
        assertEquals("A", valid["u"])
        assertEquals(0L, valid["i"])
        assertEquals(-42L, valid["n"])

        val invalidSamples = listOf(
            """{"u":"\u-001"}""",
            """{"u":"\u+001"}""",
            """{"u":"\u00G1"}""",
            """{"n":-}""",
            """{"n":01}""",
            """{"n":-01}""",
            """{"n":1.}""",
            """{"n":1e}""",
            """{"n":1e+}""",
            """{"n":1e400}""",
        )
        for (sample in invalidSamples) {
            try {
                CashDriveJson.parseObject(sample)
                fail("Expected IllegalArgumentException for malformed JSON: $sample")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun cashDriveSnapshotCodecValidatesKeysWrapsDecompressErrorsAndChecksEntryId() {
        try {
            CashDriveSnapshotCodec.packPayload("demo_01", mapOf("../evil" to "1"))
            fail("Expected IllegalArgumentException for invalid KV key")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        try {
            CashDriveSnapshotCodec.unpackPayloadBounded(byteArrayOf(0x01, 0x02, 0x03, 0x04), "demo_01")
            fail("Expected SecurityException for non-GZIP bytes")
        } catch (se: SecurityException) {
            assertEquals("SNAPSHOT_DECOMPRESS_FAILED", se.message)
        }

        // Build a structurally valid CDSV1 header for "other_02" and verify expectedEntryId mismatch fails closed before JNI.
        val headerEntryId = "other_02".toByteArray(Charsets.UTF_8)
        val container = ByteArray(CashDriveSnapshotCodec.HEADER_FIXED_LEN + headerEntryId.size + CashDriveSnapshotCodec.DUAL_TAG_OVERHEAD)
        "CDSV1".toByteArray(Charsets.US_ASCII).copyInto(container, 0)
        container[5] = CashDriveSnapshotCodec.FORMAT_VERSION.toByte()
        val bb = ByteBuffer.wrap(container).order(ByteOrder.BIG_ENDIAN)
        bb.putInt(6, 64 * 1024)
        bb.putInt(10, 3)
        bb.putInt(14, 1)
        bb.putShort(50, headerEntryId.size.toShort())
        headerEntryId.copyInto(container, CashDriveSnapshotCodec.HEADER_FIXED_LEN)

        val inspect = CashDriveSnapshotCodec.inspectContainerHeader(container)
        assertTrue(inspect.valid)
        assertEquals("other_02", inspect.entryId)

        try {
            CashDriveSnapshotCodec.openWithNativeCore("demo_01", "passphrase123".toByteArray(), container)
            fail("Expected SecurityException for entryId mismatch")
        } catch (se: SecurityException) {
            assertEquals("SNAPSHOT_ENTRY_ID_MISMATCH", se.message)
        }
    }

    @Test
    fun ssManganGatePolicyBlocksSsrfIpRangesControlCharsOverflowAndInvalidUtf8() {
        val blockedUrls = listOf(
            "https://172.16.0.1/admin",
            "https://172.31.255.254/admin",
            "https://0.0.0.0/",
            "https://100.64.0.1/",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://[fc00::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://example.com/ok\t",
            "https://example.com/ok\r\n",
            "https://example.com\\@127.0.0.1/",
            "https://user:pass@example.com/",
        )
        for (url in blockedUrls) {
            assertFalse("Expected URL to be blocked: $url", SsManganGatePolicy.isAllowedWebViewNavigationUrl(url))
            assertFalse("Expected SearXNG URL to be blocked: $url", SsManganGatePolicy.isValidCustomSearxngUrl(url))
        }
        assertTrue(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://example.com/path?q=1"))
        assertTrue(SsManganGatePolicy.isValidCustomSearxngUrl("https://search.example.org"))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("http_proxy", "127.0.0.1\r\n", 8080))

        // LeakageBudgetState must not overflow Int to negative score.
        val overflowState = SsManganGatePolicy.LeakageBudgetState(
            currentRootDomain = "example.com",
            fingerprintApiHits = Int.MAX_VALUE,
            blockedTrackerHits = Int.MAX_VALUE,
        )
        assertEquals(SsManganGatePolicy.MAX_LEAKAGE_BUDGET, overflowState.score)
        assertTrue(overflowState.shouldAutoRotate)

        val transition = SsManganGatePolicy.onLeakageSignal(
            state = SsManganGatePolicy.LeakageBudgetState(currentRootDomain = "example.com", fingerprintApiHits = Int.MAX_VALUE),
            fingerprintDelta = 10,
        )
        assertTrue(transition.rotateAndBurnOldProfile)

        // Invalid UTF-8 bytes must be rejected by quarantine inspection.
        val invalidUtf8 = byteArrayOf('{'.code.toByte(), 0xC0.toByte(), 0xAF.toByte(), '}'.code.toByte())
        val qRes = SsManganGatePolicy.inspectQuarantinePayload("json", invalidUtf8)
        assertFalse(qRes.valid)
        assertEquals("INVALID_UTF8", qRes.errorCode)

        // Zero capacity ring buffer must clamp to 1 instead of throwing NoSuchElementException.
        val ring = SsManganGatePolicy.ZeroPiiDiagRingBuffer(0)
        ring.record(SsManganGatePolicy.DiagEventCode.SESSION_STARTED)
        assertEquals(1, ring.snapshot().size)
    }

    @Test
    fun ssManganTransportStripsSensitiveHeadersOnCrossOriginRedirect() {
        val headers = mapOf(
            "Accept" to "application/json",
            "X-Subscription-Token" to "secret-brave-key",
            "Authorization" to "Bearer secret",
            "Cookie" to "sid=123",
            "Proxy-Authorization" to "Basic abc",
        )
        val sameOrigin = SsManganTransportClient.filterHeadersForRedirect(
            initialUrl = "https://api.search.brave.com/res/v1/web/search?q=a",
            targetUrl = "https://api.search.brave.com:443/res/v1/web/search?q=b",
            headers = headers,
        )
        assertEquals("secret-brave-key", sameOrigin["X-Subscription-Token"])
        assertEquals("Bearer secret", sameOrigin["Authorization"])

        val crossOrigin = SsManganTransportClient.filterHeadersForRedirect(
            initialUrl = "https://api.search.brave.com/res/v1/web/search?q=a",
            targetUrl = "https://evil.example.net/steal",
            headers = headers,
        )
        assertEquals("application/json", crossOrigin["Accept"])
        assertFalse(crossOrigin.containsKey("X-Subscription-Token"))
        assertFalse(crossOrigin.containsKey("Authorization"))
        assertFalse(crossOrigin.containsKey("Cookie"))
        assertFalse(crossOrigin.containsKey("Proxy-Authorization"))

        // Port mismatch is also cross-origin.
        assertFalse(
            SsManganTransportClient.sameOrigin(
                "https://api.search.brave.com/a",
                "https://api.search.brave.com:8443/a",
            ),
        )
    }

    @Test
    fun simBenchGatePolicyEnforcesBlankTrustTierStrictUtf8NonFiniteTokensAndRingBuffer() {
        val blankTier = SimBenchGatePolicy.evaluateEnvironmentGate(
            sdkInt = 36,
            is64Bit = true,
            trustTier = "   ",
            deviceSecure = true,
            debugBuild = false,
        )
        assertFalse(blankTier.allowed)
        assertTrue("SECUA_Z2_TIER_D_LOCKDOWN" in blankTier.reasons)

        // Invalid UTF-8 rejected
        val badUtf8 = byteArrayOf('{'.code.toByte(), 0xFF.toByte(), '}'.code.toByte())
        val utf8Check = SimBenchGatePolicy.inspectQuarantineBlueprint(badUtf8)
        assertFalse(utf8Check.valid)
        assertEquals("INVALID_UTF8", utf8Check.errorCode)

        // Bare NaN / Infinity rejected, while string literal containing "Infinity" is allowed
        val bareNan = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"gravity":NaN}""".toByteArray())
        assertFalse(bareNan.valid)
        assertEquals("NON_FINITE_NUMBER_FORBIDDEN", bareNan.errorCode)

        val bareInf = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"gravity":-Infinity}""".toByteArray())
        assertFalse(bareInf.valid)
        assertEquals("NON_FINITE_NUMBER_FORBIDDEN", bareInf.errorCode)

        val validLabel = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"title":"Infinity Mirror Optics","gravity":9.81}""".toByteArray())
        assertTrue(validLabel.valid)

        val scriptTag = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"title":"<script>alert(1)</script>"}""".toByteArray())
        assertFalse(scriptTag.valid)
        assertEquals("CUSTOM_SHADER_FORBIDDEN", scriptTag.errorCode)

        // Zero capacity diag buffer clamps safely to 1
        val diag = SimBenchGatePolicy.ZeroPiiDiagBuffer(0)
        diag.record("TEST_EVENT", "ok")
        assertEquals(1, diag.snapshot().size)
    }
}
