package io.github.sc8z35a.daytool

import io.github.sc8z35a.daytool.cashdrive.CashDriveGatePolicy
import io.github.sc8z35a.daytool.diagnostics.CrashRedactor
import io.github.sc8z35a.daytool.itizu.ItizuChannelHandler
import io.github.sc8z35a.daytool.itizu.ItizuPrivacyExporter
import io.github.sc8z35a.daytool.mangan.SsManganGatePolicy
import io.github.sc8z35a.daytool.media.MediaStoreExporter
import io.github.sc8z35a.daytool.pass.internal.PathPolicy
import io.github.sc8z35a.daytool.plugin.PluginPackageExporter
import io.github.sc8z35a.daytool.radio.RadioGatePolicy
import io.github.sc8z35a.daytool.rocintime.RocinTimeGatePolicy
import io.github.sc8z35a.daytool.rocintime.RocinTimeStorageHelper
import io.github.sc8z35a.daytool.security.TeppekiCrypto
import io.github.sc8z35a.daytool.simbench.SimBenchGatePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

/**
 * Pure-JVM regression suite for BAG 500 FIX Agent B Cycle 03 ([B-121]..[B-180]).
 */
class Bag500Cycle3RegressionTest {

    @Test
    fun crashRedactorRedactsJsonQuotedSecretsAndAuthorizationHeaders() {
        val raw = """{"Authorization": "Bearer super_secret_tok_999", "brave_api_key": "BSA1234567890", "password": "MyPass!123"}"""
        val out = CrashRedactor.redact(raw)
        assertFalse(out.contains("super_secret_tok_999"))
        assertFalse(out.contains("BSA1234567890"))
        assertFalse(out.contains("MyPass!123"))
    }

    @Test
    fun teppekiCryptoRejectsOutOfBoundsTlvTrailingDerBytesMalformedDpopAndMissingSigningDigest() {
        // readTlv rejects negative offset / out-of-range limit
        var oobCaught = false
        try {
            TeppekiCrypto.readTlv(byteArrayOf(0x04, 0x01, 0x41), -1, 3)
        } catch (_: IllegalArgumentException) {
            oobCaught = true
        }
        assertTrue(oobCaught)

        // matchesApplicationId fails closed when expectedSigningSha256 is requested but digests list is empty
        val rec = TeppekiCrypto.AttestationRecord(
            attestationVersion = 4,
            securityLevel = TeppekiCrypto.SecurityLevel.STRONG_BOX,
            deviceLocked = true,
            bootState = TeppekiCrypto.BootState.VERIFIED,
            applicationPackages = listOf("io.github.sc8z35a.daytool"),
            applicationSignatureDigests = emptyList(),
        )
        assertFalse(
            TeppekiCrypto.matchesApplicationId(
                record = rec,
                expectedPackage = "io.github.sc8z35a.daytool",
                expectedSigningSha256 = "a".repeat(64),
                requirePresent = true,
            ),
        )

        // derSignatureToP1363 rejects trailing garbage bytes and negative integers
        val validDerWithTrailing = byteArrayOf(
            0x30, 0x06,
            0x02, 0x01, 0x01,
            0x02, 0x01, 0x02,
            0x00, // trailing garbage
        )
        var trailingRejected = false
        try {
            TeppekiCrypto.derSignatureToP1363(validDerWithTrailing, 32)
        } catch (_: IllegalArgumentException) {
            trailingRejected = true
        }
        assertTrue(trailingRejected)

        val negativeIntDer = byteArrayOf(
            0x30, 0x06,
            0x02, 0x01, 0x80.toByte(), // negative DER integer
            0x02, 0x01, 0x02,
        )
        var negRejected = false
        try {
            TeppekiCrypto.derSignatureToP1363(negativeIntDer, 32)
        } catch (_: IllegalArgumentException) {
            negRejected = true
        }
        assertTrue(negRejected)

        // isValidDpopRequest rejects userinfo, backslash, control chars, and empty host
        assertTrue(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/v1/token"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://user:pass@api.example.com/v1/token"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com\\evil"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/\n"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https:///no-host"))
    }

    @Test
    fun mediaPluginItizuAndRocinTimeFilenameSanitizersStripLeadingDotsAndTraversal() {
        assertFalse(MediaStoreExporter.sanitizeDisplayName("..").contains(".."))
        assertFalse(MediaStoreExporter.sanitizeDisplayName(".hidden.mp4").startsWith("."))
        assertFalse(PluginPackageExporter.sanitizeFileName("..").contains(".."))
        assertFalse(PluginPackageExporter.sanitizeFileName(".secret.zip").startsWith("."))
        assertFalse(RocinTimeStorageHelper.sanitizeLeafName("..").contains(".."))
        assertFalse(RocinTimeStorageHelper.sanitizeLeafName(".env").startsWith("."))
        assertFalse(ItizuChannelHandler.sanitizeExportFileName("..").contains(".."))
        assertFalse(ItizuChannelHandler.sanitizeExportFileName(".hidden.json").startsWith("."))
    }

    @Test
    fun passPathPolicyRejectsEmptyAndBareSlashRootsAndReturnsMaxIntDepthOutsideRoot() {
        assertFalse(PathPolicy.isWithin("", "/anything"))
        assertFalse(PathPolicy.isWithin("/", "/etc/passwd"))
        assertTrue(PathPolicy.isForbidden("/", "/etc/passwd"))
        assertEquals(Int.MAX_VALUE, PathPolicy.depth("/data/vault", "/data/other/file"))
        assertEquals(2, PathPolicy.depth("/data/vault", "/data/vault/a/b"))
    }

    @Test
    fun rocinTimeGatePolicyBlocksPrivateAndIpv6SsrfRelayUrls() {
        assertTrue(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh/public/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://127.0.0.1/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://169.254.169.254/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://10.0.0.1/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://172.16.0.1/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://192.168.1.1/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://[::1]/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://[fe80::1]/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://[fc00::1]/latest"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://user@api.drand.sh/latest"))
    }

    @Test
    fun radioGatePolicyPreventsIntOverflowUserinfoBypassAndDotFileNames() {
        // Huge RAM values must not overflow 32-bit Int during memory budget computation
        val budget = RadioGatePolicy.memoryBudgetFor(qualityTier = 3, deviceTotalRamMb = Int.MAX_VALUE)
        assertTrue(budget.maxAnonMb > 0)
        assertTrue(budget.maxMmapWsMb > 0)

        // userinfo@host bypass must be rejected
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://github.com@evil.example/pack.bin"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://user:pass@github.com/org/repo/releases/download/v1/a.bin"))

        // Leading dot filenames must be rejected
        assertFalse(RadioGatePolicy.isSafePackFileName(".hidden.rdpk"))
        assertFalse(RadioGatePolicy.isSafePackFileName(".."))
        assertTrue(RadioGatePolicy.isSafePackFileName("radio_pack_v1.rdpk"))
    }

    @Test
    fun ssManganGatePolicyEnforcesSsrfProxyUtf8TierAllowlistAndRingBufferCapacity() {
        assertTrue(SsManganGatePolicy.isValidCustomSearxngUrl("https://search.example.org/search"))
        assertFalse(SsManganGatePolicy.isValidCustomSearxngUrl("https://10.0.0.5/search"))
        assertFalse(SsManganGatePolicy.isValidCustomSearxngUrl("https://[fd00::1]/search"))
        assertFalse(SsManganGatePolicy.isValidCustomSearxngUrl("https://user@search.example.org/search"))

        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://127.0.0.1/admin"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://[::1]/admin"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://169.254.169.254/meta-data"))

        assertFalse(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "127.0.0.1\r\nEvil", 9050))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "bad host", 9050))
        assertTrue(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "127.0.0.1", 9050))

        // Invalid UTF-8 bytes must be rejected by strict decoder
        val invalidUtf8 = byteArrayOf(0x7B, 0xFF.toByte(), 0xFE.toByte(), 0x7D)
        val q = SsManganGatePolicy.inspectQuarantinePayload("json", invalidUtf8)
        assertFalse(q.valid)

        // Uppercase TIER_D and unknown trust tier fail closed
        val baseInput = SsManganGatePolicy.GateInput(
            apiLevel = 36,
            is64Bit = true,
            trustTier = "TIER_D",
            mainProcessWebViewDisabled = true,
            runnerProcessVerified = true,
            brokerServiceVerified = true,
            quarantineServiceVerified = true,
            vpnActive = true,
            externalProxyConfigured = false,
            deviceLockSecure = true,
            isDebugBuild = false,
        )
        assertFalse(SsManganGatePolicy.evaluate(baseInput).launchAllowed)
        assertFalse(SsManganGatePolicy.evaluate(baseInput.copy(trustTier = "")).launchAllowed)

        // Zero-capacity ring buffer clamps to 1 without throwing NoSuchElementException
        val ring = SsManganGatePolicy.ZeroPiiDiagRingBuffer(0)
        ring.record(SsManganGatePolicy.DiagEventCode.SESSION_STARTED)
        ring.record(SsManganGatePolicy.DiagEventCode.SEARCH_JSON_OK)
        assertEquals(1, ring.snapshot().size)
    }

    @Test
    fun simBenchGatePolicyEnforcesStrictUtf8NonFiniteTokensScriptTagTierAllowlistAndRingBuffer() {
        // Invalid UTF-8 rejected
        val badUtf8 = byteArrayOf('{'.code.toByte(), 0xC0.toByte(), 0xAF.toByte(), '}'.code.toByte())
        val rUtf8 = SimBenchGatePolicy.inspectQuarantineBlueprint(badUtf8)
        assertFalse(rUtf8.valid)
        assertEquals("INVALID_UTF8", rUtf8.errorCode)

        // Bare NaN / Infinity rejected
        val rNan = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"gravity": NaN}""".toByteArray())
        assertFalse(rNan.valid)
        assertEquals("NON_FINITE_NUMBER_FORBIDDEN", rNan.errorCode)

        val rInf = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"mass": -Infinity}""".toByteArray())
        assertFalse(rInf.valid)
        assertEquals("NON_FINITE_NUMBER_FORBIDDEN", rInf.errorCode)

        // Embedded <script> rejected
        val rScript = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"note":"<script>alert(1)</script>"}""".toByteArray())
        assertFalse(rScript.valid)
        assertEquals("EMBEDDED_SCRIPT_FORBIDDEN", rScript.errorCode)

        // Unknown/blank trustTier fails closed
        val unknownTier = SimBenchGatePolicy.evaluateEnvironmentGate(
            sdkInt = 36,
            is64Bit = true,
            trustTier = "",
            deviceSecure = true,
            debugBuild = false,
        )
        assertFalse(unknownTier.allowed)
        assertTrue(unknownTier.reasons.contains("SECUA_Z2_UNKNOWN_TIER"))

        // Zero-capacity diag buffer does not throw
        val buf = SimBenchGatePolicy.ZeroPiiDiagBuffer(0)
        buf.record("TEST_1")
        buf.record("TEST_2")
        assertEquals(1, buf.snapshot().size)
    }

    @Test
    fun itizuPrivacyExporterUsesDotDecimalOnCommaLocalesEscapesQuotesAndFiltersNonFinite() {
        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.GERMANY)
            val samples = listOf(
                ItizuPrivacyExporter.TrackSample(1_796_000_000_000L, Double.NaN, 136.88, 10.0, 600.0),
                ItizuPrivacyExporter.TrackSample(1_796_000_060_000L, 35.175, 136.885, Double.POSITIVE_INFINITY, 700.0),
            )
            val gpx = ItizuPrivacyExporter.toGpx11("""Ride "A" & 'B'""", samples, applyPrivacyTrim = true)
            assertTrue(gpx.contains("""lat="35.175000" lon="136.885000""""))
            assertFalse(gpx.contains("35,175000"))
            assertTrue(gpx.contains("<ele>0.0</ele>"))
            assertTrue(gpx.contains("&quot;A&quot;"))
            assertTrue(gpx.contains("&apos;B&apos;"))
            assertFalse(gpx.contains("NaN"))
        } finally {
            Locale.setDefault(prevLocale)
        }
    }

    @Test
    fun cashDriveGatePolicyEnforcesTierAllowlistEncodedTraversalBlockingAndNonNegativeEpitaph() {
        val clean = CashDriveGatePolicy.GateInput(
            apiLevel = 36,
            is64Bit = true,
            trustTier = "TIER_D",
            manifestPinVerified = true,
            mainProcessWebViewDisabled = true,
            runnerProcessVerified = true,
            quarantineServiceVerified = true,
        )
        val upperTierD = CashDriveGatePolicy.evaluate(clean)
        assertFalse(upperTierD.catalogReadable)
        assertFalse(upperTierD.executionAllowed)

        val unknownTier = CashDriveGatePolicy.evaluate(clean.copy(trustTier = "tier_unknown"))
        assertFalse(unknownTier.catalogReadable)
        assertFalse(unknownTier.executionAllowed)

        // Encoded traversal and control characters rejected
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/%2e%2e/secret"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/a%5cb"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/index.html\n"))

        // Negative telemetry values are clamped to non-negative in epitaph
        val epitaph = CashDriveGatePolicy.formatAutoEpitaphJa(
            CashDriveGatePolicy.EpitaphMetrics(
                launchCount = 2,
                totalSurvivalMs = -5000L,
                abnormalExitCount = 0,
                memoryLimiterKills = 0,
                thermalThrottleHits = 0,
                quarantineCount = -3,
                peakRssKb = -4096L,
                lastExitReason = "",
            ),
        )
        assertNotNull(epitaph)
        assertFalse(epitaph.contains("-"))
        assertTrue(epitaph.contains("ピークRSS 0MB"))
        assertTrue(epitaph.contains("隔離歴 0回"))
    }
}
