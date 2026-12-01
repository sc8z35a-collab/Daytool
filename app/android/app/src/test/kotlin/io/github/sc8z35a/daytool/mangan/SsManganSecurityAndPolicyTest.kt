package io.github.sc8z35a.daytool.mangan

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Security, policy, isolation, and static repository regression tests for **SS Mangan**
 * (セキュリティー・シークレット・マンガン).
 */
class SsManganSecurityAndPolicyTest {

    private fun cleanApi36Input(
        apiLevel: Int = 36,
        is64Bit: Boolean = true,
        trustTier: String = "tier_b",
        mainProcessWebViewDisabled: Boolean = true,
        runnerProcessVerified: Boolean = true,
        brokerServiceVerified: Boolean = true,
        quarantineServiceVerified: Boolean = true,
        vpnActive: Boolean = true,
        externalProxyConfigured: Boolean = false,
        deviceLockSecure: Boolean = true,
        isDebugBuild: Boolean = false,
    ) = SsManganGatePolicy.GateInput(
        apiLevel = apiLevel,
        is64Bit = is64Bit,
        trustTier = trustTier,
        mainProcessWebViewDisabled = mainProcessWebViewDisabled,
        runnerProcessVerified = runnerProcessVerified,
        brokerServiceVerified = brokerServiceVerified,
        quarantineServiceVerified = quarantineServiceVerified,
        vpnActive = vpnActive,
        externalProxyConfigured = externalProxyConfigured,
        deviceLockSecure = deviceLockSecure,
        isDebugBuild = isDebugBuild,
    )

    @Test
    fun gateAllowsCleanApi36WithVpnOrExternalProxy() {
        val withVpn = SsManganGatePolicy.evaluate(cleanApi36Input(vpnActive = true, externalProxyConfigured = false))
        assertTrue(withVpn.platformSupported)
        assertTrue(withVpn.isolationVerified)
        assertTrue(withVpn.egressVerified)
        assertTrue(withVpn.launchAllowed)
        assertTrue(withVpn.reasons.isEmpty())

        val withProxy = SsManganGatePolicy.evaluate(cleanApi36Input(vpnActive = false, externalProxyConfigured = true))
        assertTrue(withProxy.egressVerified)
        assertTrue(withProxy.launchAllowed)
    }

    @Test
    fun gateBlocksApi35And32BitAndTierDAndUnsecuredDevice() {
        val api35 = SsManganGatePolicy.evaluate(cleanApi36Input(apiLevel = 35))
        assertFalse(api35.platformSupported)
        assertFalse(api35.launchAllowed)

        val arch32 = SsManganGatePolicy.evaluate(cleanApi36Input(is64Bit = false))
        assertFalse(arch32.platformSupported)
        assertFalse(arch32.launchAllowed)

        val tierD = SsManganGatePolicy.evaluate(cleanApi36Input(trustTier = "tier_d"))
        assertFalse(tierD.launchAllowed)

        val noLockRelease = SsManganGatePolicy.evaluate(cleanApi36Input(deviceLockSecure = false, isDebugBuild = false))
        assertFalse(noLockRelease.launchAllowed)
    }

    @Test
    fun q21aPureFailClosedBlocksWhenNeitherVpnNorProxyActive() {
        val verdict = SsManganGatePolicy.evaluate(
            cleanApi36Input(vpnActive = false, externalProxyConfigured = false),
        )
        assertTrue(verdict.platformSupported)
        assertTrue(verdict.isolationVerified)
        assertFalse(verdict.egressVerified)
        assertFalse(verdict.launchAllowed)
        assertTrue(verdict.reasons.any { it.contains("純フェイルクローズ") })
    }

    @Test
    fun gateBlocksWhenMainProcessWebViewNotDisabledOrIsolationBroken() {
        val noDisable = SsManganGatePolicy.evaluate(cleanApi36Input(mainProcessWebViewDisabled = false))
        assertFalse(noDisable.isolationVerified)
        assertFalse(noDisable.launchAllowed)

        val noQuarantine = SsManganGatePolicy.evaluate(cleanApi36Input(quarantineServiceVerified = false))
        assertFalse(noQuarantine.isolationVerified)
        assertFalse(noQuarantine.launchAllowed)
    }

    @Test
    fun customSearxngAndProxyAndWebViewUrlValidatorsEnforceHttpsAndBlockSsrf() {
        assertTrue(SsManganGatePolicy.isValidCustomSearxngUrl(""))
        assertTrue(SsManganGatePolicy.isValidCustomSearxngUrl("https://search.example.org"))
        assertFalse(SsManganGatePolicy.isValidCustomSearxngUrl("http://search.example.org"))
        assertFalse(SsManganGatePolicy.isValidCustomSearxngUrl("https://127.0.0.1:8080"))
        assertFalse(SsManganGatePolicy.isValidCustomSearxngUrl("https://192.168.1.10"))
        assertFalse(SsManganGatePolicy.isValidCustomSearxngUrl("https://user:pass@search.example.org"))

        assertTrue(SsManganGatePolicy.isValidExternalProxy("none", "", 0))
        assertTrue(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "127.0.0.1", 9050))
        assertTrue(SsManganGatePolicy.isValidExternalProxy("http_proxy", "127.0.0.1", 8118))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "", 9050))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "127.0.0.1", 0))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "127.0.0.1", 70000))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("ftp_proxy", "127.0.0.1", 8080))

        assertTrue(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://www.startpage.com/"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("http://example.com/"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("javascript:alert(1)"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("file:///etc/passwd"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("intent://scan/#Intent;end"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://127.0.0.1/secret"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://10.0.0.1/admin"))
        assertFalse(SsManganGatePolicy.isAllowedWebViewNavigationUrl("https://169.254.169.254/latest"))
    }

    @Test
    fun idea2LeakageBudgetRotatesOnCrossDomainAndBudgetExhaustion() {
        val init = SsManganGatePolicy.LeakageBudgetState()
        val first = SsManganGatePolicy.onNavigateDomain(init, "example.org")
        assertFalse(first.rotateAndBurnOldProfile)
        assertEquals("example.org", first.nextState.currentRootDomain)

        val same = SsManganGatePolicy.onNavigateDomain(first.nextState, "example.org")
        assertFalse(same.rotateAndBurnOldProfile)

        // Accumulate fingerprint signals: 4 * 25 = 100 -> auto-burn
        val s1 = SsManganGatePolicy.onLeakageSignal(same.nextState, fingerprintDelta = 2, blockedTrackerDelta = 4)
        assertFalse(s1.rotateAndBurnOldProfile)
        assertEquals(70, s1.nextState.score)

        val s2 = SsManganGatePolicy.onLeakageSignal(s1.nextState, fingerprintDelta = 2)
        assertTrue(s2.rotateAndBurnOldProfile)
        assertEquals("budget_exhausted_auto_burn", s2.reasonCode)
        assertEquals(1, s2.nextState.rotationsPerformed)
        assertEquals(0, s2.nextState.score)

        // Cross-domain navigation triggers immediate profile rotation
        val crossed = SsManganGatePolicy.onNavigateDomain(s2.nextState, "docs.rs")
        assertTrue(crossed.rotateAndBurnOldProfile)
        assertEquals("cross_domain_auto_burn", crossed.reasonCode)
        assertEquals(2, crossed.nextState.rotationsPerformed)
        assertEquals("docs.rs", crossed.nextState.currentRootDomain)
    }

    @Test
    fun idea4QuarantineValidatorEnforcesBoundsNulDepthAndConstantTimeSha256() {
        val validJson = """{"results":[{"title":"Docs","url":"https://docs.rs/"}]}""".toByteArray(Charsets.UTF_8)
        val ok = SsManganGatePolicy.inspectQuarantinePayload("json", validJson)
        assertTrue(ok.valid)
        assertEquals(64, ok.sha256Hex.length)
        assertTrue(SsManganGatePolicy.constantTimeSha256Equals(ok.sha256Hex, ok.sha256Hex.uppercase()))
        assertFalse(SsManganGatePolicy.constantTimeSha256Equals(ok.sha256Hex, "0".repeat(64)))

        // Empty rejected
        assertFalse(SsManganGatePolicy.inspectQuarantinePayload("json", ByteArray(0)).valid)

        // NUL byte rejected
        assertFalse(SsManganGatePolicy.inspectQuarantinePayload("html", "<html>\u0000</html>".toByteArray()).valid)

        // JSON nesting > 32 rejected
        val deepJson = "[".repeat(33) + "]".repeat(33)
        val deepRes = SsManganGatePolicy.inspectQuarantinePayload("json", deepJson.toByteArray())
        assertFalse(deepRes.valid)
        assertEquals("JSON_DEPTH_OR_SYNTAX_INVALID", deepRes.errorCode)

        // Oversized JSON (> 2 MiB) rejected
        val huge = ByteArray(SsManganGatePolicy.MAX_JSON_BYTES + 1) { ' '.code.toByte() }
        val hugeRes = SsManganGatePolicy.inspectQuarantinePayload("json", huge)
        assertFalse(hugeRes.valid)
        assertEquals("PAYLOAD_EXCEEDS_LIMIT", hugeRes.errorCode)
    }

    @Test
    fun q16aZeroPiiDiagRingBufferCapsAtCapacityAndHasNoFreeTextFields() {
        val ring = SsManganGatePolicy.ZeroPiiDiagRingBuffer(capacity = 4)
        repeat(10) { i ->
            ring.record(SsManganGatePolicy.DiagEventCode.TRACKER_BLOCKED, latencyMs = i, metricValue = i + 1, nowMs = i.toLong())
        }
        val snap = ring.snapshot()
        assertEquals(4, snap.size)
        assertEquals(6L, snap.first().timestampMs)
        assertEquals(9L, snap.last().timestampMs)
        val mapKeys = snap.last().toMap().keys
        assertEquals(setOf("timestampMs", "code", "latencyMs", "metricValue"), mapKeys)
    }

    @Test
    fun documentStartScriptKillsWebRtcAndOptionalFingerprintHooks() {
        val noFp = SsManganGatePolicy.buildDocumentStartHardeningScript(enableFingerprintObserver = false)
        assertTrue(noFp.contains("RTCPeerConnection"))
        assertTrue(noFp.contains("mediaDevices"))
        assertFalse(noFp.contains("ssManganTelemetry"))

        val withFp = SsManganGatePolicy.buildDocumentStartHardeningScript(enableFingerprintObserver = true)
        assertTrue(withFp.contains("RTCPeerConnection"))
        assertTrue(withFp.contains("ssManganTelemetry"))
        assertTrue(withFp.contains("toDataURL"))
    }

    @Test
    fun crashRecorderIsolatesSsManganExitsFromMainApp() {
        val cls = CrashRecorder.classifyProcessExit(
            processName = "io.github.sc8z35a.daytool:ss_mangan",
            mainPackage = "io.github.sc8z35a.daytool",
            reason = CrashRecorder.REASON_MEMORY_LIMITER_API37,
            importance = ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            description = "MemoryLimiter:AnonSwap",
        )
        assertEquals(CrashRecorder.ProcessExitBucket.SS_MANGAN_RUNNER, cls.bucket)
        assertTrue(cls.isMemoryLimiter)
        assertTrue(cls.abnormal)

        val sigkill = CrashRecorder.classifyProcessExit(
            processName = "io.github.sc8z35a.daytool:ss_mangan",
            mainPackage = "io.github.sc8z35a.daytool",
            reason = ApplicationExitInfo.REASON_SIGNALED,
            importance = ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED,
            description = null,
        )
        assertEquals(CrashRecorder.ProcessExitBucket.SS_MANGAN_RUNNER, sigkill.bucket)
    }

    @Test
    fun staticRepoInvariantsEnforceZeroJsInterfaceZeroAddDirectFlagSecureAndAndroid17Manifest() {
        val projectRoot = locateAndroidAppDir()
        val manganDir = File(projectRoot, "src/main/kotlin/io/github/sc8z35a/daytool/mangan")
        assertTrue("mangan dir must exist: ${manganDir.absolutePath}", manganDir.isDirectory)

        val ktFiles = manganDir.listFiles { f -> f.extension == "kt" }.orEmpty()
        assertTrue("Expected SS Mangan Kotlin sources", ktFiles.size >= 10)

        val ktBlockComments = Regex("""/\*[\s\S]*?\*/""")
        val ktLineComments = Regex("""//[^\n]*""")
        for (file in ktFiles) {
            val codeOnly = file.readText(Charsets.UTF_8)
                .replace(ktBlockComments, "")
                .replace(ktLineComments, "")
            assertFalse(
                "addJavascriptInterface is strictly forbidden in ${file.name}",
                codeOnly.contains("addJavascriptInterface("),
            )
            assertFalse(
                "ProxyConfig.Builder.addDirect() is strictly forbidden in ${file.name}",
                codeOnly.contains("addDirect("),
            )
        }

        val activitySrc = File(manganDir, "SsManganActivity.kt").readText(Charsets.UTF_8)
        assertTrue("SsManganActivity must enforce FLAG_SECURE", activitySrc.contains("FLAG_SECURE"))
        assertTrue(
            "SsManganActivity must enforce IME_FLAG_NO_PERSONALIZED_LEARNING",
            activitySrc.contains("IME_FLAG_NO_PERSONALIZED_LEARNING"),
        )

        val xmlComments = Regex("""<!--[\s\S]*?-->""")
        val manifest = File(projectRoot, "src/main/AndroidManifest.xml")
            .readText(Charsets.UTF_8)
            .replace(xmlComments, "")
        assertTrue(manifest.contains("""android:name=".mangan.SsManganActivity""""))
        assertTrue(manifest.contains("""android:process=":ss_mangan""""))
        assertTrue(manifest.contains("""android:name=".mangan.SsManganQuarantineService""""))
        assertTrue(manifest.contains("""android:name=".mangan.SsManganBrokerService""""))
        assertFalse(
            "Android 17 ACCESS_LOCAL_NETWORK MUST NOT be declared",
            manifest.contains("ACCESS_LOCAL_NETWORK"),
        )

        val netSec = File(projectRoot, "src/main/res/xml/network_security_config.xml")
            .readText(Charsets.UTF_8)
            .replace(xmlComments, "")
        assertTrue(netSec.contains("""<base-config cleartextTrafficPermitted="false">"""))
        assertTrue(netSec.contains("""<domain includeSubdomains="false">127.0.0.1</domain>"""))
    }

    private fun locateAndroidAppDir(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").canonicalFile
        repeat(6) {
            val cur = dir ?: return@repeat
            if (File(cur, "src/main/AndroidManifest.xml").isFile) return cur
            val sub = File(cur, "app/android/app")
            if (File(sub, "src/main/AndroidManifest.xml").isFile) return sub
            val sub2 = File(cur, "app")
            if (File(sub2, "src/main/AndroidManifest.xml").isFile) return sub2
            dir = cur.parentFile
        }
        error("Could not locate app/android/app directory from ${System.getProperty("user.dir")}")
    }
}
