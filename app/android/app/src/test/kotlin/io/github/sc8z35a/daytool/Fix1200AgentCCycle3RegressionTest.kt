package io.github.sc8z35a.daytool

import io.github.sc8z35a.daytool.cashdrive.CashDriveFailureCapsulePolicy
import io.github.sc8z35a.daytool.cashdrive.CashDriveFrameGovernor
import io.github.sc8z35a.daytool.cashdrive.CashDriveGatePolicy
import io.github.sc8z35a.daytool.cashdrive.CashDriveJson
import io.github.sc8z35a.daytool.cashdrive.CashDriveSnapshotCodec
import io.github.sc8z35a.daytool.mangan.SsManganConfigStore
import io.github.sc8z35a.daytool.mangan.SsManganGatePolicy
import io.github.sc8z35a.daytool.simbench.SimBenchGatePolicy
import io.github.sc8z35a.daytool.simbench.SimNativeBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Pure JVM regression tests for 1200 FIX Project — Agent C Cycle 3 ([C-201]..[C-300])
 * covering `cashdrive`, `mangan`, and `simbench` hardening fixes.
 */
class Fix1200AgentCCycle3RegressionTest {

    // -------------------------------------------------------------------------
    // CashDrive ([C-201]..[C-235])
    // -------------------------------------------------------------------------

    @Test
    fun cashDriveGatePolicy_brokerUnverifiedFailsClosed() {
        val outcome = CashDriveGatePolicy.evaluate(
            CashDriveGatePolicy.GateInput(
                apiLevel = 36,
                is64Bit = true,
                trustTier = "tier_a",
                manifestPinVerified = true,
                mainProcessWebViewDisabled = true,
                runnerProcessVerified = true,
                quarantineServiceVerified = true,
                brokerServiceVerified = false,
            ),
        )
        assertFalse(outcome.executionAllowed)
        assertTrue(outcome.reasons.isNotEmpty())
    }

    @Test
    fun cashDriveGatePolicy_virtualUrlRejectsWhitespaceDotSegmentsAndDoubleEncoding() {
        val entryId = "demo_game_01"
        val origin = CashDriveGatePolicy.virtualOriginFor(entryId)
        assertTrue(CashDriveGatePolicy.isAllowedVirtualRequest(entryId, "$origin/index.html"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest(entryId, " $origin/index.html"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest(entryId, "$origin/./index.html"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest(entryId, "$origin/../secret.json"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest(entryId, "$origin/%252e%252e/x"))
    }

    @Test
    fun cashDriveGatePolicy_webMessageRpcRejectsNonStringOrOversizedKvPutValue() {
        val entryId = "demo_game_01"
        val origin = CashDriveGatePolicy.virtualOriginFor(entryId)
        val nonString = CashDriveGatePolicy.validateWebMessageRpc(
            entryId = entryId,
            sourceOrigin = origin,
            isMainFrame = true,
            rawJson = """{"id":"1","method":"kv.put","key":"score","value":12345}""",
        )
        assertFalse(nonString.allowed)
        assertEquals("INVALID_VALUE", nonString.errorCode)

        val valid = CashDriveGatePolicy.validateWebMessageRpc(
            entryId = entryId,
            sourceOrigin = origin,
            isMainFrame = true,
            rawJson = """{"id":"2","method":"kv.put","key":"score","value":"999"}""",
        )
        assertTrue(valid.allowed)
    }

    @Test
    fun cashDriveGatePolicy_epitaphStripsControlCharsAndClampsNegatives() {
        val text = CashDriveGatePolicy.formatAutoEpitaphJa(
            CashDriveGatePolicy.EpitaphMetrics(
                launchCount = 2,
                totalSurvivalMs = -5000L,
                abnormalExitCount = 1,
                memoryLimiterKills = 0,
                thermalThrottleHits = 0,
                quarantineCount = -3,
                peakRssKb = -2048L,
                lastExitReason = "OOM\nFAKE\r\tLOG",
            ),
        )
        assertFalse(text.contains("\n"))
        assertFalse(text.contains("\r"))
        assertTrue(text.contains("ピークRSS 0MB"))
        assertTrue(text.contains("隔離歴 0回"))
    }

    @Test
    fun cashDriveJson_rejectsDuplicateObjectKeysAndEscapesLineSeparators() {
        try {
            CashDriveJson.parseObject("""{"a":1,"a":2}""")
            fail("Duplicate JSON keys must be rejected")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        val escaped = CashDriveJson.escapeString("a\u2028b\u2029c")
        assertTrue(escaped.contains("\\u2028"))
        assertTrue(escaped.contains("\\u2029"))
    }

    @Test
    fun cashDriveSnapshotCodec_unpackRejectsOversizedValue() {
        // Use deterministic high-entropy ASCII so GZIP stays well below the 10x ratio cap
        // and exercises the per-value MAX_RPC_PAYLOAD_BYTES check specifically.
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
        val sb = StringBuilder(CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES + 1)
        var state = 0x123456789ABCDEF1L
        repeat(CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES + 1) {
            state = state * 6364136223846793005L + 1442695040888963407L
            val idx = ((state ushr 58) and 0x3FL).toInt()
            sb.append(alphabet[idx])
        }
        val packed = CashDriveSnapshotCodec.packPayload("demo_game_01", mapOf("k" to sb.toString()))
        try {
            CashDriveSnapshotCodec.unpackPayloadBounded(
                compressed = packed,
                expectedEntryId = "demo_game_01",
            )
            fail("Oversized KV value must fail closed during unpack")
        } catch (se: SecurityException) {
            assertEquals("SNAPSHOT_VALUE_TOO_LARGE", se.message)
        }
    }

    @Test
    fun cashDriveFailureCapsule_preservesUppercaseHexSeedAndClampsNegatives() {
        val json = CashDriveFailureCapsulePolicy.serializeCappedJson(
            record = CashDriveFailureCapsulePolicy.CapsuleRecord(
                capsuleId = "cap\n01",
                entryId = "demo_game_01",
                createdAtMs = -100L,
                seedHex = "DEADBEEF01234567",
                exitReason = "CRASH\r\nTEST",
                effectiveFps = 60,
                events = emptyList(),
            ),
            failureCapsuleEnabled = true,
        )!!.toString(Charsets.UTF_8)
        assertTrue(json.contains("\"seedHex\":\"deadbeef01234567\""))
        assertTrue(json.contains("\"createdAtMs\":0"))
        assertFalse(json.contains("\n"))
        assertEquals(listOf("a", "b"), CashDriveFailureCapsulePolicy.selectEvictions(listOf("a", "b"), maxCount = -5))
    }

    @Test
    fun cashDriveFrameGovernor_pacingScriptGuardsCallbackTypeAndHandleCap() {
        val script = CashDriveFrameGovernor.buildDocumentStartPacingScript(30)!!
        assertTrue(script.contains("typeof cb !== 'function'"))
        assertTrue(script.contains("MAX_HANDLES"))
    }

    // -------------------------------------------------------------------------
    // SS Mangan ([C-236]..[C-268])
    // -------------------------------------------------------------------------

    @Test
    fun ssManganGatePolicy_blocksExpandedPrivateIpv4AndIpv6Ranges() {
        val blockedHosts = listOf(
            "127.1",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "2130706433",
            "198.18.0.1",
            "198.19.255.254",
            "fe80::1",
            "fe90::1",
            "febf::1",
            "fec0::1",
            "fc00::1",
            "fd12::1",
            "ff02::1",
            "64:ff9b::1",
            "100::1",
            "2001:db8::1",
            "fe80::1%eth0",
            "0:0:0:0:0:0:0:1",
            "0:0:0:0:0:0:0:0",
        )
        for (h in blockedHosts) {
            assertTrue("Expected private/loopback host to be blocked: $h", SsManganGatePolicy.isPrivateOrLoopbackHost(h))
        }
        assertFalse(SsManganGatePolicy.isPrivateOrLoopbackHost("93.184.216.34"))
        assertFalse(SsManganGatePolicy.isPrivateOrLoopbackHost("2606:4700:4700::1111"))
    }

    @Test
    fun ssManganGatePolicy_externalProxyRejectsUriMetacharacters() {
        assertTrue(SsManganGatePolicy.isValidExternalProxy("socks5_proxy", "127.0.0.1", 9050))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("http_proxy", "user@127.0.0.1", 8080))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("http_proxy", "127.0.0.1?x=1", 8080))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("http_proxy", "127.0.0.1#frag", 8080))
        assertFalse(SsManganGatePolicy.isValidExternalProxy("http_proxy", "127.0.0.1:8080", 8080))
    }

    @Test
    fun ssManganGatePolicy_quarantineRejectsMismatchedBracketsTrailingGarbageAndControlChars() {
        val mismatched = SsManganGatePolicy.inspectQuarantinePayload("json", """{"a":[1,2}""".toByteArray())
        assertFalse(mismatched.valid)

        val trailing = SsManganGatePolicy.inspectQuarantinePayload("json", """{"a":1} {"b":2}""".toByteArray())
        assertFalse(trailing.valid)

        val ctrlChar = SsManganGatePolicy.inspectQuarantinePayload("json", "{\"a\":\"hi\u0007\"}".toByteArray())
        assertFalse(ctrlChar.valid)

        val ok = SsManganGatePolicy.inspectQuarantinePayload("json", """{"a":[1,2],"b":"ok"}""".toByteArray())
        assertTrue(ok.valid)
    }

    @Test
    fun ssManganGatePolicy_sha256EqualsRejectsNonHexAndHardeningScriptCoversWebGl2AndCredentials() {
        val nonHex = "z".repeat(64)
        assertFalse(SsManganGatePolicy.constantTimeSha256Equals(nonHex, nonHex))

        val validHex = "a".repeat(64)
        assertTrue(SsManganGatePolicy.constantTimeSha256Equals(validHex, validHex.uppercase()))

        val script = SsManganGatePolicy.buildDocumentStartHardeningScript(enableFingerprintObserver = true)
        assertTrue(script.contains("WebGL2RenderingContext"))
        assertTrue(script.contains("toBlob"))
        assertTrue(script.contains("credentials"))
    }

    @Test
    fun ssManganGatePolicy_onNavigateDomainIgnoresBlankDomainAndGuardsOverflow() {
        val initial = SsManganGatePolicy.LeakageBudgetState(
            currentRootDomain = "example.com",
            rotationsPerformed = Int.MAX_VALUE,
        )
        val blankRes = SsManganGatePolicy.onNavigateDomain(initial, "   ")
        assertFalse(blankRes.rotateAndBurnOldProfile)
        assertEquals("example.com", blankRes.nextState.currentRootDomain)

        val navRes = SsManganGatePolicy.onNavigateDomain(initial, "other.org")
        assertTrue(navRes.rotateAndBurnOldProfile)
        assertEquals(Int.MAX_VALUE, navRes.nextState.rotationsPerformed)
    }

    @Test
    fun ssManganConfigStore_masksShortApiKeyWithoutLeakingCharacters() {
        val shortCfg = SsManganConfigStore.Config(braveApiKey = "short88")
        assertEquals("••••••••", shortCfg.toPublicMap()["braveApiKeyMasked"])

        val longCfg = SsManganConfigStore.Config(braveApiKey = "BSA1234567890ABCD")
        assertEquals("••••••••ABCD", longCfg.toPublicMap()["braveApiKeyMasked"])
    }

    // -------------------------------------------------------------------------
    // SimBench ([C-269]..[C-300])
    // -------------------------------------------------------------------------

    @Test
    fun simBenchGatePolicy_quarantineRejectsMismatchedBracketsTrailingGarbageAndControlChars() {
        val mismatched = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"a":[1,2}""".toByteArray())
        assertFalse(mismatched.valid)
        assertEquals("UNBALANCED_JSON", mismatched.errorCode)

        val trailing = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"a":1} {"b":2}""".toByteArray())
        assertFalse(trailing.valid)
        assertEquals("TRAILING_JSON_CONTENT", trailing.errorCode)

        val ctrlChar = SimBenchGatePolicy.inspectQuarantineBlueprint("{\"title\":\"bad\u0007\"}".toByteArray())
        assertFalse(ctrlChar.valid)
        assertEquals("UNESCAPED_CONTROL_CHAR", ctrlChar.errorCode)

        val valid = SimBenchGatePolicy.inspectQuarantineBlueprint("""{"schema_version":1,"nodes":[1,2]}""".toByteArray())
        assertTrue(valid.valid)
    }

    @Test
    fun simBenchGatePolicy_negativeMemoryFailsClosedAndSha256RejectsNonHex() {
        val negMem = SimBenchGatePolicy.evaluateMemoryBudget(-1L)
        assertFalse(negMem.withinHardCap)
        assertTrue(negMem.softWarning)

        val nonHex = "g".repeat(64)
        assertFalse(SimBenchGatePolicy.constantTimeSha256Equals(nonHex, nonHex))

        val diag = SimBenchGatePolicy.ZeroPiiDiagBuffer(2)
        diag.record("ERR/BAD\nCODE", "detail with spaces & #chars")
        val snap = diag.snapshot()
        assertEquals(1, snap.size)
        assertFalse(snap[0].code.contains("\n"))
        assertFalse(snap[0].detail.contains(" "))
    }

    @Test
    fun simNativeBridge_safeWrappersRejectInvalidHandlesAndOverflowDimensions() {
        assertFalse(SimNativeBridge.safeStep(0L, 1f / 60f))
        assertFalse(SimNativeBridge.safeStep(1L, Float.NaN))
        assertFalse(SimNativeBridge.safeStep(1L, -0.01f))
        assertFalse(SimNativeBridge.safeLoadSbir1(0L, ByteArray(16)))
        assertFalse(SimNativeBridge.safeLoadSbir1(1L, ByteArray(0)))
        assertNull(SimNativeBridge.safeRenderRgba(0L, 64, 64))
        assertNull(SimNativeBridge.safeRenderRgba(1L, -1, 64))
        assertNull(SimNativeBridge.safeRenderRgba(1L, 100_000, 100_000))
        assertNull(SimNativeBridge.safeEncodePngRgba(100_000, 100_000, ByteArray(4)))
        assertNull(SimNativeBridge.safeQuarantineBlueprintJson(ByteArray(0)))
    }
}
