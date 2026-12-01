package io.github.sc8z35a.daytool.cashdrive

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.os.PowerManager
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.GZIPOutputStream

class CashDriveSecurityAndPolicyTest {

    private val cleanGateInput = CashDriveGatePolicy.GateInput(
        apiLevel = 36,
        is64Bit = true,
        trustTier = "tier_b",
        manifestPinVerified = true,
        mainProcessWebViewDisabled = true,
        runnerProcessVerified = true,
        quarantineServiceVerified = true,
        entryQuarantined = false,
        isDebugBuild = false,
    )

    private fun findRepoRoot(): File {
        var dir: File? = File(".").canonicalFile
        while (dir != null) {
            if (File(dir, ".github/workflows/ci.yml").isFile &&
                File(dir, "app/android/app/src/main/AndroidManifest.xml").isFile
            ) {
                return dir
            }
            dir = dir.parentFile
        }
        error("Could not locate DAYTOOL repository root")
    }

    @Test
    fun api36SixtyFourBitCleanDevicePassesExecutionGate() {
        val out = CashDriveGatePolicy.evaluate(cleanGateInput)
        assertTrue(out.platformSupported)
        assertTrue(out.catalogReadable)
        assertTrue(out.executionAllowed)
        assertTrue(out.reasons.isEmpty())
    }

    @Test
    fun api35IsReadOnlyCatalogAndBlocksExecution() {
        val out = CashDriveGatePolicy.evaluate(cleanGateInput.copy(apiLevel = 35))
        assertFalse(out.platformSupported)
        assertTrue(out.catalogReadable)
        assertFalse(out.executionAllowed)
        assertTrue(out.reasons.any { it.contains("API 36") })
    }

    @Test
    fun tierDLockdownAndBrokenPinAndQuarantineFailClosed() {
        val tierD = CashDriveGatePolicy.evaluate(cleanGateInput.copy(trustTier = "tier_d"))
        assertFalse(tierD.catalogReadable)
        assertFalse(tierD.executionAllowed)

        val badPin = CashDriveGatePolicy.evaluate(cleanGateInput.copy(manifestPinVerified = false))
        assertFalse(badPin.executionAllowed)

        val noWebViewBlock = CashDriveGatePolicy.evaluate(cleanGateInput.copy(mainProcessWebViewDisabled = false))
        assertFalse(noWebViewBlock.executionAllowed)

        val quarantined = CashDriveGatePolicy.evaluate(cleanGateInput.copy(entryQuarantined = true))
        assertFalse(quarantined.executionAllowed)
    }

    @Test
    fun virtualOriginBlocksExternalFileContentAndTraversalUrls() {
        assertTrue(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/index.html"))
        assertTrue(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/js/main.js?v=1"))

        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "http://demo_01.cashdrive.invalid/index.html"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://other_02.cashdrive.invalid/index.html"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://example.com/script.js"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "file:///sdcard/secret.txt"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "content://io.github.sc8z35a.daytool.passcapsule/x"))
        assertFalse(CashDriveGatePolicy.isAllowedVirtualRequest("demo_01", "https://demo_01.cashdrive.invalid/../files/pass.bin"))
    }

    @Test
    fun strictCspGatesWasmUnsafeEvalOptInOnly() {
        val noWasm = CashDriveGatePolicy.buildStrictCsp(needsWasm = false)
        assertTrue(noWasm.contains("connect-src 'none'"))
        assertTrue(noWasm.contains("frame-src 'none'"))
        assertFalse(noWasm.contains("wasm-unsafe-eval"))

        val withWasm = CashDriveGatePolicy.buildStrictCsp(needsWasm = true)
        assertTrue(withWasm.contains("connect-src 'none'"))
        assertTrue(withWasm.contains("'wasm-unsafe-eval'"))
    }

    @Test
    fun webMessageRpcEnforcesMainFrameOriginAllowlistMethodAndSize() {
        val ok = CashDriveGatePolicy.validateWebMessageRpc(
            entryId = "game_a",
            sourceOrigin = "https://game_a.cashdrive.invalid",
            isMainFrame = true,
            rawJson = """{"method":"kv.put","key":"stage_1","value":"cleared"}""",
        )
        assertTrue(ok.allowed)
        assertEquals("kv.put", ok.method)
        assertEquals("stage_1", ok.key)

        assertEquals(
            "SUBFRAME_DENIED",
            CashDriveGatePolicy.validateWebMessageRpc("game_a", "https://game_a.cashdrive.invalid", false, """{"method":"runtime.heartbeat"}""").errorCode,
        )
        assertEquals(
            "ORIGIN_MISMATCH",
            CashDriveGatePolicy.validateWebMessageRpc("game_a", "https://game_b.cashdrive.invalid", true, """{"method":"runtime.heartbeat"}""").errorCode,
        )
        assertEquals(
            "METHOD_NOT_ALLOWED",
            CashDriveGatePolicy.validateWebMessageRpc("game_a", "https://game_a.cashdrive.invalid", true, """{"method":"shell.exec"}""").errorCode,
        )
        assertEquals(
            "INVALID_KEY",
            CashDriveGatePolicy.validateWebMessageRpc("game_a", "https://game_a.cashdrive.invalid", true, """{"method":"kv.get","key":"../pass"}""").errorCode,
        )
        val huge = """{"method":"kv.put","key":"k","value":"${"A".repeat(CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES + 10)}"}"""
        assertEquals(
            "PAYLOAD_TOO_LARGE",
            CashDriveGatePolicy.validateWebMessageRpc("game_a", "https://game_a.cashdrive.invalid", true, huge).errorCode,
        )
    }

    @Test
    fun autoQuarantineTriggersOnThreeAbnormalExitsWithinTenMinutes() {
        val now = 1_000_000L
        assertFalse(CashDriveGatePolicy.shouldQuarantine(listOf(now - 5000, now - 1000), now))
        assertTrue(CashDriveGatePolicy.shouldQuarantine(listOf(now - 60_000, now - 30_000, now - 1000), now))
        // Old crash outside 10-minute window must not trigger quarantine
        assertFalse(
            CashDriveGatePolicy.shouldQuarantine(
                listOf(now - CashDriveGatePolicy.QUARANTINE_WINDOW_MS - 1, now - 20_000, now - 1000),
                now,
            ),
        )
    }

    @Test
    fun autoEpitaphFormatsZeroPiiTelemetrySummary() {
        val text = CashDriveGatePolicy.formatAutoEpitaphJa(
            CashDriveGatePolicy.EpitaphMetrics(
                launchCount = 4,
                totalSurvivalMs = 240_000L,
                abnormalExitCount = 1,
                memoryLimiterKills = 1,
                thermalThrottleHits = 2,
                quarantineCount = 1,
                peakRssKb = 256 * 1024L,
                lastExitReason = "REASON_MEMORY_LIMITER",
            ),
        )
        assertTrue(text.contains("起動 4回"))
        assertTrue(text.contains("REASON_MEMORY_LIMITER"))
        assertTrue(text.contains("ピークRSS 256MB"))
        assertTrue(text.contains("隔離歴 1回"))
    }

    @Test
    fun failureCapsuleEnforcesOptInZeroPiiAnd64KiBCapAnd5Lru() {
        val samples = List(600) { i ->
            CashDriveFailureCapsulePolicy.PointerTickSample(
                relMs = i * 50L,
                action = "move",
                nx = 1.5, // clamped to 1.0
                ny = -0.2, // clamped to 0.0
                frameMs = 16.666,
            )
        }
        val rec = CashDriveFailureCapsulePolicy.CapsuleRecord(
            capsuleId = "cap_1",
            entryId = "broken_game",
            createdAtMs = 1700000000000L,
            seedHex = "abcdef0123456789",
            exitReason = "RENDERER_CRASH",
            effectiveFps = 60,
            events = samples,
        )
        assertNull(CashDriveFailureCapsulePolicy.serializeCappedJson(rec, failureCapsuleEnabled = false))

        val bytes = CashDriveFailureCapsulePolicy.serializeCappedJson(rec, failureCapsuleEnabled = true)
        assertNotNull(bytes)
        assertTrue(bytes!!.size <= CashDriveFailureCapsulePolicy.MAX_CAPSULE_BYTES)

        val evictions = CashDriveFailureCapsulePolicy.selectEvictions(
            listOf("c1", "c2", "c3", "c4", "c5", "c6", "c7"),
        )
        assertEquals(listOf("c1", "c2"), evictions)
    }

    @Test
    fun frameGovernorRespectsThermalCapsAndGeneratesCspSafePacingScript() {
        assertEquals(
            120,
            CashDriveFrameGovernor.resolveEffectiveFps(
                CashDriveFrameGovernor.PacingMode.FPS_120,
                60,
                PowerManager.THERMAL_STATUS_NONE,
            ),
        )
        assertEquals(
            60,
            CashDriveFrameGovernor.resolveEffectiveFps(
                CashDriveFrameGovernor.PacingMode.FPS_120,
                60,
                PowerManager.THERMAL_STATUS_MODERATE,
            ),
        )
        assertEquals(
            30,
            CashDriveFrameGovernor.resolveEffectiveFps(
                CashDriveFrameGovernor.PacingMode.FPS_120,
                60,
                PowerManager.THERMAL_STATUS_SEVERE,
            ),
        )
        assertNull(CashDriveFrameGovernor.buildDocumentStartPacingScript(120))
        val shim60 = CashDriveFrameGovernor.buildDocumentStartPacingScript(60)
        assertNotNull(shim60)
        assertTrue(shim60!!.contains("requestAnimationFrame"))
        assertFalse(shim60.contains("eval("))
    }

    @Test
    fun snapshotCodecValidatesHeadersAndBlocksGzipBombs() {
        val packed = CashDriveSnapshotCodec.packPayload("retro_01", mapOf("level" to "5", "hp" to "99"))
        val unpacked = CashDriveSnapshotCodec.unpackPayloadBounded(packed, "retro_01")
        assertEquals("5", unpacked["level"])
        assertEquals("99", unpacked["hp"])

        // GZIP bomb: 2 MiB of zeros compresses to ~2 KiB (> 1000x ratio >> 10x limit)
        val bombBos = ByteArrayOutputStream()
        GZIPOutputStream(bombBos).use { it.write(ByteArray(2 * 1024 * 1024)) }
        val bombBytes = bombBos.toByteArray()
        try {
            CashDriveSnapshotCodec.unpackPayloadBounded(bombBytes, "retro_01")
            fail("Expected SecurityException on GZIP bomb")
        } catch (e: SecurityException) {
            assertEquals("SNAPSHOT_COMPRESSION_RATIO_EXCEEDED", e.message)
        }

        // Valid CDSV1 header inspection + oversized m_kib DoS header rejection
        val idBytes = "retro_01".toByteArray(Charsets.UTF_8)
        val validHdr = ByteBuffer.allocate(CashDriveSnapshotCodec.HEADER_FIXED_LEN + idBytes.size + 40)
            .order(ByteOrder.BIG_ENDIAN)
            .put("CDSV1".toByteArray(Charsets.US_ASCII))
            .put(1.toByte())
            .putInt(65536) // 64 MiB
            .putInt(3)
            .putInt(4)
            .put(ByteArray(32) { 7 })
            .putShort(idBytes.size.toShort())
            .put(idBytes)
            .array()
        val okInspect = CashDriveSnapshotCodec.inspectContainerHeader(validHdr)
        assertTrue(okInspect.valid)
        assertEquals("retro_01", okInspect.entryId)

        val dosHdr = validHdr.clone()
        ByteBuffer.wrap(dosHdr).order(ByteOrder.BIG_ENDIAN).putInt(6, 1024 * 1024) // 1 GiB > 512 MiB cap
        val badInspect = CashDriveSnapshotCodec.inspectContainerHeader(dosHdr)
        assertFalse(badInspect.valid)
        assertEquals("KDF_PARAMS_OUT_OF_BOUNDS", badInspect.error)
    }

    @Test
    fun crashRecorderSeparatesCashDriveExitsAndDetectsAndroid17MemoryLimiter() {
        val pkg = "io.github.sc8z35a.daytool"
        val cdMemLimiter = CrashRecorder.classifyProcessExit(
            processName = "$pkg:cash_drive",
            mainPackage = pkg,
            reason = CrashRecorder.REASON_MEMORY_LIMITER_API37,
            importance = ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            description = null,
        )
        assertEquals(CrashRecorder.ProcessExitBucket.CASH_DRIVE_RUNNER, cdMemLimiter.bucket)
        assertTrue(cdMemLimiter.abnormal)
        assertTrue(cdMemLimiter.isMemoryLimiter)
        assertEquals("REASON_MEMORY_LIMITER", cdMemLimiter.reasonLabel)

        val cdLegacyMemLimiter = CrashRecorder.classifyProcessExit(
            processName = "$pkg:cash_drive",
            mainPackage = pkg,
            reason = ApplicationExitInfo.REASON_OTHER,
            importance = ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            description = "MemoryLimiter:AnonSwap limit exceeded",
        )
        assertEquals(CrashRecorder.ProcessExitBucket.CASH_DRIVE_RUNNER, cdLegacyMemLimiter.bucket)
        assertTrue(cdLegacyMemLimiter.isMemoryLimiter)

        val mainCrash = CrashRecorder.classifyProcessExit(
            processName = pkg,
            mainPackage = pkg,
            reason = ApplicationExitInfo.REASON_CRASH_NATIVE,
            importance = ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            description = "SIGSEGV",
        )
        assertEquals(CrashRecorder.ProcessExitBucket.MAIN_APP, mainCrash.bucket)
        assertTrue(mainCrash.abnormal)
    }

    @Test
    fun staticRepoHardeningEnforcesNonExportedManifestNoAddJavascriptInterfaceAndCiVerify() {
        val root = findRepoRoot()
        val manifest = File(root, "app/android/app/src/main/AndroidManifest.xml").readText()

        assertTrue(
            Regex(
                """<activity[^>]*android:name="\.cashdrive\.CashDriveRunnerActivity"[^>]*android:exported="false"[^>]*android:process=":cash_drive"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )
        assertTrue(
            Regex(
                """<service[^>]*android:name="\.cashdrive\.CashDriveBrokerService"[^>]*android:exported="false"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )
        assertTrue(
            Regex(
                """<service[^>]*android:name="\.cashdrive\.CashDriveQuarantineService"[^>]*android:exported="false"[^>]*android:isolatedProcess="true"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )

        val appKt = File(root, "app/android/app/src/main/kotlin/io/github/sc8z35a/daytool/DaytoolApplication.kt").readText()
        assertTrue(appKt.contains("WebView.disableWebView()"))
        assertTrue(appKt.contains("""WebView.setDataDirectorySuffix("cash_drive")"""))

        // Q16:A / OWASP MASTG: addJavascriptInterface MUST NEVER appear in Cash Drive Kotlin sources
        val cashDriveDir = File(root, "app/android/app/src/main/kotlin/io/github/sc8z35a/daytool/cashdrive")
        val ktFiles = cashDriveDir.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue("Expected Cash Drive Kotlin files", ktFiles.isNotEmpty())
        for (f in ktFiles) {
            val codeWithoutComments = f.readLines()
                .filterNot { it.trimStart().startsWith("*") || it.trimStart().startsWith("//") }
                .joinToString("\n")
            assertFalse(
                "Forbidden addJavascriptInterface call found in ${f.name}",
                codeWithoutComments.contains("addJavascriptInterface"),
            )
        }

        val ci = File(root, ".github/workflows/ci.yml").readText()
        assertTrue(ci.contains("python3 scripts/package_cash_drive.py --verify"))
    }
}
