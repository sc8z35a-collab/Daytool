package io.github.sc8z35a.daytool

import android.app.ApplicationExitInfo
import io.github.sc8z35a.daytool.device.DeviceSpecProber
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.diagnostics.CrashRedactor
import io.github.sc8z35a.daytool.media.MediaIsolatedWorkerService
import io.github.sc8z35a.daytool.media.MediaIsolationCoordinator
import io.github.sc8z35a.daytool.media.MediaPathPolicy
import io.github.sc8z35a.daytool.media.MediaPickerHandler
import io.github.sc8z35a.daytool.media.MediaStoreExporter
import io.github.sc8z35a.daytool.media.NativeVideoPlayerManager
import io.github.sc8z35a.daytool.plugin.PluginPackageExporter
import io.github.sc8z35a.daytool.security.PlayIntegrityBridge
import io.github.sc8z35a.daytool.security.SecurityEngine
import io.github.sc8z35a.daytool.security.TeppekiCrypto
import io.github.sc8z35a.daytool.service.ExportForegroundService
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.util.Locale

/**
 * Pure-JVM regression suite for 1200 FIX Project — Agent C Cycle 01 ([C-001]..[C-100]).
 */
class Fix1200AgentCCycle1RegressionTest {

    private fun findRepoRoot(): File {
        var dir: File? = File(".").canonicalFile
        while (dir != null) {
            if (File(dir, "app/android/app/src/main/AndroidManifest.xml").isFile) {
                return dir
            }
            dir = dir.parentFile
        }
        error("Could not locate DAYTOOL repository root from ${File(".").canonicalPath}")
    }

    @Test
    fun `C-001 C-002 C-003 proguard rules and launch drawable prevent R8 stripping and attr crash`() {
        val root = findRepoRoot()
        val proguard = File(root, "app/android/app/proguard-rules.pro").readText()
        assertTrue(proguard.contains("io.github.sc8z35a.daytool.simbench.SimNativeBridge"))
        assertTrue(proguard.contains("io.github.sc8z35a.daytool.simbench.SimBenchActivity"))
        assertTrue(proguard.contains("io.github.sc8z35a.daytool.media.MediaIsolatedWorkerService"))
        assertTrue(proguard.contains("io.github.sc8z35a.daytool.media.MediaHwWorkerService"))

        val launchDrawable = File(root, "app/android/app/src/main/res/drawable-v21/launch_background.xml").readText()
        assertFalse(launchDrawable.contains("?android:colorBackground"))
        assertTrue(launchDrawable.contains("@android:color/white"))
    }

    @Test
    fun `C-004 DaytoolApplication readProcCmdlineBounded truncates at NUL and caps length`() {
        val tmp = Files.createTempFile("daytool_cmdline", ".bin").toFile()
        try {
            val payload = ByteArray(8192) { 'a'.code.toByte() }
            tmp.writeBytes(payload)
            val bounded = DaytoolApplication.readProcCmdlineBounded(tmp)
            assertEquals(4096, bounded.length)

            tmp.writeBytes("io.github.sc8z35a.daytool:media_worker\u0000ignored_arg\u0000".toByteArray(Charsets.UTF_8))
            assertEquals("io.github.sc8z35a.daytool:media_worker", DaytoolApplication.readProcCmdlineBounded(tmp))
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun `C-008 C-013 DeviceSpecProber parses cpuinfo hardware safely and avoids Int overflow and Turkish locale bugs`() {
        val fakeCpuInfo = sequenceOf(
            "processor\t: 0",
            "HardwareInfo\t: decoy",
            "Hardware\t: Qualcomm Technologies, Inc SM8650",
        )
        assertEquals("Qualcomm Technologies, Inc SM8650", DeviceSpecProber.parseCpuInfoHardware(fakeCpuInfo))

        // No 32-bit overflow when computing maxWidth * maxHeight * bitrate
        val score = DeviceSpecProber.computeEncoderScore(Int.MAX_VALUE, Int.MAX_VALUE, Int.MAX_VALUE)
        assertTrue(score > 0L)
        assertEquals(0L, DeviceSpecProber.computeEncoderScore(-100, 1080, 10_000_000))

        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            // Under Turkish locale, 'I'.lowercase() is dotless 'ı'; Locale.ROOT must keep "c2.android" recognized.
            assertFalse(DeviceSpecProber.isHardwareEncoderName("C2.ANDROID.AVC.ENCODER"))
            assertFalse(DeviceSpecProber.isHardwareEncoderName("OMX.GOOGLE.H264.ENCODER"))
            assertTrue(DeviceSpecProber.isHardwareEncoderName("c2.qti.avc.encoder"))
        } finally {
            Locale.setDefault(prevLocale)
        }
    }

    @Test
    fun `C-014 C-018 CrashRedactor masks escaped headers, 5-part JWE, PEM blocks, camelCase secrets, vault paths and caps huge inputs`() {
        val raw = buildString {
            append("""{"Proxy-Authorization": "Basic dXNlcjpwYXNz", "X-API-Key": "secretKey999", "Cookie": "sid=abc1234567890"} """)
            append("apiKey=superSecretCamel12345 accessToken: tokValue987654 ")
            append("eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..ZHVtbXlJVi4xMjM0NTY.Y2lwaGVydGV4dF9wYXlsb2Fk.dGFnMTIzNDU2Nzg5MA ")
            append("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPsecretkeymaterial\n-----END EC PRIVATE KEY----- ")
            append("/data/user/0/io.github.sc8z35a.daytool/files/PASS_CAPSULES/secret.BPASS26 ")
            append("/data/user/0/io.github.sc8z35a.daytool/files/secua_z2_audit.jsonl")
        }
        val redacted = CrashRedactor.redact(raw)
        assertFalse(redacted.contains("dXNlcjpwYXNz"))
        assertFalse(redacted.contains("secretKey999"))
        assertFalse(redacted.contains("abc1234567890"))
        assertFalse(redacted.contains("superSecretCamel12345"))
        assertFalse(redacted.contains("tokValue987654"))
        assertFalse(redacted.contains("Y2lwaGVydGV4dF9wYXlsb2Fk"))
        assertFalse(redacted.contains("MHcCAQEEIPsecretkeymaterial"))
        assertFalse(redacted.contains("secret.BPASS26"))
        assertFalse(redacted.contains("secua_z2_audit.jsonl"))
        // Idempotent
        assertEquals(redacted, CrashRedactor.redact(redacted))

        // Huge input cap prevents regex DoS / OOM
        val huge = "A".repeat(700 * 1024)
        val capped = CrashRedactor.redact(huge)
        assertTrue(capped.length < 600 * 1024)
        assertTrue(capped.contains("TRUNCATED"))
    }

    @Test
    fun `C-019 C-027 CrashRecorder handles importance zero, trailing UTF-8 cuts, and UTF-16 surrogates`() {
        val exitZeroImp = CrashRecorder.classifyProcessExit(
            processName = "io.github.sc8z35a.daytool",
            mainPackage = "io.github.sc8z35a.daytool",
            reason = ApplicationExitInfo.REASON_LOW_MEMORY,
            importance = 0,
            description = "lmkd",
        )
        assertFalse("importance == 0 must not be treated as foreground abnormal exit", exitZeroImp.abnormal)

        val exitFg = CrashRecorder.classifyProcessExit(
            processName = "io.github.sc8z35a.daytool",
            mainPackage = "io.github.sc8z35a.daytool",
            reason = ApplicationExitInfo.REASON_LOW_MEMORY,
            importance = 100,
            description = "lmkd",
        )
        assertTrue(exitFg.abnormal)

        // UTF-8 multi-byte character "あ" is 3 bytes (E3 81 82); cutting after 2 bytes must trim back to valid boundary.
        val utf8Full = "abあ".toByteArray(Charsets.UTF_8) // 5 bytes
        val truncated = utf8Full.copyOf(4) // "ab" + E3 81
        assertEquals(2, CrashRecorder.trimTrailingIncompleteUtf8(truncated))
        assertEquals(5, CrashRecorder.trimTrailingIncompleteUtf8(utf8Full))

        // Surrogate-pair safe truncation
        val emoji = "A\uD83D\uDE00B" // length 4; index 1 is high surrogate, index 2 is low surrogate
        val cut = CrashRecorder.safeTakeChars(emoji, 2)
        assertEquals("A", cut)
    }

    @Test
    fun `C-028 C-037 PluginPackageExporter and ExportForegroundService sanitize inputs and format ASCII elapsed time`() {
        assertEquals("application/zip", PluginPackageExporter.mimeTypeFor("  plugin.ZIP  "))
        assertEquals("text/markdown", PluginPackageExporter.mimeTypeFor("  README.MD  "))
        assertFalse(PluginPackageExporter.sanitizeSubject("hello\r\nworld").contains('\n'))
        assertNull(PluginPackageExporter.sanitizeShareText("   \r\n  "))

        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG"))
            // Arabic locale must still format elapsed time with ASCII digits.
            assertEquals("02:05", ExportForegroundService.formatElapsedTime(125))
            assertEquals("00:00", ExportForegroundService.formatElapsedTime(-10))
        } finally {
            Locale.setDefault(prevLocale)
        }
        assertFalse(ExportForegroundService.sanitizeNotifText("line1\nline2\u0000", 64).contains('\n'))
    }

    @Test
    fun `C-039 C-042 PlayIntegrityBridge validates project number and requestHash`() {
        assertNull(PlayIntegrityBridge.parsePositiveProjectNumber("0"))
        assertNull(PlayIntegrityBridge.parsePositiveProjectNumber("-42"))
        assertNull(PlayIntegrityBridge.parsePositiveProjectNumber("not-a-number"))
        assertEquals(123456789L, PlayIntegrityBridge.parsePositiveProjectNumber(" 123456789 "))

        assertNull(PlayIntegrityBridge.sanitizeRequestHash(""))
        assertNull(PlayIntegrityBridge.sanitizeRequestHash("a".repeat(501)))
        assertNull(PlayIntegrityBridge.sanitizeRequestHash("bad\nchar"))
        assertEquals("valid_hash-123", PlayIntegrityBridge.sanitizeRequestHash("  valid_hash-123  "))
    }

    @Test
    fun `C-048 C-057 TeppekiCrypto fixes Turkish locale KDF, strict DER, zero r or s, revocation, DPoP, JWK, and fail-closed pins`() {
        val ikm = ByteArray(32) { (it + 1).toByte() }
        val expectedRoot = TeppekiCrypto.derivePersistentKey(ikm, "AABBCCDD", true, "VERIFIED", "pass-vault")
        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            val derivedTr = TeppekiCrypto.derivePersistentKey(ikm, "AABBCCDD", true, "VERIFIED", "pass-vault")
            assertArrayEquals(expectedRoot, derivedTr)
        } finally {
            Locale.setDefault(prevLocale)
        }

        // Strict DER: reject non-minimal definite length (0x81 0x05 instead of 0x05)
        var nonMinimalCaught = false
        try {
            TeppekiCrypto.readTlv(byteArrayOf(0x04, 0x81.toByte(), 0x01, 0x41), 0, 4)
        } catch (_: IllegalArgumentException) {
            nonMinimalCaught = true
        }
        assertTrue(nonMinimalCaught)

        // Strict DER: reject zero r in ECDSA signature
        var zeroRCaught = false
        try {
            val zeroSig = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01)
            TeppekiCrypto.derSignatureToP1363(zeroSig, 32)
        } catch (_: IllegalArgumentException) {
            zeroRCaught = true
        }
        assertTrue(zeroRCaught)

        // Revocation snapshot ignores empty / "0x" / non-hex tokens
        val parsedRevoked = TeppekiCrypto.parseRevocationSnapshot("0x\n  \nnothex\n0x00ABcd\n")
        assertEquals(setOf("abcd"), parsedRevoked)
        assertFalse(TeppekiCrypto.isCertificateRevoked(listOf("", "0x", "zzzz"), parsedRevoked))
        assertTrue(TeppekiCrypto.isCertificateRevoked(listOf("00abcd"), parsedRevoked))

        // DPoP rejects path traversal, encoded slash, and BiDi/non-ASCII controls; canonicalizeDpopHtu strips query/fragment & default port
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.daytool.example/v1/../admin"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.daytool.example/v1/%2fadmin"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.daytool.example/v1/\u202E"))
        assertEquals(
            "https://api.daytool.example/v1/sync",
            TeppekiCrypto.canonicalizeDpopHtu("HTTPS://API.DAYTOOL.EXAMPLE:443/v1/sync?foo=1#bar"),
        )

        // isProofMessage rejects control/space in deviceId
        val validSha = "a".repeat(64)
        assertFalse(TeppekiCrypto.isProofMessage("daytool-bind-v1\ndev 1\n$validSha"))
        assertFalse(TeppekiCrypto.isProofMessage("daytool-bind-v1\ndev\r1\n$validSha"))
        assertTrue(TeppekiCrypto.isProofMessage("daytool-bind-v1\ndev-1_ok\n$validSha"))

        // ecPublicKeyToJwk rejects POINT_INFINITY
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val validPub = kpg.generateKeyPair().public as ECPublicKey
        assertNotNull(TeppekiCrypto.ecPublicKeyToJwk(validPub)["x"])
        val badPub = object : ECPublicKey by validPub {
            override fun getW(): ECPoint = ECPoint.POINT_INFINITY
        }
        var infinityCaught = false
        try {
            TeppekiCrypto.ecPublicKeyToJwk(badPub)
        } catch (_: IllegalArgumentException) {
            infinityCaught = true
        }
        assertTrue(infinityCaught)

        // AttestationRecord equals/hashCode compares ByteArray by content
        val rec1 = TeppekiCrypto.AttestationRecord(
            attestationVersion = 4,
            securityLevel = TeppekiCrypto.SecurityLevel.STRONG_BOX,
            deviceLocked = true,
            bootState = TeppekiCrypto.BootState.VERIFIED,
            attestationChallenge = byteArrayOf(1, 2, 3),
            applicationPackages = listOf("io.github.sc8z35a.daytool"),
            applicationSignatureDigests = listOf("a".repeat(64)),
        )
        val rec2 = rec1.copy(attestationChallenge = byteArrayOf(1, 2, 3))
        assertEquals(rec1, rec2)
        assertEquals(rec1.hashCode(), rec2.hashCode())

        // Fail-closed on malformed non-blank pin
        assertFalse(
            TeppekiCrypto.matchesApplicationId(
                record = rec1,
                expectedPackage = "io.github.sc8z35a.daytool",
                expectedSigningSha256 = "not-a-valid-64-hex-pin",
            ),
        )
    }

    @Test
    fun `C-058 C-072 SecurityEngine helpers filter proc net states, proxy fallback, negative tracerPid, capture refcount, and bounded stream`() {
        // Ignore TIME_WAIT (06), detect LISTEN (0A) local and ESTABLISHED (01) remote Frida port 0x69A2 (27042)
        val timeWaitOnly = sequenceOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0100007F:69A2 00000000:0000 06 00000000:00000000 00:00000000 00000000  1000        0 12345",
        )
        assertNull(SecurityEngine.parseProcNetTcpForFrida(timeWaitOnly))

        val listenHit = sequenceOf(
            "  sl  local_address rem_address   st",
            "   0: 0100007F:69A2 00000000:0000 0A",
        )
        assertEquals("port:69A2", SecurityEngine.parseProcNetTcpForFrida(listenHit))

        val remoteHit = sequenceOf(
            "  sl  local_address rem_address   st",
            "   0: 0100007F:C350 0100007F:69A3 01",
        )
        assertEquals("remote_port:69A3", SecurityEngine.parseProcNetTcpForFrida(remoteHit))

        // Proxy host fallback when http.proxyHost is empty string
        assertEquals("proxy.corp.local", SecurityEngine.selectActiveProxyHost("   ", "proxy.corp.local"))
        assertEquals("", SecurityEngine.selectActiveProxyHost("", null))

        // Negative native tracerPid error code must not be flagged
        assertEquals(0, SecurityEngine.effectivePositiveTracerPid(-1, 0))
        assertEquals(4321, SecurityEngine.effectivePositiveTracerPid(-1, 4321))
        assertEquals(999, SecurityEngine.effectivePositiveTracerPid(999, 0))

        // Screen capture callback refcount
        SecurityEngine.onScreenCaptureCallbackChanged(true)
        SecurityEngine.onScreenCaptureCallbackChanged(true)
        assertTrue(SecurityEngine.screenCaptureCallbackRegistered.get())
        SecurityEngine.onScreenCaptureCallbackChanged(false)
        assertTrue(SecurityEngine.screenCaptureCallbackRegistered.get())
        SecurityEngine.onScreenCaptureCallbackChanged(false)
        assertFalse(SecurityEngine.screenCaptureCallbackRegistered.get())

        // Bounded stream throws when cap exceeded
        var capExceeded = false
        try {
            SecurityEngine.readStreamBounded(ByteArrayInputStream(ByteArray(100)), 64)
        } catch (_: IllegalStateException) {
            capExceeded = true
        }
        assertTrue(capExceeded)
    }

    @Test
    fun `C-073 C-095 MediaPathPolicy, MediaStoreExporter, NativeVideoPlayerManager, and MediaPickerHandler guards`() {
        // MediaPathPolicy blocks NUL, /proc, /sys, /dev, and symlink dir inside root
        val rootDir = Files.createTempDirectory("daytool_policy_test").toFile()
        try {
            val realSub = File(rootDir, "real").apply { mkdirs() }
            val realFile = File(realSub, "ok.mp4").apply { writeText("ok") }
            val symDir = File(rootDir, "link_dir")
            Files.createSymbolicLink(symDir.toPath(), realSub.toPath())

            // Valid contained file passes
            assertEquals(realFile.canonicalFile, MediaPathPolicy.requireContainedWithin(realFile, listOf(rootDir)))

            // Symlink directory traversal rejected even when pointing inside root
            var symRejected = false
            try {
                MediaPathPolicy.requireContainedWithin(File(symDir, "ok.mp4"), listOf(rootDir))
            } catch (_: SecurityException) {
                symRejected = true
            }
            assertTrue(symRejected)

            // NUL byte rejected
            var nulRejected = false
            try {
                MediaPathPolicy.requireContainedWithin(File(rootDir, "bad\u0000.mp4"), listOf(rootDir))
            } catch (_: SecurityException) {
                nulRejected = true
            }
            assertTrue(nulRejected)

            // /proc/self/environ blocked by requireSafeLocalInput
            var procRejected = false
            try {
                MediaPathPolicy.requireSafeLocalInput(
                    candidate = File("/proc/self/environ"),
                    appPrivateDataRoot = File(rootDir, "data"),
                    allowedPrivateSubdirs = listOf(rootDir),
                )
            } catch (_: SecurityException) {
                procRejected = true
            }
            assertTrue(procRejected)
        } finally {
            rootDir.deleteRecursively()
        }

        // MediaIsolationCoordinator exact process match
        assertTrue(MediaIsolationCoordinator.isExpectedHwWorkerProcess("io.github.sc8z35a.daytool:media_worker", "io.github.sc8z35a.daytool"))
        assertFalse(MediaIsolationCoordinator.isExpectedHwWorkerProcess("io.github.sc8z35a.daytool:media_worker_evil", "io.github.sc8z35a.daytool"))
        assertFalse(MediaIsolationCoordinator.isExpectedHwWorkerProcess("other.pkg:media_worker", "io.github.sc8z35a.daytool"))

        // Rotation & volume sanitization
        assertEquals(270, MediaIsolatedWorkerService.normalizeRotationDegrees(-90))
        assertEquals(90, NativeVideoPlayerManager.normalizeRotation(450))
        assertEquals(1f, NativeVideoPlayerManager.sanitizeVolume(Float.NaN), 0f)
        assertEquals(1f, NativeVideoPlayerManager.sanitizeVolume(Float.POSITIVE_INFINITY), 0f)
        assertEquals(1f, NativeVideoPlayerManager.sanitizeVolume(2.5f), 0f)
        assertEquals(0f, NativeVideoPlayerManager.sanitizeVolume(-0.5f), 0f)

        // MediaStoreExporter BiDi & MIME guards
        val sanitized = MediaStoreExporter.sanitizeDisplayName("clip\u202Egpj.mp4...")
        assertFalse(sanitized.contains('\u202E'))
        assertFalse(sanitized.endsWith("."))
        assertEquals("video/mp4", MediaStoreExporter.sanitizeVideoMimeType("text/html"))
        assertEquals("video/webm", MediaStoreExporter.sanitizeVideoMimeType("VIDEO/WEBM"))

        // MediaPickerHandler Turkish locale & Long overflow safety
        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertEquals("image", MediaPickerHandler.classifyMediaKindStatic("IMAGE/JPEG", "IMG_001.JPG"))
            assertEquals("video", MediaPickerHandler.classifyMediaKindStatic("VIDEO/MP4", "CLIP.MP4"))
        } finally {
            Locale.setDefault(prevLocale)
        }
        assertTrue(MediaPickerHandler.computeRequiredMegabytesCeil(Long.MAX_VALUE) > 0L)
        assertEquals(1L, MediaPickerHandler.computeRequiredMegabytesCeil(1L))
        assertFalse(MediaPickerHandler.computeHasMore(Int.MAX_VALUE, 10, 100))
        assertTrue(MediaPickerHandler.computeHasMore(0, 10, 20))
        assertEquals(270, MediaPickerHandler.normalizeRotation(-90))
    }
}
