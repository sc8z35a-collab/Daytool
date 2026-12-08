package io.github.sc8z35a.daytool

import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.diagnostics.CrashRedactor
import io.github.sc8z35a.daytool.pass.PassVaultChannelHandler
import io.github.sc8z35a.daytool.pass.internal.ClockReading
import io.github.sc8z35a.daytool.pass.internal.LockoutPolicy
import io.github.sc8z35a.daytool.pass.internal.LockoutState
import io.github.sc8z35a.daytool.pass.internal.PassSealedFile
import io.github.sc8z35a.daytool.pass.internal.PassThumbnailer
import io.github.sc8z35a.daytool.pass.internal.PassVaultService
import io.github.sc8z35a.daytool.plugin.PluginPackageExporter
import io.github.sc8z35a.daytool.rocintime.RocinTimeBeaconClient
import io.github.sc8z35a.daytool.rocintime.RocinTimeChannelHandler
import io.github.sc8z35a.daytool.rocintime.RocinTimeForegroundService
import io.github.sc8z35a.daytool.rocintime.RocinTimeGatePolicy
import io.github.sc8z35a.daytool.rocintime.RocinTimeStorageHelper
import io.github.sc8z35a.daytool.security.DeviceBindingKeys
import io.github.sc8z35a.daytool.security.PlayIntegrityBridge
import io.github.sc8z35a.daytool.security.SecurityEngine
import io.github.sc8z35a.daytool.security.TeppekiCrypto
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.nio.file.Files
import java.security.UnrecoverableKeyException

/**
 * Pure-JVM regression suite for 800FIX Project — Agent C Cycle 1 ([C-001]..[C-051]).
 * Covers SecurityEngine, TeppekiCrypto, MainActivity, CrashRecorder/CrashRedactor,
 * DeviceBindingKeys, PlayIntegrityBridge, PluginPackageExporter, PASS vault/media/clock/thumbnailer,
 * RocinTime gate/beacon/storage/channel/FGS, and Android backup/Gradle configuration invariants.
 */
class Fix800AgentCCycle1RegressionTest {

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

    // --- minimal DER helpers for TeppekiCrypto tests ---

    private fun tlv(tag: ByteArray, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len < 0x100 -> {
                out.write(0x81)
                out.write(len)
            }
            else -> {
                out.write(0x82)
                out.write(len ushr 8)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun tag(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }
    private fun seq(vararg parts: ByteArray) = tlv(tag(0x30), parts.fold(ByteArray(0)) { a, p -> a + p })
    private fun derInt(v: Int) = tlv(tag(0x02), byteArrayOf(v.toByte()))
    private fun derEnum(v: Int) = tlv(tag(0x0A), byteArrayOf(v.toByte()))
    private fun octets(bytes: ByteArray) = tlv(tag(0x04), bytes)
    private fun derBool(v: Boolean) = tlv(tag(0x01), byteArrayOf(if (v) 0xFF.toByte() else 0))

    private fun rootOfTrust(locked: Boolean, bootState: Int) =
        tlv(tag(0xBF, 0x85, 0x40), seq(octets(ByteArray(32) { 1 }), derBool(locked), derEnum(bootState), octets(ByteArray(32) { 2 })))

    private fun attestationExt(
        attLevel: Int,
        kmLevel: Int,
        swList: ByteArray = seq(),
        hwList: ByteArray = seq(rootOfTrust(true, 0)),
    ): ByteArray {
        val desc = seq(
            derInt(4),
            derEnum(attLevel),
            derInt(41),
            derEnum(kmLevel),
            octets(ByteArray(16) { 0x42 }),
            octets(ByteArray(0)),
            swList,
            hwList,
        )
        return tlv(tag(0x04), desc)
    }

    // -------------------------------------------------------------------------
    // SecurityEngine / TeppekiCrypto / MainActivity / Diagnostics / Backup / Gradle
    // -------------------------------------------------------------------------

    @Test
    fun `C-001 SecurityEngine reserves all internal HMAC oracle domains`() {
        assertTrue(SecurityEngine.isReservedInternalHmacPayload("SECUA-Z2-AUDIT-HMAC-KEY-v1:123"))
        assertTrue(SecurityEngine.isReservedInternalHmacPayload("secua_audit_seq:42"))
        assertTrue(SecurityEngine.isReservedInternalHmacPayload("daytool-ks-probe-abc"))
        assertTrue(SecurityEngine.isReservedInternalHmacPayload("io.github.sc8z35a.daytool|sig|pin|1"))
        assertTrue(SecurityEngine.isReservedInternalHmacPayload("com.custom.pkg|seal", packageName = "com.custom.pkg"))
        assertFalse(SecurityEngine.isReservedInternalHmacPayload("daytool-local-prefs-v2:1:{}"))
        assertFalse(SecurityEngine.isReservedInternalHmacPayload("user-app-payload"))
    }

    @Test
    fun `C-002 SecurityEngine computePostureTrustTier enforces lockdown and severity degradation`() {
        assertEquals(
            "tier_a",
            SecurityEngine.computePostureTrustTier(
                installerChannel = "google_play",
                matchesExpectedPin = true,
                playConfigured = true,
                hwTrusted = true,
                overallSeverity = "safe",
                criticalLatched = false,
                isDebugBuild = false,
            ),
        )
        assertEquals(
            "tier_d",
            SecurityEngine.computePostureTrustTier(
                installerChannel = "google_play",
                matchesExpectedPin = true,
                playConfigured = true,
                hwTrusted = true,
                overallSeverity = "safe",
                criticalLatched = true,
                isDebugBuild = false,
            ),
        )
        assertEquals(
            "tier_c",
            SecurityEngine.computePostureTrustTier(
                installerChannel = "google_play",
                matchesExpectedPin = true,
                playConfigured = true,
                hwTrusted = true,
                overallSeverity = "warning",
                criticalLatched = false,
                isDebugBuild = false,
            ),
        )
        assertEquals(
            "tier_d",
            SecurityEngine.computePostureTrustTier(
                installerChannel = "google_play",
                matchesExpectedPin = true,
                playConfigured = true,
                hwTrusted = true,
                overallSeverity = "critical",
                criticalLatched = false,
                isDebugBuild = false,
            ),
        )
        assertEquals(
            "tier_c",
            SecurityEngine.computePostureTrustTier(
                installerChannel = "google_play",
                matchesExpectedPin = true,
                playConfigured = true,
                hwTrusted = false,
                overallSeverity = "safe",
                criticalLatched = false,
                isDebugBuild = false,
            ),
        )
    }

    @Test
    fun `C-003 C-004 TeppekiCrypto enforces keymasterSecurityLevel, strict DER, duplicate tags, and Tag 709`() {
        // Software Keymaster (0) with TEE attestation (1) must NOT be considered hardware-backed
        val hybrid = TeppekiCrypto.parseAttestation(attestationExt(attLevel = 1, kmLevel = 0))
        assertNotNull(hybrid)
        assertEquals(TeppekiCrypto.SecurityLevel.SOFTWARE, hybrid!!.keymasterSecurityLevel)
        assertFalse("Hybrid TEE-attestation / SOFTWARE-keymaster must fail hardware-backed check", hybrid.isHardwareBacked)

        // Both TEE (1) -> hardware-backed
        val realTee = TeppekiCrypto.parseAttestation(attestationExt(attLevel = 1, kmLevel = 1))
        assertNotNull(realTee)
        assertTrue(realTee!!.isHardwareBacked)

        // Duplicate Tag [704] RootOfTrust in hardwareEnforced must be rejected
        val dupRoot = seq(rootOfTrust(true, 0), rootOfTrust(false, 2))
        assertNull("Duplicate authorization tag must be rejected", TeppekiCrypto.parseAttestation(attestationExt(1, 1, hwList = dupRoot)))

        // Tag [709] attestationApplicationId placed in hardwareEnforced (instead of softwareEnforced) must be rejected
        val tag709Bytes = tlv(tag(0xBF, 0x85, 0x45), octets(seq(tlv(tag(0x31), seq(octets("io.github.sc8z35a.daytool".toByteArray()), derInt(1))), tlv(tag(0x31), octets(ByteArray(32))))))
        assertNull("Misplaced Tag 709 in hardwareEnforced must be rejected", TeppekiCrypto.parseAttestation(attestationExt(1, 1, hwList = seq(rootOfTrust(true, 0), tag709Bytes))))

        // Non-canonical INTEGER (redundant leading 0x00) in attestationVersion must be rejected
        val nonCanonicalDesc = seq(
            tlv(tag(0x02), byteArrayOf(0x00, 0x04)),
            derEnum(1),
            derInt(41),
            derEnum(1),
            octets(ByteArray(16) { 1 }),
            octets(ByteArray(0)),
            seq(),
            seq(rootOfTrust(true, 0)),
        )
        assertNull("Non-canonical DER integer must be rejected", TeppekiCrypto.parseAttestation(tlv(tag(0x04), nonCanonicalDesc)))

        // Non-canonical BOOLEAN (0x01 instead of 0xFF) in RootOfTrust must be rejected
        val badBoolRot = tlv(tag(0xBF, 0x85, 0x40), seq(octets(ByteArray(32)), tlv(tag(0x01), byteArrayOf(0x01)), derEnum(0), octets(ByteArray(32))))
        assertNull("Non-DER boolean 0x01 must be rejected", TeppekiCrypto.parseAttestation(attestationExt(1, 1, hwList = seq(badBoolRot))))
    }

    @Test
    fun `C-005 SecurityEngine resolveIntegrityKdfContext falls back to boot properties when attestation absent`() {
        val (lockedGreen, stateGreen) = SecurityEngine.resolveIntegrityKdfContext(
            hw = null,
            bootProps = mapOf("ro.boot.verifiedbootstate" to "green", "ro.boot.flash.locked" to "1"),
        )
        assertTrue(lockedGreen)
        assertEquals("VERIFIED", stateGreen)

        val (lockedOrange, stateOrange) = SecurityEngine.resolveIntegrityKdfContext(
            hw = null,
            bootProps = mapOf("ro.boot.verifiedbootstate" to "orange", "ro.boot.flash.locked" to "0"),
        )
        assertFalse(lockedOrange)
        assertEquals("UNVERIFIED", stateOrange)
    }

    @Test
    fun `C-006 SecurityEngine ScreenProtectionPolicy enforces owner-keyed FLAG_SECURE and lockdown latch`() {
        val policy = SecurityEngine.Companion.ScreenProtectionPolicy()
        assertFalse(policy.isProtected(lockdownActive = false))
        assertTrue(policy.setOwner("pass", enabled = true, lockdownActive = false))
        assertTrue(policy.setOwner("rocintime", enabled = true, lockdownActive = false))
        // Releasing rocintime MUST NOT clear FLAG_SECURE while pass still owns it
        assertTrue(policy.setOwner("rocintime", enabled = false, lockdownActive = false))
        assertTrue(policy.isProtected(lockdownActive = false))
        // Releasing pass with no lockdown clears protection
        assertFalse(policy.setOwner("pass", enabled = false, lockdownActive = false))
        // Critical lockdown overrides all owners
        assertTrue(policy.setOwner("main", enabled = false, lockdownActive = true))
        assertTrue(policy.isProtected(lockdownActive = true))
    }

    @Test
    fun `C-008 C-009 C-011 SecurityEngine native probe error, canonical local_prefs JSON, and ROOT_DEX_REGEX`() {
        val nativeErrJson = JSONObject().put("errors", JSONArray().put("maps unreadable").put("mountinfo unreadable"))
        assertEquals("maps unreadable", SecurityEngine.findNativeProbeError(nativeErrJson, nativeAvailable = true, "maps"))
        assertEquals("mountinfo unreadable", SecurityEngine.findNativeProbeError(nativeErrJson, nativeAvailable = true, "mountinfo"))
        assertNull(SecurityEngine.findNativeProbeError(nativeErrJson, nativeAvailable = true, "status"))
        assertEquals("native_probe_failed", SecurityEngine.findNativeProbeError(null, nativeAvailable = true, "maps"))

        // Canonical local_prefs payload sorts nested keys recursively without escaping '/'
        val payload = JSONObject()
            .put("z", "a/b")
            .put("a", JSONObject().put("y", 2).put("x", 1))
        assertEquals(
            """daytool-local-prefs-v2:7:{"a":{"x":1,"y":2},"z":"a/b"}""",
            SecurityEngine.buildLocalPrefsCanonicalPayload(7L, payload),
        )

        // ROOT_DEX_REGEX matches classes.dex, classes2.dex, classes10.dex, rejects classes0.dex / classes1.dex / classes02.dex
        assertTrue(SecurityEngine.ROOT_DEX_REGEX.matches("classes.dex"))
        assertTrue(SecurityEngine.ROOT_DEX_REGEX.matches("classes2.dex"))
        assertTrue(SecurityEngine.ROOT_DEX_REGEX.matches("classes10.dex"))
        assertFalse(SecurityEngine.ROOT_DEX_REGEX.matches("classes0.dex"))
        assertFalse(SecurityEngine.ROOT_DEX_REGEX.matches("classes1.dex"))
        assertFalse(SecurityEngine.ROOT_DEX_REGEX.matches("classes02.dex"))
    }

    @Test
    fun `C-012 C-013 backup XMLs exclude external domain and build gradle hardens release signing`() {
        val root = findRepoRoot()
        val backupRules = File(root, "app/android/app/src/main/res/xml/backup_rules.xml").readText()
        assertTrue(backupRules.contains("""<exclude domain="external" path="." />"""))

        val extractionRules = File(root, "app/android/app/src/main/res/xml/data_extraction_rules.xml").readText()
        val extExcludeCount = Regex("""<exclude\s+domain="external"\s+path="\."\s*/>""").findAll(extractionRules).count()
        assertEquals("Both cloud-backup and device-transfer must exclude external domain", 2, extExcludeCount)

        val gradle = File(root, "app/android/app/build.gradle.kts").readText()
        assertTrue(gradle.contains("gradle.taskGraph.whenReady"))
        assertTrue(gradle.contains("DAYTOOL_EXPECTED_SIGNING_SHA256"))
    }

    @Test
    fun `C-014 CrashRedactor redacts truncated PEM, URL credentials, multi-cookies, non-Bearer auth, and hyphenated secrets`() {
        val sample = """
            -----BEGIN PRIVATE KEY-----
            MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQ
            url=https://alice:s3cr3tPass@example.com/path
            Cookie: sid=abc123; csrf=xyz987
            Authorization: Digest username="bob", response="deadbeef"
            x-api-key: super-secret-key-999
            {"api-token":"tok\"val","other":"ok"}
            /data/user/0/io.github.sc8z35a.daytool/files/pass_vault/vault.db
        """.trimIndent()
        val redacted = CrashRedactor.redact(sample)
        assertFalse(redacted.contains("MIIEvgIBADAN"))
        assertFalse(redacted.contains("s3cr3tPass"))
        assertFalse(redacted.contains("abc123"))
        assertFalse(redacted.contains("xyz987"))
        assertFalse(redacted.contains("deadbeef"))
        assertFalse(redacted.contains("super-secret-key-999"))
        assertFalse(redacted.contains("tok\\\"val"))
        assertFalse(redacted.contains("pass_vault/vault.db"))
        assertTrue(redacted.contains("other"))
    }

    @Test
    fun `C-015 C-016 C-017 CrashRecorder scopes temp cleanup, bounds stack traces, and rejects symlinks`() {
        assertTrue(CrashRecorder.isOwnedRootTempFile("last_crash.txt.1234.tmp"))
        assertTrue(CrashRecorder.isOwnedRootTempFile("non_fatal_log.txt.tmp"))
        assertFalse(CrashRecorder.isOwnedRootTempFile("third_party.tmp"))
        assertFalse(CrashRecorder.isOwnedRootTempFile("unrelated.jsonl.tmp"))

        val deep = RuntimeException("boom")
        val trace = CrashRecorder.stackTraceOf(deep)
        assertTrue(trace.length <= 16_500)

        val tmpDir = Files.createTempDirectory("daytool_crash_test").toFile()
        try {
            val realFile = File(tmpDir, "target.txt").apply { writeText("{\"a\":1}\n") }
            val sym = File(tmpDir, "link.jsonl")
            Files.createSymbolicLink(sym.toPath(), realFile.toPath())
            assertTrue(CrashRecorder.isSymbolicLinkSafe(sym))
            assertFalse(CrashRecorder.isSymbolicLinkSafe(realFile))
            assertTrue(
                "Symlink pending exits file must be refused fail-closed",
                CrashRecorder.drainPendingExitsFromFile(sym).isEmpty(),
            )
            // Dangling symlink must still be detected as a symlink
            val dangling = File(tmpDir, "dangling.jsonl")
            Files.createSymbolicLink(dangling.toPath(), File(tmpDir, "does_not_exist").toPath())
            assertTrue(CrashRecorder.isSymbolicLinkSafe(dangling))
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `C-018 MainActivity safeIntFromNumber and sanitizeVolume reject NaN and Infinity`() {
        assertEquals(7, ChannelNumberSanitizer.safeIntFromNumber(Double.NaN, 7))
        assertEquals(7, ChannelNumberSanitizer.safeIntFromNumber(Double.POSITIVE_INFINITY, 7))
        assertEquals(7, ChannelNumberSanitizer.safeIntFromNumber(Float.NEGATIVE_INFINITY, 7))
        assertEquals(42, ChannelNumberSanitizer.safeIntFromNumber(42.9, 7))
        assertNull(ChannelNumberSanitizer.safeNullableIntFromNumber(Double.NaN))
        assertNull(ChannelNumberSanitizer.safeNullableIntFromNumber(Double.POSITIVE_INFINITY))
        assertEquals(12, ChannelNumberSanitizer.safeNullableIntFromNumber(12L))
        assertEquals(1f, ChannelNumberSanitizer.sanitizeVolume(Double.NaN), 0f)
        assertEquals(1f, ChannelNumberSanitizer.sanitizeVolume(Double.POSITIVE_INFINITY), 0f)
        assertEquals(0f, ChannelNumberSanitizer.sanitizeVolume(-5.0), 0f)
        assertEquals(1f, ChannelNumberSanitizer.sanitizeVolume(5.0), 0f)
        assertEquals(0.5f, ChannelNumberSanitizer.sanitizeVolume(0.5), 1e-6f)
    }

    @Test
    fun `C-022 C-023 C-024 C-026 DeviceBindingKeys, PlayIntegrityBridge, PluginPackageExporter, DPoP HTU`() {
        assertTrue(DeviceBindingKeys.shouldDeleteCorruptKey(UnrecoverableKeyException("corrupt")))
        assertTrue(DeviceBindingKeys.shouldDeleteCorruptKey(RuntimeException("wrap", UnrecoverableKeyException("inner"))))
        assertFalse(DeviceBindingKeys.shouldDeleteCorruptKey(IllegalStateException("KeyStore daemon temporarily unavailable")))

        assertTrue(PlayIntegrityBridge.shouldRetryTokenFailure(failedNonCanceled = true, budgetLeftMs = 5_000L))
        assertFalse(PlayIntegrityBridge.shouldRetryTokenFailure(failedNonCanceled = false, budgetLeftMs = 5_000L))
        assertFalse(PlayIntegrityBridge.shouldRetryTokenFailure(failedNonCanceled = true, budgetLeftMs = 100L))

        val (selWithId, argsWithId) = PluginPackageExporter.buildPreviousCopySelection("a.daytool", excludeRowId = 99L)
        assertTrue(selWithId.contains("!=?"))
        assertEquals(4, argsWithId.size)
        assertEquals("99", argsWithId[3])

        // DPoP HTU must reject encoded dot-segments (%2e), double-encoding (%25), and invalid percent escapes
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/%2e%2e/admin"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/%252e%252e/admin"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/%ZZ/path"))
        assertTrue(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/v1/token"))
    }

    // -------------------------------------------------------------------------
    // PASS Vault / Media / Clock / Thumbnailer / ChannelHandler
    // -------------------------------------------------------------------------

    @Test
    fun `C-034 C-039 C-040 C-043 C-044 PASS tamper head, handoff, symlink store, lockout overflow, thumbnail clamp`() {
        // C-034: computeClearedTamperLogHead preserves log head unless actually quarantined
        assertEquals(12L to "abcd", PassVaultService.computeClearedTamperLogHead(12L, "abcd", quarantined = false))
        assertEquals(0L to "", PassVaultService.computeClearedTamperLogHead(12L, "abcd", quarantined = true))

        // C-039: 3-state MainThreadHandoff guarantees exclusive completion vs cancellation
        val h1 = PassVaultChannelHandler.Companion.MainThreadHandoff()
        assertTrue(h1.isPending())
        assertTrue(h1.tryComplete())
        assertTrue(h1.isCompleted())
        assertFalse(h1.tryCancel())

        val h2 = PassVaultChannelHandler.Companion.MainThreadHandoff()
        assertTrue(h2.tryCancel())
        assertFalse(h2.tryComplete())
        assertFalse(h2.isCompleted())

        // C-040: PassSealedFile rejects symlinks (including dangling symlinks)
        val tmpDir = Files.createTempDirectory("daytool_pass_sym").toFile()
        try {
            val secret = File(tmpDir, "secret.bin").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val link = File(tmpDir, "link.bin")
            Files.createSymbolicLink(link.toPath(), secret.toPath())
            assertTrue(PassSealedFile.isSymlinkSafe(link))
            assertNull(PassSealedFile.readBounded(link, 1024))

            val dangling = File(tmpDir, "dangling.bin")
            Files.createSymbolicLink(dangling.toPath(), File(tmpDir, "missing").toPath())
            assertTrue(PassSealedFile.isSymlinkSafe(dangling))
        } finally {
            tmpDir.deleteRecursively()
        }

        // C-043: LockoutPolicy subtraction overflow safety & saturating lockout progression
        val huge = LockoutState(
            failCount = 5,
            lockouts = 1,
            untilElapsedMs = Long.MAX_VALUE - 500L,
            lockoutBootCount = 1,
            remainingAtLastCheckMs = 60_000L,
            lastElapsedMs = -1_000L,
            lastBootCount = 1,
        )
        val (rem, _) = LockoutPolicy.remaining(huge, ClockReading(elapsedMs = 1_000L, bootCount = 1, wallMs = 0L))
        assertTrue("Lockout remaining must not wrap negative", rem >= 0L)

        // C-044: PassThumbnailer.computeScaledDimensions clamps BOTH axes strictly to 1..maxEdge
        val (w1, h1d) = PassThumbnailer.computeScaledDimensions(10_000, 10, maxEdge = 512)
        assertTrue(w1 in 1..512)
        assertTrue(h1d in 1..512)
        val (w2, h2d) = PassThumbnailer.computeScaledDimensions(10, 10_000, maxEdge = 512)
        assertTrue(w2 in 1..512)
        assertTrue(h2d in 1..512)
        val (w3, h3d) = PassThumbnailer.computeScaledDimensions(512, 512, maxEdge = 512)
        assertEquals(512, w3)
        assertEquals(512, h3d)
    }

    // -------------------------------------------------------------------------
    // RocinTime Gate / Beacon / Storage / Channel / FGS
    // -------------------------------------------------------------------------

    @Test
    fun `C-027 C-028 C-029 C-030 C-048 C-051 RocinTime quorum, IPv6 SSRF, UTF-8 names, authority, FGS text`() {
        // C-027: validateQuorumRoundForSeal fails closed when unverified, mismatched, expired, or clock rolled back
        val vq = RocinTimeChannelHandler.VerifiedQuorum(round = 100_000L, elapsedMs = 10_000L)
        assertTrue(RocinTimeChannelHandler.validateQuorumRoundForSeal(100_000L, vq, nowElapsedMs = 20_000L))
        assertFalse(RocinTimeChannelHandler.validateQuorumRoundForSeal(100_000L, null, nowElapsedMs = 20_000L))
        assertFalse(RocinTimeChannelHandler.validateQuorumRoundForSeal(100_001L, vq, nowElapsedMs = 20_000L))
        assertFalse(RocinTimeChannelHandler.validateQuorumRoundForSeal(100_000L, vq, nowElapsedMs = 9_999L))
        assertFalse(RocinTimeChannelHandler.validateQuorumRoundForSeal(100_000L, vq, nowElapsedMs = 10_000L + 31L * 60_000L))

        // C-028: isForbiddenInternalAuthority fails closed on blank ownPackage, '@', ':', controls
        assertTrue(RocinTimeStorageHelper.isForbiddenInternalAuthority("com.example.provider", ""))
        assertTrue(RocinTimeStorageHelper.isForbiddenInternalAuthority("user@com.example.provider", "io.github.sc8z35a.daytool"))
        assertTrue(RocinTimeStorageHelper.isForbiddenInternalAuthority("com.example:8080", "io.github.sc8z35a.daytool"))
        assertTrue(RocinTimeStorageHelper.isForbiddenInternalAuthority("io.github.sc8z35a.daytool.fileprovider", "io.github.sc8z35a.daytool"))
        assertFalse(RocinTimeStorageHelper.isForbiddenInternalAuthority("com.android.providers.media.documents", "io.github.sc8z35a.daytool"))

        // C-029: selectAgreeingCluster overflow-safe sliding window + highest-round tie-break
        val obs = listOf(
            RocinTimeBeaconClient.BeaconObservation("https://r1.example", 100L, "aa"),
            RocinTimeBeaconClient.BeaconObservation("https://r2.example", 101L, "bb"),
            RocinTimeBeaconClient.BeaconObservation("https://r3.example", 200L, "cc"),
            RocinTimeBeaconClient.BeaconObservation("https://r4.example", 201L, "dd"),
        )
        val best = RocinTimeBeaconClient.selectAgreeingCluster(obs)
        assertEquals(2, best.size)
        assertTrue(best.all { it.round >= 200L })

        val extreme = listOf(
            RocinTimeBeaconClient.BeaconObservation("https://r1.example", Long.MAX_VALUE - 1L, "aa"),
            RocinTimeBeaconClient.BeaconObservation("https://r2.example", Long.MAX_VALUE, "bb"),
            RocinTimeBeaconClient.BeaconObservation("https://r3.example", 1L, "cc"),
        )
        val bestExtreme = RocinTimeBeaconClient.selectAgreeingCluster(extreme)
        assertEquals(2, bestExtreme.size)
        assertTrue(bestExtreme.all { it.round >= Long.MAX_VALUE - 1L })

        // C-030: IPv6 NAT64, 6to4, Teredo, documentation, discard, deprecated site-local, and trailing ?/# blocked
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("64:ff9b::127.0.0.1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("64:ff9b:1::10.0.0.1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("2002:7f00:0001::1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("2001:0000:4136:e378::1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("2001:db8::1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("100::1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("fec0::1")))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh/latest?"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh/latest#"))

        // C-048: RocinTimeForegroundService sanitizes control characters and bounds length
        val sanitized = RocinTimeForegroundService.sanitizeNotifText("hello\u0000\nworld\r\t" + "x".repeat(300), 120)
        assertEquals(120, sanitized.length)
        assertFalse(sanitized.contains('\u0000'))
        assertFalse(sanitized.contains('\n'))

        // C-051: UTF-8 byte-bounded leaf names & deduplication never exceed filesystem NAME_MAX (255 bytes)
        val japaneseLong = "あ".repeat(120) + ".jpg"
        val sanitizedLeaf = RocinTimeStorageHelper.sanitizeLeafName(japaneseLong)
        assertTrue(sanitizedLeaf.toByteArray(Charsets.UTF_8).size <= RocinTimeStorageHelper.MAX_LEAF_UTF8_BYTES)
        val used = HashSet<String>()
        val first = RocinTimeChannelHandler.deduplicateEntryName(japaneseLong, used)
        val second = RocinTimeChannelHandler.deduplicateEntryName(japaneseLong, used)
        assertTrue(first.toByteArray(Charsets.UTF_8).size <= RocinTimeStorageHelper.MAX_LEAF_UTF8_BYTES)
        assertTrue(second.toByteArray(Charsets.UTF_8).size <= RocinTimeStorageHelper.MAX_LEAF_UTF8_BYTES)
        assertFalse(first.equals(second, ignoreCase = true))
        assertFalse(RocinTimeChannelHandler.isSafeExtractedLeafName("あ".repeat(90))) // 270 UTF-8 bytes > 255
        assertTrue(RocinTimeChannelHandler.isSafeExtractedLeafName("photo_2036.jpg"))
    }
}
