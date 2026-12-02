package io.github.sc8z35a.daytool.security

import io.github.sc8z35a.daytool.diagnostics.CrashRedactor
import io.github.sc8z35a.daytool.media.MediaPathPolicy
import io.github.sc8z35a.daytool.media.MediaStoreExporter
import io.github.sc8z35a.daytool.plugin.PluginPackageExporter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.Base64

/**
 * Cycle 1 (BAG 500 FIX - Agent C) regression tests verifying security, parser,
 * path-boundary, and redaction fixes across Core / Diagnostics / Media / Plugin / Security.
 */
class Cycle1RegressionTest {

    @Test
    fun crashRedactorHandlesQuotedSecretsBasicAuthTrailingDashJwtAndIsIdempotent() {
        val json = """{"password": "MyPassword123", "Authorization": "Basic dXNlcjpzZWNyZXQ=", "ok": true}"""
        val redactedJson = CrashRedactor.redact(json)
        assertFalse(redactedJson.contains("MyPassword123"))
        assertFalse(redactedJson.contains("dXNlcjpzZWNyZXQ="))
        assertTrue(redactedJson.contains(""""password": "[REDACTED_SECRET]""""))
        assertTrue(redactedJson.contains("[REDACTED_TOKEN]"))
        assertTrue(redactedJson.contains(""""ok": true"""))

        // Idempotency: repeated redaction must not accumulate trailing ']'
        assertEquals(redactedJson, CrashRedactor.redact(redactedJson))

        // Escaped quotes inside secret value and JSON-escaped payload
        val escaped = """password="my\"SuperSecret999" {\"token\":\"EscapedSecret777\"}"""
        val redactedEscaped = CrashRedactor.redact(escaped)
        assertFalse(redactedEscaped.contains("SuperSecret999"))
        assertFalse(redactedEscaped.contains("EscapedSecret777"))
        assertEquals(redactedEscaped, CrashRedactor.redact(redactedEscaped))

        // JWT ending with '-' (non-word base64url character) must still be redacted
        val trailingDashJwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcde-"
        val redactedJwt = CrashRedactor.redact("jwt=$trailingDashJwt done")
        assertFalse(redactedJwt.contains("eyJhbGciOi"))
        assertFalse(redactedJwt.contains("abcde-"))
        assertTrue(redactedJwt.contains("[REDACTED_JWT]"))
    }

    @Test
    fun mediaPathPolicyRejectsDanglingSymlinkEscape() {
        val tempRoot = Files.createTempDirectory("daytool_dangling_symlink_test_").toFile()
        try {
            val cacheDir = File(tempRoot, "cache").apply { mkdirs() }
            val filesDir = File(tempRoot, "files").apply { mkdirs() }
            val nonExistentTarget = File(filesDir, "future_evil.png")
            val danglingLink = File(cacheDir, "out.png")
            Files.createSymbolicLink(danglingLink.toPath(), nonExistentTarget.toPath())

            try {
                MediaPathPolicy.requireContainedWithin(danglingLink, listOf(cacheDir))
                fail("expected SecurityException for dangling symlink inside cacheDir")
            } catch (_: SecurityException) {
                // Expected
            }
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun pluginAndMediaStoreSanitizersBlockTraversalAndDotfiles() {
        assertEquals("android-play-forge.zip", PluginPackageExporter.sanitizeFileName(".hidden.zip"))
        assertEquals("android-play-forge.zip", PluginPackageExporter.sanitizeFileName("-flag.zip"))
        assertEquals("android-play-forge.zip", PluginPackageExporter.sanitizeFileName("../evil.zip"))
        assertEquals("release-v1.zip", PluginPackageExporter.sanitizeFileName("release-v1.zip"))

        assertEquals("evil.mp4", MediaStoreExporter.sanitizeDisplayName("../../Download/evil.mp4"))
        assertEquals("b.mp4", MediaStoreExporter.sanitizeDisplayName("a\\..\\b.mp4"))
        assertEquals("DAYTOOL_export.mp4", MediaStoreExporter.sanitizeDisplayName(".."))
        assertEquals("DAYTOOL_export.mp4", MediaStoreExporter.sanitizeDisplayName("   \u0000  "))
        assertEquals("clip.mp4", MediaStoreExporter.sanitizeDisplayName(".clip.mp4"))
    }

    @Test
    fun teppekiBase64UrlNoPadMatchesJavaBase64ForAllBytePatterns() {
        val patterns = listOf(
            ByteArray(0),
            byteArrayOf(0x00),
            byteArrayOf(0xFF.toByte()),
            byteArrayOf(0xFB.toByte(), 0xFF.toByte()),
            ByteArray(32) { (it * 7 + 3).toByte() },
            ByteArray(63) { (0xFF - it).toByte() },
            ByteArray(64) { it.toByte() },
        )
        for (bytes in patterns) {
            val expected = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
            assertEquals(expected, TeppekiCrypto.base64UrlNoPad(bytes))
        }
    }

    @Test
    fun teppekiDpopRejectsAuthoritySpoofingEmptyHostAndControlChars() {
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://"))
        assertFalse(
            TeppekiCrypto.isValidDpopRequest(
                "POST",
                "http://localhost:@evil.com/v1/sync",
                allowInsecureLocalhost = true,
            ),
        )
        assertFalse(
            TeppekiCrypto.isValidDpopRequest(
                "POST",
                "http://127.0.0.1:@evil.com/v1/sync",
                allowInsecureLocalhost = true,
            ),
        )
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://user:pass@api.example.com/v1/sync"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/v1/sync\u0000"))
        assertTrue(
            TeppekiCrypto.isValidDpopRequest(
                "POST",
                "http://localhost:8787/v1/sync",
                allowInsecureLocalhost = true,
            ),
        )
    }

    @Test
    fun teppekiRejectsEmptyBooleanMalformedDerSigAndOobReadTlv() {
        // Minimal attestation extension containing a 0-length BOOLEAN (01 00) inside RootOfTrust
        fun tlv(tag: ByteArray, content: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(tag)
            val len = content.size
            if (len < 0x80) {
                out.write(len)
            } else {
                out.write(0x81)
                out.write(len)
            }
            out.write(content)
            return out.toByteArray()
        }
        fun seq(vararg parts: ByteArray) = tlv(byteArrayOf(0x30), parts.fold(ByteArray(0)) { a, p -> a + p })
        val zeroLenBool = byteArrayOf(0x01, 0x00)
        val rot = tlv(
            byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x40),
            seq(tlv(byteArrayOf(0x04), ByteArray(32)), zeroLenBool, tlv(byteArrayOf(0x0A), byteArrayOf(0))),
        )
        val ext = tlv(
            byteArrayOf(0x04),
            seq(
                tlv(byteArrayOf(0x02), byteArrayOf(4)),
                tlv(byteArrayOf(0x0A), byteArrayOf(1)),
                tlv(byteArrayOf(0x02), byteArrayOf(41)),
                tlv(byteArrayOf(0x0A), byteArrayOf(1)),
                tlv(byteArrayOf(0x04), ByteArray(16)),
                tlv(byteArrayOf(0x04), ByteArray(0)),
                seq(),
                seq(rot),
            ),
        )
        assertNull(TeppekiCrypto.parseAttestation(ext))

        // 0-length INTEGERs in ECDSA DER signature must throw IllegalArgumentException
        for (bad in listOf(
            byteArrayOf(0x30, 0x04, 0x02, 0x00, 0x02, 0x00), // empty r, s
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x80.toByte(), 0x02, 0x01, 0x01), // negative r
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00), // trailing garbage
        )) {
            try {
                TeppekiCrypto.derSignatureToP1363(bad)
                fail("expected IllegalArgumentException for malformed DER signature")
            } catch (_: IllegalArgumentException) {
                // Expected
            }
        }

        // readTlv bounds validation must throw IllegalArgumentException, never ArrayIndexOutOfBoundsException
        try {
            TeppekiCrypto.readTlv(byteArrayOf(0x02, 0x01, 0x01), -1)
            fail("expected IllegalArgumentException for negative offset")
        } catch (_: IllegalArgumentException) {}
        try {
            TeppekiCrypto.readTlv(byteArrayOf(0x02, 0x01, 0x01), 0, 10)
            fail("expected IllegalArgumentException for limit > size")
        } catch (_: IllegalArgumentException) {}
    }

    @Test
    fun teppekiAttestationTrustMatchesAppIdRevocationAndUtf8Domain() {
        // Tag 709 with matching package but empty signature digests must fail when expectedSigningSha256 is supplied
        val recordWithoutSigDigest = TeppekiCrypto.AttestationRecord(
            attestationVersion = 4,
            securityLevel = TeppekiCrypto.SecurityLevel.TRUSTED_ENVIRONMENT,
            deviceLocked = true,
            bootState = TeppekiCrypto.BootState.VERIFIED,
            applicationPackages = listOf("io.github.sc8z35a.daytool"),
            applicationSignatureDigests = emptyList(),
        )
        assertFalse(
            TeppekiCrypto.matchesApplicationId(
                record = recordWithoutSigDigest,
                expectedPackage = "io.github.sc8z35a.daytool",
                expectedSigningSha256 = "ab".repeat(32),
                requirePresent = true,
            ),
        )

        // Fail-closed evaluateAttestationTrust on single-cert attested chain or broken/revoked chain without record
        val singleCert = TeppekiCrypto.evaluateAttestationTrust(
            record = recordWithoutSigDigest,
            chain = null,
            challengeMatched = true,
            appIdMatched = true,
            revoked = false,
        )
        assertEquals("critical", singleCert.severity)
        assertFalse(singleCert.chainTrusted)

        val brokenWithoutRecord = TeppekiCrypto.evaluateAttestationTrust(
            record = null,
            chain = TeppekiCrypto.ChainStatus.INVALID,
            challengeMatched = false,
            appIdMatched = false,
            revoked = false,
        )
        assertEquals("critical", brokenWithoutRecord.severity)

        val revokedWithoutRecord = TeppekiCrypto.evaluateAttestationTrust(
            record = null,
            chain = null,
            challengeMatched = false,
            appIdMatched = false,
            revoked = true,
        )
        assertEquals("critical", revokedWithoutRecord.severity)

        // Revocation normalization strips 0x, colons, spaces, inline comments, and leading zeros
        val revoked = TeppekiCrypto.parseRevocationSnapshot("  0x00AB:CD # test comment\n")
        assertTrue(TeppekiCrypto.isCertificateRevoked(listOf("abcd"), revoked))
        assertTrue(TeppekiCrypto.isCertificateRevoked(listOf("00:ab:cd"), revoked))

        // Multi-byte UTF-8 domain > 128 bytes must be rejected to match Rust integrity_kdf.rs
        val multiByteDomain = "あ".repeat(43) // 43 chars = 129 UTF-8 bytes
        try {
            TeppekiCrypto.derivePersistentKey(ByteArray(32) { 1 }, "aa".repeat(32), true, "VERIFIED", multiByteDomain)
            fail("expected IllegalArgumentException for UTF-8 domain > 128 bytes")
        } catch (_: IllegalArgumentException) {}
    }
}
