package io.github.sc8z35a.daytool.security

import io.github.sc8z35a.daytool.diagnostics.CrashRedactor
import io.github.sc8z35a.daytool.media.MediaPathPolicy
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

class SecuaZ2Phase2Test {

    @Test
    fun crashRedactorStripsSecretsTokensEmailsAndPassPaths() {
        val raw = """
            java.lang.IllegalStateException: Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig_part_here
            DPoP eyJhbGciOiJFUzI1NiJ9.eyJodG0iOiJQT1NUIn0.dpop_sig_123456
            user=alice.smith@example.com
            refresh_token=superSecretRefresh999 password:MyPassword123
            key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
            path=/data/user/0/io.github.sc8z35a.daytool/files/pass_vault/vault.hdr
            at io.github.sc8z35a.daytool.MainActivity.onCreate(MainActivity.kt:42)
        """.trimIndent()

        val redacted = CrashRedactor.redact(raw)
        assertFalse(redacted.contains("eyJhbGciOi"))
        assertFalse(redacted.contains("alice.smith@example.com"))
        assertFalse(redacted.contains("superSecretRefresh999"))
        assertFalse(redacted.contains("MyPassword123"))
        assertFalse(redacted.contains("0123456789abcdef0123456789abcdef"))
        assertFalse(redacted.contains("pass_vault/vault.hdr"))
        assertTrue(redacted.contains("MainActivity.onCreate"))
        assertTrue(redacted.contains("[REDACTED_EMAIL]"))
        assertTrue(redacted.contains("[REDACTED_PASS_PATH]"))
    }

    @Test
    fun mediaPathPolicyBlocksTraversalAndSymlinkEscape() {
        val tempRoot = Files.createTempDirectory("daytool_policy_test_").toFile()
        try {
            val dataDir = File(tempRoot, "app_data").apply { mkdirs() }
            val cacheDir = File(dataDir, "cache").apply { mkdirs() }
            val filesDir = File(dataDir, "files").apply { mkdirs() }
            val vaultFile = File(filesDir, "pass_vault.db").apply { writeText("secret") }
            val safeWorkFile = File(cacheDir, "export/out.mp4")

            // Canonical child inside cacheDir succeeds
            val resolved = MediaPathPolicy.requireContainedWithin(safeWorkFile, listOf(cacheDir))
            assertTrue(resolved.path.startsWith(cacheDir.canonicalPath))

            // Traversal out of cacheDir into files/ is rejected
            val traversal = File(cacheDir, "../files/evil.mp4")
            try {
                MediaPathPolicy.requireContainedWithin(traversal, listOf(cacheDir))
                fail("expected SecurityException for .. traversal")
            } catch (_: SecurityException) {}

            // Symlink inside cacheDir pointing into files/ is rejected
            val symlink = File(cacheDir, "link_to_vault")
            Files.createSymbolicLink(symlink.toPath(), vaultFile.toPath())
            try {
                MediaPathPolicy.requireContainedWithin(symlink, listOf(cacheDir))
                fail("expected SecurityException for symlink escape")
            } catch (_: SecurityException) {}

            // Local input policy rejects direct app-private files and symlinks to them
            try {
                MediaPathPolicy.requireSafeLocalInput(vaultFile, dataDir, listOf(cacheDir))
                fail("expected SecurityException for private vault file input")
            } catch (_: SecurityException) {}

            try {
                MediaPathPolicy.requireSafeLocalInput(symlink, dataDir, listOf(cacheDir))
                fail("expected SecurityException for symlink to private vault file")
            } catch (_: SecurityException) {}

            // Staging files inside cacheDir and external media files outside dataDir succeed
            val stagedInput = File(cacheDir, "in.jpg").apply { writeText("img") }
            assertEquals(
                stagedInput.canonicalFile,
                MediaPathPolicy.requireSafeLocalInput(stagedInput, dataDir, listOf(cacheDir)),
            )
            val externalFile = File(tempRoot, "DCIM/photo.jpg").apply {
                parentFile?.mkdirs()
                writeText("ext")
            }
            assertEquals(
                externalFile.canonicalFile,
                MediaPathPolicy.requireSafeLocalInput(externalFile, dataDir, listOf(cacheDir)),
            )
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun dpopValidatorAndJwkEncoderEnforceRfc9449Constraints() {
        val validAth = "a".repeat(43)
        assertTrue(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/v1/sync", validAth))
        assertTrue(TeppekiCrypto.isValidDpopRequest("GET", "https://api.example.com/v1/health", null))

        // Reject cleartext HTTP in release, query/fragment, unsafe methods, malformed ath
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "http://api.example.com/v1/sync"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "http://localhost:8787/v1/sync", allowInsecureLocalhost = false))
        assertTrue(TeppekiCrypto.isValidDpopRequest("POST", "http://localhost:8787/v1/sync", allowInsecureLocalhost = true))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/v1/sync?foo=1"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/v1/sync#frag"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("DELETE", "https://api.example.com/v1/sync"))
        assertFalse(TeppekiCrypto.isValidDpopRequest("POST", "https://api.example.com/v1/sync", "short_ath"))

        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val jwk = TeppekiCrypto.ecPublicKeyToJwk(kp.public as ECPublicKey)
        assertEquals("EC", jwk["kty"])
        assertEquals("P-256", jwk["crv"])
        assertEquals(43, jwk["x"]?.length)
        assertEquals(43, jwk["y"]?.length)
    }

    @Test
    fun tier1PersistentKdfSurvivesOtaButChangesOnResignOrUnlock() {
        val ikm = ByteArray(32) { 0x42 }
        val pinA = "aa".repeat(32)
        val pinB = "bb".repeat(32)

        val k1 = TeppekiCrypto.derivePersistentKey(ikm, pinA, true, "VERIFIED", "daytool-db-v1")
        val k2 = TeppekiCrypto.derivePersistentKey(ikm, pinA.uppercase(), true, "verified", "daytool-db-v1")
        val kUnlocked = TeppekiCrypto.derivePersistentKey(ikm, pinA, false, "UNVERIFIED", "daytool-db-v1")
        val kResigned = TeppekiCrypto.derivePersistentKey(ikm, pinB, true, "VERIFIED", "daytool-db-v1")
        val kOtherDomain = TeppekiCrypto.derivePersistentKey(ikm, pinA, true, "VERIFIED", "daytool-prefs-v1")

        assertEquals(32, k1.size)
        assertArrayEquals(k1, k2)
        assertFalse(k1.contentEquals(kUnlocked))
        assertFalse(k1.contentEquals(kResigned))
        assertFalse(k1.contentEquals(kOtherDomain))
    }
}
