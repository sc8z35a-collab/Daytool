package io.github.sc8z35a.daytool.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class TeppekiCryptoTest {

    // --- minimal DER encoder for building test vectors ---

    private fun tlv(tag: ByteArray, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len < 0x100 -> { out.write(0x81); out.write(len) }
            else -> { out.write(0x82); out.write(len ushr 8); out.write(len and 0xFF) }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun tag(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }
    private fun seq(vararg parts: ByteArray) = tlv(tag(0x30), parts.fold(ByteArray(0)) { a, p -> a + p })
    private fun int(v: Int) = tlv(tag(0x02), byteArrayOf(v.toByte()))
    private fun enum(v: Int) = tlv(tag(0x0A), byteArrayOf(v.toByte()))
    private fun octets(n: Int) = tlv(tag(0x04), ByteArray(n) { (it % 251).toByte() })
    private fun bool(v: Boolean) = tlv(tag(0x01), byteArrayOf(if (v) 0xFF.toByte() else 0))

    /** [704] EXPLICIT RootOfTrust: tag bytes BF 85 40 (context, constructed, 704). */
    private fun rootOfTrust(locked: Boolean, bootState: Int) =
        tlv(tag(0xBF, 0x85, 0x40), seq(octets(32), bool(locked), enum(bootState), octets(32)))

    private fun attestationExtension(
        level: Int,
        hardwareList: ByteArray,
        challengeSize: Int = 16,
    ): ByteArray {
        val description = seq(
            int(4), // attestationVersion
            enum(level), // attestationSecurityLevel
            int(41), // keymasterVersion
            enum(level), // keymasterSecurityLevel
            octets(challengeSize), // attestationChallenge
            octets(0), // uniqueId
            seq(), // softwareEnforced
            hardwareList, // hardwareEnforced
        )
        return tlv(tag(0x04), description) // getExtensionValue wraps it in an OCTET STRING
    }

    @Test
    fun lockedVerifiedTeeDevice() {
        // Other authorizations ([1] purpose, [2] algorithm) come before the root of trust
        val hw = seq(
            tlv(tag(0xA1), tlv(tag(0x31), int(2))),
            tlv(tag(0xA2), int(3)),
            rootOfTrust(locked = true, bootState = 0),
        )
        val record = TeppekiCrypto.parseAttestation(attestationExtension(level = 1, hardwareList = hw))
        assertNotNull(record)
        record!!
        assertEquals(4, record.attestationVersion)
        assertEquals(TeppekiCrypto.SecurityLevel.TRUSTED_ENVIRONMENT, record.securityLevel)
        assertTrue(record.isHardwareBacked)
        assertEquals(true, record.deviceLocked)
        assertEquals(TeppekiCrypto.BootState.VERIFIED, record.bootState)
    }

    @Test
    fun unlockedBootloaderReportedByStrongBox() {
        val hw = seq(rootOfTrust(locked = false, bootState = 2))
        val record = TeppekiCrypto.parseAttestation(attestationExtension(level = 2, hardwareList = hw))!!
        assertEquals(TeppekiCrypto.SecurityLevel.STRONG_BOX, record.securityLevel)
        assertEquals(false, record.deviceLocked)
        assertEquals(TeppekiCrypto.BootState.UNVERIFIED, record.bootState)
    }

    @Test
    fun softwareAttestationIsNotHardwareBacked() {
        val record = TeppekiCrypto.parseAttestation(
            attestationExtension(level = 0, hardwareList = seq(rootOfTrust(true, 0))),
        )!!
        assertFalse(record.isHardwareBacked)
    }

    @Test
    fun longFormLengthsAndMissingRootOfTrust() {
        // A 200-byte challenge forces long-form lengths; no root of trust in the hardware list
        val record = TeppekiCrypto.parseAttestation(
            attestationExtension(level = 1, hardwareList = seq(tlv(tag(0xA2), int(3))), challengeSize = 200),
        )!!
        assertNull(record.deviceLocked)
        assertEquals(TeppekiCrypto.BootState.UNKNOWN, record.bootState)
    }

    @Test
    fun malformedDataIsRejected() {
        val good = attestationExtension(level = 1, hardwareList = seq(rootOfTrust(true, 0)))
        assertNull(TeppekiCrypto.parseAttestation(good.copyOf(good.size - 5)))
        assertNull(TeppekiCrypto.parseAttestation(ByteArray(0)))
        assertNull(TeppekiCrypto.parseAttestation(byteArrayOf(0x04, 0x03, 0x30, 0x01)))
    }

    @Test
    fun derSignaturesConvertToP1363ThatVerify() {
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val pair = kpg.generateKeyPair()
        val message = TeppekiCrypto.refreshProofMessage("device-1", "ab".repeat(32)).toByteArray()
        // Random signatures include r/s with leading zeros (left padding) and with a high
        // bit (DER 0x00 prefix); p1363KeepsComponentPositions pins both cases exactly.
        repeat(1000) {
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update(message)
                sign()
            }
            val raw = TeppekiCrypto.derSignatureToP1363(der)
            assertEquals(64, raw.size)
            val ok = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(pair.public)
                update(message)
                verify(raw)
            }
            assertTrue(ok)
        }
    }

    @Test
    fun onlyTheTwoProofMessagesCanBeSigned() {
        val digest = "0123456789abcdef".repeat(4)
        assertTrue(TeppekiCrypto.isProofMessage(TeppekiCrypto.refreshProofMessage("dev-1", digest)))
        assertTrue(TeppekiCrypto.isProofMessage("daytool-bind-v1\ndev-1\n$digest"))
        // Anything else is refused: other prefixes, extra lines, bad digests, empty or long IDs
        assertFalse(TeppekiCrypto.isProofMessage("hello"))
        assertFalse(TeppekiCrypto.isProofMessage("daytool-other-v1\ndev-1\n$digest"))
        assertFalse(TeppekiCrypto.isProofMessage("daytool-bind-v1\ndev-1\n$digest\nextra"))
        assertFalse(TeppekiCrypto.isProofMessage("daytool-bind-v1\ndev-1\n${digest.uppercase()}"))
        assertFalse(TeppekiCrypto.isProofMessage("daytool-bind-v1\ndev-1\n${digest.dropLast(1)}"))
        assertFalse(TeppekiCrypto.isProofMessage("daytool-bind-v1\n\n$digest"))
        assertFalse(TeppekiCrypto.isProofMessage("daytool-bind-v1\n${"x".repeat(129)}\n$digest"))
    }

    @Test
    fun p1363KeepsComponentPositions() {
        // r = 0x01, s = 0x00FF (leading zero byte, as DER requires for a high bit)
        val der = seq(tlv(tag(0x02), byteArrayOf(0x01)), tlv(tag(0x02), byteArrayOf(0x00, 0xFF.toByte())))
        val raw = TeppekiCrypto.derSignatureToP1363(der)
        val expected = ByteArray(64).also {
            it[31] = 0x01
            it[63] = 0xFF.toByte()
        }
        assertArrayEquals(expected, raw)
    }
}
