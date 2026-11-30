package io.github.sc8z35a.daytool.security

import java.security.MessageDigest
import java.security.cert.X509Certificate

/**
 * Pure-Kotlin helpers for TEPPEKI L14 / L15 (no Android dependencies, so they run in
 * JVM unit tests): a minimal DER reader, the Android Key Attestation record parser, the
 * attestation chain check and the ECDSA signature format conversion used for
 * device-bound sign-in.
 */
object TeppekiCrypto {

    /** One DER element: [valueStart, valueEnd) is the content, [next] the following element. */
    data class Tlv(
        val tagClass: Int,
        val constructed: Boolean,
        val tagNumber: Int,
        val valueStart: Int,
        val valueEnd: Int,
        val next: Int,
    )

    const val CLASS_UNIVERSAL = 0
    const val CLASS_CONTEXT = 2

    private const val TAG_BOOLEAN = 1
    private const val TAG_INTEGER = 2
    private const val TAG_OCTET_STRING = 4
    private const val TAG_ENUMERATED = 10
    private const val TAG_SEQUENCE = 16

    /** AuthorizationList tag of RootOfTrust (KeyMint / Keymaster attestation schema). */
    private const val TAG_ROOT_OF_TRUST = 704

    /** Key Description extension of an attestation certificate. */
    const val KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

    /**
     * SHA-256 (hex) of the SubjectPublicKeyInfo of Google's hardware attestation roots,
     * as published at https://android.googleapis.com/attestation/root (checked 2026-11).
     * Pinning the key, not the certificate, also accepts re-issued root certificates.
     */
    val GOOGLE_ATTESTATION_ROOTS: Set<String> = setOf(
        // RSA 4096, subject serialNumber=f92009e853b6b045 (the long-standing root key)
        "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
        // ECDSA P-384, "Key Attestation CA1" (2025-, remotely provisioned keys)
        "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
    )

    /** GOOGLE_ROOT: every signature checks out up to a Google root key. */
    enum class ChainStatus { GOOGLE_ROOT, OTHER_ROOT, INVALID }

    /**
     * Checks that each certificate of [chain] (leaf first) is signed by the next one and
     * that the last one is a self-signed root whose key is one of [trustedRoots].
     * Validity dates are not checked: attestation leaves carry placeholder dates, and an
     * old intermediate must not turn a real device into a failure.
     */
    fun verifyAttestationChain(
        chain: List<X509Certificate>,
        trustedRoots: Set<String> = GOOGLE_ATTESTATION_ROOTS,
    ): ChainStatus {
        if (chain.isEmpty()) return ChainStatus.INVALID
        return try {
            for (i in 0 until chain.size - 1) chain[i].verify(chain[i + 1].publicKey)
            val root = chain.last()
            root.verify(root.publicKey)
            if (sha256Hex(root.publicKey.encoded) in trustedRoots) ChainStatus.GOOGLE_ROOT else ChainStatus.OTHER_ROOT
        } catch (_: Exception) {
            ChainStatus.INVALID
        }
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun readTlv(der: ByteArray, offset: Int, limit: Int = der.size): Tlv {
        require(offset < limit) { "DER: no element at $offset" }
        var pos = offset
        val first = der[pos++].toInt() and 0xFF
        val tagClass = first ushr 6
        val constructed = (first and 0x20) != 0
        var tagNumber = first and 0x1F
        if (tagNumber == 0x1F) {
            // High-tag-number form: base-128 with a continuation bit
            tagNumber = 0
            var count = 0
            while (true) {
                require(pos < limit && count < 4) { "DER: bad tag" }
                val b = der[pos++].toInt() and 0xFF
                tagNumber = (tagNumber shl 7) or (b and 0x7F)
                count++
                if (b and 0x80 == 0) break
            }
        }
        require(pos < limit) { "DER: missing length" }
        var length = der[pos++].toInt() and 0xFF
        if (length and 0x80 != 0) {
            val bytes = length and 0x7F
            require(bytes in 1..3) { "DER: unsupported length" } // indefinite length is not DER
            length = 0
            repeat(bytes) {
                require(pos < limit) { "DER: truncated length" }
                length = (length shl 8) or (der[pos++].toInt() and 0xFF)
            }
        }
        val end = pos + length
        require(length >= 0 && end <= limit) { "DER: truncated value" }
        return Tlv(tagClass, constructed, tagNumber, pos, end, end)
    }

    /** Elements directly inside a constructed element. */
    fun children(der: ByteArray, parent: Tlv): List<Tlv> {
        val out = ArrayList<Tlv>()
        var pos = parent.valueStart
        while (pos < parent.valueEnd) {
            val child = readTlv(der, pos, parent.valueEnd)
            out.add(child)
            pos = child.next
        }
        return out
    }

    private fun smallInt(der: ByteArray, tlv: Tlv): Int {
        require(tlv.valueEnd - tlv.valueStart in 1..4) { "DER: integer too large" }
        var v = der[tlv.valueStart].toInt() // sign-extended first byte
        for (i in tlv.valueStart + 1 until tlv.valueEnd) {
            v = (v shl 8) or (der[i].toInt() and 0xFF)
        }
        return v
    }

    // --- L14: Android Key Attestation ---

    /** Security level of the attestation (KeyDescription.attestationSecurityLevel). */
    enum class SecurityLevel { SOFTWARE, TRUSTED_ENVIRONMENT, STRONG_BOX, UNKNOWN }

    /** RootOfTrust.verifiedBootState. */
    enum class BootState { VERIFIED, SELF_SIGNED, UNVERIFIED, FAILED, UNKNOWN }

    data class AttestationRecord(
        val attestationVersion: Int,
        val securityLevel: SecurityLevel,
        /** Null when the hardware list carries no RootOfTrust. */
        val deviceLocked: Boolean?,
        val bootState: BootState,
    ) {
        val isHardwareBacked: Boolean
            get() = securityLevel == SecurityLevel.TRUSTED_ENVIRONMENT ||
                securityLevel == SecurityLevel.STRONG_BOX
    }

    /**
     * Parses the value returned by `X509Certificate.getExtensionValue(KEY_ATTESTATION_OID)`
     * (an OCTET STRING wrapping the KeyDescription SEQUENCE). Returns null when the data
     * is not a key attestation record.
     */
    fun parseAttestation(extensionValue: ByteArray): AttestationRecord? = try {
        val wrapper = readTlv(extensionValue, 0)
        require(wrapper.tagClass == CLASS_UNIVERSAL && wrapper.tagNumber == TAG_OCTET_STRING)
        val description = readTlv(extensionValue, wrapper.valueStart, wrapper.valueEnd)
        require(description.constructed && description.tagNumber == TAG_SEQUENCE)
        val fields = children(extensionValue, description)
        require(fields.size >= 8)
        require(fields[0].tagNumber == TAG_INTEGER && fields[1].tagNumber == TAG_ENUMERATED)
        val version = smallInt(extensionValue, fields[0])
        val level = when (smallInt(extensionValue, fields[1])) {
            0 -> SecurityLevel.SOFTWARE
            1 -> SecurityLevel.TRUSTED_ENVIRONMENT
            2 -> SecurityLevel.STRONG_BOX
            else -> SecurityLevel.UNKNOWN
        }
        // fields[6] = softwareEnforced, fields[7] = hardwareEnforced (teeEnforced)
        val hardwareList = fields[7]
        require(hardwareList.constructed && hardwareList.tagNumber == TAG_SEQUENCE)
        val rootOfTrust = children(extensionValue, hardwareList).firstOrNull {
            it.tagClass == CLASS_CONTEXT && it.tagNumber == TAG_ROOT_OF_TRUST
        }
        var locked: Boolean? = null
        var boot = BootState.UNKNOWN
        if (rootOfTrust != null) {
            // EXPLICIT tagging: the tagged element contains the RootOfTrust SEQUENCE
            val sequence = readTlv(extensionValue, rootOfTrust.valueStart, rootOfTrust.valueEnd)
            require(sequence.constructed && sequence.tagNumber == TAG_SEQUENCE)
            val parts = children(extensionValue, sequence)
            require(parts.size >= 3)
            require(parts[1].tagNumber == TAG_BOOLEAN && parts[2].tagNumber == TAG_ENUMERATED)
            locked = extensionValue[parts[1].valueStart].toInt() != 0
            boot = when (smallInt(extensionValue, parts[2])) {
                0 -> BootState.VERIFIED
                1 -> BootState.SELF_SIGNED
                2 -> BootState.UNVERIFIED
                3 -> BootState.FAILED
                else -> BootState.UNKNOWN
            }
        }
        AttestationRecord(version, level, locked, boot)
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: IndexOutOfBoundsException) {
        null
    }

    // --- L15: device-bound sign-in ---

    /**
     * Converts a DER ECDSA signature (what Android's `SHA256withECDSA` returns) into the
     * fixed-size r||s form (IEEE P1363) that WebCrypto verifies on the server.
     */
    fun derSignatureToP1363(der: ByteArray, componentSize: Int = 32): ByteArray {
        val sequence = readTlv(der, 0)
        require(sequence.constructed && sequence.tagNumber == TAG_SEQUENCE) { "not an ECDSA signature" }
        val parts = children(der, sequence)
        require(parts.size == 2 && parts.all { it.tagNumber == TAG_INTEGER }) { "not an ECDSA signature" }
        val out = ByteArray(componentSize * 2)
        for ((i, part) in parts.withIndex()) {
            var start = part.valueStart
            // Positive INTEGERs may carry a leading 0x00; drop leading zeros
            while (start < part.valueEnd - 1 && der[start].toInt() == 0) start++
            val len = part.valueEnd - start
            require(len <= componentSize) { "signature component too long" }
            System.arraycopy(der, start, out, (i + 1) * componentSize - len, len)
        }
        return out
    }

    /** Message signed for a refresh: binds the proof to this device and this one token. */
    fun refreshProofMessage(deviceId: String, refreshTokenSha256Hex: String): String =
        "$REFRESH_PREFIX\n$deviceId\n$refreshTokenSha256Hex"

    private const val REFRESH_PREFIX = "daytool-refresh-v1"
    private const val SIGN_IN_PREFIX = "daytool-bind-v1"
    private val HEX_64 = Regex("[0-9a-f]{64}")

    /**
     * The device key signs only the two proof messages
     * (`daytool-bind-v1` at sign-in, `daytool-refresh-v1` at refresh):
     * prefix, a device ID of at most 128 characters, and a lowercase SHA-256 hex digest.
     * Code that can call the method channel cannot get a signature over anything else.
     */
    fun isProofMessage(message: String): Boolean {
        val parts = message.split('\n')
        if (parts.size != 3) return false
        val (prefix, deviceId, digest) = parts
        return (prefix == REFRESH_PREFIX || prefix == SIGN_IN_PREFIX) &&
            deviceId.isNotEmpty() && deviceId.length <= 128 &&
            HEX_64.matches(digest)
    }
}
