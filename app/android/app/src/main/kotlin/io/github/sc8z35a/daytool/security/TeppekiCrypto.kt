package io.github.sc8z35a.daytool.security

import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.spec.ECPoint
import java.util.Date
import java.util.Locale

/**
 * Pure-Kotlin helpers for Secua Z2 / TEPPEKI L8 & L17 (no Android dependencies, so they
 * run in JVM unit tests): a minimal DER reader, the full Android Key Attestation record
 * parser (challenge, application ID, RootOfTrust, patch levels), X.509 attestation chain
 * verification (including RKP validity dates and CA constraints), revocation matching,
 * and ECDSA signature format conversion.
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
    private const val TAG_SET = 17
    private const val MAX_ATTESTATION_CHAIN_LEN = 16

    /** AuthorizationList tags (KeyMint / Keymaster attestation schema). */
    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_OS_VERSION = 705
    private const val TAG_OS_PATCH_LEVEL = 706
    private const val TAG_ATTESTATION_APPLICATION_ID = 709
    private const val TAG_BOOT_PATCH_LEVEL = 719

    /** Key Description extension of an attestation certificate. */
    const val KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

    /** RSA 4096 factory root key SPKI SHA-256 (subject serialNumber=f92009e853b6b045). */
    const val GOOGLE_FACTORY_RSA_ROOT_SPKI_SHA256 =
        "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"

    /** ECDSA P-384 RKP root key SPKI SHA-256 ("Key Attestation CA1", 2025-). */
    const val GOOGLE_RKP_EC_ROOT_SPKI_SHA256 =
        "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec"

    /**
     * SHA-256 (hex) of the SubjectPublicKeyInfo of Google's hardware attestation roots,
     * as published at https://android.googleapis.com/attestation/root (checked 2026-11).
     * Pinning the key, not the certificate, also accepts re-issued root certificates.
     */
    val GOOGLE_ATTESTATION_ROOTS: Set<String> = setOf(
        GOOGLE_FACTORY_RSA_ROOT_SPKI_SHA256,
        GOOGLE_RKP_EC_ROOT_SPKI_SHA256,
    )

    /** Roots whose chains are remotely provisioned (RKP) and MUST pass validity date checks. */
    val GOOGLE_RKP_ATTESTATION_ROOTS: Set<String> = setOf(
        GOOGLE_RKP_EC_ROOT_SPKI_SHA256,
    )

    /** GOOGLE_ROOT: every signature, CA constraint and applicable validity date checks out up to a Google root key. */
    enum class ChainStatus { GOOGLE_ROOT, OTHER_ROOT, INVALID }

    /**
     * Checks that each certificate of [chain] (leaf first) is signed by the next one,
     * that every issuer certificate carries CA BasicConstraints (and keyCertSign when
     * KeyUsage is present), and that the last certificate is a self-signed CA root whose
     * key is one of [trustedRoots].
     *
     * Validity date policy (Google Android Key Attestation spec, 2026-11):
     * - Chains terminating in an RKP root ([rkpRoots]) MUST satisfy `checkValidity(now)` on
     *   every certificate in the chain.
     * - Legacy factory-provisioned chains may carry placeholder or expired dates, so date
     *   checks are skipped for factory roots to avoid locking out older unpatched Keymaster
     *   hardware.
     */
    fun verifyAttestationChain(
        chain: List<X509Certificate>,
        trustedRoots: Set<String> = GOOGLE_ATTESTATION_ROOTS,
        now: Date = Date(),
        rkpRoots: Set<String> = GOOGLE_RKP_ATTESTATION_ROOTS,
    ): ChainStatus {
        if (chain.isEmpty() || chain.size > MAX_ATTESTATION_CHAIN_LEN) return ChainStatus.INVALID
        return try {
            val seenCerts = HashSet<String>(chain.size)
            for (cert in chain) {
                val encoded = cert.encoded ?: return ChainStatus.INVALID
                if (!seenCerts.add(sha256Hex(encoded))) return ChainStatus.INVALID
            }
            if (chain.size >= 2 && chain[0].basicConstraints >= 0) {
                return ChainStatus.INVALID
            }
            for (i in 0 until chain.size - 1) {
                val subject = chain[i]
                val issuer = chain[i + 1]
                if (!isValidCaCertificate(issuer)) return ChainStatus.INVALID
                // RFC 5280 §6.1.4(m): pathLenConstraint counts intermediate CA certs below issuer.
                // Index i == 0 is the leaf; intermediates sit at 1..i, so i intermediate CAs precede issuer.
                if (issuer.basicConstraints < i) return ChainStatus.INVALID
                if (subject.issuerX500Principal != issuer.subjectX500Principal) return ChainStatus.INVALID
                subject.verify(issuer.publicKey)
            }
            val root = chain.last()
            if (!isValidCaCertificate(root)) return ChainStatus.INVALID
            if (root.issuerX500Principal != root.subjectX500Principal) return ChainStatus.INVALID
            root.verify(root.publicKey)
            val rootSpki = root.publicKey?.encoded ?: return ChainStatus.INVALID
            val rootPin = sha256Hex(rootSpki)
            if (rootPin in rkpRoots) {
                for (cert in chain) {
                    cert.checkValidity(now)
                }
            }
            if (rootPin in trustedRoots) ChainStatus.GOOGLE_ROOT else ChainStatus.OTHER_ROOT
        } catch (_: Exception) {
            ChainStatus.INVALID
        }
    }

    private fun isValidCaCertificate(cert: X509Certificate): Boolean {
        // BasicConstraints cA=true returns pathLen (>= 0); non-CA returns -1.
        if (cert.basicConstraints < 0) return false
        val keyUsage = cert.keyUsage
        // keyUsage[5] is keyCertSign per RFC 5280 §4.2.1.3.
        if (keyUsage != null && (keyUsage.size <= 5 || !keyUsage[5])) return false
        return true
    }

    private val HEX_NON_EMPTY = Regex("^[0-9a-f]+$")

    private fun normalizeSerialHexOrNull(raw: String): String? {
        val cleaned = raw.trim()
            .lowercase(Locale.ROOT)
            .removePrefix("0x")
            .replace(":", "")
            .replace("-", "")
            .replace(" ", "")
            .replace("\t", "")
        if (cleaned.isEmpty() || !HEX_NON_EMPTY.matches(cleaned)) return null
        return cleaned.trimStart('0').ifEmpty { "0" }
    }

    /** Parses Google's bundled attestation revocation serial list (lowercase hex, no leading zeros). */
    fun parseRevocationSnapshot(text: String): Set<String> =
        text.lineSequence()
            .map { it.substringBefore('#').trim() }
            .mapNotNull { normalizeSerialHexOrNull(it) }
            .toHashSet()

    /** Returns true if any certificate serial in [serials] appears in [revoked]. */
    fun isCertificateRevoked(serials: List<String>, revoked: Set<String>): Boolean =
        serials.any { s ->
            val norm = normalizeSerialHexOrNull(s)
            norm != null && norm in revoked
        }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(Locale.ROOT, it) }

    fun readTlv(der: ByteArray, offset: Int, limit: Int = der.size): Tlv {
        require(offset >= 0 && limit <= der.size && offset < limit) { "DER: no element at $offset" }
        var pos = offset
        val first = der[pos++].toInt() and 0xFF
        val tagClass = first ushr 6
        val constructed = (first and 0x20) != 0
        var tagNumber = first and 0x1F
        if (tagNumber == 0x1F) {
            // High-tag-number form (X.690 §8.1.2.4.2): base-128, no leading 0x00, value >= 31.
            tagNumber = 0
            var count = 0
            while (true) {
                require(pos < limit && count < 4) { "DER: bad tag" }
                val b = der[pos++].toInt() and 0xFF
                if (count == 0) {
                    require((b and 0x7F) != 0) { "DER: non-canonical high tag leading zero" }
                }
                tagNumber = (tagNumber shl 7) or (b and 0x7F)
                count++
                if (b and 0x80 == 0) break
            }
            require(tagNumber >= 0x1F) { "DER: non-canonical high tag" }
        }
        require(pos < limit) { "DER: missing length" }
        var length = der[pos++].toInt() and 0xFF
        if (length and 0x80 != 0) {
            val bytes = length and 0x7F
            require(bytes in 1..3) { "DER: unsupported length" } // indefinite length is not DER
            length = 0
            for (idx in 0 until bytes) {
                require(pos < limit) { "DER: truncated length" }
                val lb = der[pos++].toInt() and 0xFF
                if (idx == 0) {
                    require(lb != 0) { "DER: non-canonical leading zero length" }
                }
                length = (length shl 8) or lb
            }
            require(length >= 0x80) { "DER: non-canonical long-form length" }
        }
        require(length >= 0 && length <= limit - pos) { "DER: truncated value" }
        val end = pos + length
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
        require(!tlv.constructed) { "DER: constructed integer" }
        val len = tlv.valueEnd - tlv.valueStart
        require(len in 1..4) { "DER: integer too large" }
        if (len > 1) {
            val b0 = der[tlv.valueStart].toInt() and 0xFF
            val b1 = der[tlv.valueStart + 1].toInt() and 0xFF
            // X.690 §8.3.2: minimal two's-complement encoding (reject redundant leading 0x00 / 0xFF).
            require(!(b0 == 0x00 && (b1 and 0x80) == 0)) { "DER: non-canonical leading zero integer" }
            require(!(b0 == 0xFF && (b1 and 0x80) != 0)) { "DER: non-canonical leading 0xFF integer" }
        }
        var v = der[tlv.valueStart].toInt() // sign-extended first byte
        for (i in tlv.valueStart + 1 until tlv.valueEnd) {
            v = (v shl 8) or (der[i].toInt() and 0xFF)
        }
        return v
    }

    private fun rejectDuplicateContextTags(authList: List<Tlv>) {
        val seen = HashSet<Int>(authList.size)
        for (item in authList) {
            if (item.tagClass == CLASS_CONTEXT) {
                require(seen.add(item.tagNumber)) { "DER: duplicate AuthorizationList tag ${item.tagNumber}" }
            }
        }
    }

    private fun readTaggedInt(der: ByteArray, authList: List<Tlv>, tagNum: Int): Int? {
        val entry = authList.firstOrNull { it.tagClass == CLASS_CONTEXT && it.tagNumber == tagNum }
            ?: return null
        require(entry.constructed) { "DER: tagged int must be EXPLICIT constructed" }
        val inner = readTlv(der, entry.valueStart, entry.valueEnd)
        require(inner.tagClass == CLASS_UNIVERSAL && !inner.constructed && inner.tagNumber == TAG_INTEGER && inner.next == entry.valueEnd)
        val value = smallInt(der, inner)
        require(value >= 0) { "DER: negative attestation integer tag $tagNum" }
        return value
    }

    private fun parseSecurityLevel(code: Int): SecurityLevel = when (code) {
        0 -> SecurityLevel.SOFTWARE
        1 -> SecurityLevel.TRUSTED_ENVIRONMENT
        2 -> SecurityLevel.STRONG_BOX
        else -> SecurityLevel.UNKNOWN
    }

    private fun parseApplicationId(
        der: ByteArray,
        softwareList: List<Tlv>,
    ): Triple<Boolean, List<String>, List<String>> {
        val entry = softwareList.firstOrNull {
            it.tagClass == CLASS_CONTEXT && it.tagNumber == TAG_ATTESTATION_APPLICATION_ID
        } ?: return Triple(false, emptyList(), emptyList())
        require(entry.constructed) { "DER: Tag 709 must be EXPLICIT constructed" }
        val octets = readTlv(der, entry.valueStart, entry.valueEnd)
        require(octets.tagClass == CLASS_UNIVERSAL && !octets.constructed && octets.tagNumber == TAG_OCTET_STRING && octets.next == entry.valueEnd)
        val appIdSeq = readTlv(der, octets.valueStart, octets.valueEnd)
        require(appIdSeq.tagClass == CLASS_UNIVERSAL && appIdSeq.constructed && appIdSeq.tagNumber == TAG_SEQUENCE && appIdSeq.next == octets.valueEnd)
        val parts = children(der, appIdSeq)
        require(parts.size == 2) { "DER: Tag 709 must contain exactly 2 elements" }
        require(parts[0].tagClass == CLASS_UNIVERSAL && parts[0].constructed && (parts[0].tagNumber == TAG_SET || parts[0].tagNumber == TAG_SEQUENCE))
        require(parts[1].tagClass == CLASS_UNIVERSAL && parts[1].constructed && (parts[1].tagNumber == TAG_SET || parts[1].tagNumber == TAG_SEQUENCE))
        val packages = ArrayList<String>()
        for (pkgInfo in children(der, parts[0])) {
            require(pkgInfo.tagClass == CLASS_UNIVERSAL && pkgInfo.constructed && pkgInfo.tagNumber == TAG_SEQUENCE)
            val pkgFields = children(der, pkgInfo)
            require(pkgFields.size >= 2)
            require(pkgFields[0].tagClass == CLASS_UNIVERSAL && !pkgFields[0].constructed && pkgFields[0].tagNumber == TAG_OCTET_STRING)
            require(pkgFields[1].tagClass == CLASS_UNIVERSAL && !pkgFields[1].constructed && pkgFields[1].tagNumber == TAG_INTEGER)
            val nameBytes = der.copyOfRange(pkgFields[0].valueStart, pkgFields[0].valueEnd)
            val pkgName = String(nameBytes, Charsets.UTF_8)
            require(pkgName.isNotEmpty()) { "DER: empty package name in Tag 709" }
            packages.add(pkgName)
        }
        val digests = ArrayList<String>()
        for (digestTlv in children(der, parts[1])) {
            require(digestTlv.tagClass == CLASS_UNIVERSAL && !digestTlv.constructed && digestTlv.tagNumber == TAG_OCTET_STRING)
            val dBytes = der.copyOfRange(digestTlv.valueStart, digestTlv.valueEnd)
            require(dBytes.size == 32) { "DER: invalid signing digest length in Tag 709" }
            digests.add(dBytes.joinToString("") { "%02x".format(Locale.ROOT, it) })
        }
        require(packages.isNotEmpty()) { "DER: Tag 709 package_infos empty" }
        return Triple(true, packages, digests)
    }

    // --- L8 (formerly L14): Android Key Attestation ---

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
        val attestationChallenge: ByteArray = ByteArray(0),
        val verifiedBootKey: ByteArray? = null,
        val verifiedBootHash: ByteArray? = null,
        val osVersion: Int? = null,
        val osPatchLevel: Int? = null,
        val bootPatchLevel: Int? = null,
        val applicationPackages: List<String> = emptyList(),
        val applicationSignatureDigests: List<String> = emptyList(),
        /** KeyDescription.keymasterSecurityLevel (fields[3]); defaults to [securityLevel] for compatibility. */
        val keymasterSecurityLevel: SecurityLevel = securityLevel,
        /** True when Tag 709 (attestationApplicationId) was explicitly present in softwareEnforced. */
        val hasApplicationId: Boolean = applicationPackages.isNotEmpty() || applicationSignatureDigests.isNotEmpty(),
    ) {
        val isHardwareBacked: Boolean
            get() = (securityLevel == SecurityLevel.TRUSTED_ENVIRONMENT ||
                securityLevel == SecurityLevel.STRONG_BOX) &&
                (keymasterSecurityLevel == SecurityLevel.TRUSTED_ENVIRONMENT ||
                    keymasterSecurityLevel == SecurityLevel.STRONG_BOX)

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is AttestationRecord) return false
            return attestationVersion == other.attestationVersion &&
                securityLevel == other.securityLevel &&
                keymasterSecurityLevel == other.keymasterSecurityLevel &&
                deviceLocked == other.deviceLocked &&
                bootState == other.bootState &&
                attestationChallenge.contentEquals(other.attestationChallenge) &&
                (verifiedBootKey?.contentEquals(other.verifiedBootKey) ?: (other.verifiedBootKey == null)) &&
                (verifiedBootHash?.contentEquals(other.verifiedBootHash) ?: (other.verifiedBootHash == null)) &&
                osVersion == other.osVersion &&
                osPatchLevel == other.osPatchLevel &&
                bootPatchLevel == other.bootPatchLevel &&
                applicationPackages == other.applicationPackages &&
                applicationSignatureDigests == other.applicationSignatureDigests &&
                hasApplicationId == other.hasApplicationId
        }

        override fun hashCode(): Int {
            var result = attestationVersion
            result = 31 * result + securityLevel.hashCode()
            result = 31 * result + keymasterSecurityLevel.hashCode()
            result = 31 * result + (deviceLocked?.hashCode() ?: 0)
            result = 31 * result + bootState.hashCode()
            result = 31 * result + attestationChallenge.contentHashCode()
            result = 31 * result + (verifiedBootKey?.contentHashCode() ?: 0)
            result = 31 * result + (verifiedBootHash?.contentHashCode() ?: 0)
            result = 31 * result + (osVersion ?: 0)
            result = 31 * result + (osPatchLevel ?: 0)
            result = 31 * result + (bootPatchLevel ?: 0)
            result = 31 * result + applicationPackages.hashCode()
            result = 31 * result + applicationSignatureDigests.hashCode()
            result = 31 * result + hasApplicationId.hashCode()
            return result
        }
    }

    /** Constant-time check that [record] carries the freshly generated [expectedChallenge]. */
    fun matchesChallenge(record: AttestationRecord, expectedChallenge: ByteArray): Boolean =
        expectedChallenge.isNotEmpty() &&
            MessageDigest.isEqual(record.attestationChallenge, expectedChallenge)

    /**
     * Checks that Tag 709 (`attestationApplicationId`) binds the certificate to
     * [expectedPackage] (and to [expectedSigningSha256] when known).
     * When a legacy Keymaster implementation omits Tag 709 completely, callers can decide
     * via [requirePresent] whether absence is tolerated or rejected.
     */
    fun matchesApplicationId(
        record: AttestationRecord,
        expectedPackage: String,
        expectedSigningSha256: String = "",
        requirePresent: Boolean = false,
    ): Boolean {
        if (!record.hasApplicationId && record.applicationPackages.isEmpty() && record.applicationSignatureDigests.isEmpty()) {
            return !requirePresent
        }
        if (record.applicationPackages.isEmpty()) return false
        if (expectedPackage !in record.applicationPackages) return false
        if (expectedSigningSha256.isNotBlank()) {
            val normalizedSig = expectedSigningSha256
                .replace(":", "")
                .replace(" ", "")
                .trim()
                .lowercase(Locale.ROOT)
            // Fail closed: if caller supplied a signing digest pin, it must be valid 64-hex and match.
            if (!HEX_64.matches(normalizedSig)) return false
            return normalizedSig in record.applicationSignatureDigests
        }
        return true
    }

    /** Outcome of evaluating a full hardware attestation probe (unit-testable on the JVM). */
    data class AttestationTrustVerdict(
        val chainTrusted: Boolean,
        val hardwareTrusted: Boolean,
        val severity: String, // "safe" | "warning" | "critical"
        val detail: String,
    )

    /**
     * Pure-Kotlin trust gate for L8 Key Attestation: RootOfTrust claims are ONLY trusted
     * when the chain terminates in a pinned Google root, the challenge matches, no serial
     * is revoked, and Tag 709 matches this application (when present).
     */
    fun evaluateAttestationTrust(
        record: AttestationRecord?,
        chain: ChainStatus?,
        challengeMatched: Boolean,
        appIdMatched: Boolean,
        revoked: Boolean,
    ): AttestationTrustVerdict {
        if (record == null && chain == null && !revoked) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "safe",
                detail = "証明書チェーンなし（ハードウェア証明に非対応）",
            )
        }
        if (chain == ChainStatus.INVALID) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "critical",
                detail = "証明書チェーンの署名・CA制約またはRKP有効期限が不正です（偽装の可能性）",
            )
        }
        if (revoked) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "critical",
                detail = "ハードウェア証明チェーンの証明書が Google により失効済みです",
            )
        }
        if (record != null && chain == null) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "critical",
                detail = "発行者チェーンのない単独 Attestation 証明書を検知しました（偽装の可能性）",
            )
        }
        if (record == null) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "warning",
                detail = "証明書チェーンは存在しますが Attestation 拡張を解析できません",
            )
        }
        if (!challengeMatched) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "critical",
                detail = "Attestation チャレンジが一致しません（証明書リプレイ・改ざんの可能性）",
            )
        }
        if (!appIdMatched) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "critical",
                detail = "Attestation アプリケーション ID (Tag 709) が一致しません（他アプリ証明書の流用）",
            )
        }
        if (chain == ChainStatus.OTHER_ROOT) {
            return AttestationTrustVerdict(
                chainTrusted = false,
                hardwareTrusted = false,
                severity = "warning",
                detail = "Google 以外のルートの証明書（メーカー独自、または偽装）のため RootOfTrust を信頼しません",
            )
        }
        return AttestationTrustVerdict(
            chainTrusted = true,
            hardwareTrusted = record.isHardwareBacked,
            severity = if (record.isHardwareBacked) "safe" else "warning",
            detail = if (record.isHardwareBacked) {
                "証明書の署名・チャレンジ・アプリID・失効状態を Google ルートまで検証済み"
            } else {
                "Google ルート確認済みですがハードウェア裏付けなし（ソフトウェア証明）"
            },
        )
    }

    /**
     * Parses the value returned by `X509Certificate.getExtensionValue(KEY_ATTESTATION_OID)`
     * (an OCTET STRING wrapping the KeyDescription SEQUENCE). Returns null when the data
     * is not a key attestation record.
     */
    fun parseAttestation(extensionValue: ByteArray): AttestationRecord? = try {
        val wrapper = readTlv(extensionValue, 0)
        require(wrapper.tagClass == CLASS_UNIVERSAL && !wrapper.constructed && wrapper.tagNumber == TAG_OCTET_STRING)
        require(wrapper.next == extensionValue.size)
        val description = readTlv(extensionValue, wrapper.valueStart, wrapper.valueEnd)
        require(
            description.tagClass == CLASS_UNIVERSAL &&
                description.constructed &&
                description.tagNumber == TAG_SEQUENCE &&
                description.next == wrapper.valueEnd,
        )
        val fields = children(extensionValue, description)
        require(fields.size == 8)
        require(fields[0].tagClass == CLASS_UNIVERSAL && !fields[0].constructed && fields[0].tagNumber == TAG_INTEGER)
        require(fields[1].tagClass == CLASS_UNIVERSAL && !fields[1].constructed && fields[1].tagNumber == TAG_ENUMERATED)
        require(fields[2].tagClass == CLASS_UNIVERSAL && !fields[2].constructed && fields[2].tagNumber == TAG_INTEGER)
        require(fields[3].tagClass == CLASS_UNIVERSAL && !fields[3].constructed && fields[3].tagNumber == TAG_ENUMERATED)
        require(fields[4].tagClass == CLASS_UNIVERSAL && !fields[4].constructed && fields[4].tagNumber == TAG_OCTET_STRING)
        require(fields[5].tagClass == CLASS_UNIVERSAL && !fields[5].constructed && fields[5].tagNumber == TAG_OCTET_STRING)
        val version = smallInt(extensionValue, fields[0])
        require(version >= 0)
        val level = parseSecurityLevel(smallInt(extensionValue, fields[1]))
        val kmVersion = smallInt(extensionValue, fields[2])
        require(kmVersion >= 0)
        val keymasterLevel = parseSecurityLevel(smallInt(extensionValue, fields[3]))
        val challenge = extensionValue.copyOfRange(fields[4].valueStart, fields[4].valueEnd)

        // fields[6] = softwareEnforced, fields[7] = hardwareEnforced (teeEnforced)
        val softwareListTlv = fields[6]
        require(softwareListTlv.tagClass == CLASS_UNIVERSAL && softwareListTlv.constructed && softwareListTlv.tagNumber == TAG_SEQUENCE)
        val softwareAuths = children(extensionValue, softwareListTlv)
        rejectDuplicateContextTags(softwareAuths)
        require(softwareAuths.none { it.tagClass == CLASS_CONTEXT && it.tagNumber == TAG_ROOT_OF_TRUST }) {
            "DER: RootOfTrust (704) forbidden in softwareEnforced"
        }
        val (hasAppId, appPackages, appSigDigests) = parseApplicationId(extensionValue, softwareAuths)

        val hardwareList = fields[7]
        require(hardwareList.tagClass == CLASS_UNIVERSAL && hardwareList.constructed && hardwareList.tagNumber == TAG_SEQUENCE)
        val hwAuths = children(extensionValue, hardwareList)
        rejectDuplicateContextTags(hwAuths)
        require(hwAuths.none { it.tagClass == CLASS_CONTEXT && it.tagNumber == TAG_ATTESTATION_APPLICATION_ID }) {
            "DER: attestationApplicationId (709) forbidden in hardwareEnforced"
        }
        val rootOfTrust = hwAuths.firstOrNull {
            it.tagClass == CLASS_CONTEXT && it.tagNumber == TAG_ROOT_OF_TRUST
        }
        var locked: Boolean? = null
        var boot = BootState.UNKNOWN
        var bootKey: ByteArray? = null
        var bootHash: ByteArray? = null
        if (rootOfTrust != null) {
            // EXPLICIT tagging: the tagged element contains the RootOfTrust SEQUENCE
            require(rootOfTrust.constructed) { "DER: RootOfTrust must be EXPLICIT constructed" }
            val sequence = readTlv(extensionValue, rootOfTrust.valueStart, rootOfTrust.valueEnd)
            require(
                sequence.tagClass == CLASS_UNIVERSAL &&
                    sequence.constructed &&
                    sequence.tagNumber == TAG_SEQUENCE &&
                    sequence.next == rootOfTrust.valueEnd,
            )
            val parts = children(extensionValue, sequence)
            require(parts.size in 3..4)
            require(parts[0].tagClass == CLASS_UNIVERSAL && !parts[0].constructed && parts[0].tagNumber == TAG_OCTET_STRING)
            require(
                parts[1].tagClass == CLASS_UNIVERSAL &&
                    !parts[1].constructed &&
                    parts[1].tagNumber == TAG_BOOLEAN &&
                    parts[1].valueEnd - parts[1].valueStart == 1,
            )
            require(parts[2].tagClass == CLASS_UNIVERSAL && !parts[2].constructed && parts[2].tagNumber == TAG_ENUMERATED)
            bootKey = extensionValue.copyOfRange(parts[0].valueStart, parts[0].valueEnd)
            val lockedByte = extensionValue[parts[1].valueStart].toInt() and 0xFF
            require(lockedByte == 0x00 || lockedByte == 0xFF) { "DER: non-canonical BOOLEAN byte in RootOfTrust" }
            locked = lockedByte == 0xFF
            boot = when (smallInt(extensionValue, parts[2])) {
                0 -> BootState.VERIFIED
                1 -> BootState.SELF_SIGNED
                2 -> BootState.UNVERIFIED
                3 -> BootState.FAILED
                else -> BootState.UNKNOWN
            }
            if (parts.size == 4) {
                require(parts[3].tagClass == CLASS_UNIVERSAL && !parts[3].constructed && parts[3].tagNumber == TAG_OCTET_STRING)
                bootHash = extensionValue.copyOfRange(parts[3].valueStart, parts[3].valueEnd)
            }
        }
        val osVersion = readTaggedInt(extensionValue, hwAuths, TAG_OS_VERSION)
        val osPatchLevel = readTaggedInt(extensionValue, hwAuths, TAG_OS_PATCH_LEVEL)
        val bootPatchLevel = readTaggedInt(extensionValue, hwAuths, TAG_BOOT_PATCH_LEVEL)

        AttestationRecord(
            attestationVersion = version,
            securityLevel = level,
            deviceLocked = locked,
            bootState = boot,
            attestationChallenge = challenge,
            verifiedBootKey = bootKey,
            verifiedBootHash = bootHash,
            osVersion = osVersion,
            osPatchLevel = osPatchLevel,
            bootPatchLevel = bootPatchLevel,
            applicationPackages = appPackages,
            applicationSignatureDigests = appSigDigests,
            keymasterSecurityLevel = keymasterLevel,
            hasApplicationId = hasAppId,
        )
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
        require(componentSize > 0) { "invalid component size" }
        val sequence = readTlv(der, 0)
        require(
            sequence.tagClass == CLASS_UNIVERSAL &&
                sequence.constructed &&
                sequence.tagNumber == TAG_SEQUENCE &&
                sequence.next == der.size,
        ) {
            "not an ECDSA signature"
        }
        val parts = children(der, sequence)
        require(
            parts.size == 2 &&
                parts.all { it.tagClass == CLASS_UNIVERSAL && !it.constructed && it.tagNumber == TAG_INTEGER },
        ) { "not an ECDSA signature" }
        val out = ByteArray(componentSize * 2)
        for ((i, part) in parts.withIndex()) {
            val partLen = part.valueEnd - part.valueStart
            require(partLen > 0) { "empty signature component" }
            require((der[part.valueStart].toInt() and 0x80) == 0) { "negative signature component" }
            // X.690 §8.3.2: a leading 0x00 is only legal in DER INTEGER when the next byte has bit 7 set.
            if (partLen > 1 && der[part.valueStart].toInt() == 0) {
                require((der[part.valueStart + 1].toInt() and 0x80) != 0) { "non-canonical signature padding" }
            }
            val start = if (partLen > 1 && der[part.valueStart].toInt() == 0) part.valueStart + 1 else part.valueStart
            val len = part.valueEnd - start
            require(len in 1..componentSize) { "signature component too long" }
            // FIPS 186-4 / SEC 1: ECDSA signature components r and s must be strictly non-zero.
            var allZero = true
            for (k in start until part.valueEnd) {
                if (der[k].toInt() != 0) {
                    allZero = false
                    break
                }
            }
            require(!allZero) { "zero signature component" }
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
     * prefix, a device ID of at most 128 printable ASCII characters, and a lowercase SHA-256 hex digest.
     * Code that can call the method channel cannot get a signature over anything else.
     */
    fun isProofMessage(message: String): Boolean {
        val parts = message.split('\n')
        if (parts.size != 3) return false
        val (prefix, deviceId, digest) = parts
        return (prefix == REFRESH_PREFIX || prefix == SIGN_IN_PREFIX) &&
            deviceId.isNotEmpty() && deviceId.length <= 128 &&
            deviceId.all { it.code in 0x21..0x7E } &&
            HEX_64.matches(digest)
    }

    // --- L17: RFC 9449 DPoP proof helpers ---

    private val BASE64URL_SHA256 = Regex("[A-Za-z0-9_-]{43}")
    // Reject encoded control chars, path separators (%2f/%5c), encoded dots (%2e) that hide traversal
    // segments from literal "."/".." checks, and double-encoding (%25).
    private val ENCODED_CTRL_OR_SEP = Regex("(?i)%(?:0[0-9a-f]|1[0-9a-f]|7f|2f|5c|2e|25)")
    private val INVALID_PERCENT_ESCAPE = Regex("%(?![0-9A-Fa-f]{2})")

    /**
     * Restricts DPoP signing to safe HTTP methods (`GET`/`POST`) and canonical `https://` URLs
     * without query, fragment, traversal segments, or non-ASCII spoofing (or localhost in debug mode).
     */
    fun isValidDpopRequest(
        htm: String,
        htu: String,
        ath: String? = null,
        allowInsecureLocalhost: Boolean = false,
    ): Boolean {
        val method = htm.trim().uppercase(Locale.ROOT)
        if (method != "GET" && method != "POST") return false
        if (htu.any { it.code < 0x20 || it.code == 0x7F }) return false
        val trimmedUrl = htu.trim()
        if (trimmedUrl.isEmpty() || trimmedUrl.length > 512) return false
        // Printable ASCII only (blocks spaces, C0/C1 controls, Unicode BiDi/homograph spoofing).
        if (!trimmedUrl.all { it.code in 0x21..0x7E }) return false
        if (trimmedUrl.contains('?') ||
            trimmedUrl.contains('#') ||
            trimmedUrl.contains('\\') ||
            trimmedUrl.contains('@')
        ) {
            return false
        }
        val parsed = try {
            java.net.URI(trimmedUrl)
        } catch (_: Exception) {
            return false
        }
        val scheme = parsed.scheme?.lowercase(Locale.ROOT) ?: return false
        val host = parsed.host?.lowercase(Locale.ROOT) ?: return false
        if (host.isEmpty() || parsed.rawUserInfo != null || parsed.rawQuery != null || parsed.rawFragment != null) {
            return false
        }
        if (parsed.port != -1 && parsed.port !in 1..65535) return false
        val rawPath = parsed.rawPath.orEmpty()
        if (rawPath.contains("//") ||
            ENCODED_CTRL_OR_SEP.containsMatchIn(rawPath) ||
            INVALID_PERCENT_ESCAPE.containsMatchIn(rawPath)
        ) {
            return false
        }
        if (rawPath.isNotEmpty()) {
            val segments = rawPath.split('/')
            if (segments.any { it == "." || it == ".." }) return false
        }
        val schemeOk = scheme == "https" ||
            (allowInsecureLocalhost && scheme == "http" && (host == "localhost" || host == "127.0.0.1"))
        if (!schemeOk) return false
        if (ath != null && !BASE64URL_SHA256.matches(ath)) return false
        return true
    }

    /** Canonicalizes a validated DPoP `htu` by lowercasing ASCII scheme and host per RFC 9449 §4.2. */
    fun canonicalizeDpopHtu(htu: String): String {
        val trimmed = htu.trim()
        val parsed = java.net.URI(trimmed)
        val scheme = parsed.scheme?.lowercase(Locale.ROOT) ?: return trimmed
        val host = parsed.host?.lowercase(Locale.ROOT) ?: return trimmed
        val isDefaultPort = (scheme == "https" && parsed.port == 443) || (scheme == "http" && parsed.port == 80)
        val portPart = if (parsed.port != -1 && !isDefaultPort) ":${parsed.port}" else ""
        val pathPart = parsed.rawPath.orEmpty()
        return "$scheme://$host$portPart$pathPart"
    }

    private const val BASE64URL_ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    /** Encodes bytes as RFC 4648 base64url without padding (pure Kotlin, safe on API 24+ and JVM tests). */
    fun base64UrlNoPad(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val out = StringBuilder((bytes.size * 4 + 2) / 3)
        var i = 0
        while (i + 3 <= bytes.size) {
            val n = ((bytes[i].toInt() and 0xFF) shl 16) or
                ((bytes[i + 1].toInt() and 0xFF) shl 8) or
                (bytes[i + 2].toInt() and 0xFF)
            out.append(BASE64URL_ALPHABET[(n ushr 18) and 0x3F])
            out.append(BASE64URL_ALPHABET[(n ushr 12) and 0x3F])
            out.append(BASE64URL_ALPHABET[(n ushr 6) and 0x3F])
            out.append(BASE64URL_ALPHABET[n and 0x3F])
            i += 3
        }
        val rem = bytes.size - i
        if (rem == 1) {
            val b0 = bytes[i].toInt() and 0xFF
            out.append(BASE64URL_ALPHABET[b0 ushr 2])
            out.append(BASE64URL_ALPHABET[(b0 shl 4) and 0x3F])
        } else if (rem == 2) {
            val b0 = bytes[i].toInt() and 0xFF
            val b1 = bytes[i + 1].toInt() and 0xFF
            val n = (b0 shl 8) or b1
            out.append(BASE64URL_ALPHABET[(n ushr 10) and 0x3F])
            out.append(BASE64URL_ALPHABET[(n ushr 4) and 0x3F])
            out.append(BASE64URL_ALPHABET[(n shl 2) and 0x3F])
        }
        return out.toString()
    }

    /**
     * Converts a NIST P-256 [java.security.interfaces.ECPublicKey] into an RFC 7517 public JWK map
     * (`kty`, `crv`, `x`, `y`) with fixed 32-byte big-endian unsigned coordinates.
     */
    fun ecPublicKeyToJwk(publicKey: java.security.interfaces.ECPublicKey): Map<String, String> {
        val w = publicKey.w
        require(w != ECPoint.POINT_INFINITY) { "EC public key is point at infinity" }
        require(publicKey.params.curve.field.fieldSize == 256) { "EC public key is not P-256" }
        val x = bigIntToFixedUnsigned(w.affineX, 32)
        val y = bigIntToFixedUnsigned(w.affineY, 32)
        return linkedMapOf(
            "crv" to "P-256",
            "kty" to "EC",
            "x" to base64UrlNoPad(x),
            "y" to base64UrlNoPad(y),
        )
    }

    private fun bigIntToFixedUnsigned(value: java.math.BigInteger, size: Int): ByteArray {
        require(value.signum() >= 0) { "EC coordinate must be non-negative" }
        val raw = value.toByteArray()
        val out = ByteArray(size)
        var srcStart = 0
        while (srcStart < raw.size && raw[srcStart].toInt() == 0) srcStart++
        val len = raw.size - srcStart
        require(len <= size) { "EC coordinate exceeds $size bytes" }
        System.arraycopy(raw, srcStart, out, size - len, len)
        return out
    }

    // --- Novel Idea #1: Tier-1 Persistent Integrity-Coupled KDF (matches Rust integrity_kdf.rs) ---

    /**
     * Pure-Kotlin RFC 5869 HKDF-SHA256 matching `rust/pass_core/src/integrity_kdf.rs`
     * (`derive_persistent_key`) byte-for-byte so key derivation works identically even when
     * `libpass_core.so` is absent on an unsupported ABI.
     */
    fun derivePersistentKey(
        ikm: ByteArray,
        signingPinHex: String,
        deviceLocked: Boolean,
        bootState: String,
        domain: String,
    ): ByteArray {
        require(ikm.size >= 16) { "ikm too short" }
        val domainBytes = domain.toByteArray(Charsets.UTF_8)
        require(domainBytes.isNotEmpty() && domainBytes.size <= 128) { "invalid domain" }
        val contextString =
            "SECUA-Z2-PERSIST-v1|pin=${signingPinHex.trim().lowercase(Locale.ROOT)}" +
                "|locked=${if (deviceLocked) "1" else "0"}" +
                "|boot=${bootState.trim().uppercase(Locale.ROOT)}"
        val salt = MessageDigest.getInstance("SHA-256")
            .digest(contextString.toByteArray(Charsets.UTF_8))
        var prk: ByteArray? = null
        return try {
            val extractMac = javax.crypto.Mac.getInstance("HmacSHA256")
            extractMac.init(javax.crypto.spec.SecretKeySpec(salt, "HmacSHA256"))
            prk = extractMac.doFinal(ikm)

            val expandMac = javax.crypto.Mac.getInstance("HmacSHA256")
            expandMac.init(javax.crypto.spec.SecretKeySpec(prk, "HmacSHA256"))
            expandMac.update(domainBytes)
            expandMac.update(0x01.toByte())
            expandMac.doFinal()
        } finally {
            salt.fill(0)
            prk?.fill(0)
        }
    }
}
