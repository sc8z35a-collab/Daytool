package io.github.sc8z35a.daytool.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Locale
import java.util.UUID

/**
 * Secua Z2 / TEPPEKI L17 & L18: a P-256 key that never leaves this phone's secure hardware.
 *
 * - Signs device-binding proofs (`daytool-bind-v1` / `daytool-refresh-v1`).
 * - Signs per-request RFC 9449 DPoP proofs (`typ: dpop+jwt`, `alg: ES256`) bound to
 *   `(htm, htu, jti, iat, optional ath)`.
 * - At sign-in, generates/rotates an attested key bound to the server's one-time challenge
 *   and exports its X.509 attestation certificate chain for server-side verification (L18).
 */
class DeviceBindingKeys {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "daytool_device_binding_v1"
        // Process-wide lock because multiple SecurityEngine instances share ALIAS.
        private val keyLock = Any()
        internal fun shouldDeleteCorruptKey(t: Throwable): Boolean {
            var cur: Throwable? = t
            var depth = 0
            while (cur != null && depth < 8) {
                if (cur is java.security.UnrecoverableKeyException) return true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
                    cur is android.security.keystore.KeyPermanentlyInvalidatedException
                ) {
                    return true
                }
                cur = cur.cause
                depth++
            }
            return false
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun buildSpec(
        strongBox: Boolean,
        attestationChallenge: ByteArray? = null,
        requireUnlocked: Boolean = false,
    ): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        if (requireUnlocked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }
        if (attestationChallenge != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setAttestationChallenge(attestationChallenge)
        }
        return builder.build()
    }

    private fun generateKeyInternal(attestationChallenge: ByteArray?): Boolean {
        synchronized(keyLock) {
            val attempts = buildList {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    add(Triple(true, true, attestationChallenge))
                    add(Triple(true, false, attestationChallenge))
                    add(Triple(false, true, attestationChallenge))
                }
                add(Triple(false, false, attestationChallenge))
            }
            for ((strongBox, requireUnlocked, challenge) in attempts) {
                try {
                    // Fresh KeyPairGenerator per tier avoids dirty KeyMint state after StrongBox failures.
                    val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
                    generator.initialize(
                        buildSpec(
                            strongBox = strongBox,
                            attestationChallenge = challenge,
                            requireUnlocked = requireUnlocked,
                        ),
                    )
                    generator.generateKeyPair()
                    return true
                } catch (_: Throwable) {
                    // Fall back through hardware / unlocked-device tiers.
                }
            }
            return false
        }
    }

    private fun ensureKey() {
        synchronized(keyLock) {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) {
                val intact = try {
                    val priv = ks.getKey(ALIAS, null) as? PrivateKey
                    val pub = ks.getCertificate(ALIAS)?.publicKey as? ECPublicKey
                    priv != null && pub != null && pub.encoded != null
                } catch (t: Throwable) {
                    if (!shouldDeleteCorruptKey(t)) {
                        // Transient KeyMint or locked-device error: preserve existing bound hardware key.
                        throw t
                    }
                    false
                }
                if (intact) return
                runCatching { ks.deleteEntry(ALIAS) }
            }
            if (!generateKeyInternal(attestationChallenge = null)) {
                error("unable to generate device binding key")
            }
        }
    }

    /** Base64 (standard, no wrap) X.509 SubjectPublicKeyInfo of the device key; null on failure. */
    fun publicKeySpkiBase64(): String? = synchronized(keyLock) {
        try {
            ensureKey()
            val cert = keyStore().getCertificate(ALIAS) ?: error("no certificate")
            val spki = cert.publicKey?.encoded ?: error("no public key encoding")
            Base64.encodeToString(spki, Base64.NO_WRAP)
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Secua Z2 L18: generates an attested device-binding key bound to [challenge] and returns
     * its leaf-first DER certificate chain as standard Base64 strings.
     *
     * Because the leaf certificate's public key IS the device-binding / DPoP public key, the
     * server can cryptographically verify that the exact key signing `deviceProof` and `DPoP`
     * was minted inside verified Android hardware for this app.
     */
    fun generateAttestedKeyAndExportChain(challenge: ByteArray): List<String>? = synchronized(keyLock) {
        val localChallenge = challenge.copyOf()
        try {
            require(localChallenge.size in 8..128) { "invalid attestation challenge length" }
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return null
            if (!generateKeyInternal(attestationChallenge = localChallenge)) return null
            val chain = keyStore().getCertificateChain(ALIAS) ?: return null
            if (chain.size < 2) return null
            val encodedChain = ArrayList<String>(chain.size)
            for (cert in chain) {
                val der = cert?.encoded ?: return null
                if (der.isEmpty()) return null
                encodedChain.add(Base64.encodeToString(der, Base64.NO_WRAP))
            }
            encodedChain
        } catch (_: Throwable) {
            null
        } finally {
            localChallenge.fill(0)
        }
    }

    /**
     * ECDSA P-256 / SHA-256 signature as base64url (no padding) of raw r||s; null on failure
     * or when [message] is not one of the two proof messages (the key signs nothing else).
     */
    fun signProof(message: String): String? = synchronized(keyLock) {
        try {
            require(TeppekiCrypto.isProofMessage(message)) { "not a proof message" }
            ensureKey()
            val ks = keyStore()
            val key = ks.getKey(ALIAS, null) as? PrivateKey ?: error("no device key")
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(message.toByteArray(Charsets.UTF_8))
                sign()
            }
            val raw = TeppekiCrypto.derSignatureToP1363(der)
            TeppekiCrypto.base64UrlNoPad(raw)
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Secua Z2 L17: signs an RFC 9449 DPoP proof JWT (`typ: dpop+jwt`, `alg: ES256`) using the
     * hardware-held device-binding key. Validates `(htm, htu, ath)` before signing so arbitrary
     * data cannot be signed through the method channel.
     */
    fun signDpopProof(
        htm: String,
        htu: String,
        ath: String? = null,
        allowInsecureLocalhost: Boolean = false,
    ): String? = synchronized(keyLock) {
        try {
            require(TeppekiCrypto.isValidDpopRequest(htm, htu, ath, allowInsecureLocalhost)) {
                "invalid DPoP request parameters"
            }
            ensureKey()
            val ks = keyStore()
            val key = ks.getKey(ALIAS, null) as? PrivateKey ?: error("no device key")
            val pub = ks.getCertificate(ALIAS)?.publicKey as? ECPublicKey ?: error("no EC public key")
            val jwkMap = TeppekiCrypto.ecPublicKeyToJwk(pub)
            val jwkJson = JSONObject().apply {
                jwkMap.forEach { (k, v) -> put(k, v) }
            }
            val header = JSONObject().apply {
                put("typ", "dpop+jwt")
                put("alg", "ES256")
                put("jwk", jwkJson)
            }
            val canonicalHtu = TeppekiCrypto.canonicalizeDpopHtu(htu)
            val payload = JSONObject().apply {
                put("jti", UUID.randomUUID().toString())
                put("htm", htm.trim().uppercase(Locale.ROOT))
                put("htu", canonicalHtu)
                put("iat", System.currentTimeMillis() / 1000L)
                if (!ath.isNullOrEmpty()) {
                    put("ath", ath)
                }
            }
            val headerB64 = TeppekiCrypto.base64UrlNoPad(header.toString().toByteArray(Charsets.UTF_8))
            val payloadB64 = TeppekiCrypto.base64UrlNoPad(payload.toString().toByteArray(Charsets.UTF_8))
            val signingInput = "$headerB64.$payloadB64"
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(signingInput.toByteArray(Charsets.UTF_8))
                sign()
            }
            val raw = TeppekiCrypto.derSignatureToP1363(der)
            val sigB64 = TeppekiCrypto.base64UrlNoPad(raw)
            "$signingInput.$sigB64"
        } catch (_: Throwable) {
            null
        }
    }

    /** "StrongBox HSM" / "TEE ハードウェア保護" / "ソフトウェア" / null when there is no key yet. */
    fun securityLevel(): String? = synchronized(keyLock) {
        try {
            val ks = keyStore()
            val key = ks.getKey(ALIAS, null) as? PrivateKey
            if (key == null) {
                null
            } else {
                val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                    .getKeySpec(key, KeyInfo::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    when (info.securityLevel) {
                        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox HSM"
                        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
                        -> "TEE ハードウェア保護"
                        else -> "ソフトウェア"
                    }
                } else {
                    @Suppress("DEPRECATION")
                    if (info.isInsideSecureHardware) "TEE ハードウェア保護" else "ソフトウェア"
                }
            }
        } catch (_: Throwable) {
            null
        }
    }
}
