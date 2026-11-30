package io.github.sc8z35a.daytool.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * TEPPEKI L15: a P-256 key that never leaves this phone's secure hardware.
 *
 * Its public key is registered with the server at sign-in; every session refresh then
 * carries a signature made with the private key. A refresh token copied to another
 * device is useless there, because that device cannot produce the signature.
 */
class DeviceBindingKeys {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "daytool_device_binding_v1"
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    @Synchronized
    private fun ensureKey() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS)) return
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        fun spec(strongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            return builder.build()
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generator.initialize(spec(strongBox = true))
                generator.generateKeyPair()
                return
            } catch (_: Throwable) {
                // No StrongBox: fall back to the TEE
            }
        }
        generator.initialize(spec(strongBox = false))
        generator.generateKeyPair()
    }

    /** Base64 (standard, no wrap) X.509 SubjectPublicKeyInfo of the device key; null on failure. */
    fun publicKeySpkiBase64(): String? = try {
        ensureKey()
        val cert = keyStore().getCertificate(ALIAS) ?: error("no certificate")
        Base64.encodeToString(cert.publicKey.encoded, Base64.NO_WRAP)
    } catch (_: Throwable) {
        null
    }

    /**
     * ECDSA P-256 / SHA-256 signature as base64url (no padding) of raw r||s; null on failure
     * or when [message] is not one of the two proof messages (the key signs nothing else).
     *
     * A lost key is recreated: the server then rejects the proof and asks for a new sign-in,
     * which registers the new key, instead of the app failing to refresh forever.
     */
    fun signProof(message: String): String? = try {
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
        Base64.encodeToString(raw, Base64.NO_WRAP or Base64.URL_SAFE or Base64.NO_PADDING)
    } catch (_: Throwable) {
        null
    }

    /** "StrongBox HSM" / "TEE ハードウェア保護" / "ソフトウェア" / null when there is no key yet. */
    fun securityLevel(): String? = try {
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
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE ハードウェア保護"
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
