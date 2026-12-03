package io.github.sc8z35a.daytool.pass.internal

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import io.github.sc8z35a.daytool.security.TeppekiCrypto
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Non-exportable Android Keystore keys of Bucket PASS 2026 (StrongBox first, TEE fallback):
 * 1. `pass_hw_pepper_v1`  HMAC-SHA256: hardware pepper for the Argon2id KEK (and recovery);
 * 2. `pass_log_sign_v1`   ECDSA P-256: signs every engraved-log entry and checkpoint;
 * 3. `pass_state_seal_v1` HMAC-SHA256: seals lockout / clock / log-head state, resume
 *    checkpoints and the vault header, and derives the ML-DSA-65 seed.
 *
 * The keys require an unlocked device where supported (`setUnlockedDeviceRequired`).
 * Their outputs (pepper, seed) pass through this process briefly and are wiped by the
 * callers right after the native call.
 */
class PassKeystoreManager {

    companion object {
        const val PEPPER_ALIAS = "pass_hw_pepper_v1"
        const val LOG_SIGN_ALIAS = "pass_log_sign_v1"
        const val STATE_SEAL_ALIAS = "pass_state_seal_v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private val keystoreLock = Any()
        private val PEPPER_LABEL = "BPASS26/pepper/v1".toByteArray()
        private val SEED_LABEL = "BPASS26/mldsa-seed/v1".toByteArray()
        private val SEAL_LABEL = "BPASS26/state-seal/v1".toByteArray()
    }

    data class ProtectionLevel(val strongBox: Boolean, val label: String)

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun keysPresent(): Boolean = synchronized(keystoreLock) {
        try {
            val ks = keyStore()
            ks.containsAlias(PEPPER_ALIAS) && ks.containsAlias(LOG_SIGN_ALIAS) && ks.containsAlias(STATE_SEAL_ALIAS)
        } catch (_: Throwable) {
            false
        }
    }

    /** Creates the three keys if needed; returns the protection level actually obtained. */
    fun ensureKeys(): ProtectionLevel = synchronized(keystoreLock) {
        val ks = keyStore()
        if (!ks.containsAlias(PEPPER_ALIAS)) generateHmac(PEPPER_ALIAS)
        if (!ks.containsAlias(STATE_SEAL_ALIAS)) generateHmac(STATE_SEAL_ALIAS)
        if (!ks.containsAlias(LOG_SIGN_ALIAS)) generateEc(LOG_SIGN_ALIAS)
        protectionLevel()
    }

    /** Tries StrongBox + unlocked-device first, then relaxes one property at a time. */
    private fun <T> withFallbacks(build: (strongBox: Boolean, unlockedRequired: Boolean) -> T): T {
        val attempts = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                add(true to true)
                add(true to false)
                add(false to true)
            }
            add(false to false)
        }
        var last: Throwable? = null
        for ((sb, unlocked) in attempts) {
            try {
                return build(sb, unlocked)
            } catch (t: Throwable) {
                last = t
            }
        }
        throw last ?: IllegalStateException("keystore")
    }

    private fun applyCommon(b: KeyGenParameterSpec.Builder, strongBox: Boolean, unlockedRequired: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            if (strongBox) b.setIsStrongBoxBacked(true)
            if (unlockedRequired) b.setUnlockedDeviceRequired(true)
        }
    }

    private fun generateHmac(alias: String) {
        withFallbacks { sb, unlocked ->
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
            val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            applyCommon(b, sb, unlocked)
            gen.init(b.build())
            gen.generateKey()
        }
    }

    private fun generateEc(alias: String) {
        withFallbacks { sb, unlocked ->
            val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
            applyCommon(b, sb, unlocked)
            gen.initialize(b.build())
            gen.generateKeyPair()
        }
    }

    private fun hmac(alias: String, vararg parts: ByteArray): ByteArray = synchronized(keystoreLock) {
        val key = keyStore().getKey(alias, null) as? SecretKey ?: error("missing key $alias")
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        for (p in parts) mac.update(p)
        mac.doFinal()
    }

    /** Hardware pepper for the vault (32 bytes). Callers wipe it after use. */
    fun pepper(hwSalt: ByteArray): ByteArray = hmac(PEPPER_ALIAS, PEPPER_LABEL, hwSalt)

    /** 32-byte ML-DSA-65 seed bound to this device's hardware key. Callers wipe it. */
    fun mldsaSeed(): ByteArray = hmac(STATE_SEAL_ALIAS, SEED_LABEL)

    fun seal(data: ByteArray): ByteArray = hmac(STATE_SEAL_ALIAS, SEAL_LABEL, data)

    enum class SealVerifyResult { VALID, MISMATCH, KEYSTORE_UNAVAILABLE }

    fun verifySealDetailed(data: ByteArray, mac: ByteArray): SealVerifyResult {
        var computed: ByteArray? = null
        return try {
            computed = seal(data)
            if (MessageDigest.isEqual(computed, mac)) SealVerifyResult.VALID else SealVerifyResult.MISMATCH
        } catch (_: Throwable) {
            SealVerifyResult.KEYSTORE_UNAVAILABLE
        } finally {
            computed?.fill(0)
        }
    }

    fun verifySeal(data: ByteArray, mac: ByteArray): Boolean =
        verifySealDetailed(data, mac) == SealVerifyResult.VALID

    /** ECDSA P-256 over SHA-256(message) with the log key, raw r||s (64 bytes). */
    fun signLog(message: ByteArray): ByteArray = synchronized(keystoreLock) {
        val key = keyStore().getKey(LOG_SIGN_ALIAS, null) as? PrivateKey ?: error("missing log key")
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(message)
            sign()
        }
        TeppekiCrypto.derSignatureToP1363(der)
    }

    /** X.509 SubjectPublicKeyInfo of the log key. */
    fun logPublicKeySpki(): ByteArray = synchronized(keystoreLock) {
        keyStore().getCertificate(LOG_SIGN_ALIAS)?.publicKey?.encoded ?: error("missing log key")
    }

    fun protectionLevel(): ProtectionLevel = synchronized(keystoreLock) {
        try {
            val key = keyStore().getKey(PEPPER_ALIAS, null) as? SecretKey
            if (key == null) {
                ProtectionLevel(false, "未作成")
            } else {
                val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                    .getKeySpec(key, KeyInfo::class.java) as KeyInfo
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    when (info.securityLevel) {
                        KeyProperties.SECURITY_LEVEL_STRONGBOX -> ProtectionLevel(true, "StrongBox HSM")
                        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
                        -> ProtectionLevel(false, "TEE ハードウェア保護")
                        else -> ProtectionLevel(false, "ソフトウェア保護")
                    }
                } else {
                    @Suppress("DEPRECATION")
                    if (info.isInsideSecureHardware) ProtectionLevel(false, "TEE ハードウェア保護") else ProtectionLevel(false, "ソフトウェア保護")
                }
            }
        } catch (_: Throwable) {
            ProtectionLevel(false, "AndroidKeyStore")
        }
    }

    /** Removes the PASS keys (only used when the vault itself is deleted). */
    fun deleteKeys() = synchronized(keystoreLock) {
        val ks = keyStore()
        for (a in listOf(PEPPER_ALIAS, LOG_SIGN_ALIAS, STATE_SEAL_ALIAS)) {
            try {
                ks.deleteEntry(a)
            } catch (_: Throwable) {}
        }
    }
}
