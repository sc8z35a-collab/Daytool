package com.example.forge.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Signs DPoP-style request proofs with the device key (see SecureHttpClientFactory). */
interface DeviceProofSigner {
    val deviceId: String
    fun publicJwk(): JSONObject
    /** Returns a JOSE ES256 signature: raw R||S, 64 bytes. */
    fun signEs256(input: ByteArray): ByteArray
}

/**
 * Android Keystore wrapper with a FIXED set of keys (Android 17 enforces per-app keystore limits: 50,000 keys):
 *  - forge.device.sign : EC P-256 request-signing key, TEE (fast; StrongBox can be slow per signature)
 *  - forge.token.wrap  : AES-256-GCM for credentials & sensitive caches (crypto-shredded on HIGH risk)
 *  - forge.data.wrap   : AES-256-GCM for user data (StrongBox when available; NEVER shredded automatically)
 * Keys are non-exportable; StrongBox falls back to TEE when the device has none.
 */
class StrongBoxCryptoStore(
    private val context: Context,
    override val deviceId: String,
) : DeviceProofSigner {

    companion object {
        const val DEVICE_SIGN_ALIAS = "forge.device.sign"
        const val TOKEN_WRAP_ALIAS = "forge.token.wrap"
        const val DATA_WRAP_ALIAS = "forge.data.wrap"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
    }

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    val hasStrongBox: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    fun hasDeviceSigningKey(): Boolean = keyStore.containsAlias(DEVICE_SIGN_ALIAS)

    @Synchronized
    fun ensureDeviceSigningKey() {
        if (keyStore.containsAlias(DEVICE_SIGN_ALIAS)) return
        val spec = KeyGenParameterSpec.Builder(DEVICE_SIGN_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    override fun publicJwk(): JSONObject {
        ensureDeviceSigningKey()
        val pub = keyStore.getCertificate(DEVICE_SIGN_ALIAS).publicKey as ECPublicKey
        return JSONObject()
            .put("kty", "EC")
            .put("crv", "P-256")
            .put("x", b64url(unsigned32(pub.w.affineX)))
            .put("y", b64url(unsigned32(pub.w.affineY)))
    }

    override fun signEs256(input: ByteArray): ByteArray {
        ensureDeviceSigningKey()
        val key = keyStore.getKey(DEVICE_SIGN_ALIAS, null) as PrivateKey
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(input)
            sign()
        }
        return derToRawEcdsa(der)
    }

    fun encrypt(alias: String, plaintext: ByteArray, aad: ByteArray? = null): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, ensureAesKey(alias))
        aad?.let { cipher.updateAAD(it) }
        val iv = cipher.iv
        require(iv.size == GCM_IV_BYTES) { "Unexpected GCM IV size" }
        return iv + cipher.doFinal(plaintext)
    }

    fun decrypt(alias: String, blob: ByteArray, aad: ByteArray? = null): ByteArray {
        require(blob.size > GCM_IV_BYTES) { "Ciphertext too short" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, ensureAesKey(alias), GCMParameterSpec(GCM_TAG_BITS, blob, 0, GCM_IV_BYTES))
        aad?.let { cipher.updateAAD(it) }
        return cipher.doFinal(blob, GCM_IV_BYTES, blob.size - GCM_IV_BYTES)
    }

    /** Crypto-shredding primitive: data encrypted with a deleted key becomes unrecoverable. */
    fun deleteKey(alias: String) {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    @Synchronized
    private fun ensureAesKey(alias: String): SecretKey {
        (keyStore.getKey(alias, null) as? SecretKey)?.let { return it }
        val preferStrongBox = alias == DATA_WRAP_ALIAS && hasStrongBox
        return try {
            generateAesKey(alias, preferStrongBox)
        } catch (e: StrongBoxUnavailableException) {
            generateAesKey(alias, strongBox = false)
        }
    }

    private fun generateAesKey(alias: String, strongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) builder.setIsStrongBoxBacked(true)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
            init(builder.build())
            generateKey()
        }
    }

    private fun unsigned32(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        return when {
            bytes.size == 32 -> bytes
            bytes.size > 32 -> bytes.copyOfRange(bytes.size - 32, bytes.size)
            else -> ByteArray(32 - bytes.size) + bytes
        }
    }

    /** ASN.1 DER SEQUENCE{INTEGER r, INTEGER s} → 64-byte R||S (JOSE ES256) with strict bounds checks. */
    private fun derToRawEcdsa(der: ByteArray): ByteArray {
        require(der.size >= 8) { "DER signature too short" }
        var i = 0
        require(der[i++].toInt() == 0x30) { "Not a DER sequence" }
        val seqLenByte = der[i++].toInt() and 0xFF
        val seqLen = if ((seqLenByte and 0x80) != 0) {
            val numBytes = seqLenByte and 0x7F
            require(numBytes in 1..2 && i + numBytes <= der.size) { "Invalid DER length" }
            var acc = 0
            repeat(numBytes) { acc = (acc shl 8) or (der[i++].toInt() and 0xFF) }
            acc
        } else {
            seqLenByte
        }
        require(i + seqLen == der.size) { "DER sequence length mismatch" }

        fun readInt(): ByteArray {
            require(i + 2 <= der.size && der[i++].toInt() == 0x02) { "Not a DER integer" }
            val len = der[i++].toInt() and 0xFF
            require(len in 1..33 && i + len <= der.size) { "Invalid DER integer length: $len" }
            val v = der.copyOfRange(i, i + len)
            i += len
            return unsigned32(BigInteger(1, v))
        }
        val r = readInt()
        val s = readInt()
        require(i == der.size) { "Unexpected trailing bytes in DER signature" }
        return r + s
    }

    private fun b64url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}

/** Stores access/refresh tokens encrypted with forge.token.wrap under files/forge_secure/ (excluded from backup). */
class EncryptedTokenStore(context: Context, private val crypto: StrongBoxCryptoStore) {
    private val file = File(File(context.filesDir, "forge_secure").apply { mkdirs() }, "session.bin")
    private val aad = "forge-session-v1".toByteArray()

    @Synchronized
    fun write(session: JSONObject) {
        val tmp = File(file.parentFile, "session.bin.tmp")
        val ciphertext = crypto.encrypt(StrongBoxCryptoStore.TOKEN_WRAP_ALIAS, session.toString().toByteArray(), aad)
        FileOutputStream(tmp).use { out ->
            out.write(ciphertext)
            out.flush()
            out.fd.sync()
        }
        if (!tmp.renameTo(file)) {
            file.delete()
            check(tmp.renameTo(file)) { "Failed to atomically replace session store" }
        }
    }

    @Synchronized
    fun read(): JSONObject? = runCatching {
        if (!file.isFile) return null
        JSONObject(String(crypto.decrypt(StrongBoxCryptoStore.TOKEN_WRAP_ALIAS, file.readBytes(), aad)))
    }.getOrNull()

    @Synchronized
    fun clear() {
        file.delete()
    }
}
