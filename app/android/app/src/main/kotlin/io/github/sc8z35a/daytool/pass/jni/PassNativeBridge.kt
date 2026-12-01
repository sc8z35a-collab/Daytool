package io.github.sc8z35a.daytool.pass.jni

import org.json.JSONArray
import org.json.JSONObject

/**
 * JNI boundary of the Rust core `libpass_core.so` (rust/pass_core). Only byte arrays and
 * strings cross it; key material never comes back to the JVM. Every byte array passed in
 * is overwritten with zeros by the native side after it has been copied.
 *
 * Results of the byte-array methods are framed: `[0][payload]` on success (JSON or raw
 * bytes depending on the method), `[1][{"code","message"}]` on error.
 */
object PassNativeBridge {

    @Volatile
    var loadError: String? = null
        private set

    /** True when the library could be loaded (false: PASS stays closed, fail-closed). */
    val isAvailable: Boolean by lazy {
        try {
            System.loadLibrary("pass_core")
            true
        } catch (t: Throwable) {
            loadError = t.message ?: t.javaClass.simpleName
            false
        }
    }

    @JvmStatic external fun nativeVersion(): String

    @JvmStatic external fun nativeCall(method: String, json: String, bins: Array<ByteArray?>?): ByteArray?

    @JvmStatic external fun nativeLockAndZeroize(): String

    @JvmStatic external fun nativeEvaluatePassword(password: ByteArray): ByteArray?

    @JvmStatic external fun nativeUnlockVault(bins: Array<ByteArray?>, recovery: Boolean): ByteArray?

    @JvmStatic external fun nativeEncryptMediaStream(jobId: String): ByteArray?

    @JvmStatic external fun nativeResumeEncryptMediaStream(checkpoint: ByteArray, thumb: ByteArray?): ByteArray?

    @JvmStatic external fun nativeDiscardResumeCheckpoint(itemId: String): ByteArray?

    @JvmStatic external fun nativePruneExpiredResumes(checkpoints: Array<ByteArray?>): ByteArray?

    @JvmStatic external fun nativeDecryptMediaRange(handle: Long, position: Long, buffer: ByteArray, offset: Int, size: Int): Int

    @JvmStatic external fun nativeMediaStreamSize(handle: Long): Long

    @JvmStatic external fun nativeRunAntiTamper(apkPath: String, harden: Boolean): String

    @JvmStatic external fun nativeHardenProcess(): Boolean

    @JvmStatic external fun nativeDerivePersistentKey(
        ikm: ByteArray,
        signingPin: String,
        deviceLocked: Boolean,
        bootState: String,
        domain: String,
    ): ByteArray?

    @JvmStatic external fun nativeComputeRuntimeVerdictMac(
        ikm: ByteArray,
        apkHash: String,
        bootHash: String,
        nonce: String,
        payload: ByteArray,
    ): ByteArray?

    @JvmStatic external fun nativeVerifyRuntimeVerdictMac(
        ikm: ByteArray,
        apkHash: String,
        bootHash: String,
        nonce: String,
        payload: ByteArray,
        expectedMac: ByteArray,
    ): Boolean

    @JvmStatic external fun nativeSecuaAuditAppend(
        path: String,
        hmacKey: ByteArray,
        wallMs: Long,
        monoMs: Long,
        eventCode: String,
        severity: String,
        layer: String,
        detail: String,
        passAnchor: String,
    ): String

    @JvmStatic external fun nativeSecuaAuditVerify(
        path: String,
        hmacKey: ByteArray,
        minSeq: Long,
        expectedPassAnchor: String,
    ): String

    /** Cash Drive APP (Q21:A / Q28:A): stateless Argon2id + Dual-AEAD `.cdsave` snapshot seal. */
    @JvmStatic external fun nativeCashDriveSealSnapshot(
        entryId: String,
        passphrase: ByteArray,
        plaintext: ByteArray,
    ): ByteArray?

    /** Cash Drive APP (Q21:A / Q28:A): stateless Argon2id + Dual-AEAD `.cdsave` snapshot open. */
    @JvmStatic external fun nativeCashDriveOpenSnapshot(
        expectedEntryId: String,
        passphrase: ByteArray,
        container: ByteArray,
    ): ByteArray?
}

class PassNativeException(val code: String, message: String) : Exception(message)

/** Convenience layer over [PassNativeBridge] (framing, JSON). */
object PassNative {

    fun unwrap(framed: ByteArray?): ByteArray {
        if (framed == null || framed.isEmpty()) throw PassNativeException("native", "no result")
        val payload = framed.copyOfRange(1, framed.size)
        if (framed[0].toInt() == 0) {
            framed.fill(0)
            return payload
        }
        val err = try {
            JSONObject(String(payload, Charsets.UTF_8))
        } catch (_: Throwable) {
            JSONObject()
        }
        throw PassNativeException(err.optString("code", "native"), err.optString("message", "error"))
    }

    fun call(method: String, args: JSONObject = JSONObject(), vararg bins: ByteArray?): ByteArray {
        if (!PassNativeBridge.isAvailable) {
            throw PassNativeException("native_unavailable", PassNativeBridge.loadError ?: "libpass_core.so missing")
        }
        val framed = PassNativeBridge.nativeCall(method, args.toString(), arrayOf(*bins))
        return unwrap(framed)
    }

    fun json(method: String, args: JSONObject = JSONObject(), vararg bins: ByteArray?): JSONObject {
        val out = call(method, args, *bins)
        return JSONObject(String(out, Charsets.UTF_8))
    }

    fun array(method: String, args: JSONObject = JSONObject(), vararg bins: ByteArray?): JSONArray {
        val out = call(method, args, *bins)
        return JSONArray(String(out, Charsets.UTF_8))
    }

    fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = ((Character.digit(hex[2 * i], 16) shl 4) or Character.digit(hex[2 * i + 1], 16)).toByte()
        }
        return out
    }

    fun bytesToHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}
