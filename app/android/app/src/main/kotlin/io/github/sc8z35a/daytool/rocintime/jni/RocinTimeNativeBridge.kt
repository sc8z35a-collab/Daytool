package io.github.sc8z35a.daytool.rocintime.jni

import org.json.JSONArray
import org.json.JSONObject

/**
 * JNI boundary of `librocintime_core.so` (`rust/rocintime_core`).
 *
 * Mirrors DAYTOOL's Bucket PASS native framing:
 * - `[0][utf8-json]` on success
 * - `[1][{"code","message"}]` on error
 * - Incoming `ByteArray` passphrases are immediately overwritten with zeros inside Rust
 *   after being copied into `Zeroizing<Vec<u8>>`.
 * - Lock duration is compile-time fixed to 10 years (`LockDuration::FixedTenYears`).
 */
object RocinTimeNativeBridge {

    @Volatile
    var loadError: String? = null
        private set

    @Volatile
    var isLoaded: Boolean = false
        private set

    /** True when `librocintime_core.so` loaded cleanly (fail-closed otherwise). */
    val isAvailable: Boolean by lazy {
        try {
            System.loadLibrary("rocintime_core")
            isLoaded = true
            true
        } catch (t: Throwable) {
            loadError = t.message ?: t.javaClass.simpleName
            isLoaded = false
            false
        }
    }

    @JvmStatic external fun nativeVersion(): String

    @JvmStatic external fun nativeRequestCancel(): Boolean

    @JvmStatic external fun nativeGetProgress(): String

    @JvmStatic external fun nativeVerifyQuorumRound(json: String): ByteArray?

    @JvmStatic external fun nativeDiagnoseCompat(filePath: String, entryType: Int): ByteArray?

    @JvmStatic external fun nativeVerifyRecoveryQuiz(
        sheetJson: String,
        indicesJson: String,
        answersJson: String,
    ): Boolean

    @JvmStatic external fun nativeSealStreaming(json: String, passphrase: ByteArray?): ByteArray?

    @JvmStatic external fun nativeInspectHealth(zipPath: String): ByteArray?

    @JvmStatic external fun nativeScrubRepair(pathsJson: String, outZipPath: String): ByteArray?

    @JvmStatic external fun nativeUnlockStreaming(json: String, passphrase: ByteArray?): ByteArray?
}

class RocinTimeNativeException(val code: String, message: String) : Exception(message)

/** Framed JSON convenience wrapper over [RocinTimeNativeBridge]. */
object RocinTimeNative {

    private fun requireAvailable() {
        if (!RocinTimeNativeBridge.isAvailable) {
            throw RocinTimeNativeException(
                "native_unavailable",
                RocinTimeNativeBridge.loadError ?: "librocintime_core.so is not loaded",
            )
        }
    }

    fun unwrapJson(framed: ByteArray?): JSONObject {
        if (framed == null || framed.isEmpty()) {
            throw RocinTimeNativeException("native_empty", "empty native response")
        }
        val status = framed[0].toInt()
        val payload = try {
            framed.copyOfRange(1, framed.size)
        } finally {
            framed.fill(0)
        }
        val text = try {
            String(payload, Charsets.UTF_8)
        } finally {
            payload.fill(0)
        }
        if (status == 0) {
            return try {
                JSONObject(text)
            } catch (_: Throwable) {
                // Never embed raw native payload in exception messages (may contain recoverySheet secrets).
                throw RocinTimeNativeException("native_malformed", "malformed native response")
            }
        }
        val err = try {
            JSONObject(text)
        } catch (_: Throwable) {
            JSONObject()
        }
        val errCode = if (!err.isNull("code")) {
            err.optString("code", "").trim().takeIf { it.isNotEmpty() } ?: "native_error"
        } else {
            "native_error"
        }
        val errMsg = if (!err.isNull("message")) {
            err.optString("message", "").trim().takeIf { it.isNotEmpty() } ?: "native execution failed"
        } else {
            "native execution failed"
        }
        throw RocinTimeNativeException(errCode, errMsg)
    }

    fun verifyQuorumRound(observations: List<Pair<Long, String>>): JSONObject {
        requireAvailable()
        val arr = JSONArray()
        for ((round, sigHex) in observations) {
            arr.put(JSONObject().put("round", round).put("sigHex", sigHex))
        }
        val req = JSONObject().put("observations", arr).toString()
        return unwrapJson(RocinTimeNativeBridge.nativeVerifyQuorumRound(req))
    }

    fun diagnoseCompat(filePath: String, entryType: Int): JSONObject {
        requireAvailable()
        return unwrapJson(RocinTimeNativeBridge.nativeDiagnoseCompat(filePath, entryType))
    }

    fun verifyRecoveryQuiz(
        sheet: List<String>,
        indices: List<Int>,
        answers: List<String>,
    ): Boolean {
        requireAvailable()
        return RocinTimeNativeBridge.nativeVerifyRecoveryQuiz(
            JSONArray(sheet).toString(),
            JSONArray(indices).toString(),
            JSONArray(answers).toString(),
        )
    }

    fun sealStreaming(request: JSONObject, passphrase: ByteArray?): JSONObject {
        return try {
            requireAvailable()
            unwrapJson(RocinTimeNativeBridge.nativeSealStreaming(request.toString(), passphrase))
        } finally {
            passphrase?.fill(0)
        }
    }

    fun inspectHealth(zipPath: String): JSONObject {
        requireAvailable()
        return unwrapJson(RocinTimeNativeBridge.nativeInspectHealth(zipPath))
    }

    fun scrubRepair(paths: List<String>, outZipPath: String): JSONObject {
        requireAvailable()
        return unwrapJson(
            RocinTimeNativeBridge.nativeScrubRepair(JSONArray(paths).toString(), outZipPath),
        )
    }

    fun unlockStreaming(request: JSONObject, passphrase: ByteArray?): JSONObject {
        return try {
            requireAvailable()
            unwrapJson(RocinTimeNativeBridge.nativeUnlockStreaming(request.toString(), passphrase))
        } finally {
            passphrase?.fill(0)
        }
    }

    fun progress(): JSONObject {
        if (!RocinTimeNativeBridge.isAvailable) {
            return JSONObject().put("done", 0).put("total", 0).put("cancelled", false)
        }
        return try {
            JSONObject(RocinTimeNativeBridge.nativeGetProgress())
        } catch (_: Throwable) {
            JSONObject().put("done", 0).put("total", 0).put("cancelled", false)
        }
    }
}
