package io.github.sc8z35a.daytool.pass.internal

import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer

/** Everything PASS must remember outside the encrypted vault, sealed by the hardware HMAC. */
data class PassState(
    val lockout: LockoutState = LockoutState(),
    val tamperHalted: Boolean = false,
    val tamperReason: String = "",
    /** Engraved-log head after the last append (rollback / truncation detection). */
    val logSeq: Long = 0,
    val logHash: String = "",
    /** APK dex + signing-block fingerprint recorded at first use (TOFU) and its version. */
    val apkFingerprint: String = "",
    val apkVersionCode: Long = 0,
    /** 1.0 s practice of the double-back exit already done. */
    val backPracticeDone: Boolean = false,
)

/**
 * `pass_vault/pass_state.seal`: `u32 len | JSON | HMAC-SHA256 (pass_state_seal_v1)`.
 * A missing or mismatching seal is reported, never silently repaired: the caller turns it
 * into a tamper halt (an attacker deleting the file must not reset a lockout).
 */
class PassStateStore(private val dir: File, private val keys: PassKeystoreManager) {

    companion object {
        private const val MAX_STATE_BYTES = 1024 * 1024 // 1 MiB
    }

    enum class ReadStatus { OK, MISSING, INVALID }

    private val file get() = File(dir, "pass_state.seal")

    fun exists(): Boolean = file.exists()

    @Synchronized
    fun read(): Pair<ReadStatus, PassState> {
        val f = file
        if (!f.exists()) return ReadStatus.MISSING to PassState()
        return try {
            val fileLen = f.length()
            if (fileLen < 37L || fileLen > MAX_STATE_BYTES) return ReadStatus.INVALID to PassState()
            val raw = f.readBytes()
            if (raw.size < 37 || raw.size > MAX_STATE_BYTES) return ReadStatus.INVALID to PassState()
            val len = ByteBuffer.wrap(raw, 0, 4).int
            require(len in 1..(raw.size - 36))
            val body = raw.copyOfRange(4, 4 + len)
            val mac = raw.copyOfRange(4 + len, raw.size)
            if (mac.size != 32 || !keys.verifySeal(body, mac)) {
                ReadStatus.INVALID to PassState()
            } else {
                ReadStatus.OK to decode(JSONObject(String(body, Charsets.UTF_8)))
            }
        } catch (_: Throwable) {
            ReadStatus.INVALID to PassState()
        }
    }

    @Synchronized
    fun write(state: PassState) {
        dir.mkdirs()
        val body = encode(state).toString().toByteArray(Charsets.UTF_8)
        val mac = keys.seal(body)
        val tmp = File(dir, "pass_state.seal.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(ByteBuffer.allocate(4).putInt(body.size).array())
                out.write(body)
                out.write(mac)
                out.fd.sync()
            }
            PassSealedFile.atomicReplace(tmp, file)
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        } finally {
            body.fill(0)
            mac.fill(0)
        }
    }

    fun delete() {
        file.delete()
    }

    private fun encode(s: PassState): JSONObject = JSONObject().apply {
        put("v", 1)
        put("failCount", s.lockout.failCount)
        put("lockouts", s.lockout.lockouts)
        put("untilElapsedMs", s.lockout.untilElapsedMs)
        put("lockoutBootCount", s.lockout.lockoutBootCount)
        put("remainingAtLastCheckMs", s.lockout.remainingAtLastCheckMs)
        put("lastElapsedMs", s.lockout.lastElapsedMs)
        put("lastBootCount", s.lockout.lastBootCount)
        put("attemptInFlight", s.lockout.attemptInFlight)
        put("tamperHalted", s.tamperHalted)
        put("tamperReason", s.tamperReason)
        put("logSeq", s.logSeq)
        put("logHash", s.logHash)
        put("apkFingerprint", s.apkFingerprint)
        put("apkVersionCode", s.apkVersionCode)
        put("backPracticeDone", s.backPracticeDone)
    }

    private fun decode(o: JSONObject): PassState = PassState(
        lockout = LockoutState(
            failCount = o.optInt("failCount"),
            lockouts = o.optInt("lockouts"),
            untilElapsedMs = o.optLong("untilElapsedMs"),
            lockoutBootCount = o.optInt("lockoutBootCount", -1),
            remainingAtLastCheckMs = o.optLong("remainingAtLastCheckMs"),
            lastElapsedMs = o.optLong("lastElapsedMs"),
            lastBootCount = o.optInt("lastBootCount", -1),
            attemptInFlight = o.optBoolean("attemptInFlight"),
        ),
        tamperHalted = o.optBoolean("tamperHalted"),
        tamperReason = o.optString("tamperReason"),
        logSeq = o.optLong("logSeq"),
        logHash = o.optString("logHash"),
        apkFingerprint = o.optString("apkFingerprint"),
        apkVersionCode = o.optLong("apkVersionCode"),
        backPracticeDone = o.optBoolean("backPracticeDone"),
    )
}

/** Small files sealed with the hardware HMAC (vault header, resume checkpoints). */
object PassSealedFile {
    private const val MAX_SEALED_FILE_BYTES = 4 * 1024 * 1024 // 4 MiB

    internal fun atomicReplace(tmp: File, dest: File) {
        if (tmp.renameTo(dest)) return
        val backup = File(dest.parentFile, "${dest.name}.${System.nanoTime()}.bak")
        val movedOld = dest.exists() && dest.renameTo(backup)
        if (tmp.renameTo(dest)) {
            if (movedOld) backup.delete()
            return
        }
        if (movedOld) backup.renameTo(dest)
        tmp.delete()
        throw java.io.IOException("Failed to atomically replace ${dest.name}")
    }

    fun write(file: File, body: ByteArray, keys: PassKeystoreManager) {
        file.parentFile?.mkdirs()
        val mac = keys.seal(body)
        val tmp = File(file.parentFile, "${file.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(body)
                out.write(mac)
                out.fd.sync()
            }
            atomicReplace(tmp, file)
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        } finally {
            mac.fill(0)
        }
    }

    /** Body without the MAC, or null when the file is missing or the MAC does not match. */
    fun read(file: File, keys: PassKeystoreManager): ByteArray? {
        if (!file.exists()) return null
        val len = file.length()
        if (len < 33L || len > MAX_SEALED_FILE_BYTES) return null
        val raw = try {
            file.readBytes()
        } catch (_: Throwable) {
            return null
        }
        if (raw.size < 33 || raw.size > MAX_SEALED_FILE_BYTES) {
            raw.fill(0)
            return null
        }
        val body = raw.copyOfRange(0, raw.size - 32)
        val mac = raw.copyOfRange(raw.size - 32, raw.size)
        raw.fill(0)
        return try {
            if (keys.verifySeal(body, mac)) {
                body
            } else {
                body.fill(0)
                null
            }
        } finally {
            mac.fill(0)
        }
    }
}
