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

    enum class ReadStatus { OK, MISSING, INVALID }

    private val file get() = File(dir, "pass_state.seal")

    fun exists(): Boolean = file.exists()

    @Synchronized
    fun read(): Pair<ReadStatus, PassState> {
        val f = file
        if (!f.exists()) return ReadStatus.MISSING to PassState()
        return try {
            val raw = f.readBytes()
            if (raw.size < 37) return ReadStatus.INVALID to PassState()
            val len = ByteBuffer.wrap(raw, 0, 4).int
            require(len in 1..(raw.size - 36) && 4 + len + 32 == raw.size)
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
                out.flush()
                out.fd.sync()
            }
            if (!tmp.renameTo(file)) {
                val backup = File(dir, "pass_state.seal.${System.nanoTime()}.bak")
                val movedOld = file.exists() && file.renameTo(backup)
                if (!tmp.renameTo(file)) {
                    if (movedOld) backup.renameTo(file)
                    throw java.io.IOException("pass_state.seal の原子的更新に失敗しました")
                }
                if (movedOld) backup.delete()
            }
        } finally {
            if (tmp.exists()) tmp.delete()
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
    fun write(file: File, body: ByteArray, keys: PassKeystoreManager) {
        file.parentFile?.mkdirs()
        val mac = keys.seal(body)
        val tmp = File(file.parentFile, "${file.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(body)
                out.write(mac)
                out.flush()
                out.fd.sync()
            }
            if (!tmp.renameTo(file)) {
                val backup = File(file.parentFile, "${file.name}.${System.nanoTime()}.bak")
                val movedOld = file.exists() && file.renameTo(backup)
                if (!tmp.renameTo(file)) {
                    if (movedOld) backup.renameTo(file)
                    throw java.io.IOException("${file.name} の原子的更新に失敗しました")
                }
                if (movedOld) backup.delete()
            }
        } finally {
            if (tmp.exists()) tmp.delete()
        }
    }

    /** Body without the MAC, or null when the file is missing or the MAC does not match. */
    fun read(file: File, keys: PassKeystoreManager): ByteArray? {
        if (!file.exists()) return null
        val raw = file.readBytes()
        if (raw.size < 33) return null
        val body = raw.copyOfRange(0, raw.size - 32)
        val mac = raw.copyOfRange(raw.size - 32, raw.size)
        return if (keys.verifySeal(body, mac)) body else null
    }
}
