package io.github.sc8z35a.daytool.pass.internal

import android.os.Build
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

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

    enum class ReadStatus { OK, MISSING, INVALID, KEYSTORE_UNAVAILABLE }

    private val file get() = File(dir, "pass_state.seal")

    @Synchronized
    fun exists(): Boolean = file.exists()

    @Synchronized
    fun read(): Pair<ReadStatus, PassState> {
        val f = file
        if (PassSealedFile.isSymlinkSafe(f)) return ReadStatus.INVALID to PassState()
        if (!f.exists()) return ReadStatus.MISSING to PassState()
        var raw: ByteArray? = null
        var body: ByteArray? = null
        var mac: ByteArray? = null
        return try {
            if (!f.isFile || PassSealedFile.isSymlinkSafe(f)) return ReadStatus.INVALID to PassState()
            raw = PassSealedFile.readBounded(f, MAX_STATE_BYTES) ?: return ReadStatus.INVALID to PassState()
            if (raw.size < 37 || raw.size > MAX_STATE_BYTES) return ReadStatus.INVALID to PassState()
            val len = ByteBuffer.wrap(raw, 0, 4).int
            require(len in 1..(raw.size - 36))
            body = raw.copyOfRange(4, 4 + len)
            mac = raw.copyOfRange(4 + len, raw.size)
            if (mac.size != 32) return ReadStatus.INVALID to PassState()
            when (keys.verifySealDetailed(body, mac)) {
                PassKeystoreManager.SealVerifyResult.VALID ->
                    ReadStatus.OK to decode(JSONObject(String(body, Charsets.UTF_8)))
                PassKeystoreManager.SealVerifyResult.KEYSTORE_UNAVAILABLE ->
                    ReadStatus.KEYSTORE_UNAVAILABLE to PassState()
                PassKeystoreManager.SealVerifyResult.MISMATCH ->
                    ReadStatus.INVALID to PassState()
            }
        } catch (_: Throwable) {
            ReadStatus.INVALID to PassState()
        } finally {
            raw?.fill(0)
            body?.fill(0)
            mac?.fill(0)
        }
    }

    @Synchronized
    fun write(state: PassState) {
        dir.mkdirs()
        if (PassSealedFile.isSymlinkSafe(file)) {
            throw SecurityException("Refusing to write PASS state through symlink")
        }
        val body = encode(state).toString().toByteArray(Charsets.UTF_8)
        var mac: ByteArray? = null
        val tmp = File(dir, "pass_state.seal.${System.nanoTime()}.tmp")
        try {
            if (PassSealedFile.isSymlinkSafe(tmp)) {
                throw SecurityException("Refusing to write PASS state temp symlink")
            }
            mac = keys.seal(body)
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
            mac?.fill(0)
        }
    }

    @Synchronized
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
    private val ioLock = Any()

    enum class SealReadStatus { OK, MISSING, INVALID, KEYSTORE_UNAVAILABLE }

    data class SealReadResult(val status: SealReadStatus, val body: ByteArray?)

    private class WipingBuffer(initialCapacity: Int = 4096) {
        private var buf = ByteArray(initialCapacity)
        private var count = 0

        fun write(src: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            val needed = count + len
            if (needed > buf.size) {
                var newCap = buf.size.coerceAtLeast(1024)
                while (newCap < needed) {
                    newCap = if (newCap > Int.MAX_VALUE / 2) needed else newCap * 2
                }
                val next = ByteArray(newCap)
                System.arraycopy(buf, 0, next, 0, count)
                buf.fill(0)
                buf = next
            }
            System.arraycopy(src, off, buf, count, len)
            count = needed
        }

        fun toByteArray(): ByteArray = buf.copyOf(count)

        fun wipe() {
            buf.fill(0)
            count = 0
        }
    }

    internal fun isSymlinkSafe(file: File): Boolean = try {
        Files.isSymbolicLink(file.toPath())
    } catch (_: LinkageError) {
        // Android API 24-25 lack java.nio.file.Files; use POSIX Os.lstat and fail closed on error.
        try {
            val st = android.system.Os.lstat(file.path)
            android.system.OsConstants.S_ISLNK(st.st_mode)
        } catch (e: android.system.ErrnoException) {
            e.errno != android.system.OsConstants.ENOENT
        } catch (_: Throwable) {
            true
        }
    } catch (_: Throwable) {
        true
    }

    internal fun readBounded(file: File, maxBytes: Int): ByteArray? {
        if (isSymlinkSafe(file)) return null
        val out = WipingBuffer()
        val buf = ByteArray(16 * 1024)
        var total = 0
        try {
            FileInputStream(file).use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    if (n > maxBytes - total) return null
                    out.write(buf, 0, n)
                    total += n
                }
            }
            return out.toByteArray()
        } catch (_: Throwable) {
            return null
        } finally {
            buf.fill(0)
            out.wipe()
        }
    }

    private fun fsyncParentDir(file: File) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val parent = file.parentFile ?: return
        try {
            FileChannel.open(parent.toPath(), StandardOpenOption.READ).use { ch ->
                ch.force(true)
            }
        } catch (_: Throwable) {}
    }

    internal fun atomicReplace(tmp: File, dest: File) {
        if (isSymlinkSafe(dest)) {
            tmp.delete()
            throw SecurityException("Refusing to replace symlink ${dest.name}")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                Files.move(
                    tmp.toPath(),
                    dest.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
                fsyncParentDir(dest)
                return
            } catch (_: Throwable) {
                // Fall back to standard renameTo below when filesystem rejects ATOMIC_MOVE.
            }
        }
        if (tmp.renameTo(dest)) {
            fsyncParentDir(dest)
            return
        }
        val backup = File(dest.parentFile, "${dest.name}.${System.nanoTime()}.bak")
        val movedOld = dest.exists() && dest.renameTo(backup)
        if (tmp.renameTo(dest)) {
            if (movedOld) backup.delete()
            fsyncParentDir(dest)
            return
        }
        if (movedOld) backup.renameTo(dest)
        tmp.delete()
        throw java.io.IOException("Failed to atomically replace ${dest.name}")
    }

    fun write(file: File, body: ByteArray, keys: PassKeystoreManager) = synchronized(ioLock) {
        file.parentFile?.mkdirs()
        if (isSymlinkSafe(file)) {
            throw SecurityException("Refusing to write sealed PASS file through symlink")
        }
        var mac: ByteArray? = null
        val tmp = File(file.parentFile, "${file.name}.${System.nanoTime()}.tmp")
        try {
            if (isSymlinkSafe(tmp)) {
                throw SecurityException("Refusing to write sealed PASS temp symlink")
            }
            mac = keys.seal(body)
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
            mac?.fill(0)
        }
    }

    /** Detailed read distinguishing missing, tampered MAC, and transient Keystore unavailability. */
    fun readDetailed(file: File, keys: PassKeystoreManager): SealReadResult = synchronized(ioLock) {
        if (isSymlinkSafe(file)) return SealReadResult(SealReadStatus.INVALID, null)
        if (!file.exists()) return SealReadResult(SealReadStatus.MISSING, null)
        if (!file.isFile) return SealReadResult(SealReadStatus.INVALID, null)
        val raw = readBounded(file, MAX_SEALED_FILE_BYTES)
            ?: return SealReadResult(SealReadStatus.INVALID, null)
        if (raw.size < 33 || raw.size > MAX_SEALED_FILE_BYTES) {
            raw.fill(0)
            return SealReadResult(SealReadStatus.INVALID, null)
        }
        val body = raw.copyOfRange(0, raw.size - 32)
        val mac = raw.copyOfRange(raw.size - 32, raw.size)
        raw.fill(0)
        return try {
            when (keys.verifySealDetailed(body, mac)) {
                PassKeystoreManager.SealVerifyResult.VALID ->
                    SealReadResult(SealReadStatus.OK, body)
                PassKeystoreManager.SealVerifyResult.KEYSTORE_UNAVAILABLE -> {
                    body.fill(0)
                    SealReadResult(SealReadStatus.KEYSTORE_UNAVAILABLE, null)
                }
                PassKeystoreManager.SealVerifyResult.MISMATCH -> {
                    body.fill(0)
                    SealReadResult(SealReadStatus.INVALID, null)
                }
            }
        } finally {
            mac.fill(0)
        }
    }

    /** Body without the MAC, or null when the file is missing or the MAC does not match. */
    fun read(file: File, keys: PassKeystoreManager): ByteArray? = readDetailed(file, keys).body
}
