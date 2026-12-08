package io.github.sc8z35a.daytool.cashdrive

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.github.sc8z35a.daytool.media.MediaPathPolicy
import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Per-entry isolated encrypted storage for **Cash Drive APP** (Q5:A, Q10:A, Q17:A, Idea #1, Idea #3).
 *
 * Security invariants:
 * - Stored strictly inside `files/cash_drive/` (enforced via `MediaPathPolicy.requireContainedWithin`
 *   and excluded from backup/D2D transfer via L23 `allowBackup="false"`).
 * - Completely separated from DAYTOOL's main Drift DB and Bucket PASS's zero-knowledge vault keys.
 * - Uses dedicated Android Keystore AES-256-GCM wrap key (`daytool_cash_drive_wrap_v1`, StrongBox
 *   preferred) protecting a random 32B master seed, then derives per-entry keys via
 *   `SecurityEngine.derivePersistentSubkey(seedHex, "cash_drive:v1:entry:<id>:<salt>")` (Tier-1
 *   update-tolerant binding).
 * - Entry wipe performs crypto-shredding (rotates `entry_salt` + deletes entry directory).
 */
class CashDriveVaultStore(
    private val context: Context,
    private val securityEngine: SecurityEngine,
) {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val WRAP_KEY_ALIAS = "daytool_cash_drive_wrap_v1"
        private const val MASTER_SEED_FILE = "master_seed.wrapped"
        private const val REGISTRY_STATE_FILE = "registry_state.enc"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
        private const val GCM_MIN_LEN = GCM_IV_LEN + 16 + 1
        private const val MAX_SEED_FILE_BYTES = 4096
        private const val MAX_REGISTRY_FILE_BYTES = 2 * 1024 * 1024
        private const val MAX_CAPSULE_ENC_BYTES = 128 * 1024
        private const val MAX_KV_ENC_BYTES = (17 * 1024 * 1024)
        private val storeLock = Any()
    }

    private val rng = SecureRandom()

    private fun isSymlink(file: File): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching { java.nio.file.Files.isSymbolicLink(file.toPath()) }.getOrDefault(false)
        } else {
            runCatching {
                val parent = file.parentFile ?: return@runCatching false
                val canonParent = parent.canonicalFile
                val expected = File(canonParent, file.name)
                expected.canonicalPath != expected.absolutePath
            }.getOrDefault(false)
        }

    private fun readBoundedFile(file: File, maxBytes: Int): ByteArray {
        if (isSymlink(file)) {
            throw SecurityException("Refusing to read symbolic link: ${file.name}")
        }
        val bos = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0L
        try {
            java.io.FileInputStream(file).use { fis ->
                while (true) {
                    val n = fis.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                    if (total > maxBytes.toLong()) {
                        throw SecurityException("Encrypted file size out of bounds: ${file.name}")
                    }
                    bos.write(buf, 0, n)
                }
            }
        } finally {
            buf.fill(0)
        }
        if (total <= 0L) {
            throw SecurityException("Encrypted file empty: ${file.name}")
        }
        return bos.toByteArray()
    }

    private fun deleteRecursivelyNoFollow(target: File) {
        if (!target.exists() && !isSymlink(target)) return
        if (isSymlink(target)) {
            runCatching { target.delete() }
            return
        }
        if (target.isDirectory) {
            target.listFiles()?.forEach { child ->
                deleteRecursivelyNoFollow(child)
            }
        }
        runCatching { target.delete() }
    }

    private fun safeAddInt(a: Int, b: Int): Int {
        val sum = a.toLong() + b.toLong()
        return sum.coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
    }

    private fun safeAddLong(a: Long, b: Long): Long {
        val safeA = a.coerceAtLeast(0L)
        val safeB = b.coerceAtLeast(0L)
        return if (Long.MAX_VALUE - safeA < safeB) Long.MAX_VALUE else safeA + safeB
    }

    val rootDir: File
        get() = File(context.applicationContext.filesDir, "cash_drive").apply { mkdirs() }

    val stagingCacheDir: File
        get() = File(context.applicationContext.cacheDir, "cash_drive_stage").apply { mkdirs() }

    private fun entryDir(entryId: String): File {
        require(CashDriveGatePolicy.isValidEntryId(entryId)) { "Invalid entryId: $entryId" }
        val entriesRoot = File(rootDir, "entries").apply { mkdirs() }
        val target = File(entriesRoot, entryId)
        val verified = MediaPathPolicy.requireContainedWithin(target, listOf(entriesRoot))
        verified.mkdirs()
        return verified
    }

    /** Sweeps stale staging files and enforces the 256 MiB LRU staging budget (Q10:A). */
    fun sweepStagingCache(maxBytes: Long = CashDriveGatePolicy.MAX_STAGE_CACHE_BYTES) {
        synchronized(storeLock) {
            val dir = stagingCacheDir
            val safeMax = maxBytes.coerceAtLeast(0L)
            val files = dir.walkTopDown()
                .onEnter { !isSymlink(it) }
                .filter { it.isFile && !isSymlink(it) }
                .toList()
            var total = files.sumOf { it.length().coerceAtLeast(0L) }
            if (total <= safeMax) return
            val oldestFirst = files.sortedBy { it.lastModified() }
            for (f in oldestFirst) {
                if (total <= safeMax) break
                val sz = f.length().coerceAtLeast(0L)
                if (runCatching { f.delete() }.getOrDefault(false)) {
                    total -= sz
                }
            }
        }
    }

    private fun getOrCreateWrapKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(WRAP_KEY_ALIAS, null) as? SecretKey)?.let { return it }

        fun generate(strongBox: Boolean): SecretKey {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val builder = KeyGenParameterSpec.Builder(
                WRAP_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            kg.init(builder.build())
            return kg.generateKey()
        }

        return try {
            generate(strongBox = true)
        } catch (_: Exception) {
            generate(strongBox = false)
        }
    }

    private fun loadOrCreateMasterSeedHex(): String {
        val seedFile = MediaPathPolicy.requireContainedWithin(
            File(rootDir, MASTER_SEED_FILE),
            listOf(rootDir),
        )
        val wrapKey = getOrCreateWrapKey()
        if (seedFile.exists() || isSymlink(seedFile)) {
            if (!seedFile.isFile || isSymlink(seedFile)) {
                throw SecurityException("Cash Drive master seed file is invalid or symlinked")
            }
            val raw = readBoundedFile(seedFile, MAX_SEED_FILE_BYTES)
            if (raw.size < GCM_MIN_LEN) {
                raw.fill(0)
                throw SecurityException("Cash Drive master seed file is truncated/corrupted")
            }
            val iv = raw.copyOfRange(0, GCM_IV_LEN)
            val ct = raw.copyOfRange(GCM_IV_LEN, raw.size)
            var plain: ByteArray? = null
            return try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, wrapKey, GCMParameterSpec(GCM_TAG_BITS, iv))
                plain = cipher.doFinal(ct)
                PassNative.bytesToHex(plain)
            } finally {
                raw.fill(0)
                iv.fill(0)
                ct.fill(0)
                plain?.fill(0)
            }
        }
        val seed = ByteArray(32)
        rng.nextBytes(seed)
        var iv: ByteArray? = null
        var ct: ByteArray? = null
        var packed: ByteArray? = null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrapKey)
            iv = cipher.iv
            ct = cipher.doFinal(seed)
            packed = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, packed, 0, iv.size)
            System.arraycopy(ct, 0, packed, iv.size, ct.size)
            writeAtomic(seedFile, packed)
            PassNative.bytesToHex(seed)
        } finally {
            seed.fill(0)
            iv?.fill(0)
            ct?.fill(0)
            packed?.fill(0)
        }
    }

    private fun deriveScopedAesKey(domain: String): SecretKey {
        val masterHex = loadOrCreateMasterSeedHex()
        val subHex = securityEngine.derivePersistentSubkey(masterHex, domain)
            ?: throw SecurityException("Cash Drive HKDF subkey derivation failed (Fail-Close)")
        val raw = PassNative.hexToBytes(subHex)
        return try {
            SecretKeySpec(raw, "AES")
        } finally {
            raw.fill(0)
        }
    }

    private fun encryptBytes(key: SecretKey, aad: String, plaintext: ByteArray): ByteArray {
        val iv = ByteArray(GCM_IV_LEN)
        rng.nextBytes(iv)
        var ct: ByteArray? = null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
            ct = cipher.doFinal(plaintext)
            val out = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, out, 0, iv.size)
            System.arraycopy(ct, 0, out, iv.size, ct.size)
            out
        } finally {
            iv.fill(0)
            ct?.fill(0)
        }
    }

    private fun decryptBytes(key: SecretKey, aad: String, blob: ByteArray): ByteArray {
        if (blob.size <= GCM_IV_LEN + 16) throw SecurityException("Encrypted store blob truncated")
        val iv = blob.copyOfRange(0, GCM_IV_LEN)
        val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
            cipher.doFinal(ct)
        } finally {
            iv.fill(0)
            ct.fill(0)
        }
    }

    private fun fsyncDirectory(dir: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching {
                java.nio.channels.FileChannel.open(
                    dir.toPath(),
                    java.nio.file.StandardOpenOption.READ,
                ).use { it.force(true) }
            }
        }
    }

    private fun writeAtomic(target: File, data: ByteArray) {
        if (isSymlink(target)) {
            throw SecurityException("Refusing atomic write to symbolic link: ${target.name}")
        }
        val parent = target.parentFile ?: throw SecurityException("Missing parent dir")
        parent.mkdirs()
        val tmp = File(parent, "${target.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp, false).use { fos ->
                fos.write(data)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    java.nio.file.Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    )
                    fsyncDirectory(parent)
                    return
                } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
                    java.nio.file.Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    )
                    fsyncDirectory(parent)
                    return
                }
            }
            if (tmp.renameTo(target)) {
                fsyncDirectory(parent)
                return
            }
            val backup = File(parent, "${target.name}.${System.nanoTime()}.bak")
            val hadTarget = target.exists()
            if (hadTarget && !target.renameTo(backup)) {
                throw IllegalStateException("atomic backup failed for ${target.name}")
            }
            if (!tmp.renameTo(target)) {
                if (hadTarget) runCatching { backup.renameTo(target) }
                throw IllegalStateException("atomic replace failed for ${target.name}")
            }
            if (hadTarget) runCatching { backup.delete() }
            fsyncDirectory(parent)
        } finally {
            if (tmp.exists()) runCatching { tmp.delete() }
        }
    }

    // --- Registry State (launch stats, Auto-Epitaph, quarantine state, per-entry salts, pacing mode) ---

    private fun loadRegistryStateLocked(): JSONObject {
        val file = MediaPathPolicy.requireContainedWithin(
            File(rootDir, REGISTRY_STATE_FILE),
            listOf(rootDir),
        )
        if (!file.exists() && !isSymlink(file)) {
            return JSONObject().put("schema", 1).put("entries", JSONObject())
        }
        if (!file.isFile || isSymlink(file)) {
            throw SecurityException("Cash Drive registry state file is invalid or symlinked")
        }
        val key = deriveScopedAesKey("cash_drive:v1:registry_state")
        val raw = readBoundedFile(file, MAX_REGISTRY_FILE_BYTES)
        val plain = try {
            decryptBytes(key, "cash_drive:registry_state:v1", raw)
        } catch (e: Exception) {
            throw SecurityException("Cash Drive registry state integrity check failed (Fail-Close)", e)
        } finally {
            raw.fill(0)
        }
        return try {
            JSONObject(String(plain, Charsets.UTF_8))
        } catch (e: Exception) {
            throw SecurityException("Cash Drive registry state JSON malformed (Fail-Close)", e)
        } finally {
            plain.fill(0)
        }
    }

    private fun saveRegistryStateLocked(state: JSONObject) {
        val file = MediaPathPolicy.requireContainedWithin(
            File(rootDir, REGISTRY_STATE_FILE),
            listOf(rootDir),
        )
        val key = deriveScopedAesKey("cash_drive:v1:registry_state")
        val plain = state.toString().toByteArray(Charsets.UTF_8)
        var enc: ByteArray? = null
        try {
            enc = encryptBytes(key, "cash_drive:registry_state:v1", plain)
            writeAtomic(file, enc)
        } finally {
            plain.fill(0)
            enc?.fill(0)
        }
    }

    private fun ensureEntryStateLocked(root: JSONObject, entryId: String): JSONObject {
        val entries = root.optJSONObject("entries") ?: JSONObject().also { root.put("entries", it) }
        val existing = entries.optJSONObject(entryId)
        if (existing != null) return existing
        val saltBytes = ByteArray(16).also(rng::nextBytes)
        val saltHex = try {
            PassNative.bytesToHex(saltBytes)
        } finally {
            saltBytes.fill(0)
        }
        return JSONObject()
            .put("salt", saltHex)
            .put("launchCount", 0)
            .put("totalSurvivalMs", 0L)
            .put("abnormalExitCount", 0)
            .put("memoryLimiterKills", 0)
            .put("thermalThrottleHits", 0)
            .put("quarantineCount", 0)
            .put("quarantined", false)
            .put("peakRssKb", 0L)
            .put("lastExitReason", "")
            .put("lastLaunchedAtMs", 0L)
            .put("pacingMode", CashDriveFrameGovernor.PacingMode.AUTO.id)
            .put("recentAbnormalTs", JSONArray())
            .also { entries.put(entryId, it) }
    }

    fun getAllEntryRuntimeStates(): Map<String, Map<String, Any>> = synchronized(storeLock) {
        val root = loadRegistryStateLocked()
        val entries = root.optJSONObject("entries") ?: return emptyMap()
        val out = linkedMapOf<String, Map<String, Any>>()
        val keys = entries.keys()
        while (keys.hasNext()) {
            val id = keys.next()
            if (!CashDriveGatePolicy.isValidEntryId(id)) continue
            val obj = entries.optJSONObject(id) ?: continue
            val metrics = CashDriveGatePolicy.EpitaphMetrics(
                launchCount = obj.optInt("launchCount", 0),
                totalSurvivalMs = obj.optLong("totalSurvivalMs", 0L),
                abnormalExitCount = obj.optInt("abnormalExitCount", 0),
                memoryLimiterKills = obj.optInt("memoryLimiterKills", 0),
                thermalThrottleHits = obj.optInt("thermalThrottleHits", 0),
                quarantineCount = obj.optInt("quarantineCount", 0),
                peakRssKb = obj.optLong("peakRssKb", 0L),
                lastExitReason = obj.optString("lastExitReason", ""),
            )
            out[id] = mapOf(
                "entryId" to id,
                "launchCount" to metrics.launchCount,
                "totalSurvivalMs" to metrics.totalSurvivalMs,
                "abnormalExitCount" to metrics.abnormalExitCount,
                "memoryLimiterKills" to metrics.memoryLimiterKills,
                "thermalThrottleHits" to metrics.thermalThrottleHits,
                "quarantineCount" to metrics.quarantineCount,
                "quarantined" to obj.optBoolean("quarantined", false),
                "peakRssKb" to metrics.peakRssKb,
                "lastExitReason" to metrics.lastExitReason,
                "lastLaunchedAtMs" to obj.optLong("lastLaunchedAtMs", 0L),
                "pacingMode" to obj.optString("pacingMode", CashDriveFrameGovernor.PacingMode.AUTO.id),
                "epitaphJa" to CashDriveGatePolicy.formatAutoEpitaphJa(metrics),
                "saveSizeBytes" to computeEntryStorageBytesLocked(id),
                "capsuleCount" to listFailureCapsulesLocked(id).size,
            )
        }
        out
    }

    fun isEntryQuarantined(entryId: String): Boolean = synchronized(storeLock) {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return false
        val root = loadRegistryStateLocked()
        root.optJSONObject("entries")?.optJSONObject(entryId)?.optBoolean("quarantined", false) ?: false
    }

    fun setPacingMode(entryId: String, modeId: String) = synchronized(storeLock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val mode = CashDriveFrameGovernor.PacingMode.fromId(modeId)
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("pacingMode", mode.id)
        saveRegistryStateLocked(root)
    }

    fun getPacingMode(entryId: String): CashDriveFrameGovernor.PacingMode = synchronized(storeLock) {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return CashDriveFrameGovernor.PacingMode.AUTO
        val root = loadRegistryStateLocked()
        val id = root.optJSONObject("entries")?.optJSONObject(entryId)?.optString("pacingMode", "auto")
        CashDriveFrameGovernor.PacingMode.fromId(id)
    }

    fun clearQuarantineSafeMode(entryId: String) = synchronized(storeLock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("quarantined", false)
        entry.put("recentAbnormalTs", JSONArray())
        saveRegistryStateLocked(root)
    }

    fun recordLaunchStart(entryId: String, nowMs: Long = System.currentTimeMillis()) = synchronized(storeLock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("launchCount", safeAddInt(entry.optInt("launchCount", 0), 1))
        entry.put("lastLaunchedAtMs", nowMs)
        saveRegistryStateLocked(root)
    }

    /** Records normal or abnormal exit telemetry & runs the 3-in-10-min auto-quarantine state machine. */
    fun recordExitTelemetry(
        entryId: String,
        survivalMs: Long,
        abnormal: Boolean,
        reason: String,
        isMemoryLimiter: Boolean,
        peakRssKb: Long,
        thermalHitsDelta: Int,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean = synchronized(storeLock) {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return false
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("totalSurvivalMs", safeAddLong(entry.optLong("totalSurvivalMs", 0L), survivalMs.coerceAtLeast(0L)))
        entry.put("peakRssKb", maxOf(entry.optLong("peakRssKb", 0L), peakRssKb.coerceAtLeast(0L)))
        entry.put("thermalThrottleHits", safeAddInt(entry.optInt("thermalThrottleHits", 0), thermalHitsDelta.coerceAtLeast(0)))
        entry.put("lastExitReason", reason.filter { it.code >= 0x20 && it.code != 0x7F }.take(64))

        var newlyQuarantined = false
        if (abnormal) {
            entry.put("abnormalExitCount", safeAddInt(entry.optInt("abnormalExitCount", 0), 1))
            if (isMemoryLimiter) {
                entry.put("memoryLimiterKills", safeAddInt(entry.optInt("memoryLimiterKills", 0), 1))
            }
            val arr = entry.optJSONArray("recentAbnormalTs") ?: JSONArray()
            val list = mutableListOf<Long>()
            val cutoff = if (nowMs > Long.MIN_VALUE + CashDriveGatePolicy.QUARANTINE_WINDOW_MS) {
                nowMs - CashDriveGatePolicy.QUARANTINE_WINDOW_MS
            } else {
                Long.MIN_VALUE
            }
            for (i in 0 until arr.length()) {
                val ts = arr.optLong(i, 0L)
                if (ts in cutoff..nowMs) list.add(ts)
            }
            list.add(nowMs)
            val updated = JSONArray()
            list.takeLast(10).forEach(updated::put)
            entry.put("recentAbnormalTs", updated)

            if (CashDriveGatePolicy.shouldQuarantine(list, nowMs) && !entry.optBoolean("quarantined", false)) {
                entry.put("quarantined", true)
                entry.put("quarantineCount", safeAddInt(entry.optInt("quarantineCount", 0), 1))
                newlyQuarantined = true
            }
        }
        saveRegistryStateLocked(root)
        newlyQuarantined
    }

    // --- Per-Entry Encrypted KV Save Store (Q5:A / Q17:A) ---

    private fun entryKeyLocked(root: JSONObject, entryId: String): SecretKey {
        val salt = ensureEntryStateLocked(root, entryId).optString("salt", "default")
        return deriveScopedAesKey("cash_drive:v1:entry:$entryId:$salt")
    }

    private fun readEntryKvLocked(entryId: String): MutableMap<String, String> {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val dir = entryDir(entryId)
        val file = MediaPathPolicy.requireContainedWithin(File(dir, "kv_store.enc.bin"), listOf(dir))
        if (!file.exists() && !isSymlink(file)) return linkedMapOf()
        val root = loadRegistryStateLocked()
        val key = entryKeyLocked(root, entryId)
        val raw = readBoundedFile(file, MAX_KV_ENC_BYTES)
        val plain = try {
            decryptBytes(key, "cash_drive:kv:$entryId:v1", raw)
        } finally {
            raw.fill(0)
        }
        return try {
            val obj = JSONObject(String(plain, Charsets.UTF_8))
            val out = linkedMapOf<String, String>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                out[k] = obj.getString(k)
            }
            out
        } finally {
            plain.fill(0)
        }
    }

    private fun writeEntryKvLocked(entryId: String, kv: Map<String, String>) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        require(kv.size <= CashDriveSnapshotCodec.MAX_SNAPSHOT_KEYS) { "KV key limit exceeded" }
        val obj = JSONObject()
        for ((k, v) in kv) {
            obj.put(k, v)
        }
        val bytes = obj.toString().toByteArray(Charsets.UTF_8)
        var enc: ByteArray? = null
        try {
            if (bytes.size.toLong() > CashDriveGatePolicy.MAX_ENTRY_KV_BYTES) {
                throw SecurityException("Entry KV quota (16 MiB) exceeded")
            }
            val dir = entryDir(entryId)
            val file = MediaPathPolicy.requireContainedWithin(File(dir, "kv_store.enc.bin"), listOf(dir))
            val root = loadRegistryStateLocked()
            val key = entryKeyLocked(root, entryId)
            saveRegistryStateLocked(root)
            enc = encryptBytes(key, "cash_drive:kv:$entryId:v1", bytes)
            writeAtomic(file, enc)
        } finally {
            bytes.fill(0)
            enc?.fill(0)
        }
    }

    fun readEntryKv(entryId: String): MutableMap<String, String> = synchronized(storeLock) {
        readEntryKvLocked(entryId)
    }

    fun writeEntryKv(entryId: String, kv: Map<String, String>) = synchronized(storeLock) {
        writeEntryKvLocked(entryId, kv)
    }

    /** Atomically reads, mutates, and persists an entry's KV map under a single [storeLock] acquisition. */
    fun mutateEntryKv(entryId: String, mutator: (MutableMap<String, String>) -> Boolean): Boolean =
        synchronized(storeLock) {
            val map = readEntryKvLocked(entryId)
            val changed = mutator(map)
            if (changed) {
                writeEntryKvLocked(entryId, map)
            }
            changed
        }

    /** Crypto-shreds an entry's save data + capsules by rotating its HKDF salt AND deleting files. */
    fun wipeEntryData(entryId: String) = synchronized(storeLock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        // Rotate & commit salt first so any existing ciphertext is crypto-shredded immediately even on crash.
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        val freshSalt = ByteArray(16).also(rng::nextBytes)
        val saltHex = try {
            PassNative.bytesToHex(freshSalt)
        } finally {
            freshSalt.fill(0)
        }
        entry.put("salt", saltHex)
        saveRegistryStateLocked(root)

        val entriesRoot = File(rootDir, "entries")
        if (entriesRoot.isDirectory) {
            val dir = runCatching {
                MediaPathPolicy.requireContainedWithin(File(entriesRoot, entryId), listOf(entriesRoot))
            }.getOrNull()
            if (dir != null) {
                deleteRecursivelyNoFollow(dir)
            }
        }
    }

    // --- Novel Idea #1: Encrypted Failure Capsules (64 KiB cap, 5 LRU per entry) ---

    fun saveFailureCapsule(
        record: CashDriveFailureCapsulePolicy.CapsuleRecord,
        failureCapsuleEnabled: Boolean,
    ): Boolean = synchronized(storeLock) {
        val bytes = CashDriveFailureCapsulePolicy.serializeCappedJson(record, failureCapsuleEnabled)
            ?: return false
        var enc: ByteArray? = null
        try {
            val dir = entryDir(record.entryId)
            val capDir = MediaPathPolicy.requireContainedWithin(File(dir, "capsules"), listOf(dir)).apply { mkdirs() }
            val safeId = record.capsuleId.filter { it.isLetterOrDigit() || it == '_' || it == '-' }.take(40)
                .ifEmpty { "cap_${record.createdAtMs.coerceAtLeast(0L)}" }
            val target = MediaPathPolicy.requireContainedWithin(File(capDir, "$safeId.enc"), listOf(capDir))
            val root = loadRegistryStateLocked()
            val key = entryKeyLocked(root, record.entryId)
            saveRegistryStateLocked(root)
            enc = encryptBytes(key, "cash_drive:capsule:${record.entryId}:$safeId", bytes)
            writeAtomic(target, enc)

            // Enforce latest-5 LRU quota
            val existing = capDir.listFiles { f -> f.isFile && !isSymlink(f) && f.name.endsWith(".enc") }
                ?.sortedBy { it.lastModified() }
                ?: emptyList()
            val toDelete = CashDriveFailureCapsulePolicy.selectEvictions(existing.map { it.name })
            for (name in toDelete) {
                runCatching { File(capDir, name).delete() }
            }
            true
        } finally {
            bytes.fill(0)
            enc?.fill(0)
        }
    }

    fun listFailureCapsules(entryId: String): List<Map<String, Any>> = synchronized(storeLock) {
        listFailureCapsulesLocked(entryId)
    }

    private fun listFailureCapsulesLocked(entryId: String): List<Map<String, Any>> {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return emptyList()
        val entriesRoot = File(rootDir, "entries")
        if (!entriesRoot.isDirectory) return emptyList()
        val dir = runCatching {
            MediaPathPolicy.requireContainedWithin(File(entriesRoot, entryId), listOf(entriesRoot))
        }.getOrNull() ?: return emptyList()
        val capDir = runCatching {
            MediaPathPolicy.requireContainedWithin(File(dir, "capsules"), listOf(dir))
        }.getOrNull() ?: return emptyList()
        if (!capDir.isDirectory || isSymlink(capDir)) return emptyList()
        val root = loadRegistryStateLocked()
        val key = entryKeyLocked(root, entryId)
        return capDir.listFiles { f -> f.isFile && !isSymlink(f) && f.name.endsWith(".enc") }
            ?.sortedByDescending { it.lastModified() }
            ?.mapNotNull { file ->
                val id = file.name.removeSuffix(".enc")
                runCatching {
                    val raw = readBoundedFile(file, MAX_CAPSULE_ENC_BYTES)
                    val plain = try {
                        decryptBytes(key, "cash_drive:capsule:$entryId:$id", raw)
                    } finally {
                        raw.fill(0)
                    }
                    try {
                        val obj = JSONObject(String(plain, Charsets.UTF_8))
                        mapOf(
                            "capsuleId" to obj.optString("capsuleId", id),
                            "entryId" to entryId,
                            "createdAtMs" to obj.optLong("createdAtMs", file.lastModified()),
                            "seedHex" to obj.optString("seedHex", ""),
                            "exitReason" to obj.optString("exitReason", ""),
                            "effectiveFps" to obj.optInt("effectiveFps", 60),
                            "eventCount" to obj.optInt("eventCount", 0),
                            "sizeBytes" to plain.size,
                        )
                    } finally {
                        plain.fill(0)
                    }
                }.getOrNull()
            } ?: emptyList()
    }

    private fun computeEntryStorageBytesLocked(entryId: String): Long {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return 0L
        val entriesRoot = File(rootDir, "entries")
        if (!entriesRoot.isDirectory) return 0L
        val dir = runCatching {
            MediaPathPolicy.requireContainedWithin(File(entriesRoot, entryId), listOf(entriesRoot))
        }.getOrNull() ?: return 0L
        if (!dir.exists() || isSymlink(dir)) return 0L
        return dir.walkTopDown()
            .onEnter { !isSymlink(it) }
            .filter { it.isFile && !isSymlink(it) }
            .sumOf { it.length().coerceAtLeast(0L) }
    }
}
