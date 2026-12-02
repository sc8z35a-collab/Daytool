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
    }

    private val lock = Any()
    private val rng = SecureRandom()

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
        val safeMaxBytes = maxBytes.coerceAtLeast(0L)
        synchronized(lock) {
            val dir = stagingCacheDir
            val files = dir.walkTopDown().filter { it.isFile }.toList()
            var total = files.sumOf { it.length() }
            if (total <= safeMaxBytes) return
            val oldestFirst = files.sortedBy { it.lastModified() }
            for (f in oldestFirst) {
                if (total <= safeMaxBytes) break
                val sz = f.length()
                if (runCatching { f.delete() }.getOrDefault(false)) {
                    total -= sz
                }
            }
        }
    }

    @Synchronized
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
        } catch (_: Throwable) {
            generate(strongBox = false)
        }
    }

    private fun loadOrCreateMasterSeedHex(): String {
        val seedFile = MediaPathPolicy.requireContainedWithin(
            File(rootDir, MASTER_SEED_FILE),
            listOf(rootDir),
        )
        val wrapKey = getOrCreateWrapKey()
        if (seedFile.isFile && seedFile.length() >= GCM_IV_LEN + 16) {
            val raw = seedFile.readBytes()
            val iv = raw.copyOfRange(0, GCM_IV_LEN)
            val ct = raw.copyOfRange(GCM_IV_LEN, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrapKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plain = cipher.doFinal(ct)
            return try {
                PassNative.bytesToHex(plain)
            } finally {
                plain.fill(0)
            }
        }
        val seed = ByteArray(32)
        return try {
            rng.nextBytes(seed)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrapKey)
            val iv = cipher.iv
            val ct = cipher.doFinal(seed)
            val packed = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, packed, 0, iv.size)
            System.arraycopy(ct, 0, packed, iv.size, ct.size)
            writeAtomic(seedFile, packed)
            PassNative.bytesToHex(seed)
        } finally {
            seed.fill(0)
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
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        val ct = cipher.doFinal(plaintext)
        val out = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, out, 0, iv.size)
        System.arraycopy(ct, 0, out, iv.size, ct.size)
        return out
    }

    private fun decryptBytes(key: SecretKey, aad: String, blob: ByteArray): ByteArray {
        if (blob.size < GCM_IV_LEN + 16) throw SecurityException("Encrypted store blob truncated")
        val iv = blob.copyOfRange(0, GCM_IV_LEN)
        val ct = blob.copyOfRange(GCM_IV_LEN, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        return cipher.doFinal(ct)
    }

    private fun writeAtomic(target: File, data: ByteArray) {
        val parent = target.parentFile ?: throw SecurityException("Missing parent dir")
        parent.mkdirs()
        val nonce = System.nanoTime()
        val tmp = File(parent, "${target.name}.$nonce.tmp")
        try {
            FileOutputStream(tmp, false).use { fos ->
                fos.write(data)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            if (tmp.renameTo(target)) return
            val backup = File(parent, "${target.name}.$nonce.bak")
            val backedUp = target.exists() && target.renameTo(backup)
            if (tmp.renameTo(target)) {
                if (backedUp) backup.delete()
                return
            }
            if (backedUp) {
                backup.renameTo(target)
            }
            throw java.io.IOException("Failed to atomically replace ${target.name}")
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        }
    }

    // --- Registry State (launch stats, Auto-Epitaph, quarantine state, per-entry salts, pacing mode) ---

    private fun loadRegistryStateLocked(): JSONObject {
        val file = MediaPathPolicy.requireContainedWithin(
            File(rootDir, REGISTRY_STATE_FILE),
            listOf(rootDir),
        )
        if (!file.isFile) return JSONObject().put("schema", 1).put("entries", JSONObject())
        return try {
            val key = deriveScopedAesKey("cash_drive:v1:registry_state")
            val plain = decryptBytes(key, "cash_drive:registry_state:v1", file.readBytes())
            try {
                JSONObject(String(plain, Charsets.UTF_8))
            } finally {
                plain.fill(0)
            }
        } catch (_: Throwable) {
            // Fail-safe reset of corrupted metadata without touching entry KV stores
            JSONObject().put("schema", 1).put("entries", JSONObject())
        }
    }

    private fun saveRegistryStateLocked(state: JSONObject) {
        val file = MediaPathPolicy.requireContainedWithin(
            File(rootDir, REGISTRY_STATE_FILE),
            listOf(rootDir),
        )
        val key = deriveScopedAesKey("cash_drive:v1:registry_state")
        val raw = state.toString().toByteArray(Charsets.UTF_8)
        val enc = try {
            encryptBytes(key, "cash_drive:registry_state:v1", raw)
        } finally {
            raw.fill(0)
        }
        writeAtomic(file, enc)
    }

    private fun ensureEntryStateLocked(root: JSONObject, entryId: String): JSONObject {
        val entries = root.optJSONObject("entries") ?: JSONObject().also { root.put("entries", it) }
        val existing = entries.optJSONObject(entryId)
        if (existing != null) return existing
        val saltBytes = ByteArray(16).also(rng::nextBytes)
        return JSONObject()
            .put("salt", PassNative.bytesToHex(saltBytes))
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

    fun getAllEntryRuntimeStates(): Map<String, Map<String, Any>> = synchronized(lock) {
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

    fun isEntryQuarantined(entryId: String): Boolean = synchronized(lock) {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return false
        val root = loadRegistryStateLocked()
        root.optJSONObject("entries")?.optJSONObject(entryId)?.optBoolean("quarantined", false) ?: false
    }

    fun setPacingMode(entryId: String, modeId: String) = synchronized(lock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val mode = CashDriveFrameGovernor.PacingMode.fromId(modeId)
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("pacingMode", mode.id)
        saveRegistryStateLocked(root)
    }

    fun getPacingMode(entryId: String): CashDriveFrameGovernor.PacingMode = synchronized(lock) {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return CashDriveFrameGovernor.PacingMode.AUTO
        val root = loadRegistryStateLocked()
        val id = root.optJSONObject("entries")?.optJSONObject(entryId)?.optString("pacingMode", "auto")
        CashDriveFrameGovernor.PacingMode.fromId(id)
    }

    fun clearQuarantineSafeMode(entryId: String) = synchronized(lock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("quarantined", false)
        entry.put("recentAbnormalTs", JSONArray())
        saveRegistryStateLocked(root)
    }

    fun recordLaunchStart(entryId: String, nowMs: Long = System.currentTimeMillis()) = synchronized(lock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("launchCount", entry.optInt("launchCount", 0) + 1)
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
    ): Boolean = synchronized(lock) {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return false
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        entry.put("totalSurvivalMs", entry.optLong("totalSurvivalMs", 0L) + survivalMs.coerceAtLeast(0L))
        entry.put("peakRssKb", maxOf(entry.optLong("peakRssKb", 0L), peakRssKb.coerceAtLeast(0L)))
        entry.put("thermalThrottleHits", entry.optInt("thermalThrottleHits", 0) + thermalHitsDelta.coerceAtLeast(0))
        entry.put("lastExitReason", reason.take(64))

        var newlyQuarantined = false
        if (abnormal) {
            entry.put("abnormalExitCount", entry.optInt("abnormalExitCount", 0) + 1)
            if (isMemoryLimiter) {
                entry.put("memoryLimiterKills", entry.optInt("memoryLimiterKills", 0) + 1)
            }
            val arr = entry.optJSONArray("recentAbnormalTs") ?: JSONArray()
            val list = mutableListOf<Long>()
            val cutoff = nowMs - CashDriveGatePolicy.QUARANTINE_WINDOW_MS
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
                entry.put("quarantineCount", entry.optInt("quarantineCount", 0) + 1)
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

    fun readEntryKv(entryId: String): MutableMap<String, String> = synchronized(lock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val dir = entryDir(entryId)
        val file = MediaPathPolicy.requireContainedWithin(File(dir, "kv_store.enc.bin"), listOf(dir))
        if (!file.isFile) return linkedMapOf()
        val root = loadRegistryStateLocked()
        val key = entryKeyLocked(root, entryId)
        val plain = decryptBytes(key, "cash_drive:kv:$entryId:v1", file.readBytes())
        val obj = try {
            JSONObject(String(plain, Charsets.UTF_8))
        } finally {
            plain.fill(0)
        }
        val out = linkedMapOf<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            out[k] = obj.getString(k)
        }
        out
    }

    fun writeEntryKv(entryId: String, kv: Map<String, String>) = synchronized(lock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        require(kv.size <= CashDriveSnapshotCodec.MAX_SNAPSHOT_KEYS) { "KV key limit exceeded" }
        val obj = JSONObject()
        for ((k, v) in kv) {
            obj.put(k, v)
        }
        val bytes = obj.toString().toByteArray(Charsets.UTF_8)
        try {
            if (bytes.size.toLong() > CashDriveGatePolicy.MAX_ENTRY_KV_BYTES) {
                throw SecurityException("Entry KV quota (16 MiB) exceeded")
            }
            val dir = entryDir(entryId)
            val file = MediaPathPolicy.requireContainedWithin(File(dir, "kv_store.enc.bin"), listOf(dir))
            val root = loadRegistryStateLocked()
            val key = entryKeyLocked(root, entryId)
            saveRegistryStateLocked(root)
            val enc = encryptBytes(key, "cash_drive:kv:$entryId:v1", bytes)
            writeAtomic(file, enc)
        } finally {
            bytes.fill(0)
        }
    }

    /** Crypto-shreds an entry's save data + capsules by deleting files AND rotating its HKDF salt. */
    fun wipeEntryData(entryId: String) = synchronized(lock) {
        require(CashDriveGatePolicy.isValidEntryId(entryId))
        val dir = entryDir(entryId)
        dir.deleteRecursively()
        val root = loadRegistryStateLocked()
        val entry = ensureEntryStateLocked(root, entryId)
        val freshSalt = ByteArray(16).also(rng::nextBytes)
        entry.put("salt", PassNative.bytesToHex(freshSalt))
        saveRegistryStateLocked(root)
    }

    // --- Novel Idea #1: Encrypted Failure Capsules (64 KiB cap, 5 LRU per entry) ---

    fun saveFailureCapsule(
        record: CashDriveFailureCapsulePolicy.CapsuleRecord,
        failureCapsuleEnabled: Boolean,
    ): Boolean = synchronized(lock) {
        val bytes = CashDriveFailureCapsulePolicy.serializeCappedJson(record, failureCapsuleEnabled)
            ?: return false
        val dir = entryDir(record.entryId)
        val capDir = MediaPathPolicy.requireContainedWithin(File(dir, "capsules"), listOf(dir)).apply { mkdirs() }
        val safeId = record.capsuleId.filter { it.isLetterOrDigit() || it == '_' || it == '-' }.take(40)
            .ifEmpty { "cap_${record.createdAtMs}" }
        val target = MediaPathPolicy.requireContainedWithin(File(capDir, "$safeId.enc"), listOf(capDir))
        val root = loadRegistryStateLocked()
        val key = entryKeyLocked(root, record.entryId)
        saveRegistryStateLocked(root)
        val enc = encryptBytes(key, "cash_drive:capsule:${record.entryId}:$safeId", bytes)
        writeAtomic(target, enc)

        // Enforce latest-5 LRU quota
        val existing = capDir.listFiles { f -> f.isFile && f.name.endsWith(".enc") }
            ?.sortedBy { it.lastModified() }
            ?: emptyList()
        val toDelete = CashDriveFailureCapsulePolicy.selectEvictions(existing.map { it.name })
        for (name in toDelete) {
            runCatching { File(capDir, name).delete() }
        }
        true
    }

    fun listFailureCapsules(entryId: String): List<Map<String, Any>> = synchronized(lock) {
        listFailureCapsulesLocked(entryId)
    }

    private fun listFailureCapsulesLocked(entryId: String): List<Map<String, Any>> {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) return emptyList()
        val dir = File(File(rootDir, "entries"), entryId)
        val capDir = File(dir, "capsules")
        if (!capDir.isDirectory) return emptyList()
        val root = loadRegistryStateLocked()
        val key = entryKeyLocked(root, entryId)
        return capDir.listFiles { f -> f.isFile && f.name.endsWith(".enc") }
            ?.sortedByDescending { it.lastModified() }
            ?.mapNotNull { file ->
                val id = file.name.removeSuffix(".enc")
                runCatching {
                    val plain = decryptBytes(key, "cash_drive:capsule:$entryId:$id", file.readBytes())
                    val plainSize = plain.size
                    val obj = try {
                        JSONObject(String(plain, Charsets.UTF_8))
                    } finally {
                        plain.fill(0)
                    }
                    mapOf(
                        "capsuleId" to obj.optString("capsuleId", id),
                        "entryId" to entryId,
                        "createdAtMs" to obj.optLong("createdAtMs", file.lastModified()),
                        "seedHex" to obj.optString("seedHex", ""),
                        "exitReason" to obj.optString("exitReason", ""),
                        "effectiveFps" to obj.optInt("effectiveFps", 60),
                        "eventCount" to obj.optInt("eventCount", 0),
                        "sizeBytes" to plainSize,
                    )
                }.getOrNull()
            } ?: emptyList()
    }

    private fun computeEntryStorageBytesLocked(entryId: String): Long {
        val dir = File(File(rootDir, "entries"), entryId)
        if (!dir.exists()) return 0L
        return dir.walkTopDown().filter { it.isFile }.sumOf { it.length() }
    }
}
