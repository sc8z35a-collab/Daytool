package io.github.sc8z35a.daytool.simbench

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Hardware-backed encrypted store (`StrongBox` preferred, TEE fallback) for SimBench v1.0:
 * - Encrypted user configuration (`simbench_config.enc`) with atomic write-and-rename
 * - Encrypted quarantined blueprint / WAL snapshots (`files/simbench/vault/`)
 * - HMAC-SHA256 sealed `VkPipelineCache` validation (mitigating Adreno cache poisoning)
 * - Startup orphan temporary file sweeper (`Q27:A`) and full crypto-shred wipe
 */
class SimBenchVaultStore(private val context: Context) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "daytool_sim_bench_wrap_v1"
        private const val HMAC_KEY_ALIAS = "daytool_sim_bench_pcache_hmac_v1"
        private const val ROOT_DIR = "simbench"
        private const val CONFIG_FILE = "simbench_config.enc"
        private const val VAULT_DIR = "vault"
        private const val PCACHE_FILE = "vk_pipeline_cache.sealed"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
        private const val MAX_CONFIG_FILE_BYTES = 1024 * 1024
        private const val MAX_BLUEPRINT_FILE_BYTES = 4 * 1024 * 1024
        private const val MAX_PCACHE_FILE_BYTES = 34 * 1024 * 1024
        private val ALLOWED_EXPORT_FORMATS = setOf("mp4", "webm", "apng", "png", "csv")
        private val ALLOWED_EXPORT_FPS = setOf(24, 30, 60, 120)
        private val storeLock = Any()
    }

    data class Config(
        val qualityTierId: String = SimBenchGatePolicy.QualityTier.BALANCED_60.id,
        val optoThermalEnabled: Boolean = true,
        val modalAudioEnabled: Boolean = true,
        val lockAuthoredPhysics: Boolean = false,
        val slowMotionScale: Double = 1.0,
        val lastPresetId: String = "cpl_solar_steam_turbine",
        val exportFormat: String = "mp4",
        val exportFps: Int = 24,
    ) {
        fun toPublicMap(): Map<String, Any> = mapOf(
            "qualityTierId" to qualityTierId,
            "optoThermalEnabled" to optoThermalEnabled,
            "modalAudioEnabled" to modalAudioEnabled,
            "lockAuthoredPhysics" to lockAuthoredPhysics,
            "slowMotionScale" to slowMotionScale,
            "lastPresetId" to lastPresetId,
            "exportFormat" to exportFormat,
            "exportFps" to exportFps,
        )
    }

    private val rootDir: File
        get() = File(context.applicationContext.filesDir, ROOT_DIR).apply { mkdirs() }

    private val vaultDir: File
        get() = File(rootDir, VAULT_DIR).apply { mkdirs() }

    private fun isSymlink(file: File): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching { java.nio.file.Files.isSymbolicLink(file.toPath()) }.getOrDefault(false)
        } else {
            runCatching {
                val parent = file.parentFile ?: return@runCatching false
                val expected = File(parent.canonicalFile, file.name)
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
                        throw SecurityException("Encrypted store file out of bounds: ${file.name}")
                    }
                    bos.write(buf, 0, n)
                }
            }
        } finally {
            buf.fill(0)
        }
        if (total <= 0L) {
            throw SecurityException("Encrypted store file empty: ${file.name}")
        }
        return bos.toByteArray()
    }

    private fun resolveVaultFile(id: String): Pair<String, File> {
        val safeId = id.replace(Regex("[^A-Za-z0-9_-]"), "_").take(64).ifEmpty { "scene" }
        val base = vaultDir.canonicalFile
        val rawTarget = File(base, "$safeId.sbvt1")
        if (isSymlink(rawTarget)) {
            throw SecurityException("Blueprint path is a symbolic link")
        }
        val target = rawTarget.canonicalFile
        val basePath = base.path.let { if (it.endsWith(File.separator)) it else it + File.separator }
        if (!target.path.startsWith(basePath)) {
            throw SecurityException("Blueprint path escapes vault directory")
        }
        return safeId to target
    }

    fun readConfig(): Config = synchronized(storeLock) {
        val file = File(rootDir, CONFIG_FILE)
        if (!file.exists() || isSymlink(file) || !file.isFile) return Config()
        return runCatching {
            val rawEnc = readBoundedFile(file, MAX_CONFIG_FILE_BYTES)
            val plaintext = try {
                decryptAesGcm(rawEnc, aad = "SIMBENCH_CFG_V1")
            } finally {
                rawEnc.fill(0)
            }
            val json = try {
                JSONObject(String(plaintext, Charsets.UTF_8))
            } finally {
                plaintext.fill(0)
            }
            val tierId = SimBenchGatePolicy.QualityTier.fromId(json.optString("qualityTierId")).id
            val preset = json.optString("lastPresetId").let {
                if (SimBenchGatePolicy.isKnownPresetId(it)) it else "cpl_solar_steam_turbine"
            }
            val rawScale = json.optDouble("slowMotionScale", 1.0)
            val safeScale = if (rawScale.isFinite()) rawScale.coerceIn(0.1, 2.0) else 1.0
            Config(
                qualityTierId = tierId,
                optoThermalEnabled = json.optBoolean("optoThermalEnabled", true),
                modalAudioEnabled = json.optBoolean("modalAudioEnabled", true),
                lockAuthoredPhysics = json.optBoolean("lockAuthoredPhysics", false),
                slowMotionScale = safeScale,
                lastPresetId = preset,
                exportFormat = json.optString("exportFormat", "mp4").let {
                    if (it in ALLOWED_EXPORT_FORMATS) it else "mp4"
                },
                exportFps = json.optInt("exportFps", 24).let {
                    if (it in ALLOWED_EXPORT_FPS) it else 24
                },
            )
        }.getOrElse { Config() }
    }

    fun saveConfig(config: Config) = synchronized(storeLock) {
        val safeScale = if (config.slowMotionScale.isFinite()) config.slowMotionScale.coerceIn(0.1, 2.0) else 1.0
        val safeFormat = if (config.exportFormat in ALLOWED_EXPORT_FORMATS) config.exportFormat else "mp4"
        val safeFps = if (config.exportFps in ALLOWED_EXPORT_FPS) config.exportFps else 24
        val json = JSONObject()
            .put("qualityTierId", SimBenchGatePolicy.QualityTier.fromId(config.qualityTierId).id)
            .put("optoThermalEnabled", config.optoThermalEnabled)
            .put("modalAudioEnabled", config.modalAudioEnabled)
            .put("lockAuthoredPhysics", config.lockAuthoredPhysics)
            .put("slowMotionScale", safeScale)
            .put(
                "lastPresetId",
                if (SimBenchGatePolicy.isKnownPresetId(config.lastPresetId)) config.lastPresetId else "cpl_solar_steam_turbine",
            )
            .put("exportFormat", safeFormat)
            .put("exportFps", safeFps)
        val raw = json.toString().toByteArray(Charsets.UTF_8)
        var sealed: ByteArray? = null
        try {
            sealed = encryptAesGcm(raw, aad = "SIMBENCH_CFG_V1")
            atomicWrite(File(rootDir, CONFIG_FILE), sealed)
        } finally {
            raw.fill(0)
            sealed?.fill(0)
        }
    }

    /** Stores a quarantined blueprint atomically with AES-256-GCM bound to its SHA-256 ID. */
    fun saveQuarantinedBlueprint(id: String, sbirOrJsonBytes: ByteArray): String = synchronized(storeLock) {
        if (sbirOrJsonBytes.size > MAX_BLUEPRINT_FILE_BYTES) {
            throw SecurityException("Blueprint exceeds maximum vault size")
        }
        val (safeId, target) = resolveVaultFile(id)
        val sealed = encryptAesGcm(sbirOrJsonBytes, aad = "SIMBENCH_BP:$safeId")
        try {
            atomicWrite(target, sealed)
        } finally {
            sealed.fill(0)
        }
        safeId
    }

    fun readQuarantinedBlueprint(id: String): ByteArray? = synchronized(storeLock) {
        if (id.isBlank()) return null
        val (safeId, target) = runCatching { resolveVaultFile(id) }.getOrNull() ?: return null
        if (!target.exists() || isSymlink(target) || !target.isFile) return null
        return runCatching {
            val rawEnc = readBoundedFile(target, MAX_BLUEPRINT_FILE_BYTES)
            try {
                decryptAesGcm(rawEnc, aad = "SIMBENCH_BP:$safeId")
            } finally {
                rawEnc.fill(0)
            }
        }.getOrNull()
    }

    private fun updatePipelineCacheMac(mac: Mac, fpBytes: ByteArray, rawCache: ByteArray) {
        val lenBuf = ByteBuffer.allocate(4)
        lenBuf.putInt(fpBytes.size)
        mac.update(lenBuf.array())
        mac.update(fpBytes)
        lenBuf.clear()
        lenBuf.putInt(rawCache.size)
        mac.update(lenBuf.array())
        mac.update(rawCache)
    }

    /** Seals a Vulkan `VkPipelineCache` blob with Keystore HMAC-SHA256 bound to driver fingerprint. */
    fun sealPipelineCache(driverFingerprint: String, rawCache: ByteArray): Boolean = synchronized(storeLock) {
        if (driverFingerprint.isEmpty() || rawCache.size > 32 * 1024 * 1024) return false
        return runCatching {
            val fpBytes = driverFingerprint.toByteArray(Charsets.UTF_8)
            if (fpBytes.isEmpty() || fpBytes.size > 512) return false
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(getOrCreateHmacKey())
            updatePipelineCacheMac(mac, fpBytes, rawCache)
            val tag = mac.doFinal()
            var packed: ByteArray? = null
            try {
                val buf = ByteBuffer.allocate(4 + fpBytes.size + 4 + rawCache.size + tag.size)
                buf.putInt(fpBytes.size)
                buf.put(fpBytes)
                buf.putInt(rawCache.size)
                buf.put(rawCache)
                buf.put(tag)
                packed = buf.array()
                atomicWrite(File(rootDir, PCACHE_FILE), packed)
                true
            } finally {
                tag.fill(0)
                packed?.fill(0)
            }
        }.getOrDefault(false)
    }

    /** Verifies `VkPipelineCache` HMAC & driver fingerprint; deletes stale/tampered cache automatically. */
    fun loadVerifiedPipelineCache(expectedDriverFingerprint: String): ByteArray? = synchronized(storeLock) {
        val file = File(rootDir, PCACHE_FILE)
        if (!file.exists() || isSymlink(file) || !file.isFile) return null
        return runCatching {
            val all = readBoundedFile(file, MAX_PCACHE_FILE_BYTES)
            val storedTag = ByteArray(32)
            try {
                if (all.size < 40) throw SecurityException("short cache")
                val bb = ByteBuffer.wrap(all)
                val fpLen = bb.int
                if (fpLen <= 0 || fpLen > 512 || bb.remaining() < fpLen + 4 + 32) {
                    throw SecurityException("bad fpLen")
                }
                val fpBytes = ByteArray(fpLen)
                bb.get(fpBytes)
                val rawLen = bb.int
                if (rawLen < 0 || rawLen > 32 * 1024 * 1024 || bb.remaining() != rawLen + 32) {
                    throw SecurityException("bad rawLen")
                }
                val raw = ByteArray(rawLen)
                bb.get(raw)
                bb.get(storedTag)

                if (String(fpBytes, Charsets.UTF_8) != expectedDriverFingerprint) {
                    raw.fill(0)
                    throw SecurityException("driver fingerprint mismatch")
                }
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(getOrCreateHmacKey())
                updatePipelineCacheMac(mac, fpBytes, raw)
                val actualTag = mac.doFinal()
                val eq = try {
                    java.security.MessageDigest.isEqual(storedTag, actualTag)
                } finally {
                    actualTag.fill(0)
                }
                if (!eq) {
                    raw.fill(0)
                    throw SecurityException("HMAC mismatch")
                }
                raw
            } finally {
                all.fill(0)
                storedTag.fill(0)
            }
        }.getOrElse {
            runCatching { file.delete() }
            null
        }
    }

    /** Startup orphan sweep (`Q27:A`): removes half-written `.tmp` files across SimBench storage. */
    fun sweepOrphanTempFiles(): Int = synchronized(storeLock) {
        var removed = 0
        fun sweep(dir: File) {
            if (isSymlink(dir)) return
            dir.listFiles()?.forEach { child ->
                if (isSymlink(child)) return@forEach
                if (child.isDirectory) {
                    sweep(child)
                } else if (child.name.endsWith(".tmp") || child.name.endsWith(".part") || child.name.endsWith(".bak")) {
                    if (child.delete()) removed += 1
                }
            }
        }
        if (rootDir.exists() && !isSymlink(rootDir)) sweep(rootDir)
        removed
    }

    /** Full crypto-shred wipe: destroys hardware Keystore keys first, then shreds & removes files. */
    fun wipeAllData() = synchronized(storeLock) {
        // Delete Keystore keys first for immediate crypto-shredding even if interrupted mid-wipe.
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
            if (ks.containsAlias(HMAC_KEY_ALIAS)) ks.deleteEntry(HMAC_KEY_ALIAS)
        }
        val zeroChunk = ByteArray(16_384)
        runCatching {
            fun shred(f: File) {
                if (isSymlink(f)) {
                    f.delete()
                    return
                }
                if (f.isDirectory) {
                    f.listFiles()?.forEach { shred(it) }
                    f.delete()
                } else {
                    runCatching {
                        var remaining = f.length().coerceAtLeast(0L)
                        if (remaining > 0L) {
                            FileOutputStream(f, false).use { fos ->
                                while (remaining > 0L) {
                                    val toWrite = minOf(remaining, zeroChunk.size.toLong()).toInt()
                                    fos.write(zeroChunk, 0, toWrite)
                                    remaining -= toWrite
                                }
                                fos.flush()
                                runCatching { fos.fd.sync() }
                            }
                        }
                    }
                    f.delete()
                }
            }
            if (rootDir.exists() || isSymlink(rootDir)) shred(rootDir)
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

    private fun atomicWrite(target: File, data: ByteArray) {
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
                throw IllegalStateException("atomic rename failed for ${target.name}")
            }
            if (hadTarget) runCatching { backup.delete() }
            fsyncDirectory(parent)
        } finally {
            if (tmp.exists()) runCatching { tmp.delete() }
        }
    }

    private fun encryptAesGcm(plaintext: ByteArray, aad: String): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = getOrCreateAesKey()
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        return try {
            ByteArray(iv.size + ct.size).also { out ->
                System.arraycopy(iv, 0, out, 0, iv.size)
                System.arraycopy(ct, 0, out, iv.size, ct.size)
            }
        } finally {
            iv.fill(0)
            ct.fill(0)
        }
    }

    private fun decryptAesGcm(sealed: ByteArray, aad: String): ByteArray {
        if (sealed.size < GCM_IV_LEN + 16) throw SecurityException("sealed payload too short")
        val iv = sealed.copyOfRange(0, GCM_IV_LEN)
        val ct = sealed.copyOfRange(GCM_IV_LEN, sealed.size)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateAesKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
            cipher.doFinal(ct)
        } finally {
            iv.fill(0)
            ct.fill(0)
        }
    }

    private fun getOrCreateAesKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        fun generate(useStrongBox: Boolean): SecretKey {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            val specBuilder = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
            if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                specBuilder.setIsStrongBoxBacked(true)
            }
            kg.init(specBuilder.build())
            return kg.generateKey()
        }

        return runCatching { generate(useStrongBox = true) }
            .recoverCatching { generate(useStrongBox = false) }
            .getOrElse { cause ->
                throw SecurityException("AndroidKeyStore AES wrap key unavailable (Fail-Close)", cause)
            }
    }

    private fun getOrCreateHmacKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(HMAC_KEY_ALIAS, null) as? SecretKey)?.let { return it }

        return runCatching {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE_PROVIDER)
            val spec = KeyGenParameterSpec.Builder(
                HMAC_KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            ).setKeySize(256).build()
            kg.init(spec)
            kg.generateKey()
        }.getOrElse { cause ->
            throw SecurityException("AndroidKeyStore HMAC key unavailable (Fail-Close)", cause)
        }
    }
}
