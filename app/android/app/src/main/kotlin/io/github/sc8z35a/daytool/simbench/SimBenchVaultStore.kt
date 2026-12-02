package io.github.sc8z35a.daytool.simbench

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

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
        private val VALID_EXPORT_FORMATS = setOf("mp4", "webm", "apng", "png", "csv")
        private val VALID_EXPORT_FPS = setOf(24, 30, 60, 120)
    }

    private val ioLock = Any()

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
        get() = File(context.filesDir, ROOT_DIR).apply { mkdirs() }

    private val vaultDir: File
        get() = File(rootDir, VAULT_DIR).apply { mkdirs() }

    fun readConfig(): Config {
        val file = File(rootDir, CONFIG_FILE)
        if (!file.exists()) return Config()
        return runCatching {
            val plaintext = decryptAesGcm(file.readBytes(), aad = "SIMBENCH_CFG_V1")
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
                    if (it in VALID_EXPORT_FORMATS) it else "mp4"
                },
                exportFps = json.optInt("exportFps", 24).let {
                    if (it in VALID_EXPORT_FPS) it else 24
                },
            )
        }.getOrElse { Config() }
    }

    fun saveConfig(config: Config) {
        val safeScale = if (config.slowMotionScale.isFinite()) config.slowMotionScale.coerceIn(0.1, 2.0) else 1.0
        val safeFormat = if (config.exportFormat in VALID_EXPORT_FORMATS) config.exportFormat else "mp4"
        val safeFps = if (config.exportFps in VALID_EXPORT_FPS) config.exportFps else 24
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
        val sealed = try {
            encryptAesGcm(raw, aad = "SIMBENCH_CFG_V1")
        } finally {
            raw.fill(0)
        }
        atomicWrite(File(rootDir, CONFIG_FILE), sealed)
    }

    /** Stores a quarantined blueprint atomically with AES-256-GCM bound to its SHA-256 ID. */
    fun saveQuarantinedBlueprint(id: String, sbirOrJsonBytes: ByteArray): String {
        val safeId = id.replace(Regex("[^A-Za-z0-9_-]"), "_").take(64).ifEmpty { "scene" }
        val sealed = encryptAesGcm(sbirOrJsonBytes, aad = "SIMBENCH_BP:$safeId")
        val target = File(vaultDir, "$safeId.sbvt1")
        atomicWrite(target, sealed)
        return safeId
    }

    fun readQuarantinedBlueprint(id: String): ByteArray? {
        val safeId = id.replace(Regex("[^A-Za-z0-9_-]"), "_").take(64)
        if (safeId.isEmpty()) return null
        val target = File(vaultDir, "$safeId.sbvt1")
        if (!target.exists()) return null
        return runCatching {
            decryptAesGcm(target.readBytes(), aad = "SIMBENCH_BP:$safeId")
        }.getOrNull()
    }

    /** Seals a Vulkan `VkPipelineCache` blob with Keystore HMAC-SHA256 bound to driver fingerprint. */
    fun sealPipelineCache(driverFingerprint: String, rawCache: ByteArray): Boolean {
        if (rawCache.size > 32 * 1024 * 1024) return false
        return runCatching {
            val fpBytes = driverFingerprint.toByteArray(Charsets.UTF_8)
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(getOrCreateHmacKey())
            mac.update(fpBytes)
            mac.update(rawCache)
            val tag = mac.doFinal()

            val buf = ByteBuffer.allocate(4 + fpBytes.size + 4 + rawCache.size + tag.size)
            buf.putInt(fpBytes.size)
            buf.put(fpBytes)
            buf.putInt(rawCache.size)
            buf.put(rawCache)
            buf.put(tag)
            atomicWrite(File(rootDir, PCACHE_FILE), buf.array())
            true
        }.getOrDefault(false)
    }

    /** Verifies `VkPipelineCache` HMAC & driver fingerprint; deletes stale/tampered cache automatically. */
    fun loadVerifiedPipelineCache(expectedDriverFingerprint: String): ByteArray? {
        val file = File(rootDir, PCACHE_FILE)
        if (!file.exists()) return null
        return runCatching {
            val all = file.readBytes()
            if (all.size < 40) throw SecurityException("short cache")
            val bb = ByteBuffer.wrap(all)
            val fpLen = bb.int
            if (fpLen <= 0 || fpLen > 512) throw SecurityException("bad fpLen")
            val fpBytes = ByteArray(fpLen)
            bb.get(fpBytes)
            val rawLen = bb.int
            if (rawLen < 0 || rawLen > 32 * 1024 * 1024 || bb.remaining() != rawLen + 32) {
                throw SecurityException("bad rawLen")
            }
            val raw = ByteArray(rawLen)
            bb.get(raw)
            val storedTag = ByteArray(32)
            bb.get(storedTag)

            if (String(fpBytes, Charsets.UTF_8) != expectedDriverFingerprint) {
                throw SecurityException("driver fingerprint mismatch")
            }
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(getOrCreateHmacKey())
            mac.update(fpBytes)
            mac.update(raw)
            val actualTag = mac.doFinal()
            if (!java.security.MessageDigest.isEqual(storedTag, actualTag)) {
                throw SecurityException("HMAC mismatch")
            }
            raw
        }.getOrElse {
            runCatching { file.delete() }
            null
        }
    }

    /** Startup orphan sweep (`Q27:A`): removes half-written `.tmp` files across SimBench storage. */
    fun sweepOrphanTempFiles(): Int = synchronized(ioLock) {
        var removed = 0
        fun sweep(dir: File) {
            dir.listFiles()?.forEach { child ->
                if (child.isDirectory) {
                    sweep(child)
                } else if (child.name.endsWith(".tmp") || child.name.endsWith(".part") || child.name.endsWith(".bak")) {
                    if (child.delete()) removed += 1
                }
            }
        }
        if (rootDir.exists()) sweep(rootDir)
        removed
    }

    /** Full crypto-shred wipe: destroys encrypted data and removes hardware Keystore keys. */
    fun wipeAllData() = synchronized(ioLock) {
        runCatching {
            fun shred(f: File) {
                if (f.isDirectory) {
                    f.listFiles()?.forEach { shred(it) }
                    f.delete()
                } else {
                    runCatching {
                        val len = f.length().coerceAtMost(4 * 1024 * 1024).toInt()
                        if (len > 0) {
                            val zeros = ByteArray(len)
                            FileOutputStream(f).use { fos ->
                                fos.write(zeros)
                                fos.fd.sync()
                            }
                        }
                    }
                    f.delete()
                }
            }
            if (rootDir.exists()) shred(rootDir)
        }
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
            if (ks.containsAlias(HMAC_KEY_ALIAS)) ks.deleteEntry(HMAC_KEY_ALIAS)
        }
    }

    private fun atomicWrite(target: File, data: ByteArray) = synchronized(ioLock) {
        target.parentFile?.mkdirs()
        val nonce = System.nanoTime()
        val tmp = File(target.parentFile, "${target.name}.$nonce.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(data)
                fos.flush()
                fos.fd.sync()
            }
            if (tmp.renameTo(target)) return@synchronized
            val backup = File(target.parentFile, "${target.name}.$nonce.bak")
            val backedUp = target.exists() && target.renameTo(backup)
            if (tmp.renameTo(target)) {
                if (backedUp) backup.delete()
                return@synchronized
            }
            if (backedUp) {
                backup.renameTo(target)
            }
            throw IOException("atomic rename failed for ${target.name}")
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        }
    }

    private fun encryptAesGcm(plaintext: ByteArray, aad: String): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = getOrCreateAesKey()
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        return ByteArray(iv.size + ct.size).also { out ->
            System.arraycopy(iv, 0, out, 0, iv.size)
            System.arraycopy(ct, 0, out, iv.size, ct.size)
        }
    }

    private fun decryptAesGcm(sealed: ByteArray, aad: String): ByteArray {
        if (sealed.size < GCM_IV_LEN + 16) throw SecurityException("sealed payload too short")
        val iv = sealed.copyOfRange(0, GCM_IV_LEN)
        val ct = sealed.copyOfRange(GCM_IV_LEN, sealed.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateAesKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
        return cipher.doFinal(ct)
    }

    @Synchronized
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
            .getOrElse { err ->
                throw SecurityException("AndroidKeyStore AES key unavailable", err)
            }
    }

    @Synchronized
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
        }.getOrElse { err ->
            throw SecurityException("AndroidKeyStore HMAC key unavailable", err)
        }
    }
}
