package io.github.sc8z35a.daytool.mangan

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.github.sc8z35a.daytool.media.MediaPathPolicy
import io.github.sc8z35a.daytool.security.SecurityEngine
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
 * Hardware-backed encrypted configuration store for **SS Mangan** (Q5:A / Q12:A).
 *
 * Security invariants:
 * - Persists ONLY user configuration (BYOK Brave API key, self-hosted SearXNG HTTPS URL,
 *   external proxy endpoint, DoH/ODoH preset, Airlock/Leakage feature toggles, uBlacklist rules).
 * - NEVER persists search queries, visited URLs, cookies, DOM storage, or browsing history.
 * - Protected under dedicated Android Keystore AES-256-GCM wrap key (`daytool_ss_mangan_wrap_v1`,
 *   StrongBox preferred) + `SecurityEngine.derivePersistentSubkey` inside `files/ss_mangan/`
 *   (excluded from backup/D2D transfer via L23 `allowBackup="false"`, excluded from D1 sync).
 */
class SsManganConfigStore(
    private val context: Context,
    private val securityEngine: SecurityEngine,
) {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val WRAP_KEY_ALIAS = "daytool_ss_mangan_wrap_v1"
        private const val MASTER_SEED_FILE = "mangan_seed.wrapped"
        private const val CONFIG_FILE = "mangan_config.enc"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
        private const val GCM_MIN_LEN = GCM_IV_LEN + 16 + 1
        private const val MAX_SEED_FILE_BYTES = 4096
        private const val MAX_CONFIG_FILE_BYTES = 1024 * 1024
        private val storeLock = Any()

        val DEFAULT_UBLACKLIST_RULES = """
            # uBlacklist-compatible rules (Idea #3: on-device noise reduction)
            # Prefix '@' boosts authoritative primary sources.
            @*://developer.android.com/*
            @*://docs.rs/*
            @*://doc.rust-lang.org/*
            @*://developer.mozilla.org/*
            @*://*.go.jp/*
            @*://*.ac.jp/*
        """.trimIndent()
    }

    data class Config(
        val webSearchPresetId: String = SsManganGatePolicy.WebSearchPreset.STARTPAGE.id,
        val dohResolverId: String = SsManganGatePolicy.DohResolverPreset.CLOUDFLARE_ODOH.id,
        val braveApiKey: String = "",
        val customSearxngUrl: String = "",
        val externalProxyType: String = "none", // "none" | "http_proxy" | "socks5_proxy"
        val externalProxyHost: String = "",
        val externalProxyPort: Int = 0,
        val airlockDefaultEnabled: Boolean = true,
        val fingerprintObserverEnabled: Boolean = true,
        val uBlacklistRules: String = DEFAULT_UBLACKLIST_RULES,
    ) {
        val hasExternalProxy: Boolean
            get() = externalProxyType != "none" &&
                SsManganGatePolicy.isValidExternalProxy(externalProxyType, externalProxyHost, externalProxyPort)

        val hasBraveByok: Boolean
            get() = braveApiKey.trim().isNotEmpty()

        val hasCustomSearxng: Boolean
            get() = customSearxngUrl.trim().isNotEmpty() &&
                SsManganGatePolicy.isValidCustomSearxngUrl(customSearxngUrl)

        /** Redacted map safe for Flutter UI display (never echoes raw BYOK API key). */
        fun toPublicMap(): Map<String, Any> = mapOf(
            "webSearchPresetId" to webSearchPresetId,
            "dohResolverId" to dohResolverId,
            "hasBraveByok" to hasBraveByok,
            "braveApiKeyMasked" to if (hasBraveByok) "••••••••${braveApiKey.takeLast(4)}" else "",
            "customSearxngUrl" to customSearxngUrl,
            "externalProxyType" to externalProxyType,
            "externalProxyHost" to externalProxyHost,
            "externalProxyPort" to externalProxyPort,
            "hasExternalProxy" to hasExternalProxy,
            "airlockDefaultEnabled" to airlockDefaultEnabled,
            "fingerprintObserverEnabled" to fingerprintObserverEnabled,
            "uBlacklistRules" to uBlacklistRules,
        )
    }

    private val rng = SecureRandom()

    val rootDir: File
        get() = File(context.applicationContext.filesDir, "ss_mangan").apply { mkdirs() }

    private fun readBoundedFile(file: File, maxBytes: Int): ByteArray {
        val len = file.length()
        if (len <= 0L || len > maxBytes.toLong()) {
            throw SecurityException("Encrypted file size out of bounds: ${file.name}")
        }
        return file.readBytes()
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
        if (seedFile.isFile && seedFile.length() >= GCM_MIN_LEN) {
            val raw = readBoundedFile(seedFile, MAX_SEED_FILE_BYTES)
            val iv = raw.copyOfRange(0, GCM_IV_LEN)
            val ct = raw.copyOfRange(GCM_IV_LEN, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrapKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plain = cipher.doFinal(ct)
            return try {
                bytesToHex(plain)
            } finally {
                plain.fill(0)
            }
        }
        val seed = ByteArray(32)
        rng.nextBytes(seed)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrapKey)
            val iv = cipher.iv
            val ct = cipher.doFinal(seed)
            val packed = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, packed, 0, iv.size)
            System.arraycopy(ct, 0, packed, iv.size, ct.size)
            writeAtomic(seedFile, packed)
            bytesToHex(seed)
        } finally {
            seed.fill(0)
        }
    }

    private fun deriveConfigKey(): SecretKey {
        val masterHex = loadOrCreateMasterSeedHex()
        val subHex = securityEngine.derivePersistentSubkey(masterHex, "ss_mangan:v1:config")
            ?: throw SecurityException("SS Mangan HKDF subkey derivation failed (Fail-Close)")
        val raw = hexToBytes(subHex)
        return try {
            SecretKeySpec(raw, "AES")
        } finally {
            raw.fill(0)
        }
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        val hexDigits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = hexDigits[v ushr 4]
            chars[i * 2 + 1] = hexDigits[v and 0x0F]
        }
        return String(chars)
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Invalid hex length" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun readConfig(): Config = synchronized(storeLock) {
        val f = MediaPathPolicy.requireContainedWithin(File(rootDir, CONFIG_FILE), listOf(rootDir))
        if (!f.isFile || f.length() < GCM_MIN_LEN) return Config()
        return try {
            val raw = readBoundedFile(f, MAX_CONFIG_FILE_BYTES)
            val iv = raw.copyOfRange(0, GCM_IV_LEN)
            val ct = raw.copyOfRange(GCM_IV_LEN, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, deriveConfigKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD("ss_mangan:config:v1".toByteArray(Charsets.UTF_8))
            val plain = cipher.doFinal(ct)
            val json = try {
                JSONObject(String(plain, Charsets.UTF_8))
            } finally {
                plain.fill(0)
            }
            Config(
                webSearchPresetId = json.optString("webSearchPresetId", SsManganGatePolicy.WebSearchPreset.STARTPAGE.id),
                dohResolverId = json.optString("dohResolverId", SsManganGatePolicy.DohResolverPreset.CLOUDFLARE_ODOH.id),
                braveApiKey = json.optString("braveApiKey", ""),
                customSearxngUrl = json.optString("customSearxngUrl", ""),
                externalProxyType = json.optString("externalProxyType", "none"),
                externalProxyHost = json.optString("externalProxyHost", ""),
                externalProxyPort = json.optInt("externalProxyPort", 0),
                airlockDefaultEnabled = json.optBoolean("airlockDefaultEnabled", true),
                fingerprintObserverEnabled = json.optBoolean("fingerprintObserverEnabled", true),
                uBlacklistRules = json.optString("uBlacklistRules", DEFAULT_UBLACKLIST_RULES),
            )
        } catch (_: Throwable) {
            Config()
        }
    }

    fun saveConfig(config: Config) = synchronized(storeLock) {
        val trimmedKey = config.braveApiKey.trim()
        require(trimmedKey.length <= 512 && trimmedKey.none { it.code < 0x20 || it.code == 0x7F }) {
            "Brave API キーに不正な文字が含まれています"
        }
        require(SsManganGatePolicy.isValidCustomSearxngUrl(config.customSearxngUrl)) {
            "SearXNG URL はパブリック HTTPS URL のみ設定できます"
        }
        require(
            SsManganGatePolicy.isValidExternalProxy(
                config.externalProxyType,
                config.externalProxyHost,
                config.externalProxyPort,
            ),
        ) {
            "外部プロキシ設定が不正です"
        }
        val json = JSONObject()
            .put("webSearchPresetId", SsManganGatePolicy.WebSearchPreset.fromId(config.webSearchPresetId).id)
            .put("dohResolverId", SsManganGatePolicy.DohResolverPreset.fromId(config.dohResolverId).id)
            .put("braveApiKey", trimmedKey)
            .put("customSearxngUrl", config.customSearxngUrl.trim())
            .put("externalProxyType", config.externalProxyType)
            .put("externalProxyHost", config.externalProxyHost.trim())
            .put("externalProxyPort", config.externalProxyPort)
            .put("airlockDefaultEnabled", config.airlockDefaultEnabled)
            .put("fingerprintObserverEnabled", config.fingerprintObserverEnabled)
            .put("uBlacklistRules", config.uBlacklistRules.take(32_768))

        val plain = json.toString().toByteArray(Charsets.UTF_8)
        try {
            val iv = ByteArray(GCM_IV_LEN).also(rng::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, deriveConfigKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD("ss_mangan:config:v1".toByteArray(Charsets.UTF_8))
            val ct = cipher.doFinal(plain)
            val packed = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, packed, 0, iv.size)
            System.arraycopy(ct, 0, packed, iv.size, ct.size)
            val f = MediaPathPolicy.requireContainedWithin(File(rootDir, CONFIG_FILE), listOf(rootDir))
            writeAtomic(f, packed)
        } finally {
            plain.fill(0)
        }
    }

    /** Crypto-shreds stored BYOK keys and config completely. */
    fun wipeAllStoredConfig() = synchronized(storeLock) {
        runCatching { rootDir.deleteRecursively() }
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(WRAP_KEY_ALIAS)) {
                ks.deleteEntry(WRAP_KEY_ALIAS)
            }
        }
    }

    private fun writeAtomic(target: File, data: ByteArray) {
        val parent = target.parentFile ?: throw SecurityException("Missing parent dir")
        parent.mkdirs()
        val tmp = File(parent, "${target.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(data)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            if (tmp.renameTo(target)) return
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
        } finally {
            if (tmp.exists()) runCatching { tmp.delete() }
        }
    }
}
