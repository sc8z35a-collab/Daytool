package com.example.forge.security

import android.content.Context
import org.json.JSONObject
import java.io.File

/** Decision returned by the Worker's GET /v1/app-config (see templates/cloudflare-auth-worker). */
data class AppConfigDecision(
    val update: String,
    val killed: Boolean,
    val message: String?,
    val features: Map<String, Boolean>,
    val maintenance: Boolean,
    val minVersionCode: Int,
    val latestVersionCode: Int,
) {
    val forcedUpdate: Boolean get() = update == "forced"

    companion object {
        fun parse(json: JSONObject): AppConfigDecision {
            val flags = json.optJSONObject("features")
            val features = buildMap {
                flags?.keys()?.forEach { key -> put(key, flags.optBoolean(key, false)) }
            }
            val rawMessage = if (json.isNull("message")) null else json.optString("message").takeIf { it.isNotEmpty() }
            return AppConfigDecision(
                update = json.optString("update", "none"),
                killed = json.optBoolean("killed", false),
                message = rawMessage,
                features = features,
                maintenance = json.optBoolean("maintenance", false),
                minVersionCode = json.optInt("minVersionCode", 0),
                latestVersionCode = json.optInt("latestVersionCode", 0),
            )
        }
    }
}

/**
 * Remote Kill Switch + Crypto-Shredding.
 *
 * Shredding is limited to CREDENTIALS and SENSITIVE CACHES: the token wrap key, the device signing
 * key, the encrypted session and files under cache/forge_sensitive/. User-created data (saves,
 * notes, projects) and its key (forge.data.wrap) are never touched — the user signs in again and
 * keeps their work.
 */
class KillSwitchAndCryptoShredder(
    context: Context,
    private val crypto: StrongBoxCryptoStore,
    private val tokenStore: EncryptedTokenStore,
    private val audit: TamperEvidentAuditQueue,
    private val onReauthRequired: ((reason: String) -> Unit)? = null,
) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences("forge_remote_control", Context.MODE_PRIVATE)
    private val sensitiveCacheDir = File(appContext.cacheDir, "forge_sensitive")
    private val shredLock = Any()

    /** Persist the last server decision so kill/forced-update rules also apply offline. */
    fun rememberDecision(raw: JSONObject) {
        prefs.edit().putString("last_decision", raw.toString()).apply()
    }

    fun lastDecision(): AppConfigDecision? =
        prefs.getString("last_decision", null)?.let { runCatching { AppConfigDecision.parse(JSONObject(it)) }.getOrNull() }

    /** True after credentials were shredded until the user completes a fresh Google sign-in + device key registration. */
    fun isReauthRequired(): Boolean = prefs.getBoolean("reauth_required", false)

    /** Call only after POST /v1/auth/google succeeds with the newly generated device public key. */
    fun clearReauthRequired() {
        prefs.edit().putBoolean("reauth_required", false).commit()
    }

    fun onRiskAssessed(assessment: RiskAssessment) {
        audit.enqueue("rasp_assessment", mapOf("level" to assessment.level.name, "signals" to assessment.signals.joinToString(",")))
        if (assessment.level == RiskLevel.HIGH) shredCredentials("rasp_high:" + assessment.signals.firstOrNull().orEmpty())
    }

    /** Call when the server answers DEVICE_BLOCKED / UNKNOWN_DEVICE / REFRESH_TOKEN_REUSED / REFRESH_TOKEN_REVOKED. */
    fun onServerRevocation(code: String) {
        if (code in setOf("DEVICE_BLOCKED", "UNKNOWN_DEVICE", "REFRESH_TOKEN_REUSED", "REFRESH_TOKEN_REVOKED")) {
            shredCredentials("server:$code")
        }
    }

    fun shredCredentials(reason: String) {
        synchronized(shredLock) {
            runCatching { tokenStore.clear() }
            runCatching { crypto.deleteKey(StrongBoxCryptoStore.TOKEN_WRAP_ALIAS) }
            runCatching { crypto.deleteKey(StrongBoxCryptoStore.DEVICE_SIGN_ALIAS) }
            runCatching { sensitiveCacheDir.deleteRecursively() }
            prefs.edit()
                .putLong("shredded_at", System.currentTimeMillis())
                .putString("shred_reason", reason)
                .putBoolean("reauth_required", true)
                .commit()
            runCatching { audit.enqueue("credentials_shredded", mapOf("reason" to reason)) }
        }
        onReauthRequired?.invoke(reason)
    }

    fun sensitiveCache(): File = sensitiveCacheDir.apply { mkdirs() }
}
