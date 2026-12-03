package io.github.sc8z35a.daytool.cashdrive

/**
 * Pure JVM-testable security, runtime gating, CSP, JSON-RPC, auto-quarantine, and
 * Auto-Epitaph policy core for **Cash Drive APP** (Q8:A, Q9:A, Q16:A, Q18:A, Q19:A, Idea #3).
 */
object CashDriveGatePolicy {

    const val MIN_REQUIRED_API = 36 // Android 16+ (Q19:A)
    const val MAX_RPC_PAYLOAD_BYTES = 256 * 1024 // 256 KiB (Q16:A)
    const val QUARANTINE_WINDOW_MS = 10L * 60L * 1000L // 10 minutes
    const val QUARANTINE_CRASH_THRESHOLD = 3 // 3 abnormal exits in 10 min -> QUARANTINED
    const val SESSION_NONCE_TTL_MS = 15_000L // 15 seconds single-use launch nonce
    const val MAX_ENTRY_KV_BYTES = 16L * 1024L * 1024L // 16 MiB per entry
    const val MAX_STAGE_CACHE_BYTES = 256L * 1024L * 1024L // 256 MiB LRU staging cap

    val ENTRY_ID_REGEX = Regex("^[a-z0-9][a-z0-9_-]{1,31}$")

    val ALLOWED_RPC_METHODS = setOf(
        "kv.get",
        "kv.put",
        "kv.delete",
        "runtime.heartbeat",
        "runtime.requestExit",
    )

    data class GateInput(
        val apiLevel: Int,
        val is64Bit: Boolean,
        val trustTier: String,
        val manifestPinVerified: Boolean,
        val mainProcessWebViewDisabled: Boolean,
        val runnerProcessVerified: Boolean,
        val quarantineServiceVerified: Boolean,
        val entryQuarantined: Boolean = false,
        val isDebugBuild: Boolean = false,
        val brokerServiceVerified: Boolean = true,
    )

    data class GateOutcome(
        val platformSupported: Boolean,
        val catalogReadable: Boolean,
        val executionAllowed: Boolean,
        val reasons: List<String>,
    )

    private val ALLOWED_TRUST_TIERS = setOf("tier_a", "tier_b", "tier_c")
    private val RPC_KEY_REGEX = Regex("^[A-Za-z0-9_.:-]{1,64}$")

    /**
     * Evaluates Cash Drive runtime access:
     * - Below API 36 (or 32-bit): read-only catalog/archive metadata viewing allowed,
     *   execution strictly blocked (Q19:A).
     * - Tier-D lockdown or broken manifest pin: fail-closed even for execution (Q4:A / L24).
     */
    fun evaluate(input: GateInput): GateOutcome {
        val platformSupported = input.apiLevel >= MIN_REQUIRED_API && input.is64Bit
        val reasons = mutableListOf<String>()
        val normalizedTier = input.trustTier.trim().lowercase(java.util.Locale.ROOT)

        if (!platformSupported) {
            reasons.add("作品実行には Android 16 (API 36+) かつ 64-bit 端末が必要です（現在: API ${input.apiLevel}／閲覧専用モード）")
        }
        if (normalizedTier == "tier_d") {
            reasons.add("Secua Z2 Tier-D（縮退/遮断）のため Cash Drive 実行を停止しています")
        } else if (normalizedTier !in ALLOWED_TRUST_TIERS) {
            reasons.add("Secua Z2 信頼ティアが不明なため Cash Drive 実行を停止しています（Fail-Close）")
        }
        if (!input.manifestPinVerified) {
            reasons.add("Cash Drive マニフェストの SHA-256 ルートピン検証に失敗しました（Fail-Close）")
        }
        if (!input.mainProcessWebViewDisabled && !input.isDebugBuild && input.apiLevel >= 28) {
            reasons.add("メインプロセスの WebView 無効化（L6 誤検知防止）が未確認です")
        }
        if (!input.runnerProcessVerified) {
            reasons.add("専用隔離プロセス :cash_drive の構成検証に失敗しました")
        }
        if (!input.brokerServiceVerified) {
            reasons.add("Cash Drive ブローカーサービスの非公開・メインプロセス構成検証に失敗しました")
        }
        if (!input.quarantineServiceVerified) {
            reasons.add("ゼロ権限 isolatedProcess プレ検疫サービスの構成検証に失敗しました")
        }
        if (input.entryQuarantined) {
            reasons.add("連続異常終了により自動隔離（QUARANTINED）中です。セーフモード解除後に起動してください")
        }

        val catalogReadable = normalizedTier in ALLOWED_TRUST_TIERS
        return GateOutcome(
            platformSupported = platformSupported,
            catalogReadable = catalogReadable,
            executionAllowed = reasons.isEmpty(),
            reasons = reasons,
        )
    }

    fun isValidEntryId(entryId: String): Boolean = ENTRY_ID_REGEX.matches(entryId)

    /** Per-entry virtual HTTPS origin (RFC 2606 `.invalid` TLD guarantees non-routable DNS). */
    fun virtualOriginFor(entryId: String): String {
        require(isValidEntryId(entryId)) { "Invalid Cash Drive entryId: $entryId" }
        return "https://$entryId.cashdrive.invalid"
    }

    fun virtualHostFor(entryId: String): String {
        require(isValidEntryId(entryId)) { "Invalid Cash Drive entryId: $entryId" }
        return "$entryId.cashdrive.invalid"
    }

    /**
     * Strict per-entry Content-Security-Policy (Q16:A / Q18:A):
     * - Network connections unconditionally blocked (`connect-src 'none'`).
     * - `'wasm-unsafe-eval'` granted ONLY when the signed manifest declares `capabilities.wasm = true`.
     */
    fun buildStrictCsp(needsWasm: Boolean): String {
        val scriptSrc = if (needsWasm) "'self' 'wasm-unsafe-eval'" else "'self'"
        return "default-src 'self'; " +
            "script-src $scriptSrc; " +
            "style-src 'self' 'unsafe-inline'; " +
            "connect-src 'none'; " +
            "img-src 'self' data: blob:; " +
            "media-src 'self' blob:; " +
            "font-src 'self'; " +
            "frame-src 'none'; " +
            "object-src 'none'; " +
            "base-uri 'none'; " +
            "form-action 'none'"
    }

    /** Fail-closed URL check for `shouldInterceptRequest` / `shouldOverrideUrlLoading`. */
    fun isAllowedVirtualRequest(entryId: String, rawUrl: String): Boolean {
        if (!isValidEntryId(entryId)) return false
        if (rawUrl.isEmpty() || rawUrl.length > 4096) return false
        if (rawUrl.any { it.code < 0x20 || it.code == 0x7F || it.isWhitespace() }) return false
        val expectedPrefix = "${virtualOriginFor(entryId)}/"
        if (!rawUrl.startsWith(expectedPrefix)) return false
        val pathPart = rawUrl.substring(expectedPrefix.length).substringBefore('?').substringBefore('#')
        val lowerPath = pathPart.lowercase(java.util.Locale.ROOT)
        if (pathPart.contains("..") ||
            pathPart.contains("\\") ||
            pathPart.contains('\u0000') ||
            pathPart.split('/').any { it == "." || it == ".." } ||
            lowerPath.contains("%25") ||
            lowerPath.contains("%2e") ||
            lowerPath.contains("%2f") ||
            lowerPath.contains("%5c") ||
            lowerPath.contains("%00")
        ) {
            return false
        }
        return true
    }

    data class RpcValidation(
        val allowed: Boolean,
        val method: String = "",
        val key: String = "",
        val errorCode: String = "",
    )

    /** Validates a JSON-RPC message arriving over `WebViewCompat.addWebMessageListener`. */
    fun validateWebMessageRpc(
        entryId: String,
        sourceOrigin: String,
        isMainFrame: Boolean,
        rawJson: String,
    ): RpcValidation {
        if (!isMainFrame) {
            return RpcValidation(false, errorCode = "SUBFRAME_DENIED")
        }
        if (!isValidEntryId(entryId) || sourceOrigin != virtualOriginFor(entryId)) {
            return RpcValidation(false, errorCode = "ORIGIN_MISMATCH")
        }
        if (rawJson.length > MAX_RPC_PAYLOAD_BYTES) {
            return RpcValidation(false, errorCode = "PAYLOAD_TOO_LARGE")
        }
        val bytes = rawJson.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_RPC_PAYLOAD_BYTES) {
            return RpcValidation(false, errorCode = "PAYLOAD_TOO_LARGE")
        }
        val obj = try {
            CashDriveJson.parseObject(rawJson)
        } catch (_: Exception) {
            return RpcValidation(false, errorCode = "INVALID_JSON")
        }
        val method = (obj["method"] as? String)?.trim().orEmpty()
        if (method !in ALLOWED_RPC_METHODS) {
            return RpcValidation(false, errorCode = "METHOD_NOT_ALLOWED")
        }
        if (method.startsWith("kv.")) {
            val key = (obj["key"] as? String).orEmpty()
            if (key.isEmpty() || key.length > 64 || !RPC_KEY_REGEX.matches(key)) {
                return RpcValidation(false, errorCode = "INVALID_KEY")
            }
            if (method == "kv.put") {
                val rawVal = obj["value"]
                if (rawVal != null && rawVal !is String) {
                    return RpcValidation(false, errorCode = "INVALID_VALUE")
                }
                val strVal = rawVal.orEmpty()
                if (strVal.toByteArray(Charsets.UTF_8).size > MAX_RPC_PAYLOAD_BYTES) {
                    return RpcValidation(false, errorCode = "PAYLOAD_TOO_LARGE")
                }
            }
            return RpcValidation(true, method = method, key = key)
        }
        return RpcValidation(true, method = method)
    }

    /**
     * Evaluates whether an entry should transition into automatic `QUARANTINED` state
     * given recent abnormal exit timestamps (3+ abnormal exits within 10 minutes).
     */
    fun shouldQuarantine(abnormalExitTimestampsMs: List<Long>, nowMs: Long): Boolean {
        val cutoff = if (nowMs > Long.MIN_VALUE + QUARANTINE_WINDOW_MS) {
            nowMs - QUARANTINE_WINDOW_MS
        } else {
            Long.MIN_VALUE
        }
        val recentCount = abnormalExitTimestampsMs.count { it in cutoff..nowMs }
        return recentCount >= QUARANTINE_CRASH_THRESHOLD
    }

    data class EpitaphMetrics(
        val launchCount: Int,
        val totalSurvivalMs: Long,
        val abnormalExitCount: Int,
        val memoryLimiterKills: Int,
        val thermalThrottleHits: Int,
        val quarantineCount: Int,
        val peakRssKb: Long,
        val lastExitReason: String,
    )

    /** Builds a zero-PII Auto-Epitaph summary string (Novel Idea #3). */
    fun formatAutoEpitaphJa(m: EpitaphMetrics): String {
        if (m.launchCount <= 0) {
            return "未起動（生存記録なし）"
        }
        val safeSurvivalMs = m.totalSurvivalMs.coerceAtLeast(0L)
        val avgSec = (safeSurvivalMs / m.launchCount) / 1000L
        val avgLabel = if (avgSec >= 60) "${avgSec / 60}分${avgSec % 60}秒" else "${avgSec}秒"
        val peakMb = m.peakRssKb.coerceAtLeast(0L) / 1024L
        val cause = m.lastExitReason
            .filter { it.code >= 0x20 && it.code != 0x7F }
            .trim()
            .take(64)
            .ifBlank { "正常終了" }
        return "起動 ${m.launchCount}回 / 平均稼働 $avgLabel / 最期: $cause / ピークRSS ${peakMb}MB / 隔離歴 ${m.quarantineCount.coerceAtLeast(0)}回"
    }
}
