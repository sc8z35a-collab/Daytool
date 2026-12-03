package io.github.sc8z35a.daytool.mangan

import java.security.MessageDigest
import java.util.ArrayDeque

/**
 * Pure JVM-testable security, fail-closed egress, Privacy Leakage Budget (Idea #2),
 * isolatedProcess quarantine bounds (Idea #4), and zero-PII diagnostic policies for
 * **SS Mangan** (セキュリティー・シークレット・マンガン).
 */
object SsManganGatePolicy {

    /** Q24:A — DAYTOOL keeps minSdk=24/targetSdk=36; SS Mangan enforces runtime API 36+ (Android 16+). */
    const val MIN_REQUIRED_API = 36

    /** 15-second single-use launch handshake TTL (same invariant as Cash Drive). */
    const val SESSION_NONCE_TTL_MS = 15_000L

    /** Idea #4 isolatedProcess quarantine ceilings. */
    const val MAX_JSON_BYTES = 2 * 1024 * 1024 // 2 MiB
    const val MAX_HTML_BYTES = 4 * 1024 * 1024 // 4 MiB
    const val MAX_BLOCKLIST_BYTES = 16 * 1024 * 1024 // 16 MiB
    const val MAX_JSON_DEPTH = 32

    /** Idea #2 Privacy Leakage Budget ceiling (triggers automatic ProfileStore rotation & burn). */
    const val MAX_LEAKAGE_BUDGET = 100

    /** Q16:A Zero-PII in-memory diagnostic ring buffer cap. */
    const val MAX_DIAG_EVENTS = 256

    /** Q20:A Free, ToS-compliant interactive privacy search web endpoints (no HTML scraping). */
    enum class WebSearchPreset(val id: String, val labelJa: String, val baseUrl: String, val host: String) {
        STARTPAGE(
            id = "startpage",
            labelJa = "Startpage（Google匿名仲介）",
            baseUrl = "https://www.startpage.com/",
            host = "www.startpage.com",
        ),
        DUCKDUCKGO_LITE(
            id = "ddg_lite",
            labelJa = "DuckDuckGo Lite（軽量非追跡）",
            baseUrl = "https://lite.duckduckgo.com/lite/",
            host = "lite.duckduckgo.com",
        ),
        BRAVE_WEB(
            id = "brave_web",
            labelJa = "Brave Search Web（独立インデックス）",
            baseUrl = "https://search.brave.com/",
            host = "search.brave.com",
        ),
        ;

        companion object {
            fun fromId(id: String?): WebSearchPreset =
                entries.firstOrNull { it.id == id } ?: STARTPAGE
        }
    }

    /** Q3:A Encrypted DNS resolvers (ODoH / DoH only; OS UDP:53 prohibited). */
    enum class DohResolverPreset(
        val id: String,
        val labelJa: String,
        val dohEndpoint: String,
        val supportsOdoh: Boolean,
        val odohTargetHost: String,
    ) {
        CLOUDFLARE_ODOH(
            id = "cloudflare_odoh",
            labelJa = "Cloudflare DoH / ODoH（1.1.1.1）",
            dohEndpoint = "https://cloudflare-dns.com/dns-query",
            supportsOdoh = true,
            odohTargetHost = "odoh.cloudflare-dns.com",
        ),
        QUAD9_DOH(
            id = "quad9_doh",
            labelJa = "Quad9 DoH（マルウェア遮断・非ログ）",
            dohEndpoint = "https://dns.quad9.net/dns-query",
            supportsOdoh = false,
            odohTargetHost = "",
        ),
        MULLVAD_DOH(
            id = "mullvad_doh",
            labelJa = "Mullvad DoH（広告・トラッカー遮断）",
            dohEndpoint = "https://adblock.dns.mullvad.net/dns-query",
            supportsOdoh = false,
            odohTargetHost = "",
        ),
        ;

        companion object {
            fun fromId(id: String?): DohResolverPreset =
                entries.firstOrNull { it.id == id } ?: CLOUDFLARE_ODOH
        }
    }

    data class GateInput(
        val apiLevel: Int,
        val is64Bit: Boolean,
        val trustTier: String,
        val mainProcessWebViewDisabled: Boolean,
        val runnerProcessVerified: Boolean,
        val brokerServiceVerified: Boolean,
        val quarantineServiceVerified: Boolean,
        val vpnActive: Boolean,
        val externalProxyConfigured: Boolean,
        val deviceLockSecure: Boolean,
        val isDebugBuild: Boolean = false,
    )

    data class GateVerdict(
        val platformSupported: Boolean,
        val isolationVerified: Boolean,
        val egressVerified: Boolean,
        val launchAllowed: Boolean,
        val reasons: List<String>,
    )

    /**
     * Evaluates SS Mangan launch eligibility strictly Fail-Closed (Q13:A, Q21:A, Q24:A).
     * Without active VPN or configured external proxy, `egressVerified` is false and
     * network search/browsing is refused (zero direct cleartext/raw-IP fallback).
     */
    fun evaluate(input: GateInput): GateVerdict {
        val reasons = mutableListOf<String>()
        val platformSupported = input.apiLevel >= MIN_REQUIRED_API && input.is64Bit
        if (input.apiLevel < MIN_REQUIRED_API) {
            reasons.add("Android 16（API $MIN_REQUIRED_API）以上が必要です（現在 API ${input.apiLevel}）")
        }
        if (!input.is64Bit) {
            reasons.add("64-bit ABI（arm64-v8a / x86_64）端末が必要です")
        }

        val normalizedTier = input.trustTier.trim().lowercase(java.util.Locale.ROOT)
        val tierOk = normalizedTier == "tier_a" || normalizedTier == "tier_b" || normalizedTier == "tier_c"
        if (!tierOk) {
            reasons.add("Secua Z2 が異常（Tier-D）のため SS Mangan を遮断しました")
        }

        if (!input.deviceLockSecure && !input.isDebugBuild) {
            reasons.add("端末ロック（生体認証/PIN）を設定してから利用してください")
        }

        val isolationOk = input.mainProcessWebViewDisabled &&
            input.runnerProcessVerified &&
            input.brokerServiceVerified &&
            input.quarantineServiceVerified
        if (!input.mainProcessWebViewDisabled) {
            reasons.add("メインプロセスの WebView 無効化（Secua Z2 L6 保護）が未確認です")
        }
        if (!input.runnerProcessVerified || !input.brokerServiceVerified || !input.quarantineServiceVerified) {
            reasons.add("SS Mangan の隔離プロセス構成（:ss_mangan / isolatedProcess）が検証に失敗しました")
        }

        // Q21:A strict fail-closed egress check
        val egressOk = input.vpnActive || input.externalProxyConfigured
        if (!egressOk) {
            reasons.add("匿名出口（システム VPN または外部プロキシ）が未接続のため純フェイルクローズで通信を遮断します")
        }

        val launchAllowed = platformSupported &&
            tierOk &&
            isolationOk &&
            (input.deviceLockSecure || input.isDebugBuild) &&
            egressOk

        return GateVerdict(
            platformSupported = platformSupported,
            isolationVerified = isolationOk,
            egressVerified = egressOk,
            launchAllowed = launchAllowed,
            reasons = reasons,
        )
    }

    internal fun isPrivateOrLoopbackHost(rawHost: String): Boolean {
        val strippedZone = rawHost.trim().trimStart('[').trimEnd(']').substringBefore('%')
        val h = strippedZone.lowercase(java.util.Locale.ROOT).trimEnd('.')
        if (h.isEmpty()) return true
        if (h == "localhost" ||
            h.endsWith(".localhost") ||
            h.endsWith(".local") ||
            h.endsWith(".internal") ||
            h.endsWith(".home.arpa")
        ) {
            return true
        }
        if (h.contains(':')) {
            // IPv6 literal checks: loopback, unspecified, link-local (fe80::/10), site-local, ULA, multicast,
            // IPv4-mapped/compatible, NAT64 well-known prefix (64:ff9b::/96), discard, documentation.
            if (h == "::1" || h == "::" || h.startsWith("::ffff:") || h.startsWith("0:0:0:0:")) {
                return true
            }
            val firstGroup = h.substringBefore(':')
            val firstVal = firstGroup.toIntOrNull(16)
            if (firstVal != null) {
                if ((firstVal and 0xFFC0) == 0xFE80) return true // fe80::/10 link-local
                if ((firstVal and 0xFFC0) == 0xFEC0) return true // fec0::/10 site-local
                if ((firstVal and 0xFE00) == 0xFC00) return true // fc00::/7 ULA
                if ((firstVal and 0xFF00) == 0xFF00) return true // ff00::/8 multicast
                if (firstVal == 0x0064 && h.startsWith("64:ff9b:")) return true // NAT64
                if (firstVal == 0x0100 && h.startsWith("100::")) return true // discard-only
                if (firstVal == 0x2001 && h.startsWith("2001:db8:")) return true // documentation
            }
            if (h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("ff")) {
                return true
            }
            // Reject expanded all-zero / loopback forms like 0000:0000:...0001
            val groups = h.split(':')
            if (groups.all { it.isEmpty() || it.all { c -> c == '0' } || (it.trimStart('0') == "1" && it === groups.last()) }) {
                return true
            }
            return false
        }
        // Reject integer-only or hex/octal shorthand IPv4 encodings (e.g. 2130706433, 0x7f000001, 127.1, 0177.0.0.1)
        fun isNumericLabel(part: String): Boolean {
            if (part.isEmpty()) return false
            if (part.all { it.isDigit() }) return true
            if (part.startsWith("0x") && part.length > 2 && part.substring(2).all { it in '0'..'9' || it in 'a'..'f' }) {
                return true
            }
            return false
        }
        val labels = h.split('.')
        if (labels.all(::isNumericLabel)) {
            if (labels.size != 4) return true
            if (labels.any { it.startsWith("0x") || (it.length > 1 && it.startsWith('0')) }) return true
            val octets = labels.map { it.toIntOrNull() ?: return true }
            if (octets.any { it !in 0..255 }) return true
            val a = octets[0]
            val b = octets[1]
            if (a == 0 || a == 10 || a == 127 || a >= 224) return true
            if (a == 169 && b == 254) return true
            if (a == 172 && b in 16..31) return true
            if (a == 192 && b == 168) return true
            if (a == 100 && b in 64..127) return true
            if (a == 198 && (b == 18 || b == 19)) return true // RFC 2544 benchmark
        }
        return false
    }

    /** Validates an optional user-configured SearXNG HTTPS endpoint (strict HTTPS, public host). */
    fun isValidCustomSearxngUrl(raw: String): Boolean {
        if (raw.any { it.code < 0x20 || it.code == 0x7F }) return false
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return true // empty means disabled
        if (trimmed.length > 512 || trimmed.any { it.isWhitespace() || it == '\\' }) return false
        val uri = try {
            java.net.URI(trimmed)
        } catch (_: Exception) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (!uri.rawUserInfo.isNullOrEmpty() || (uri.rawAuthority?.contains('@') == true)) return false
        if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) return false
        val port = uri.port
        if (port != -1 && port !in 1..65535) return false
        val host = uri.host?.lowercase(java.util.Locale.ROOT) ?: return false
        if (host.isEmpty() || !host.contains('.') || isPrivateOrLoopbackHost(host)) return false
        return true
    }

    /** Validates an external proxy host:port (allows localhost for Orbot / local WireGuard tunnel). */
    fun isValidExternalProxy(type: String, host: String, port: Int): Boolean {
        if (type == "none") return true
        if (type != "http_proxy" && type != "socks5_proxy") return false
        if (host.any { it.code < 0x20 || it.code == 0x7F }) return false
        val cleanHost = host.trim()
        if (cleanHost.isEmpty() || cleanHost.length > 253) return false
        if (cleanHost.any { it.isWhitespace() || it == '\\' || it == '/' || it == '@' || it == '?' || it == '#' }) {
            return false
        }
        val validHostChars = if (cleanHost.startsWith("[") && cleanHost.endsWith("]")) {
            val inner = cleanHost.substring(1, cleanHost.length - 1)
            inner.isNotEmpty() && inner.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        } else {
            !cleanHost.contains(':') &&
                cleanHost.all { it in '0'..'9' || it in 'a'..'z' || it in 'A'..'Z' || it == '.' || it == '-' }
        }
        if (!validHostChars) return false
        return port in 1..65535
    }

    /** Validates main-frame navigation URL inside WebView (strict HTTPS-Only, blocks intents/file/js). */
    fun isAllowedWebViewNavigationUrl(rawUrl: String): Boolean {
        if (rawUrl.any { it.code < 0x20 || it.code == 0x7F }) return false
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.length > 4096 || trimmed.any { it.isWhitespace() || it == '\\' }) return false
        val uri = try {
            java.net.URI(trimmed)
        } catch (_: Exception) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (!uri.rawUserInfo.isNullOrEmpty() || (uri.rawAuthority?.contains('@') == true)) return false
        val port = uri.port
        if (port != -1 && port !in 1..65535) return false
        val host = uri.host?.lowercase(java.util.Locale.ROOT) ?: return false
        if (host.isEmpty() || (!host.contains('.') && !host.contains(':')) || isPrivateOrLoopbackHost(host)) return false
        return true
    }

    /**
     * Idea #2: Privacy Leakage Budget model per ephemeral tab.
     * Tracks high-entropy fingerprinting attempts, blocked trackers, JS active time,
     * and root-domain transitions to trigger automatic `ProfileStore` rotation & wipe.
     */
    data class LeakageBudgetState(
        val currentRootDomain: String = "",
        val fingerprintApiHits: Int = 0,
        val blockedTrackerHits: Int = 0,
        val thirdPartyHostCount: Int = 0,
        val jsMinutesElapsed: Int = 0,
        val rotationsPerformed: Int = 0,
    ) {
        val score: Int
            get() {
                val total = fingerprintApiHits.coerceAtLeast(0).toLong() * 25L +
                    blockedTrackerHits.coerceAtLeast(0).toLong() * 5L +
                    thirdPartyHostCount.coerceAtLeast(0).toLong() * 4L +
                    jsMinutesElapsed.coerceAtLeast(0).toLong() * 6L
                return total.coerceIn(0L, MAX_LEAKAGE_BUDGET.toLong()).toInt()
            }

        val shouldAutoRotate: Boolean
            get() = score >= MAX_LEAKAGE_BUDGET
    }

    data class LeakageTransition(
        val nextState: LeakageBudgetState,
        val rotateAndBurnOldProfile: Boolean,
        val reasonCode: String,
    )

    private fun safeIncRotation(current: Int): Int =
        if (current < Int.MAX_VALUE) current.coerceAtLeast(0) + 1 else Int.MAX_VALUE

    fun onNavigateDomain(state: LeakageBudgetState, newRootDomain: String): LeakageTransition {
        val clean = newRootDomain.trim().lowercase(java.util.Locale.ROOT)
        if (clean.isEmpty()) {
            return LeakageTransition(
                nextState = state,
                rotateAndBurnOldProfile = false,
                reasonCode = "empty_root_domain",
            )
        }
        if (state.currentRootDomain.isEmpty() || state.currentRootDomain == clean) {
            return LeakageTransition(
                nextState = state.copy(currentRootDomain = clean),
                rotateAndBurnOldProfile = false,
                reasonCode = "same_root_domain",
            )
        }
        // Root-domain boundary crossed: burn old ephemeral profile immediately to break correlation.
        return LeakageTransition(
            nextState = LeakageBudgetState(
                currentRootDomain = clean,
                rotationsPerformed = safeIncRotation(state.rotationsPerformed),
            ),
            rotateAndBurnOldProfile = true,
            reasonCode = "cross_domain_auto_burn",
        )
    }

    fun onLeakageSignal(
        state: LeakageBudgetState,
        fingerprintDelta: Int = 0,
        blockedTrackerDelta: Int = 0,
        thirdPartyHostDelta: Int = 0,
        jsMinutesDelta: Int = 0,
    ): LeakageTransition {
        fun addClamped(base: Int, delta: Int): Int {
            val sum = base.coerceAtLeast(0).toLong() + delta.coerceAtLeast(0).toLong()
            return sum.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        }
        val updated = state.copy(
            fingerprintApiHits = addClamped(state.fingerprintApiHits, fingerprintDelta),
            blockedTrackerHits = addClamped(state.blockedTrackerHits, blockedTrackerDelta),
            thirdPartyHostCount = addClamped(state.thirdPartyHostCount, thirdPartyHostDelta),
            jsMinutesElapsed = addClamped(state.jsMinutesElapsed, jsMinutesDelta),
        )
        return if (updated.shouldAutoRotate) {
            LeakageTransition(
                nextState = LeakageBudgetState(
                    currentRootDomain = updated.currentRootDomain,
                    rotationsPerformed = safeIncRotation(updated.rotationsPerformed),
                ),
                rotateAndBurnOldProfile = true,
                reasonCode = "budget_exhausted_auto_burn",
            )
        } else {
            LeakageTransition(
                nextState = updated,
                rotateAndBurnOldProfile = false,
                reasonCode = "within_budget",
            )
        }
    }

    /**
     * Idea #4: Zero-privilege payload structural validator (runs inside `isolatedProcess`).
     * Validates byte size ceiling, NUL-byte absence, UTF-8 safety, and JSON nesting depth <= 32.
     */
    data class QuarantineInspection(
        val valid: Boolean,
        val sizeBytes: Int,
        val sha256Hex: String,
        val errorCode: String,
    )

    fun inspectQuarantinePayload(kind: String, bytes: ByteArray): QuarantineInspection {
        val maxBytes = when (kind) {
            "json" -> MAX_JSON_BYTES
            "html" -> MAX_HTML_BYTES
            "blocklist" -> MAX_BLOCKLIST_BYTES
            else -> return QuarantineInspection(false, bytes.size, "", "UNSUPPORTED_KIND")
        }
        if (bytes.isEmpty()) {
            return QuarantineInspection(false, 0, "", "EMPTY_PAYLOAD")
        }
        if (bytes.size > maxBytes) {
            return QuarantineInspection(false, bytes.size, "", "PAYLOAD_EXCEEDS_LIMIT")
        }
        // Reject embedded NUL bytes across text formats.
        if (bytes.any { it == 0.toByte() }) {
            return QuarantineInspection(false, bytes.size, "", "NUL_BYTE_REJECTED")
        }
        val decoded = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes))
        } catch (_: Exception) {
            return QuarantineInspection(false, bytes.size, "", "INVALID_UTF8")
        }
        if (kind == "json") {
            val depthOk = checkJsonDepthBounded(decoded, MAX_JSON_DEPTH)
            if (!depthOk) {
                return QuarantineInspection(false, bytes.size, "", "JSON_DEPTH_OR_SYNTAX_INVALID")
            }
        }
        val sha = sha256Hex(bytes)
        return QuarantineInspection(true, bytes.size, sha, "")
    }

    private fun checkJsonDepthBounded(chars: CharSequence, maxDepth: Int): Boolean {
        val stack = CharArray(maxDepth)
        var depth = 0
        var inString = false
        var escape = false
        var sawRoot = false
        var rootClosed = false
        for (i in 0 until chars.length) {
            val c = chars[i]
            if (inString) {
                if (escape) {
                    escape = false
                } else if (c == '\\') {
                    escape = true
                } else if (c == '"') {
                    inString = false
                } else if (c.code < 0x20) {
                    return false
                }
                continue
            }
            if (rootClosed) {
                if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return false
                continue
            }
            when (c) {
                ' ', '\t', '\r', '\n' -> {}
                '"' -> {
                    if (!sawRoot) return false
                    inString = true
                }
                '{', '[' -> {
                    sawRoot = true
                    if (depth >= maxDepth) return false
                    stack[depth++] = if (c == '{') '}' else ']'
                }
                '}', ']' -> {
                    if (depth <= 0 || stack[depth - 1] != c) return false
                    depth--
                    if (depth == 0) rootClosed = true
                }
                else -> {
                    if (!sawRoot) return false
                }
            }
        }
        return sawRoot && rootClosed && !inString && depth == 0
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }

    fun constantTimeSha256Equals(a: String, b: String): Boolean {
        val la = a.lowercase(java.util.Locale.ROOT)
        val lb = b.lowercase(java.util.Locale.ROOT)
        if (la.length != 64 || lb.length != 64) return false
        if (!la.all { it in '0'..'9' || it in 'a'..'f' } || !lb.all { it in '0'..'9' || it in 'a'..'f' }) {
            return false
        }
        return MessageDigest.isEqual(
            la.toByteArray(Charsets.US_ASCII),
            lb.toByteArray(Charsets.US_ASCII),
        )
    }

    /**
     * Generates CSP-compatible Document-Start JS injected via `WebViewCompat.addDocumentStartJavaScript`.
     * - Always freezes/removes WebRTC & mediaDevices APIs to mitigate IP leak paths (Q7:A).
     * - Optionally installs Idea #2 fingerprint API telemetry hooks posting numeric codes only (1..4).
     */
    fun buildDocumentStartHardeningScript(enableFingerprintObserver: Boolean): String = buildString {
        appendLine("(function(){'use strict';")
        // Q7:A — Remove WebRTC & device enumeration surfaces before page scripts execute.
        appendLine("var kill=function(obj,prop){try{Object.defineProperty(obj,prop,{value:undefined,writable:false,configurable:false});}catch(_){}};")
        appendLine("['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel','RTCSessionDescription','RTCIceCandidate'].forEach(function(k){kill(window,k);});")
        appendLine("if(navigator){kill(navigator,'mediaDevices');kill(navigator,'getBattery');kill(navigator,'sendBeacon');kill(navigator,'credentials');}")
        if (enableFingerprintObserver) {
            // Idea #2 — Numeric-only fingerprint API counter (1=Canvas, 2=WebGL, 3=Audio, 4=Fonts).
            appendLine("var emit=function(code){try{if(window.ssManganTelemetry&&typeof window.ssManganTelemetry.postMessage==='function'){window.ssManganTelemetry.postMessage(String(code));}}catch(_){}};")
            appendLine("try{var oCanvas=HTMLCanvasElement.prototype.toDataURL;HTMLCanvasElement.prototype.toDataURL=function(){emit(1);return oCanvas.apply(this,arguments);};}catch(_){}")
            appendLine("try{var oBlob=HTMLCanvasElement.prototype.toBlob;if(typeof oBlob==='function'){HTMLCanvasElement.prototype.toBlob=function(){emit(1);return oBlob.apply(this,arguments);};}}catch(_){}")
            appendLine("try{if(window.WebGLRenderingContext){var oGl=WebGLRenderingContext.prototype.getParameter;WebGLRenderingContext.prototype.getParameter=function(p){if(p===37445||p===37446){emit(2);}return oGl.apply(this,arguments);};}}catch(_){}")
            appendLine("try{if(window.WebGL2RenderingContext){var oGl2=WebGL2RenderingContext.prototype.getParameter;WebGL2RenderingContext.prototype.getParameter=function(p){if(p===37445||p===37446){emit(2);}return oGl2.apply(this,arguments);};}}catch(_){}")
            appendLine("try{if(window.AudioBuffer){var oAud=AudioBuffer.prototype.getChannelData;AudioBuffer.prototype.getChannelData=function(){emit(3);return oAud.apply(this,arguments);};}}catch(_){}")
        }
        appendLine("})();")
    }

    /**
     * Q16:A Strict zero-PII in-memory structured diagnostic ring buffer.
     * Structurally forbids free-form strings (no query, URL, host, IP, or cookie can enter).
     */
    enum class DiagEventCode {
        SESSION_STARTED,
        EGRESS_BLOCKED_FAIL_CLOSED,
        SEARCH_JSON_OK,
        SEARCH_JSON_ERROR,
        AIRLOCK_RENDERED,
        AIRLOCK_SPA_HINT,
        WEBVIEW_ELEVATED,
        TRACKER_BLOCKED,
        THREAT_BLOCKED,
        FINGERPRINT_API_DETECTED,
        PROFILE_AUTO_BURNED,
        QUARANTINE_PASSED,
        QUARANTINE_REJECTED,
        PANIC_WIPE_EXECUTED,
        RENDERER_GONE,
        SECURITY_L21_KILLED,
    }

    data class ZeroPiiDiagEntry(
        val timestampMs: Long,
        val code: DiagEventCode,
        val latencyMs: Int,
        val metricValue: Int,
    ) {
        fun toMap(): Map<String, Any> = mapOf(
            "timestampMs" to timestampMs,
            "code" to code.name,
            "latencyMs" to latencyMs,
            "metricValue" to metricValue,
        )
    }

    class ZeroPiiDiagRingBuffer(capacity: Int = MAX_DIAG_EVENTS) {
        private val safeCapacity = capacity.coerceAtLeast(1)
        private val lock = Any()
        private val ring = ArrayDeque<ZeroPiiDiagEntry>(safeCapacity)

        fun record(code: DiagEventCode, latencyMs: Int = 0, metricValue: Int = 1, nowMs: Long = System.currentTimeMillis()) {
            synchronized(lock) {
                while (ring.size >= safeCapacity) {
                    ring.removeFirst()
                }
                ring.addLast(
                    ZeroPiiDiagEntry(
                        timestampMs = nowMs,
                        code = code,
                        latencyMs = latencyMs.coerceAtLeast(0),
                        metricValue = metricValue.coerceAtLeast(0),
                    ),
                )
            }
        }

        fun snapshot(): List<ZeroPiiDiagEntry> = synchronized(lock) { ring.toList() }

        fun clear() = synchronized(lock) { ring.clear() }
    }
}
