package io.github.sc8z35a.daytool.mangan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection

/**
 * Strict HTTPS transport client for `:ss_mangan` (Q3:A, Q10:A, Q12:A, Q20:A, Q21:A).
 *
 * Security invariants:
 * - Uses Android platform TLS (`HttpsURLConnection`) so `network_security_config.xml`,
 *   System CA anchors, Android 17 Certificate Transparency, and ECH are honored automatically.
 * - NEVER sends `X-Requested-With`, cookies, or device-identifying headers.
 * - Normalizes locale to broad `ja-JP,ja;q=0.9` (Q10:A).
 * - Enforces Q21:A pure fail-closed egress: refuses every request unless system VPN
 *   (`TRANSPORT_VPN`) is active OR a verified external proxy is configured.
 * - Routes every untrusted JSON / HTML payload through [SsManganQuarantineCoordinator]
 *   (`android:isolatedProcess="true"`) BEFORE passing bytes to Rust `mangan_core` (Idea #4).
 */
class SsManganTransportClient(
    private val context: Context,
    private val config: SsManganConfigStore.Config,
    private val onDiag: (SsManganGatePolicy.DiagEventCode, Int, Int) -> Unit,
) {

    companion object {
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val READ_TIMEOUT_MS = 8_000
        private const val MAX_REDIRECTS = 3
        private const val ACCEPT_LANG_JP = "ja-JP,ja;q=0.9"
        private const val GENERIC_UA = "Mozilla/5.0 (Linux; Android 16; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36"
    }

    data class EgressStatus(
        val vpnActive: Boolean,
        val externalProxyConfigured: Boolean,
    ) {
        val allowed: Boolean get() = vpnActive || externalProxyConfigured
    }

    fun probeEgress(): EgressStatus {
        val vpn = NetworkProbe.isSystemVpnActive(context)
        return EgressStatus(vpnActive = vpn, externalProxyConfigured = config.hasExternalProxy)
    }

    private fun requireEgressOrThrow(): Proxy {
        val status = probeEgress()
        if (!status.allowed) {
            onDiag(SsManganGatePolicy.DiagEventCode.EGRESS_BLOCKED_FAIL_CLOSED, 0, 1)
            throw SecurityException("FAIL_CLOSED_NO_ANONYMOUS_EGRESS")
        }
        return if (config.hasExternalProxy) {
            val type = if (config.externalProxyType == "socks5_proxy") Proxy.Type.SOCKS else Proxy.Type.HTTP
            Proxy(type, InetSocketAddress.createUnresolved(config.externalProxyHost, config.externalProxyPort))
        } else {
            Proxy.NO_PROXY
        }
    }

    /**
     * Resolves a hostname via RFC 8484 DoH (never OS UDP:53) and feeds validated public IPs
     * into the Rust loopback proxy cache.
     */
    fun resolveHostViaDoh(host: String): List<String> {
        val proxy = requireEgressOrThrow()
        val queryWire = SsManganNativeBridge.buildDnsQuery(host, aaaa = false) ?: return emptyList()
        val preset = SsManganGatePolicy.DohResolverPreset.fromId(config.dohResolverId)
        val conn = (URL(preset.dohEndpoint).openConnection(proxy) as HttpsURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 3_000
            readTimeout = 3_000
            instanceFollowRedirects = false
            useCaches = false
            setRequestProperty("Content-Type", "application/dns-message")
            setRequestProperty("Accept", "application/dns-message")
            setRequestProperty("User-Agent", GENERIC_UA)
        }
        return try {
            conn.outputStream.use { it.write(queryWire) }
            if (conn.responseCode !in 200..299) return emptyList()
            val respBytes = readBounded(conn.inputStream, 4096)
            val ips = SsManganNativeBridge.parseDnsResponse(respBytes)
            if (ips.isNotEmpty()) {
                SsManganNativeBridge.putDohIps(host, ips)
            }
            ips
        } catch (_: Throwable) {
            emptyList()
        } finally {
            conn.disconnect()
        }
    }

    data class MetaSearchOutput(
        val resultsJson: JSONObject,
        val activeEngines: List<String>,
        val latencyMs: Int,
    )

    /**
     * Executes privacy JSON meta-search across configured ToS-compliant sources (Q20:A):
     * - BYOK Brave Search API (`https://api.search.brave.com/res/v1/web/search`)
     * - Self-hosted SearXNG JSON API (`<customSearxngUrl>/search?format=json`)
     * Every raw JSON response passes `isolatedProcess` quarantine (Idea #4) and on-device
     * uBlacklist noise-reduction reranking (Idea #3).
     */
    fun executeJsonMetaSearch(query: String, category: String = "web"): MetaSearchOutput {
        val started = System.currentTimeMillis()
        val trimmed = query.trim()
        if (trimmed.isEmpty()) throw IllegalArgumentException("EMPTY_QUERY")
        val proxy = requireEgressOrThrow()
        val combined = JSONArray()
        val enginesUsed = mutableListOf<String>()

        if (config.hasBraveByok) {
            runCatching {
                val braveItems = fetchBraveSearchApi(trimmed, category, proxy)
                for (i in 0 until braveItems.length()) combined.put(braveItems.getJSONObject(i))
                enginesUsed.add("brave_api")
            }
        }
        if (config.hasCustomSearxng) {
            runCatching {
                val sxItems = fetchSearxngJsonApi(trimmed, category, proxy)
                for (i in 0 until sxItems.length()) combined.put(sxItems.getJSONObject(i))
                enginesUsed.add("searxng")
            }
        }
        if (enginesUsed.isEmpty()) {
            onDiag(SsManganGatePolicy.DiagEventCode.SEARCH_JSON_ERROR, 0, 1)
            throw IllegalStateException("NO_JSON_SEARCH_SOURCE_CONFIGURED_OR_REACHABLE")
        }

        val reranked = SsManganNativeBridge.rerankResults(
            rawResults = combined,
            uBlacklistRules = config.uBlacklistRules,
            hideBlocked = true,
        ) ?: JSONObject().put("results", combined).put("hidden_count", 0).put("deduplicated_count", 0)

        val elapsed = (System.currentTimeMillis() - started).coerceAtLeast(0L).toInt()
        onDiag(SsManganGatePolicy.DiagEventCode.SEARCH_JSON_OK, elapsed, reranked.optJSONArray("results")?.length() ?: 0)
        return MetaSearchOutput(reranked, enginesUsed, elapsed)
    }

    private fun fetchBraveSearchApi(query: String, category: String, proxy: Proxy): JSONArray {
        val qEnc = URLEncoder.encode(query, "UTF-8")
        val path = when (category) {
            "news" -> "https://api.search.brave.com/res/v1/news/search?q=$qEnc&country=JP&search_lang=jp&ui_lang=ja-JP&count=15"
            "images" -> "https://api.search.brave.com/res/v1/images/search?q=$qEnc&country=JP&search_lang=jp&count=15"
            else -> "https://api.search.brave.com/res/v1/web/search?q=$qEnc&country=JP&search_lang=jp&ui_lang=ja-JP&count=15"
        }
        val bytes = fetchHttpsBytesWithRedirectGuard(
            initialUrl = path,
            proxy = proxy,
            maxBytes = SsManganGatePolicy.MAX_JSON_BYTES,
            extraHeaders = mapOf(
                "Accept" to "application/json",
                "X-Subscription-Token" to config.braveApiKey.trim(),
            ),
        )
        val verdict = SsManganQuarantineCoordinator.inspectBytesFailClosed(context, "json", bytes)
        if (!verdict.allowed) {
            onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_REJECTED, 0, 1)
            throw SecurityException("QUARANTINE_REJECTED:${verdict.error}")
        }
        onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_PASSED, 0, verdict.sizeBytes)

        val root = JSONObject(String(bytes, Charsets.UTF_8))
        val items = when (category) {
            "news", "images" -> root.optJSONArray("results") ?: JSONArray()
            else -> root.optJSONObject("web")?.optJSONArray("results") ?: JSONArray()
        }
        val out = JSONArray()
        for (i in 0 until items.length()) {
            val it = items.optJSONObject(i) ?: continue
            val u = it.optString("url", "")
            if (u.isEmpty()) continue
            out.put(
                JSONObject()
                    .put("title", it.optString("title", u))
                    .put("url", u)
                    .put("snippet", it.optString("description", ""))
                    .put("engine", "brave")
                    .put("rank_index", i + 1),
            )
        }
        return out
    }

    private fun fetchSearxngJsonApi(query: String, category: String, proxy: Proxy): JSONArray {
        val base = config.customSearxngUrl.trim().trimEnd('/')
        if (base.isEmpty() || !SsManganGatePolicy.isValidCustomSearxngUrl(base)) {
            throw SecurityException("INVALID_CUSTOM_SEARXNG_URL")
        }
        val qEnc = URLEncoder.encode(query, "UTF-8")
        val cat = when (category) {
            "news" -> "news"
            "images" -> "images"
            else -> "general"
        }
        val url = "$base/search?q=$qEnc&format=json&language=ja-JP&categories=$cat"
        val bytes = fetchHttpsBytesWithRedirectGuard(
            initialUrl = url,
            proxy = proxy,
            maxBytes = SsManganGatePolicy.MAX_JSON_BYTES,
            extraHeaders = mapOf("Accept" to "application/json"),
        )
        val verdict = SsManganQuarantineCoordinator.inspectBytesFailClosed(context, "json", bytes)
        if (!verdict.allowed) {
            onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_REJECTED, 0, 1)
            throw SecurityException("QUARANTINE_REJECTED:${verdict.error}")
        }
        onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_PASSED, 0, verdict.sizeBytes)

        val root = JSONObject(String(bytes, Charsets.UTF_8))
        val items = root.optJSONArray("results") ?: JSONArray()
        val out = JSONArray()
        for (i in 0 until items.length()) {
            val it = items.optJSONObject(i) ?: continue
            val u = it.optString("url", "")
            if (u.isEmpty()) continue
            out.put(
                JSONObject()
                    .put("title", it.optString("title", u))
                    .put("url", u)
                    .put("snippet", it.optString("content", ""))
                    .put("engine", it.optString("engine", "searxng"))
                    .put("rank_index", i + 1),
            )
        }
        return out
    }

    /**
     * Idea #1 + Idea #4: Fetches target HTML over strict HTTPS (zero JS, zero cookies, zero
     * `X-Requested-With`, zero subresource requests), quarantines raw bytes inside
     * `isolatedProcess`, and sanitizes via Rust `ammonia 4.2.5`.
     */
    fun fetchAndSanitizeAirlock(targetUrl: String): JSONObject {
        val started = System.currentTimeMillis()
        val proxy = requireEgressOrThrow()
        val check = SsManganNativeBridge.checkRequest(targetUrl, targetUrl, "document")
        if (check != null && !check.optBoolean("allowed", false)) {
            val reason = check.optString("reason", "blocked")
            if (reason.startsWith("threat:")) {
                onDiag(SsManganGatePolicy.DiagEventCode.THREAT_BLOCKED, 0, 1)
            } else {
                onDiag(SsManganGatePolicy.DiagEventCode.TRACKER_BLOCKED, 0, 1)
            }
            throw SecurityException("AIRLOCK_URL_BLOCKED:$reason")
        }
        val normalizedUrl = check?.optString("normalized_url", targetUrl)?.ifEmpty { targetUrl } ?: targetUrl

        val rawHtml = fetchHttpsBytesWithRedirectGuard(
            initialUrl = normalizedUrl,
            proxy = proxy,
            maxBytes = SsManganGatePolicy.MAX_HTML_BYTES,
            extraHeaders = mapOf("Accept" to "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"),
        )
        val verdict = SsManganQuarantineCoordinator.inspectBytesFailClosed(context, "html", rawHtml)
        if (!verdict.allowed) {
            onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_REJECTED, 0, 1)
            throw SecurityException("AIRLOCK_QUARANTINE_REJECTED:${verdict.error}")
        }
        onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_PASSED, 0, verdict.sizeBytes)

        val doc = SsManganNativeBridge.sanitizeAirlock(normalizedUrl, rawHtml)
            ?: throw IllegalStateException("AIRLOCK_SANITIZER_UNAVAILABLE")
        val elapsed = (System.currentTimeMillis() - started).coerceAtLeast(0L).toInt()
        onDiag(SsManganGatePolicy.DiagEventCode.AIRLOCK_RENDERED, elapsed, rawHtml.size)
        if (doc.optBoolean("likely_requires_webview_elevation", false)) {
            onDiag(SsManganGatePolicy.DiagEventCode.AIRLOCK_SPA_HINT, 0, 1)
        }
        return doc
    }

    private fun fetchHttpsBytesWithRedirectGuard(
        initialUrl: String,
        proxy: Proxy,
        maxBytes: Int,
        extraHeaders: Map<String, String>,
    ): ByteArray {
        val sensitiveHeaders = setOf("x-subscription-token", "authorization", "proxy-authorization", "cookie")
        val initialParsed = URL(initialUrl)
        val initialOrigin = "${initialParsed.host.lowercase()}:${if (initialParsed.port == -1) 443 else initialParsed.port}"
        var current = initialUrl
        for (hop in 0..MAX_REDIRECTS) {
            if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(current)) {
                throw SecurityException("DISALLOWED_URL_OR_REDIRECT_TARGET")
            }
            val parsed = URL(current)
            val currentOrigin = "${parsed.host.lowercase()}:${if (parsed.port == -1) 443 else parsed.port}"
            val sameOrigin = currentOrigin == initialOrigin
            val conn = (parsed.openConnection(proxy) as? HttpsURLConnection
                ?: throw SecurityException("HTTPS_CONNECTION_REQUIRED")).apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("User-Agent", GENERIC_UA)
                setRequestProperty("Accept-Language", ACCEPT_LANG_JP)
                setRequestProperty("DNT", "1")
                setRequestProperty("Sec-GPC", "1")
                for ((k, v) in extraHeaders) {
                    if (!sameOrigin && k.lowercase() in sensitiveHeaders) continue
                    setRequestProperty(k, v)
                }
            }
            try {
                val code = conn.responseCode
                if (code in 301..308) {
                    val loc = conn.getHeaderField("Location").orEmpty()
                    if (loc.isEmpty() || hop == MAX_REDIRECTS) {
                        throw SecurityException("REDIRECT_BLOCKED_OR_LIMIT_EXCEEDED")
                    }
                    val nextUrl = URL(parsed, loc).toString()
                    val recheck = SsManganNativeBridge.checkRequest(nextUrl, current, "document")
                    if (recheck != null && !recheck.optBoolean("allowed", false)) {
                        throw SecurityException("REDIRECT_TARGET_BLOCKED")
                    }
                    current = recheck?.optString("normalized_url", nextUrl)?.ifEmpty { nextUrl } ?: nextUrl
                    continue
                }
                if (code !in 200..299) {
                    throw IllegalStateException("HTTP_STATUS_$code")
                }
                return readBounded(conn.inputStream, maxBytes)
            } finally {
                conn.disconnect()
            }
        }
        throw SecurityException("TOO_MANY_REDIRECTS")
    }

    private fun readBounded(stream: java.io.InputStream, maxBytes: Int): ByteArray {
        val bos = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        var total = 0
        stream.use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) {
                    throw SecurityException("RESPONSE_EXCEEDS_MAX_BYTES")
                }
                bos.write(buf, 0, n)
            }
        }
        return bos.toByteArray()
    }

    object NetworkProbe {
        fun isSystemVpnActive(context: Context): Boolean {
            return try {
                val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                    ?: return false
                val active = cm.activeNetwork ?: return false
                val caps = cm.getNetworkCapabilities(active) ?: return false
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            } catch (_: Throwable) {
                false
            }
        }
    }
}
