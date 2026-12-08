package io.github.sc8z35a.daytool.mangan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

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
        private const val TOTAL_READ_DEADLINE_MS = 20_000L
        private const val MAX_REDIRECTS = 3
        private const val MAX_QUERY_CHARS = 512
        private const val ACCEPT_LANG_JP = "ja-JP,ja;q=0.9"
        private const val GENERIC_UA = "Mozilla/5.0 (Linux; Android 16; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36"
        private val SENSITIVE_HEADERS = setOf("x-subscription-token", "authorization", "cookie", "proxy-authorization")

        internal fun sameOrigin(urlA: String, urlB: String): Boolean {
            return try {
                val a = java.net.URI(urlA)
                val b = java.net.URI(urlB)
                val schemeA = a.scheme?.lowercase(java.util.Locale.ROOT) ?: return false
                val schemeB = b.scheme?.lowercase(java.util.Locale.ROOT) ?: return false
                if (schemeA != schemeB) return false
                val defaultPort = when (schemeA) {
                    "https" -> 443
                    "http" -> 80
                    else -> return false
                }
                val portA = if (a.port != -1) a.port else defaultPort
                val portB = if (b.port != -1) b.port else defaultPort
                a.host != null &&
                    a.host.equals(b.host, ignoreCase = true) &&
                    portA == portB
            } catch (_: Exception) {
                false
            }
        }

        internal fun filterHeadersForRedirect(
            initialUrl: String,
            targetUrl: String,
            headers: Map<String, String>,
        ): Map<String, String> {
            if (sameOrigin(initialUrl, targetUrl)) return headers
            return headers.filterKeys { it.lowercase(java.util.Locale.ROOT) !in SENSITIVE_HEADERS }
        }

        internal fun hasControlChars(s: String): Boolean = s.any { it.code < 0x20 || it.code == 0x7F }

        internal fun isIpLiteralHost(rawHost: String): Boolean {
            val h = rawHost.trim().trimStart('[').trimEnd(']').substringBefore('%')
            if (h.isEmpty()) return false
            if (h.contains(':')) return SsManganGatePolicy.parseIpv6ToBytes(h) != null
            val parts = h.split('.')
            if (parts.size != 4) return false
            return parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() in 0..255) }
        }

        /**
         * Validates ALL resolved addresses for a target host (Fail-Closed on mixed public+private
         * DNS answers or empty resolution to block DNS-rebinding SSRF).
         */
        internal fun validateResolvedPublicAddresses(addresses: List<InetAddress>): List<InetAddress> {
            if (addresses.isEmpty()) {
                throw SecurityException("DNS_RESOLUTION_EMPTY")
            }
            for (addr in addresses) {
                val ip = addr.hostAddress?.substringBefore('%').orEmpty()
                if (ip.isEmpty() || SsManganGatePolicy.isPrivateOrLoopbackHost(ip)) {
                    throw SecurityException("DNS_RESOLVED_PRIVATE_OR_LOOPBACK_IP")
                }
            }
            // Prefer IPv4 first for compatibility with IPv4-only VPN tunnels, then IPv6.
            return addresses.sortedBy { if (it is Inet4Address) 0 else 1 }.distinctBy { it.hostAddress }
        }

        internal fun buildPinnedIpUrl(original: URL, pinnedAddr: InetAddress): URL {
            val rawIp = pinnedAddr.hostAddress?.substringBefore('%')
                ?: throw SecurityException("INVALID_PINNED_IP")
            val hostLiteral = if (pinnedAddr is Inet6Address) "[$rawIp]" else rawIp
            return URL(original.protocol, hostLiteral, original.port, original.file)
        }

        private fun formatHostHeader(host: String, port: Int): String {
            val clean = host.trim().trimStart('[').trimEnd(']')
            val formattedHost = if (clean.contains(':')) "[$clean]" else clean
            return if (port == -1 || port == 443) formattedHost else "$formattedHost:$port"
        }

        /**
         * SSLSocketFactory pinning TLS SNI & platform trust checks to [expectedHost] while
         * guaranteeing the underlying TCP peer is strictly [pinnedAddr] (and public).
         */
        private class PinnedHostSslSocketFactory(
            private val delegate: SSLSocketFactory,
            private val expectedHost: String,
            private val pinnedAddr: InetAddress,
            private val connectTimeoutMs: Int,
        ) : SSLSocketFactory() {

            private val useSni: Boolean = !isIpLiteralHost(expectedHost)

            private fun configureSni(socket: Socket): Socket {
                if (useSni && socket is SSLSocket && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    runCatching {
                        val params = socket.sslParameters
                        params.serverNames = listOf(SNIHostName(expectedHost))
                        socket.sslParameters = params
                    }
                }
                return socket
            }

            private fun verifyPublicPeer(addr: InetAddress?) {
                val ip = addr?.hostAddress?.substringBefore('%').orEmpty()
                if (ip.isEmpty() || SsManganGatePolicy.isPrivateOrLoopbackHost(ip)) {
                    throw SecurityException("DNS_REBINDING_PRIVATE_PEER_BLOCKED")
                }
            }

            override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

            override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

            override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket {
                verifyPublicPeer(s.inetAddress)
                if (s.inetAddress != pinnedAddr) {
                    runCatching { s.close() }
                    throw SecurityException("DNS_REBINDING_PEER_MISMATCH")
                }
                return configureSni(delegate.createSocket(s, expectedHost, port, autoClose))
            }

            override fun createSocket(host: String, port: Int): Socket {
                verifyPublicPeer(pinnedAddr)
                val tcp = Socket()
                try {
                    tcp.connect(InetSocketAddress(pinnedAddr, port), connectTimeoutMs)
                    return configureSni(delegate.createSocket(tcp, expectedHost, port, true))
                } catch (e: Exception) {
                    runCatching { tcp.close() }
                    throw e
                }
            }

            override fun createSocket(host: String, port: Int, localHost: InetAddress?, localPort: Int): Socket {
                verifyPublicPeer(pinnedAddr)
                val tcp = Socket()
                try {
                    if (localHost != null) {
                        tcp.bind(InetSocketAddress(localHost, localPort))
                    }
                    tcp.connect(InetSocketAddress(pinnedAddr, port), connectTimeoutMs)
                    return configureSni(delegate.createSocket(tcp, expectedHost, port, true))
                } catch (e: Exception) {
                    runCatching { tcp.close() }
                    throw e
                }
            }

            override fun createSocket(host: InetAddress, port: Int): Socket {
                verifyPublicPeer(host)
                if (host != pinnedAddr) {
                    throw SecurityException("DNS_REBINDING_PEER_MISMATCH")
                }
                return createSocket(expectedHost, port)
            }

            override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress?, localPort: Int): Socket {
                verifyPublicPeer(address)
                if (address != pinnedAddr) {
                    throw SecurityException("DNS_REBINDING_PEER_MISMATCH")
                }
                return createSocket(expectedHost, port, localAddress, localPort)
            }
        }
    }

    private data class FetchedResponse(
        val bytes: ByteArray,
        val finalUrl: String,
    )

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
            if (!SsManganGatePolicy.isValidExternalProxy(
                    config.externalProxyType,
                    config.externalProxyHost,
                    config.externalProxyPort,
                )
            ) {
                throw SecurityException("INVALID_EXTERNAL_PROXY_CONFIG")
            }
            val type = if (config.externalProxyType == "socks5_proxy") Proxy.Type.SOCKS else Proxy.Type.HTTP
            Proxy(type, InetSocketAddress.createUnresolved(config.externalProxyHost.trim(), config.externalProxyPort))
        } else {
            Proxy.NO_PROXY
        }
    }

    private fun resolvePinnedAddressesForDirectVpn(host: String, useDoh: Boolean): List<InetAddress> {
        val cleanHost = host.trim().lowercase(java.util.Locale.ROOT)
        if (cleanHost.isEmpty() || SsManganGatePolicy.isPrivateOrLoopbackHost(cleanHost)) {
            throw SecurityException("DISALLOWED_HOST_FOR_DIRECT_CONNECT")
        }
        if (isIpLiteralHost(cleanHost)) {
            val bare = cleanHost.trimStart('[').trimEnd(']')
            val addr = InetAddress.getByName(bare)
            return validateResolvedPublicAddresses(listOf(addr))
        }
        if (useDoh && SsManganNativeBridge.isAvailable) {
            val dohIps = runCatching { resolveHostViaDoh(cleanHost) }.getOrDefault(emptyList())
            if (dohIps.isNotEmpty()) {
                val parsed = dohIps.mapNotNull { ip ->
                    val trimmed = ip.trim()
                    if (!isIpLiteralHost(trimmed)) null
                    else runCatching { InetAddress.getByName(trimmed.trimStart('[').trimEnd(']')) }.getOrNull()
                }
                if (parsed.isNotEmpty()) {
                    return validateResolvedPublicAddresses(parsed)
                }
            }
        }
        val resolved = try {
            InetAddress.getAllByName(cleanHost).toList()
        } catch (e: Exception) {
            throw SecurityException("DNS_RESOLUTION_FAILED", e)
        }
        return validateResolvedPublicAddresses(resolved)
    }

    private fun openHardenedHttpsConnection(
        logicalUrl: URL,
        proxy: Proxy,
        pinnedAddr: InetAddress?,
        connectTimeoutMs: Int,
    ): HttpsURLConnection {
        if (proxy != Proxy.NO_PROXY) {
            return (logicalUrl.openConnection(proxy) as? HttpsURLConnection)
                ?: throw SecurityException("NON_HTTPS_CONNECTION_REJECTED")
        }
        val targetAddr = pinnedAddr ?: throw SecurityException("MISSING_PINNED_PUBLIC_IP")
        val originalHost = logicalUrl.host?.lowercase(java.util.Locale.ROOT).orEmpty()
        if (originalHost.isEmpty() || SsManganGatePolicy.isPrivateOrLoopbackHost(originalHost)) {
            throw SecurityException("DISALLOWED_HOST_FOR_DIRECT_CONNECT")
        }
        val pinnedUrl = buildPinnedIpUrl(logicalUrl, targetAddr)
        val conn = (pinnedUrl.openConnection(Proxy.NO_PROXY) as? HttpsURLConnection)
            ?: throw SecurityException("NON_HTTPS_CONNECTION_REJECTED")
        conn.sslSocketFactory = PinnedHostSslSocketFactory(
            delegate = HttpsURLConnection.getDefaultSSLSocketFactory(),
            expectedHost = originalHost,
            pinnedAddr = targetAddr,
            connectTimeoutMs = connectTimeoutMs,
        )
        conn.hostnameVerifier = HostnameVerifier { _, session ->
            HttpsURLConnection.getDefaultHostnameVerifier().verify(originalHost, session)
        }
        conn.setRequestProperty("Host", formatHostHeader(originalHost, logicalUrl.port))
        return conn
    }

    /**
     * Resolves a hostname via RFC 8484 DoH (never OS UDP:53) and feeds validated public IPs
     * into the Rust loopback proxy cache.
     */
    fun resolveHostViaDoh(host: String): List<String> {
        val cleanHost = host.trim().lowercase(java.util.Locale.ROOT)
        if (cleanHost.isEmpty() || cleanHost.length > 253 || !cleanHost.contains('.') ||
            hasControlChars(cleanHost) || cleanHost.any { it.isWhitespace() } ||
            SsManganGatePolicy.isPrivateOrLoopbackHost(cleanHost)
        ) {
            return emptyList()
        }
        val proxy = requireEgressOrThrow()
        val queryWire = SsManganNativeBridge.buildDnsQuery(cleanHost, aaaa = false) ?: return emptyList()
        val preset = SsManganGatePolicy.DohResolverPreset.fromId(config.dohResolverId)
        val dohUrl = URL(preset.dohEndpoint)
        val pinnedCandidates = if (proxy == Proxy.NO_PROXY) {
            try {
                resolvePinnedAddressesForDirectVpn(dohUrl.host, useDoh = false).take(2)
            } catch (_: Exception) {
                return emptyList()
            }
        } else {
            listOf<InetAddress?>(null)
        }
        for (pinned in pinnedCandidates) {
            val conn = try {
                openHardenedHttpsConnection(dohUrl, proxy, pinned, connectTimeoutMs = 3_000)
            } catch (_: Exception) {
                continue
            }
            conn.apply {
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
            try {
                conn.outputStream.use { it.write(queryWire) }
                if (conn.responseCode !in 200..299) {
                    runCatching { conn.errorStream?.close() }
                    return emptyList()
                }
                val respBytes = readBounded(conn.inputStream, 4096)
                val ips = try {
                    SsManganNativeBridge.parseDnsResponse(respBytes)
                        .filter { !SsManganGatePolicy.isPrivateOrLoopbackHost(it) }
                } finally {
                    respBytes.fill(0)
                }
                if (ips.isNotEmpty()) {
                    SsManganNativeBridge.putDohIps(cleanHost, ips)
                }
                return ips
            } catch (_: IOException) {
                // Try next validated public IP candidate if available
            } catch (_: Exception) {
                return emptyList()
            } finally {
                conn.disconnect()
            }
        }
        return emptyList()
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
        val startedNs = System.nanoTime()
        val trimmed = query.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_QUERY_CHARS || hasControlChars(trimmed)) {
            throw IllegalArgumentException("INVALID_OR_EMPTY_QUERY")
        }
        val proxy = requireEgressOrThrow()
        val combined = JSONArray()
        val enginesUsed = mutableListOf<String>()
        var lastSecurityError: SecurityException? = null

        if (config.hasBraveByok) {
            try {
                val braveItems = fetchBraveSearchApi(trimmed, category, proxy)
                for (i in 0 until braveItems.length()) {
                    braveItems.optJSONObject(i)?.let { combined.put(it) }
                }
                enginesUsed.add("brave_api")
            } catch (se: SecurityException) {
                lastSecurityError = se
            } catch (_: Exception) {
            }
        }
        if (config.hasCustomSearxng) {
            try {
                val sxItems = fetchSearxngJsonApi(trimmed, category, proxy)
                for (i in 0 until sxItems.length()) {
                    sxItems.optJSONObject(i)?.let { combined.put(it) }
                }
                enginesUsed.add("searxng")
            } catch (se: SecurityException) {
                lastSecurityError = se
            } catch (_: Exception) {
            }
        }
        if (enginesUsed.isEmpty()) {
            onDiag(SsManganGatePolicy.DiagEventCode.SEARCH_JSON_ERROR, 0, 1)
            lastSecurityError?.let { throw it }
            throw IllegalStateException("NO_JSON_SEARCH_SOURCE_CONFIGURED_OR_REACHABLE")
        }

        val reranked = SsManganNativeBridge.rerankResults(
            rawResults = combined,
            uBlacklistRules = config.uBlacklistRules,
            hideBlocked = true,
        ) ?: JSONObject().put("results", combined).put("hidden_count", 0).put("deduplicated_count", 0)

        val elapsed = ((System.nanoTime() - startedNs) / 1_000_000L).coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
        onDiag(SsManganGatePolicy.DiagEventCode.SEARCH_JSON_OK, elapsed, reranked.optJSONArray("results")?.length() ?: 0)
        return MetaSearchOutput(reranked, enginesUsed, elapsed)
    }

    private fun fetchBraveSearchApi(query: String, category: String, proxy: Proxy): JSONArray {
        val apiKey = config.braveApiKey.trim()
        if (apiKey.isEmpty() || apiKey.length > 512 || hasControlChars(apiKey)) {
            throw SecurityException("INVALID_BRAVE_API_KEY")
        }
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
                "X-Subscription-Token" to apiKey,
            ),
        ).bytes
        try {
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
            for (i in 0 until minOf(items.length(), 100)) {
                val it = items.optJSONObject(i) ?: continue
                val u = it.optString("url", "")
                if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(u)) continue
                out.put(
                    JSONObject()
                        .put("title", it.optString("title", u).take(256))
                        .put("url", u)
                        .put("snippet", it.optString("description", "").take(512))
                        .put("engine", "brave")
                        .put("rank_index", i + 1),
                )
            }
            return out
        } finally {
            bytes.fill(0)
        }
    }

    private fun fetchSearxngJsonApi(query: String, category: String, proxy: Proxy): JSONArray {
        val base = config.customSearxngUrl.trim().trimEnd('/')
        if (base.isEmpty() || !SsManganGatePolicy.isValidCustomSearxngUrl(base)) {
            throw SecurityException("INVALID_SEARXNG_URL")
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
        ).bytes
        try {
            val verdict = SsManganQuarantineCoordinator.inspectBytesFailClosed(context, "json", bytes)
            if (!verdict.allowed) {
                onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_REJECTED, 0, 1)
                throw SecurityException("QUARANTINE_REJECTED:${verdict.error}")
            }
            onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_PASSED, 0, verdict.sizeBytes)

            val root = JSONObject(String(bytes, Charsets.UTF_8))
            val items = root.optJSONArray("results") ?: JSONArray()
            val out = JSONArray()
            for (i in 0 until minOf(items.length(), 100)) {
                val it = items.optJSONObject(i) ?: continue
                val u = it.optString("url", "")
                if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(u)) continue
                out.put(
                    JSONObject()
                        .put("title", it.optString("title", u).take(256))
                        .put("url", u)
                        .put("snippet", it.optString("content", "").take(512))
                        .put("engine", it.optString("engine", "searxng").take(64))
                        .put("rank_index", i + 1),
                )
            }
            return out
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Idea #1 + Idea #4: Fetches target HTML over strict HTTPS (zero JS, zero cookies, zero
     * `X-Requested-With`, zero subresource requests), quarantines raw bytes inside
     * `isolatedProcess`, and sanitizes via Rust `ammonia 4.2.5`.
     */
    fun fetchAndSanitizeAirlock(targetUrl: String): JSONObject {
        val startedNs = System.nanoTime()
        if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(targetUrl)) {
            throw SecurityException("AIRLOCK_DISALLOWED_URL")
        }
        val proxy = requireEgressOrThrow()
        if (!SsManganNativeBridge.isAvailable) {
            throw SecurityException("AIRLOCK_FILTER_UNAVAILABLE")
        }
        val check = SsManganNativeBridge.checkRequest(targetUrl, targetUrl, "document")
            ?: throw SecurityException("AIRLOCK_FILTER_UNAVAILABLE")
        if (!check.optBoolean("allowed", false)) {
            val reason = check.optString("reason", "blocked")
            if (reason.startsWith("threat:")) {
                onDiag(SsManganGatePolicy.DiagEventCode.THREAT_BLOCKED, 0, 1)
            } else {
                onDiag(SsManganGatePolicy.DiagEventCode.TRACKER_BLOCKED, 0, 1)
            }
            throw SecurityException("AIRLOCK_URL_BLOCKED:$reason")
        }
        val normalizedUrl = check.optString("normalized_url", targetUrl).ifEmpty { targetUrl }
        if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(normalizedUrl)) {
            throw SecurityException("AIRLOCK_DISALLOWED_URL")
        }

        val fetched = fetchHttpsBytesWithRedirectGuard(
            initialUrl = normalizedUrl,
            proxy = proxy,
            maxBytes = SsManganGatePolicy.MAX_HTML_BYTES,
            extraHeaders = mapOf("Accept" to "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"),
        )
        val rawHtml = fetched.bytes
        return try {
            val verdict = SsManganQuarantineCoordinator.inspectBytesFailClosed(context, "html", rawHtml)
            if (!verdict.allowed) {
                onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_REJECTED, 0, 1)
                throw SecurityException("AIRLOCK_QUARANTINE_REJECTED:${verdict.error}")
            }
            onDiag(SsManganGatePolicy.DiagEventCode.QUARANTINE_PASSED, 0, verdict.sizeBytes)

            val doc = SsManganNativeBridge.sanitizeAirlock(fetched.finalUrl, rawHtml)
                ?: throw IllegalStateException("AIRLOCK_SANITIZER_UNAVAILABLE")
            val elapsed = ((System.nanoTime() - startedNs) / 1_000_000L).coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
            onDiag(SsManganGatePolicy.DiagEventCode.AIRLOCK_RENDERED, elapsed, rawHtml.size)
            if (doc.optBoolean("likely_requires_webview_elevation", false)) {
                onDiag(SsManganGatePolicy.DiagEventCode.AIRLOCK_SPA_HINT, 0, 1)
            }
            doc
        } finally {
            rawHtml.fill(0)
        }
    }

    private fun fetchHttpsBytesWithRedirectGuard(
        initialUrl: String,
        proxy: Proxy,
        maxBytes: Int,
        extraHeaders: Map<String, String>,
    ): FetchedResponse {
        var current = initialUrl
        for (hop in 0..MAX_REDIRECTS) {
            if (!probeEgress().allowed) {
                onDiag(SsManganGatePolicy.DiagEventCode.EGRESS_BLOCKED_FAIL_CLOSED, 0, 1)
                throw SecurityException("FAIL_CLOSED_NO_ANONYMOUS_EGRESS")
            }
            if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(current)) {
                throw SecurityException("DISALLOWED_URL_OR_REDIRECT_TARGET")
            }
            val headersForHop = filterHeadersForRedirect(initialUrl, current, extraHeaders)
            val logicalUrl = URL(current)
            val pinnedCandidates: List<InetAddress?> = if (proxy == Proxy.NO_PROXY) {
                resolvePinnedAddressesForDirectVpn(logicalUrl.host, useDoh = true).take(3)
            } else {
                listOf(null)
            }

            var lastIoError: IOException? = null
            var redirectTarget: String? = null
            for (candidateIdx in pinnedCandidates.indices) {
                val pinned = pinnedCandidates[candidateIdx]
                val conn = openHardenedHttpsConnection(
                    logicalUrl = logicalUrl,
                    proxy = proxy,
                    pinnedAddr = pinned,
                    connectTimeoutMs = CONNECT_TIMEOUT_MS,
                )
                conn.apply {
                    requestMethod = "GET"
                    connectTimeout = CONNECT_TIMEOUT_MS
                    readTimeout = READ_TIMEOUT_MS
                    instanceFollowRedirects = false
                    useCaches = false
                    setRequestProperty("User-Agent", GENERIC_UA)
                    setRequestProperty("Accept-Language", ACCEPT_LANG_JP)
                    setRequestProperty("DNT", "1")
                    setRequestProperty("Sec-GPC", "1")
                    for ((k, v) in headersForHop) {
                        if (hasControlChars(k) || hasControlChars(v)) {
                            throw SecurityException("INVALID_HEADER_CHARACTER")
                        }
                        setRequestProperty(k, v)
                    }
                }
                try {
                    val code = conn.responseCode
                    if (code in 301..308) {
                        val loc = conn.getHeaderField("Location").orEmpty()
                        if (loc.isEmpty() || hasControlChars(loc) || hop == MAX_REDIRECTS) {
                            throw SecurityException("REDIRECT_BLOCKED_OR_LIMIT_EXCEEDED")
                        }
                        val nextUrl = try {
                            URL(logicalUrl, loc).toString()
                        } catch (_: Exception) {
                            throw SecurityException("MALFORMED_REDIRECT_LOCATION")
                        }
                        if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(nextUrl)) {
                            throw SecurityException("DISALLOWED_URL_OR_REDIRECT_TARGET")
                        }
                        val recheck = SsManganNativeBridge.checkRequest(nextUrl, current, "document")
                        if (SsManganNativeBridge.isAvailable && recheck == null) {
                            throw SecurityException("REDIRECT_FILTER_UNAVAILABLE")
                        }
                        if (recheck != null && !recheck.optBoolean("allowed", false)) {
                            throw SecurityException("REDIRECT_TARGET_BLOCKED")
                        }
                        redirectTarget = recheck?.optString("normalized_url", nextUrl)?.ifEmpty { nextUrl } ?: nextUrl
                        break
                    }
                    if (code !in 200..299) {
                        runCatching { conn.errorStream?.close() }
                        throw IllegalStateException("HTTP_STATUS_$code")
                    }
                    val contentLength = conn.contentLengthLong
                    if (contentLength > maxBytes.toLong()) {
                        throw SecurityException("RESPONSE_EXCEEDS_MAX_BYTES")
                    }
                    return FetchedResponse(readBounded(conn.inputStream, maxBytes), current)
                } catch (ioe: IOException) {
                    lastIoError = ioe
                    if (candidateIdx == pinnedCandidates.lastIndex) {
                        throw ioe
                    }
                } finally {
                    conn.disconnect()
                }
            }
            if (redirectTarget != null) {
                current = redirectTarget
                continue
            }
            throw lastIoError ?: SecurityException("HTTPS_FETCH_FAILED")
        }
        throw SecurityException("TOO_MANY_REDIRECTS")
    }

    private fun readBounded(stream: java.io.InputStream, maxBytes: Int): ByteArray {
        val bos = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        var total = 0L
        val deadlineNs = System.nanoTime() + TOTAL_READ_DEADLINE_MS * 1_000_000L
        try {
            stream.use { input ->
                while (true) {
                    if (System.nanoTime() > deadlineNs) {
                        throw SecurityException("RESPONSE_READ_DEADLINE_EXCEEDED")
                    }
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                    if (total > maxBytes.toLong()) {
                        throw SecurityException("RESPONSE_EXCEEDS_MAX_BYTES")
                    }
                    bos.write(buf, 0, n)
                }
            }
        } finally {
            buf.fill(0)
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
            } catch (_: Exception) {
                false
            }
        }
    }
}
