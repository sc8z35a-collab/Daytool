package io.github.sc8z35a.daytool.rocintime

import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNative
import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNativeBridge
import org.json.JSONObject
import java.io.BufferedInputStream
import java.net.InetAddress
import java.net.URL
import java.util.Collections
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

/**
 * Minimal-surface HTTPS client for League of Entropy `drand quicknet`.
 *
 * Security invariants:
 * - Zero user data ever leaves the device: only issues `GET /<chain_hash>/public/latest`
 *   (during sealing quorum check) or `GET /<chain_hash>/public/<round>` (48-byte beacon
 *   signature during unlock).
 * - Rejects non-HTTPS URLs fail-closed.
 * - On Android 17+ (`targetSdk >= 36`/Android 17 platform), system TLS enforces Certificate
 *   Transparency by default; EVERY returned `(round, signature)` is additionally verified
 *   cryptographically in Rust against the hardcoded `DRAND_PUBLIC_KEY_G2`!
 * - Sealing quorum requires >= 2 independent relays within <= 20 rounds (60 seconds) skew.
 */
class RocinTimeBeaconClient {

    companion object {
        const val CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

        val DEFAULT_RELAYS = listOf(
            "https://api.drand.sh",
            "https://drand.cloudflare.com",
            "https://api2.drand.sh",
            "https://api3.drand.sh",
            "https://api.drand.secureweb3.com:6875",
        )

        private const val CONNECT_TIMEOUT_MS = 8_000
        private const val READ_TIMEOUT_MS = 8_000
        private const val DNS_TIMEOUT_MS = 4_000L
        private const val TOTAL_FETCH_DEADLINE_MS = 10_000L
        private const val MAX_RELAY_ROUND_SKEW = 20L
        private const val MAX_RESPONSE_BYTES = 16 * 1024
        private val HEX_96 = Regex("^[0-9a-fA-F]{96}$")

        /**
         * Selects the largest agreeing cluster whose TOTAL pairwise spread (`max.round - min.round`)
         * is at most [MAX_RELAY_ROUND_SKEW] using overflow-safe comparison, breaking size ties in
         * favor of the freshest (highest maximum round) cluster.
         */
        internal fun selectAgreeingCluster(obs: List<BeaconObservation>): List<BeaconObservation> {
            if (obs.size < 2) return emptyList()
            val sorted = obs.sortedBy { it.round }
            var bestStart = 0
            var bestEnd = -1 // inclusive
            var bestSize = 0
            var bestMaxRound = Long.MIN_VALUE
            var hi = 0
            for (lo in sorted.indices) {
                val loRound = sorted[lo].round
                if (hi < lo) hi = lo
                while (hi + 1 < sorted.size) {
                    val nextRound = sorted[hi + 1].round
                    val withinSkew = if (loRound > Long.MAX_VALUE - MAX_RELAY_ROUND_SKEW) {
                        nextRound >= loRound
                    } else {
                        nextRound <= loRound + MAX_RELAY_ROUND_SKEW
                    }
                    if (!withinSkew) break
                    hi++
                }
                val size = hi - lo + 1
                val maxRound = sorted[hi].round
                if (size >= 2 && (size > bestSize || (size == bestSize && maxRound > bestMaxRound))) {
                    bestStart = lo
                    bestEnd = hi
                    bestSize = size
                    bestMaxRound = maxRound
                }
            }
            return if (bestSize >= 2) sorted.subList(bestStart, bestEnd + 1) else emptyList()
        }

        private fun formatIpForUrl(addr: InetAddress): String {
            val hostAddr = addr.hostAddress ?: throw IllegalArgumentException("Missing IP hostAddress")
            val stripped = hostAddr.substringBefore('%')
            return if (addr is java.net.Inet6Address) "[$stripped]" else stripped
        }

        private fun isIpLiteral(host: String): Boolean {
            if (host.contains(':')) return true
            val parts = host.split('.')
            return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() ?: -1) in 0..255 }
        }
    }

    /**
     * SSLSocketFactory that sets explicit TLS SNI (`sniHost`) when connecting directly to a
     * pre-validated pinned IP address, eliminating DNS-rebinding TOCTOU while keeping full
     * server certificate chain & hostname verification intact.
     */
    private class SniPinningSSLSocketFactory(
        private val delegate: javax.net.ssl.SSLSocketFactory,
        private val sniHost: String,
    ) : javax.net.ssl.SSLSocketFactory() {

        private fun applySni(socket: java.net.Socket): java.net.Socket {
            if (socket is javax.net.ssl.SSLSocket && !isIpLiteral(sniHost)) {
                runCatching {
                    val params = socket.sslParameters
                    params.serverNames = listOf(javax.net.ssl.SNIHostName(sniHost))
                    socket.sslParameters = params
                }
            }
            return socket
        }

        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        override fun createSocket(s: java.net.Socket, host: String, port: Int, autoClose: Boolean): java.net.Socket =
            applySni(delegate.createSocket(s, sniHost, port, autoClose))

        override fun createSocket(host: String, port: Int): java.net.Socket =
            applySni(delegate.createSocket(host, port))

        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): java.net.Socket =
            applySni(delegate.createSocket(host, port, localHost, localPort))

        override fun createSocket(host: InetAddress, port: Int): java.net.Socket =
            applySni(delegate.createSocket(host, port))

        override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): java.net.Socket =
            applySni(delegate.createSocket(address, port, localAddress, localPort))
    }

    data class BeaconObservation(
        val relay: String,
        val round: Long,
        val signatureHex: String,
    )

    data class QuorumResult(
        val currentRound: Long,
        val unlockRound: Long,
        val unlockUtcUnix: Long,
        val lockRounds: Long,
        val verifiedRelays: List<String>,
    )

    private val activeConnections = Collections.newSetFromMap(ConcurrentHashMap<HttpsURLConnection, Boolean>())

    fun cancelActiveRequests() {
        for (conn in activeConnections.toList()) {
            runCatching { conn.disconnect() }
        }
        activeConnections.clear()
    }

    internal fun normalizeRelayOrigin(relayUrl: String): String {
        val uri = java.net.URI(relayUrl.trim())
        val rawHost = uri.host ?: throw IllegalArgumentException("Relay URL missing host")
        val host = rawHost.trimEnd('.').lowercase(Locale.ROOT)
        require(host.isNotEmpty()) { "Relay URL empty host" }
        val port = if (uri.port > 0 && uri.port != 443) ":${uri.port}" else ""
        return "https://$host$port"
    }

    internal fun buildRelayList(customRelay: String?): List<String> {
        val seenOrigins = LinkedHashSet<String>()
        val out = ArrayList<String>()
        if (!customRelay.isNullOrBlank()) {
            val trimmed = customRelay.trim().trimEnd('/')
            require(RocinTimeGatePolicy.isAllowedRelayUrl(trimmed)) {
                "カスタムリレーは https:// のみ許可されます"
            }
            val origin = normalizeRelayOrigin(trimmed)
            if (seenOrigins.add(origin)) {
                out.add(trimmed)
            }
        }
        for (relay in DEFAULT_RELAYS) {
            val origin = normalizeRelayOrigin(relay)
            if (seenOrigins.add(origin)) {
                out.add(relay)
            }
        }
        return out
    }

    /**
     * Queries independent `drand quicknet` relays in parallel and verifies >= 2 observations
     * via `rocintime_core`'s BLS12-381 quorum circuit breaker.
     */
    fun fetchVerifiedQuorum(customRelay: String? = null): QuorumResult {
        val relays = buildRelayList(customRelay)
        val pool = Executors.newFixedThreadPool(relays.size.coerceAtMost(5)) { r ->
            Thread(r, "rocintime-beacon").apply { isDaemon = true }
        }
        val batchConns = Collections.newSetFromMap(ConcurrentHashMap<HttpsURLConnection, Boolean>())
        try {
            val tasks = relays.map { relay ->
                Callable<BeaconObservation?> {
                    runCatching { fetchSingle(relay, "latest", batchConns) }.getOrNull()
                }
            }
            val futures = pool.invokeAll(tasks, 12L, TimeUnit.SECONDS)
            val seenOrigins = LinkedHashSet<String>()
            val obs = futures.mapNotNull { f ->
                if (f.isDone && !f.isCancelled) runCatching { f.get() }.getOrNull() else null
            }.filter { o ->
                seenOrigins.add(normalizeRelayOrigin(o.relay))
            }
            if (obs.size < 2) {
                throw IllegalStateException(
                    "drand quicknet の独立リレーを2系統以上取得できませんでした（取得数: ${obs.size}）。ネットワーク接続を確認してください。",
                )
            }
            // Tolerate Byzantine/stale single relay: filter to individually BLS-verified observations
            // and pick the largest agreeing cluster within MAX_RELAY_ROUND_SKEW.
            val cryptographicallyValid = obs.filter { o ->
                runCatching {
                    RocinTimeNative.verifyQuorumRound(
                        listOf(o.round to o.signatureHex, o.round to o.signatureHex),
                    )
                    true
                }.getOrDefault(false)
            }
            val cluster = selectAgreeingCluster(cryptographicallyValid)
            if (cluster.size < 2) {
                throw IllegalStateException(
                    "drand quicknet の暗号検証済み独立リレーを2系統以上取得できませんでした（検証済: ${cryptographicallyValid.size}）",
                )
            }
            val verified = RocinTimeNative.verifyQuorumRound(
                cluster.map { it.round to it.signatureHex },
            )
            return QuorumResult(
                currentRound = verified.getLong("currentRound"),
                unlockRound = verified.getLong("unlockRound"),
                unlockUtcUnix = verified.getLong("unlockUtcUnix"),
                lockRounds = verified.getLong("lockRounds"),
                verifiedRelays = cluster.map { it.relay },
            )
        } finally {
            for (c in batchConns.toList()) {
                runCatching { c.disconnect() }
            }
            batchConns.clear()
            pool.shutdownNow()
        }
    }

    /**
     * Fetches the 48-byte (96 hex char) signature for a specific `unlock_round`.
     * Cryptographic authenticity is enforced unconditionally against `DRAND_PUBLIC_KEY_G2`
     * before returning so a poisoned relay or missing native verifier can never fail open.
     */
    fun fetchRoundSignature(round: Long, customRelay: String? = null): BeaconObservation {
        require(round >= 1L) { "round must be >= 1" }
        val relays = buildRelayList(customRelay)
        var lastError: Throwable? = null
        for (relay in relays) {
            if (Thread.currentThread().isInterrupted) {
                throw InterruptedException("Beacon signature fetch interrupted")
            }
            try {
                val obs = fetchSingle(relay, round.toString(), null)
                if (obs.round == round) {
                    RocinTimeNative.verifyQuorumRound(
                        listOf(obs.round to obs.signatureHex, obs.round to obs.signatureHex),
                    )
                    return obs
                }
            } catch (ie: InterruptedException) {
                Thread.currentThread().interrupt()
                throw ie
            } catch (t: Throwable) {
                lastError = t
            }
        }
        throw IllegalStateException(
            "round $round の公開鍵ビーコン署名をまだ取得できません（解錠日時前、またはオフラインの可能性があります）: ${lastError?.message ?: ""}",
        )
    }

    private fun resolvePublicAddressesBounded(host: String, timeoutMs: Long): List<InetAddress> {
        val dnsPool = Executors.newSingleThreadExecutor { r ->
            Thread(r, "rocintime-dns").apply { isDaemon = true }
        }
        return try {
            val future = dnsPool.submit(Callable { InetAddress.getAllByName(host) })
            val resolved = future.get(timeoutMs.coerceAtLeast(500L), TimeUnit.MILLISECONDS)
            if (resolved.isEmpty() || resolved.any { !RocinTimeGatePolicy.isPublicIpAddress(it) }) {
                throw SecurityException("Relay resolved to non-public IP address")
            }
            resolved.toList()
        } finally {
            dnsPool.shutdownNow()
        }
    }

    private fun fetchSingle(
        relayBase: String,
        pathSuffix: String,
        batchTracker: MutableSet<HttpsURLConnection>?,
    ): BeaconObservation {
        require(RocinTimeGatePolicy.isAllowedRelayUrl(relayBase)) { "Disallowed relay URL" }
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TOTAL_FETCH_DEADLINE_MS)
        val endpoint = "$relayBase/$CHAIN_HASH/public/$pathSuffix"
        val origUrl = URL(endpoint)
        require(origUrl.protocol.equals("https", ignoreCase = true)) { "HTTPS required" }
        val host = origUrl.host?.trimEnd('.') ?: throw IllegalArgumentException("Missing host")
        val port = if (origUrl.port > 0) origUrl.port else 443
        val hostHeader = if (port == 443) host else "$host:$port"
        // Bounded post-DNS SSRF check: reject if ANY resolved address is private/loopback/reserved,
        // then connect directly to the validated IP (no second DNS lookup, Proxy.NO_PROXY) with
        // explicit TLS SNI + Host header + HostnameVerifier bound to `host`.
        val remainingDnsMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).coerceIn(500L, DNS_TIMEOUT_MS)
        val pinnedAddresses = resolvePublicAddressesBounded(host, remainingDnsMs)
        var lastError: Throwable? = null
        for (pinnedIp in pinnedAddresses.take(3)) {
            val remBeforeConnect = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
            if (remBeforeConnect <= 0L) {
                throw IllegalStateException("beacon request exceeded total deadline")
            }
            val pinnedUrl = URL("https://${formatIpForUrl(pinnedIp)}:$port${origUrl.file}")
            val conn = (pinnedUrl.openConnection(java.net.Proxy.NO_PROXY) as? HttpsURLConnection)
                ?: throw IllegalStateException("Expected HttpsURLConnection")
            activeConnections.add(conn)
            batchTracker?.add(conn)
            conn.apply {
                requestMethod = "GET"
                connectTimeout = remBeforeConnect.coerceIn(1L, CONNECT_TIMEOUT_MS.toLong()).toInt()
                readTimeout = remBeforeConnect.coerceIn(1L, READ_TIMEOUT_MS.toLong()).toInt()
                instanceFollowRedirects = false
                useCaches = false
                sslSocketFactory = SniPinningSSLSocketFactory(HttpsURLConnection.getDefaultSSLSocketFactory(), host)
                hostnameVerifier = javax.net.ssl.HostnameVerifier { _, session ->
                    HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session)
                }
                setRequestProperty("Host", hostHeader)
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "DAYTOOL-RocinTime/1.0")
            }
            try {
                val code = conn.responseCode
                if (code != 200) {
                    throw IllegalStateException("HTTP $code from $relayBase")
                }
                val bytes = BufferedInputStream(conn.inputStream).use { input ->
                    val buf = ByteArray(MAX_RESPONSE_BYTES + 1)
                    var total = 0
                    while (total < buf.size) {
                        val remMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
                        if (remMs <= 0L) {
                            throw IllegalStateException("beacon response exceeded total deadline")
                        }
                        runCatching { conn.readTimeout = remMs.coerceIn(1L, READ_TIMEOUT_MS.toLong()).toInt() }
                        val toRead = buf.size - total
                        val n = input.read(buf, total, toRead)
                        if (n < 0) break
                        if (n == 0) continue
                        total += n
                    }
                    if (total > MAX_RESPONSE_BYTES) {
                        throw IllegalStateException("beacon response exceeded size cap")
                    }
                    buf.copyOf(total)
                }
                val json = JSONObject(String(bytes, Charsets.UTF_8))
                val round = json.getLong("round")
                require(round >= 1L) { "invalid beacon round: $round" }
                val sig = json.getString("signature").trim().lowercase(Locale.ROOT)
                require(HEX_96.matches(sig)) { "invalid 48-byte quicknet signature hex" }
                return BeaconObservation(relay = relayBase, round = round, signatureHex = sig)
            } catch (t: Throwable) {
                lastError = t
                if (t is SecurityException) throw t
            } finally {
                activeConnections.remove(conn)
                batchTracker?.remove(conn)
                conn.disconnect()
            }
        }
        throw lastError ?: IllegalStateException("Unable to reach relay $relayBase")
    }
}
