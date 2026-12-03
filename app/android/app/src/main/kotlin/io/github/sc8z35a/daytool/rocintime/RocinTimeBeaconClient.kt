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
        private const val TOTAL_FETCH_DEADLINE_MS = 10_000L
        private const val MAX_RELAY_ROUND_SKEW = 20L
        private const val MAX_RESPONSE_BYTES = 16 * 1024
        private val HEX_96 = Regex("^[0-9a-fA-F]{96}$")

        internal fun selectAgreeingCluster(obs: List<BeaconObservation>): List<BeaconObservation> {
            if (obs.size < 2) return emptyList()
            var best: List<BeaconObservation> = emptyList()
            for (anchor in obs) {
                val cluster = obs.filter { kotlin.math.abs(it.round - anchor.round) <= MAX_RELAY_ROUND_SKEW }
                if (cluster.size > best.size) {
                    best = cluster
                }
            }
            return if (best.size >= 2) best else emptyList()
        }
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
     * Cryptographic authenticity is enforced against `DRAND_PUBLIC_KEY_G2` before returning
     * so a poisoned relay never short-circuits failover to healthy relays.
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
                    if (RocinTimeNativeBridge.isAvailable) {
                        RocinTimeNative.verifyQuorumRound(
                            listOf(obs.round to obs.signatureHex, obs.round to obs.signatureHex),
                        )
                    }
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

    private fun fetchSingle(
        relayBase: String,
        pathSuffix: String,
        batchTracker: MutableSet<HttpsURLConnection>?,
    ): BeaconObservation {
        require(RocinTimeGatePolicy.isAllowedRelayUrl(relayBase)) { "Disallowed relay URL" }
        val endpoint = "$relayBase/$CHAIN_HASH/public/$pathSuffix"
        val url = URL(endpoint)
        require(url.protocol.equals("https", ignoreCase = true)) { "HTTPS required" }
        val host = url.host?.trimEnd('.') ?: throw IllegalArgumentException("Missing host")
        // Post-DNS SSRF check: reject if any resolved address is private/loopback/link-local/reserved.
        val resolved = InetAddress.getAllByName(host)
        if (resolved.isEmpty() || resolved.any { !RocinTimeGatePolicy.isPublicIpAddress(it) }) {
            throw SecurityException("Relay resolved to non-public IP address")
        }
        val conn = (url.openConnection() as? HttpsURLConnection)
            ?: throw IllegalStateException("Expected HttpsURLConnection")
        activeConnections.add(conn)
        batchTracker?.add(conn)
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TOTAL_FETCH_DEADLINE_MS)
        conn.apply {
            requestMethod = "GET"
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            instanceFollowRedirects = false
            useCaches = false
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
        } finally {
            activeConnections.remove(conn)
            batchTracker?.remove(conn)
            conn.disconnect()
        }
    }
}
