package io.github.sc8z35a.daytool.rocintime

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale

/**
 * Pure JVM-testable runtime platform & Secua Z1 gate policy for Rocin'Time v1.0.
 *
 * DAYTOOL Hub retains `minSdk = 24`, while Rocin'Time enforces Android 16 (API 36+) +
 * 64-bit ABI + Secua Z1 anti-tamper checks at runtime.
 */
object RocinTimeGatePolicy {
    const val MIN_REQUIRED_API = 36
    private val ENCODED_TRAVERSAL = Regex("(?i)%(?:2e|2f|5c|00)")

    data class GateInput(
        val apiLevel: Int,
        val is64Bit: Boolean,
        val nativeAvailable: Boolean,
        val isDebugBuild: Boolean,
        val apkTampered: Boolean = false,
        val hookDetected: Boolean = false,
        val debuggerAttached: Boolean = false,
        val tracerPid: Int = 0,
    )

    data class GateOutcome(
        val platformSupported: Boolean,
        val allowed: Boolean,
        val reasons: List<String>,
    )

    fun evaluate(input: GateInput): GateOutcome {
        val platformSupported = input.apiLevel >= MIN_REQUIRED_API && input.is64Bit
        val reasons = mutableListOf<String>()
        if (!platformSupported) {
            reasons.add("Android 16 (API 36+) かつ 64-bit 端末が必要です（現在: API ${input.apiLevel}）")
        }
        if (!input.nativeAvailable) {
            reasons.add("ネイティブ暗号ライブラリ librocintime_core.so が利用できません")
        }
        if (input.apkTampered) {
            reasons.add("Secua Z1: APK 改ざんを検出")
        }
        if (input.hookDetected) {
            reasons.add("Secua Z1: フック/インジェクションを検出")
        }
        if (!input.isDebugBuild && (input.debuggerAttached || input.tracerPid > 0)) {
            reasons.add("Secua Z1: デバッガ接続を検出")
        }
        return GateOutcome(
            platformSupported = platformSupported,
            allowed = reasons.isEmpty(),
            reasons = reasons,
        )
    }

    /** Returns true only for globally routable unicast IPv4/IPv6 addresses (blocks loopback/RFC1918/link-local/CGNAT/ULA/multicast/reserved). */
    fun isPublicIpAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) {
            return false
        }
        val b = addr.address
        if (addr is Inet4Address && b.size == 4) {
            val a0 = b[0].toInt() and 0xFF
            val a1 = b[1].toInt() and 0xFF
            val a2 = b[2].toInt() and 0xFF
            if (a0 == 0 || a0 == 10 || a0 == 127 || a0 >= 224) return false
            if (a0 == 100 && a1 in 64..127) return false // CGNAT 100.64.0.0/10
            if (a0 == 169 && a1 == 254) return false // Link-local
            if (a0 == 172 && a1 in 16..31) return false // RFC1918
            if (a0 == 192 && a1 == 168) return false // RFC1918
            if (a0 == 192 && a1 == 0 && a2 == 0) return false // IETF protocol assignments
            if (a0 == 192 && a1 == 0 && a2 == 2) return false // TEST-NET-1
            if (a0 == 198 && a1 in 18..19) return false // Benchmarking
            if (a0 == 198 && a1 == 51 && a2 == 100) return false // TEST-NET-2
            if (a0 == 203 && a1 == 0 && a2 == 113) return false // TEST-NET-3
            return true
        }
        if (addr is Inet6Address && b.size == 16) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF
            val b4 = b[4].toInt() and 0xFF
            val b5 = b[5].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return false // ULA fc00::/7
            if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return false // Link-local fe80::/10
            if (b0 == 0xFE && (b1 and 0xC0) == 0xC0) return false // Deprecated site-local fec0::/10
            if (b0 == 0xFF) return false // Multicast ff00::/8
            // Discard-Only 100::/64 (RFC 6666)
            if (b0 == 0x01 && b1 == 0x00 && (2 until 8).all { b[it] == 0.toByte() }) return false
            // NAT64 well-known 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48 (RFC 8215)
            if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) {
                if ((4 until 12).all { b[it] == 0.toByte() }) return false
                if (b4 == 0x00 && b5 == 0x01) return false
            }
            // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
            if ((0 until 8).all { b[it] == 0.toByte() } &&
                b[8] == 0xFF.toByte() && b[9] == 0xFF.toByte() &&
                b[10] == 0.toByte() && b[11] == 0.toByte()
            ) {
                return false
            }
            // 6to4 2002::/16 (RFC 3056)
            if (b0 == 0x20 && b1 == 0x02) return false
            // Teredo 2001:0000::/32 (RFC 4380), Benchmarking 2001:0002::/48 (RFC 5180), Documentation 2001:0db8::/32 (RFC 3849)
            if (b0 == 0x20 && b1 == 0x01) {
                if (b2 == 0x00 && b3 == 0x00) return false
                if (b2 == 0x00 && b3 == 0x02 && b4 == 0x00 && b5 == 0x00) return false
                if (b2 == 0x0D && b3 == 0xB8) return false
            }
            // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
            val first10Zero = (0 until 10).all { b[it] == 0.toByte() }
            if (first10Zero && ((b[10] == 0xFF.toByte() && b[11] == 0xFF.toByte()) || (b[10] == 0.toByte() && b[11] == 0.toByte()))) {
                val mappedV4 = try {
                    InetAddress.getByAddress(b.copyOfRange(12, 16))
                } catch (_: Throwable) {
                    return false
                }
                return isPublicIpAddress(mappedV4)
            }
            return true
        }
        return false
    }

    fun isAllowedRelayUrl(raw: String): Boolean {
        if (raw.any { it.code < 0x20 || it.code == 0x7F || it.code > 0x7E }) return false
        val trimmed = raw.trim()
        if (trimmed.length <= 10 || trimmed.length > 1024) return false
        if (trimmed.any { it.isWhitespace() || it == '\\' || it == '?' || it == '#' }) {
            return false
        }
        val uri = try {
            java.net.URI(trimmed)
        } catch (_: Throwable) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        val rawAuthority = uri.rawAuthority ?: return false
        if (rawAuthority.isEmpty() || rawAuthority.contains('@') || rawAuthority.endsWith(':')) return false
        if (uri.rawUserInfo != null) return false
        if (uri.rawQuery != null || uri.rawFragment != null) return false
        val rawPath = uri.rawPath.orEmpty()
        if (rawPath.isNotEmpty()) {
            if (ENCODED_TRAVERSAL.containsMatchIn(rawPath)) return false
            if (rawPath.split('/').any { it == "." || it == ".." }) return false
        }
        val rawHost = uri.host?.lowercase(Locale.ROOT) ?: return false
        val host = rawHost.trimEnd('.')
        if (host.isEmpty() || !host.contains('.') || io.github.sc8z35a.daytool.radio.RadioGatePolicy.isPrivateOrLoopbackHost(host)) {
            return false
        }
        val port = uri.port
        if (port != -1 && port !in 1..65535) return false
        return true
    }
}
