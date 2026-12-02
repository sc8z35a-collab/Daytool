package io.github.sc8z35a.daytool.rocintime

/**
 * Pure JVM-testable runtime platform & Secua Z1 gate policy for Rocin'Time v1.0.
 *
 * DAYTOOL Hub retains `minSdk = 24`, while Rocin'Time enforces Android 16 (API 36+) +
 * 64-bit ABI + Secua Z1 anti-tamper checks at runtime.
 */
object RocinTimeGatePolicy {
    const val MIN_REQUIRED_API = 36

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

    fun isAllowedRelayUrl(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > 512) return false
        if (trimmed.contains('?') ||
            trimmed.contains('#') ||
            trimmed.contains('\\') ||
            trimmed.contains('@') ||
            trimmed.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }
        ) {
            return false
        }
        val uri = try {
            java.net.URI(trimmed)
        } catch (_: Throwable) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return false
        if (uri.port != -1 && uri.port !in 1..65535) return false
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return false
        if (host.isEmpty() || !host.contains('.') && !host.startsWith("[")) return false
        if (isPrivateOrLocalHost(host)) return false
        return true
    }

    private fun isPrivateOrLocalHost(host: String): Boolean {
        val h = host.removePrefix("[").removeSuffix("]").lowercase()
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
            return true
        }
        if (h.contains(':')) {
            if (h == "::" || h == "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") ||
                h.startsWith("::ffff:") || h.startsWith("ff")
            ) {
                return true
            }
            return false
        }
        val parts = h.split('.')
        if (parts.size == 4 && parts.all { it.isNotEmpty() && it.all(Char::isDigit) }) {
            // Reject octal-like leading zeros (e.g. 0177.0.0.1)
            if (parts.any { it.length > 1 && it.startsWith('0') }) return true
            val octets = parts.map { it.toIntOrNull() ?: return true }
            if (octets.any { it !in 0..255 }) return true
            val (a, b, _, _) = octets
            return a == 0 ||
                a == 10 ||
                a == 127 ||
                (a == 100 && b in 64..127) ||
                (a == 169 && b == 254) ||
                (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) ||
                a >= 224
        }
        // Reject integer/hex IPv4 literals (e.g. 2130706433 or 0x7f000001)
        if (h.all(Char::isDigit) || h.startsWith("0x")) return true
        return false
    }
}
