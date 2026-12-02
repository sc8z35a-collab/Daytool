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
        if (raw.any { it.code < 0x20 || it.code == 0x7F }) return false
        val trimmed = raw.trim()
        if (trimmed.length <= 10 || trimmed.length > 1024) return false
        if (trimmed.any { it.isWhitespace() || it == '\\' }) {
            return false
        }
        val uri = try {
            java.net.URI(trimmed)
        } catch (_: Throwable) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (!uri.rawUserInfo.isNullOrEmpty() || (uri.rawAuthority?.contains('@') == true)) return false
        if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) return false
        val host = uri.host?.lowercase() ?: return false
        if (host.isEmpty() || !host.contains('.') || io.github.sc8z35a.daytool.radio.RadioGatePolicy.isPrivateOrLoopbackHost(host)) {
            return false
        }
        val port = uri.port
        if (port != -1 && port !in 1..65535) return false
        return true
    }
}
