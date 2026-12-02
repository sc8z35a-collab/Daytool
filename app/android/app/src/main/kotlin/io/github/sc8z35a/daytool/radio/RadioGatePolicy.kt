package io.github.sc8z35a.daytool.radio

/**
 * Pure JVM-testable runtime platform gate, 2-tier RAM guardrail, and 4-tier thermal
 * hysteresis policy for DAYTOOL Radio.
 *
 * DAYTOOL Hub retains `minSdk = 24`, while Radio enforces Android 16 (API 36+) + 64-bit
 * ABI at runtime (POCO F7 / Android 16, 17+ target) without raising the Hub's minSdk.
 */
object RadioGatePolicy {
    const val MIN_REQUIRED_API = 36

    // Quality tier IDs mirroring radio_engine_c_api.h
    const val QUALITY_STANDARD = 0
    const val QUALITY_ULTRA = 1

    // Thermal tier IDs mirroring radio_engine_c_api.h
    const val THERMAL_NORMAL = 0
    const val THERMAL_LIGHT = 1
    const val THERMAL_MODERATE = 2
    const val THERMAL_SEVERE = 3

    // Android 17 MemoryLimiter:AnonSwap-safe 2-tier memory guardrails (Total <= 3500 MB)
    const val MAX_TOTAL_RAM_MB = 3500
    const val STANDARD_MAX_ANON_MB = 320
    const val STANDARD_MAX_MMAP_MB = 1600
    const val ULTRA_MAX_ANON_MB = 850
    const val ULTRA_MAX_MMAP_MB = 2500

    data class GateInput(
        val apiLevel: Int,
        val is64Bit: Boolean,
        val nativeAvailable: Boolean,
        val deviceTotalRamMb: Int = 12288,
    )

    data class GateOutcome(
        val platformSupported: Boolean,
        val allowed: Boolean,
        val reasons: List<String>,
        val recommendedUltraAllowed: Boolean,
    )

    data class MemoryBudget(
        val maxAnonMb: Int,
        val maxMmapWsMb: Int,
    )

    fun evaluate(input: GateInput): GateOutcome {
        val platformSupported = input.apiLevel >= MIN_REQUIRED_API && input.is64Bit
        val reasons = mutableListOf<String>()
        if (!platformSupported) {
            reasons.add(
                "Radio は Android 16 (API 36+) かつ 64-bit 端末専用です（現在: API ${input.apiLevel}）",
            )
        }
        if (!input.nativeAvailable) {
            reasons.add("ネイティブ音響エンジン libradio_core.so がロードできません")
        }
        return GateOutcome(
            platformSupported = platformSupported,
            allowed = reasons.isEmpty(),
            reasons = reasons,
            recommendedUltraAllowed = input.deviceTotalRamMb >= 6144,
        )
    }

    fun memoryBudgetFor(qualityTier: Int, deviceTotalRamMb: Int = 12288): MemoryBudget {
        val raw = if (qualityTier == QUALITY_ULTRA) {
            MemoryBudget(maxAnonMb = ULTRA_MAX_ANON_MB, maxMmapWsMb = ULTRA_MAX_MMAP_MB)
        } else {
            MemoryBudget(maxAnonMb = STANDARD_MAX_ANON_MB, maxMmapWsMb = STANDARD_MAX_MMAP_MB)
        }
        // Cap working set safely within 3.5 GB total budget and 35% of device RAM (using Long to avoid Int overflow).
        val safeRamMb = deviceTotalRamMb.toLong().coerceAtLeast(0L)
        val deviceCap = ((safeRamMb * 35L) / 100L).coerceAtMost(MAX_TOTAL_RAM_MB.toLong()).toInt()
        val cappedTotal = minOf(MAX_TOTAL_RAM_MB, maxOf(1024, deviceCap))
        val anon = minOf(raw.maxAnonMb, cappedTotal / 3)
        val mmap = minOf(raw.maxMmapWsMb, maxOf(256, cappedTotal - anon))
        return MemoryBudget(maxAnonMb = anon, maxMmapWsMb = mmap)
    }

    /**
     * 4-tier thermal headroom state machine with entry/exit hysteresis to prevent
     * oscillating voice/reverb budgets under sustained POCO F7 playback.
     *
     * @param currentTier current [THERMAL_NORMAL]..[THERMAL_SEVERE]
     * @param headroom result of PowerManager.getThermalHeadroom(30) (NaN if unsupported)
     * @param osThermalStatus PowerManager.THERMAL_STATUS_* integer
     */
    fun evaluateThermalTier(
        currentTier: Int,
        headroom: Float,
        osThermalStatus: Int,
    ): Int {
        // PowerManager thermal status constants:
        // NONE=0, LIGHT=1, MODERATE=2, SEVERE=3, CRITICAL=4, EMERGENCY=5, SHUTDOWN=6
        if (osThermalStatus >= 3) return THERMAL_SEVERE

        if (headroom.isNaN() || headroom < 0f) {
            return when {
                osThermalStatus >= 2 -> THERMAL_MODERATE
                osThermalStatus == 1 -> THERMAL_LIGHT
                else -> THERMAL_NORMAL
            }
        }

        return when (currentTier) {
            THERMAL_NORMAL -> when {
                headroom >= 1.00f -> THERMAL_SEVERE
                headroom >= 0.95f || osThermalStatus >= 2 -> THERMAL_MODERATE
                headroom >= 0.85f || osThermalStatus == 1 -> THERMAL_LIGHT
                else -> THERMAL_NORMAL
            }
            THERMAL_LIGHT -> when {
                headroom >= 1.00f -> THERMAL_SEVERE
                headroom >= 0.95f || osThermalStatus >= 2 -> THERMAL_MODERATE
                headroom < 0.78f && osThermalStatus == 0 -> THERMAL_NORMAL
                else -> THERMAL_LIGHT
            }
            THERMAL_MODERATE -> when {
                headroom >= 1.00f -> THERMAL_SEVERE
                headroom < 0.88f && osThermalStatus < 2 -> {
                    if (headroom < 0.78f && osThermalStatus == 0) THERMAL_NORMAL else THERMAL_LIGHT
                }
                else -> THERMAL_MODERATE
            }
            else -> { // THERMAL_SEVERE
                if (headroom < 0.92f && osThermalStatus < 3) {
                    if (headroom < 0.88f && osThermalStatus < 2) THERMAL_LIGHT else THERMAL_MODERATE
                } else {
                    THERMAL_SEVERE
                }
            }
        }
    }

    private val SAFE_PACK_FILE_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,90}\\.(rdpk|onnx)$")

    fun isSafePackFileName(fileName: String): Boolean {
        val trimmed = fileName.trim()
        if (trimmed.isEmpty() || trimmed.length > 96) return false
        if (trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..")) return false
        return SAFE_PACK_FILE_REGEX.matches(trimmed)
    }

    private val ALLOWED_PACK_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
    )

    fun isAllowedPackUrl(url: String): Boolean {
        val trimmed = url.trim()
        if (trimmed.length <= 12 || trimmed.length > 2048) return false
        if (trimmed.contains('@') ||
            trimmed.contains('\\') ||
            trimmed.contains('#') ||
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
        if (uri.rawUserInfo != null || uri.rawFragment != null) return false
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
            return h == "::" || h == "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") ||
                h.startsWith("::ffff:") || h.startsWith("ff")
        }
        val parts = h.split('.')
        if (parts.size == 4 && parts.all { it.isNotEmpty() && it.all(Char::isDigit) }) {
            if (parts.any { it.length > 1 && it.startsWith('0') }) return true
            val octets = parts.map { it.toIntOrNull() ?: return true }
            if (octets.any { it !in 0..255 }) return true
            val (a, b, _, _) = octets
            return a == 0 || a == 10 || a == 127 ||
                (a == 100 && b in 64..127) ||
                (a == 169 && b == 254) ||
                (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) ||
                a >= 224
        }
        if (h.all(Char::isDigit) || h.startsWith("0x")) return true
        return false
    }

    fun isAllowedRedirectHost(host: String): Boolean {
        return host.trim().lowercase() in ALLOWED_PACK_HOSTS
    }

    fun isValidSha256Hex(hex: String): Boolean {
        val trimmed = hex.trim()
        if (trimmed.length != 64) return false
        return trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }
}
