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
        // Cap working set safely within 3.5 GB total budget and 35% of device RAM.
        val deviceCap = ((deviceTotalRamMb.coerceAtLeast(0).toLong() * 35L) / 100L)
            .coerceAtMost(Int.MAX_VALUE.toLong())
            .toInt()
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

    private val SAFE_PACK_FILE_NAME = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")

    fun isSafePackFileName(fileName: String): Boolean {
        if (fileName.isEmpty() || fileName.length > 96) return false
        if (fileName != fileName.trim()) return false
        if (fileName.any { it.code < 0x20 || it.code == 0x7F }) return false
        if (fileName.contains('/') || fileName.contains('\\') || fileName.contains("..")) return false
        if (!SAFE_PACK_FILE_NAME.matches(fileName)) return false
        return fileName.endsWith(".rdpk") || fileName.endsWith(".onnx")
    }

    private val ALLOWED_PACK_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
    )

    private fun isPrivateOrReservedIpv4(a: Int, b: Int, c: Int, d: Int): Boolean {
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return true
        if (a == 0 || a == 10 || a == 127) return true
        if (a == 169 && b == 254) return true
        if (a == 172 && b in 16..31) return true
        if (a == 192 && b == 168) return true
        if (a == 100 && b in 64..127) return true // CGNAT RFC 6598
        if (a == 192 && b == 0 && c == 0) return true // IETF protocol assignments
        if (a == 192 && b == 0 && c == 2) return true // TEST-NET-1
        if (a == 198 && (b == 18 || b == 19)) return true // Benchmarking RFC 2544
        if (a == 198 && b == 51 && c == 100) return true // TEST-NET-2
        if (a == 203 && b == 0 && c == 113) return true // TEST-NET-3
        if (a >= 224) return true // Multicast (224/4), Reserved (240/4), Broadcast
        return false
    }

    private fun parseIpv6Bytes(literal: String): ByteArray? {
        val zoneIdx = literal.indexOf('%')
        val clean = if (zoneIdx >= 0) literal.substring(0, zoneIdx) else literal
        if (clean.isEmpty() || !clean.contains(':')) return null

        val doubleColonIdx = clean.indexOf("::")
        if (doubleColonIdx >= 0 && clean.indexOf("::", doubleColonIdx + 2) >= 0) return null

        val leftStr = if (doubleColonIdx >= 0) clean.substring(0, doubleColonIdx) else clean
        val rightStr = if (doubleColonIdx >= 0) clean.substring(doubleColonIdx + 2) else ""

        val leftParts = if (leftStr.isEmpty()) emptyList() else leftStr.split(':')
        val rightParts = if (rightStr.isEmpty()) emptyList() else rightStr.split(':')

        val words = ArrayList<Int>(8)
        var embeddedIpv4: IntArray? = null

        fun parseSegmentList(parts: List<String>, allowTrailingIpv4: Boolean, target: MutableList<Int>): Boolean {
            for (i in parts.indices) {
                val p = parts[i]
                if (p.isEmpty()) return false
                if (allowTrailingIpv4 && i == parts.lastIndex && p.contains('.')) {
                    val v4 = p.split('.')
                    if (v4.size != 4) return false
                    val octs = IntArray(4)
                    for (j in 0..3) {
                        val s = v4[j]
                        if (s.isEmpty() || s.length > 3 || !s.all { it in '0'..'9' }) return false
                        if (s.length > 1 && s[0] == '0') return false
                        val v = s.toIntOrNull() ?: return false
                        if (v !in 0..255) return false
                        octs[j] = v
                    }
                    embeddedIpv4 = octs
                    return true
                }
                if (p.length > 4 || !p.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
                val v = p.toIntOrNull(16) ?: return false
                target.add(v)
            }
            return true
        }

        val leftWords = ArrayList<Int>(8)
        val rightWords = ArrayList<Int>(8)
        if (doubleColonIdx < 0) {
            if (!parseSegmentList(leftParts, allowTrailingIpv4 = true, target = leftWords)) return null
            val expectedWords = if (embeddedIpv4 != null) 6 else 8
            if (leftWords.size != expectedWords) return null
            words.addAll(leftWords)
        } else {
            if (!parseSegmentList(leftParts, allowTrailingIpv4 = false, target = leftWords)) return null
            if (!parseSegmentList(rightParts, allowTrailingIpv4 = true, target = rightWords)) return null
            val expectedTotal = if (embeddedIpv4 != null) 6 else 8
            val missing = expectedTotal - leftWords.size - rightWords.size
            if (missing < 1) return null
            words.addAll(leftWords)
            repeat(missing) { words.add(0) }
            words.addAll(rightWords)
        }

        val out = ByteArray(16)
        for (i in words.indices) {
            out[i * 2] = ((words[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (words[i] and 0xFF).toByte()
        }
        embeddedIpv4?.let { octs ->
            out[12] = octs[0].toByte()
            out[13] = octs[1].toByte()
            out[14] = octs[2].toByte()
            out[15] = octs[3].toByte()
        }
        return out
    }

    private fun isPrivateOrNonPublicIpv6(addr: ByteArray): Boolean {
        if (addr.size != 16) return true
        val b0 = addr[0].toInt() and 0xFF
        val b1 = addr[1].toInt() and 0xFF
        val allZeroFirst12 = (0 until 12).all { addr[it].toInt() == 0 }
        val allZeroFirst10 = (0 until 10).all { addr[it].toInt() == 0 }
        // :: (unspecified) or ::1 (loopback)
        if (allZeroFirst12 && addr[12].toInt() == 0 && addr[13].toInt() == 0 && addr[14].toInt() == 0 &&
            (addr[15].toInt() == 0 || addr[15].toInt() == 1)
        ) {
            return true
        }
        // IPv4-mapped ::ffff:a.b.c.d (and deprecated IPv4-compatible ::a.b.c.d)
        if (allZeroFirst10 && (addr[10].toInt() and 0xFF) == 0xFF && (addr[11].toInt() and 0xFF) == 0xFF) {
            return isPrivateOrReservedIpv4(
                addr[12].toInt() and 0xFF,
                addr[13].toInt() and 0xFF,
                addr[14].toInt() and 0xFF,
                addr[15].toInt() and 0xFF,
            )
        }
        if (allZeroFirst12) {
            return isPrivateOrReservedIpv4(
                addr[12].toInt() and 0xFF,
                addr[13].toInt() and 0xFF,
                addr[14].toInt() and 0xFF,
                addr[15].toInt() and 0xFF,
            )
        }
        // Unique Local fc00::/7
        if ((b0 and 0xFE) == 0xFC) return true
        // Link-local fe80::/10 and deprecated site-local fec0::/10
        if (b0 == 0xFE && (b1 and 0xC0) in setOf(0x80, 0xC0)) return true
        // Multicast ff00::/8
        if (b0 == 0xFF) return true
        // Documentation 2001:db8::/32
        if (b0 == 0x20 && b1 == 0x01 && (addr[2].toInt() and 0xFF) == 0x0D && (addr[3].toInt() and 0xFF) == 0xB8) {
            return true
        }
        return false
    }

    internal fun isPrivateOrLoopbackHost(rawHost: String): Boolean {
        val h = rawHost.trim().trimStart('[').trimEnd(']').trimEnd('.').lowercase(java.util.Locale.ROOT)
        if (h.isEmpty()) return true
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
            return true
        }
        if (h.contains(':')) {
            val v6 = parseIpv6Bytes(h) ?: return true // Malformed IPv6 literal -> fail closed
            return isPrivateOrNonPublicIpv6(v6)
        }
        val parts = h.split('.')
        // Reject shorthand/octal/hex numeric IPv4 literals (e.g., 127.1, 0177.0.0.1, 0x7f.0.0.1, 2130706433)
        val looksNumericIp = parts.isNotEmpty() && parts.all { part ->
            part.isNotEmpty() && (
                part.all { it in '0'..'9' } ||
                    (part.startsWith("0x") && part.length > 2 && part.drop(2).all { it in '0'..'9' || it in 'a'..'f' })
                )
        }
        if (looksNumericIp) {
            if (parts.size != 4) return true
            if (parts.any { it.startsWith("0x") || (it.length > 1 && it[0] == '0') }) return true
            val octets = parts.map { it.toIntOrNull() ?: return true }
            return isPrivateOrReservedIpv4(octets[0], octets[1], octets[2], octets[3])
        }
        return false
    }

    fun isAllowedPackUrl(url: String): Boolean {
        if (url.any { it.code < 0x20 || it.code == 0x7F }) return false
        val trimmed = url.trim()
        if (trimmed.length <= 12 || trimmed.length > 2048) return false
        if (trimmed.any { it.isWhitespace() || it == '\\' }) {
            return false
        }
        val uri = try {
            java.net.URI(trimmed)
        } catch (_: Exception) {
            return false
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (!uri.rawUserInfo.isNullOrEmpty() || (uri.rawAuthority?.contains('@') == true)) return false
        val host = uri.host?.trimEnd('.')?.lowercase(java.util.Locale.ROOT) ?: return false
        if (host.isEmpty() || !host.contains('.') || isPrivateOrLoopbackHost(host)) return false
        if (host !in ALLOWED_PACK_HOSTS) return false
        val port = uri.port
        if (port != -1 && port != 443) return false
        return true
    }

    fun isAllowedRedirectHost(host: String): Boolean {
        return host.trim().trimEnd('.').lowercase(java.util.Locale.ROOT) in ALLOWED_PACK_HOSTS
    }

    fun isValidSha256Hex(hex: String): Boolean {
        if (hex.any { it.code < 0x20 || it.code == 0x7F }) return false
        val trimmed = hex.trim()
        if (trimmed.length != 64) return false
        return trimmed.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }
}
