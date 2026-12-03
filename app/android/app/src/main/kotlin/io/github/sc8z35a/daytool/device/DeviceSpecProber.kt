package io.github.sc8z35a.daytool.device

import android.app.ActivityManager
import android.content.Context
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.os.Build
import java.io.File
import java.security.MessageDigest
import java.util.Locale

/**
 * Probes real device hardware specs and Android MediaCodec encoder capabilities.
 * Never fabricates missing values; returns "取得不可" when OS does not expose a field.
 */
class DeviceSpecProber(private val context: Context) {

    companion object {
        private const val UNAVAILABLE = "取得不可"
        private const val MAX_CPUINFO_LINES = 512
        private const val MAX_SAFE_SCORE_DIM = 65_536L

        private val TARGET_CODECS = listOf(
            "h264" to "video/avc",
            "hevc" to "video/hevc",
            "vp9" to "video/x-vnd.on2.vp9",
            "av1" to "video/av01",
            "mpeg4" to "video/mp4v-es",
        )

        private val STANDARD_RESOLUTIONS = listOf(
            "240p" to (426 to 240),
            "360p" to (640 to 360),
            "720p" to (1280 to 720),
            "1080p" to (1920 to 1080),
            "1440p" to (2560 to 1440),
            "2160p" to (3840 to 2160),
            "4320p" to (7680 to 4320),
        )

        private val STANDARD_FPS = listOf(24, 30, 60, 120, 240)

        private val SOFTWARE_PREFIXES = listOf(
            "omx.google.",
            "c2.android.",
            "omx.ffmpeg.",
            "omx.sec.avc.sw.",
            "c2.google.",
        )

        /** Pure helper for exact Hardware key extraction from /proc/cpuinfo lines. */
        internal fun parseCpuInfoHardware(lines: Sequence<String>): String? {
            for (line in lines.take(MAX_CPUINFO_LINES)) {
                val colonIdx = line.indexOf(':')
                if (colonIdx <= 0) continue
                val key = line.substring(0, colonIdx).trim()
                if (!key.equals("Hardware", ignoreCase = true)) continue
                val value = line.substring(colonIdx + 1).trim()
                if (value.isNotEmpty() && !value.equals("unknown", ignoreCase = true)) {
                    return value
                }
            }
            return null
        }

        /** Overflow-safe encoder scoring preventing Int.MAX_VALUE * Int.MAX_VALUE Long wraparound. */
        internal fun computeEncoderScore(maxWidth: Int, maxHeight: Int, maxBitrateBps: Int): Long {
            if (maxWidth <= 0 || maxHeight <= 0) return 0L
            val w = maxWidth.toLong().coerceIn(0L, MAX_SAFE_SCORE_DIM)
            val h = maxHeight.toLong().coerceIn(0L, MAX_SAFE_SCORE_DIM)
            val bitrateBonus = maxBitrateBps.toLong().coerceAtLeast(0L) / 1000L
            return (w * h) + bitrateBonus
        }

        /** Locale-safe software encoder name check (safe on Turkish tr_TR locale). */
        internal fun isHardwareEncoderName(rawName: String): Boolean {
            val name = rawName.lowercase(Locale.ROOT)
            return SOFTWARE_PREFIXES.none { name.startsWith(it) } && !name.contains("software")
        }
    }

    fun probe(): Map<String, Any> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        var totalRam = 0L
        var availRam = 0L
        if (am != null) {
            try {
                am.getMemoryInfo(memInfo)
                totalRam = memInfo.totalMem.coerceAtLeast(0L)
                availRam = memInfo.availMem.coerceAtLeast(0L)
            } catch (_: Throwable) {
                totalRam = 0L
                availRam = 0L
            }
        }

        val manufacturer = Build.MANUFACTURER?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val model = Build.MODEL?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val device = Build.DEVICE?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val socModel = probeSocModel()
        val androidVersion = Build.VERSION.RELEASE?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val sdkInt = Build.VERSION.SDK_INT
        val abis = Build.SUPPORTED_ABIS?.toList() ?: emptyList()
        val cpuCores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)

        val codecs = probeCodecs()

        val canonicalForHash = buildString {
            append(manufacturer).append('|')
            append(model).append('|')
            append(socModel).append('|')
            append(androidVersion).append('|')
            append(sdkInt).append('|')
            append(totalRam).append('|')
            append(abis.joinToString(",")).append('|')
            for ((key, _) in TARGET_CODECS) {
                val c = codecs[key] as? Map<*, *>
                append(key).append(':')
                append(c?.get("hardwareAccelerated")).append(':')
                append(c?.get("encoderName")).append(':')
                append(c?.get("maxWidth")).append('x').append(c?.get("maxHeight")).append(':')
                append(c?.get("maxBitrateBps")).append(';')
            }
        }
        val specHash = sha256Hex(canonicalForHash)

        return mapOf(
            "manufacturer" to manufacturer,
            "model" to model,
            "device" to device,
            "socModel" to socModel,
            "androidVersion" to androidVersion,
            "sdkInt" to sdkInt,
            "totalRamBytes" to totalRam,
            "availableRamBytes" to availRam,
            "cpuCores" to cpuCores,
            "supportedAbis" to abis,
            "codecs" to codecs,
            "specHash" to specHash,
            "probedAtMs" to System.currentTimeMillis(),
        )
    }

    private fun probeSocModel(): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val mfr = Build.SOC_MANUFACTURER?.takeIf {
                it.isNotBlank() && !it.equals("unknown", ignoreCase = true)
            }
            val mdl = Build.SOC_MODEL?.takeIf {
                it.isNotBlank() && !it.equals("unknown", ignoreCase = true)
            }
            if (mfr != null && mdl != null) return "$mfr $mdl"
            if (mdl != null) return mdl
            if (mfr != null) return mfr
        }

        // Fallback to /proc/cpuinfo Hardware field or Build.HARDWARE
        try {
            val cpuInfo = File("/proc/cpuinfo")
            if (cpuInfo.canRead()) {
                val parsed = cpuInfo.useLines { lines -> parseCpuInfoHardware(lines) }
                if (!parsed.isNullOrBlank()) return parsed
            }
        } catch (_: Throwable) {
            // Ignore unreadable /proc/cpuinfo on hardened SELinux devices
        }

        return Build.HARDWARE?.takeIf {
            it.isNotBlank() && !it.equals("unknown", ignoreCase = true)
        } ?: UNAVAILABLE
    }

    private fun unavailableCodecMap(codecKey: String, mime: String): Map<String, Any?> = mapOf(
        "codecKey" to codecKey,
        "mimeType" to mime,
        "hardwareAccelerated" to false,
        "available" to false,
        "encoderName" to null,
        "maxWidth" to 0,
        "maxHeight" to 0,
        "widthAlignment" to 2,
        "heightAlignment" to 2,
        "minFrameRate" to 0,
        "maxFrameRate" to 0,
        "minBitrateBps" to 0,
        "maxBitrateBps" to 0,
        "supportsCbr" to false,
        "supportsVbr" to false,
        "supportedMatrix" to emptyMap<String, List<Int>>(),
        "fpsRangeByResolution" to emptyMap<String, List<Int>>(),
    )

    private fun probeCodecs(): Map<String, Map<String, Any?>> {
        val allEncoders = try {
            MediaCodecList(MediaCodecList.ALL_CODECS).codecInfos.filter { info ->
                try {
                    info.isEncoder
                } catch (_: Throwable) {
                    false
                }
            }
        } catch (_: Throwable) {
            emptyList()
        }
        val result = LinkedHashMap<String, Map<String, Any?>>()

        for ((codecKey, mime) in TARGET_CODECS) {
            val matching = allEncoders.mapNotNull { info ->
                val exactMime = try {
                    info.supportedTypes.firstOrNull { it != null && it.equals(mime, ignoreCase = true) }
                } catch (_: Throwable) {
                    null
                }
                if (exactMime != null) info to exactMime else null
            }

            if (matching.isEmpty()) {
                result[codecKey] = unavailableCodecMap(codecKey, mime)
                continue
            }

            // Prefer true non-alias hardware encoders, then hardware aliases, then software encoders.
            val (hwEncoders, swEncoders) = matching.partition { isHardwareEncoder(it.first) }
            val (hwPrimary, hwAlias) = hwEncoders.partition { !isAliasEncoder(it.first) }
            val (swPrimary, swAlias) = swEncoders.partition { !isAliasEncoder(it.first) }
            val orderedGroups = listOf(hwPrimary, hwAlias, swPrimary, swAlias).filter { it.isNotEmpty() }

            var bestInfo: MediaCodecInfo? = null
            var bestCaps: MediaCodecInfo.CodecCapabilities? = null

            for (group in orderedGroups) {
                var bestScore = -1L
                for ((info, exactMime) in group) {
                    val caps = try {
                        info.getCapabilitiesForType(exactMime)
                    } catch (_: Throwable) {
                        null
                    } ?: continue
                    val vCaps = caps.videoCapabilities ?: continue
                    val score = try {
                        computeEncoderScore(
                            maxWidth = vCaps.supportedWidths.upper,
                            maxHeight = vCaps.supportedHeights.upper,
                            maxBitrateBps = vCaps.bitrateRange.upper,
                        )
                    } catch (_: Throwable) {
                        0L
                    }
                    if (score > bestScore) {
                        bestScore = score
                        bestInfo = info
                        bestCaps = caps
                    }
                }
                if (bestInfo != null) break
            }

            if (bestInfo == null || bestCaps == null || bestCaps.videoCapabilities == null) {
                result[codecKey] = unavailableCodecMap(codecKey, mime)
                continue
            }

            val vCaps = bestCaps.videoCapabilities!!
            val eCaps = bestCaps.encoderCapabilities
            val isHw = isHardwareEncoder(bestInfo)
            val rawMinFps = try {
                vCaps.supportedFrameRates.lower
            } catch (_: Throwable) {
                1
            }
            val rawMaxFps = try {
                vCaps.supportedFrameRates.upper
            } catch (_: Throwable) {
                60
            }
            val codecMinFps = rawMinFps.coerceIn(1, 1000)
            val codecMaxFps = rawMaxFps.coerceIn(codecMinFps, 1000)

            val matrix = LinkedHashMap<String, List<Int>>()
            val fpsRanges = LinkedHashMap<String, List<Int>>()
            for ((label, dims) in STANDARD_RESOLUTIONS) {
                val (w, h) = dims
                val supportedFpsList = STANDARD_FPS.filter { fps ->
                    try {
                        vCaps.areSizeAndRateSupported(w, h, fps.toDouble())
                    } catch (_: Throwable) {
                        false
                    }
                }
                matrix[label] = supportedFpsList
                try {
                    if (vCaps.isSizeSupported(w, h)) {
                        val range = vCaps.getSupportedFrameRatesFor(w, h)
                        val lowerVal = range.lower
                        val upperVal = range.upper
                        if (lowerVal.isFinite() && upperVal.isFinite() && upperVal > 0.0) {
                            val minR = lowerVal.toInt().coerceIn(1, 1000)
                            val maxR = upperVal.toInt().coerceIn(minR, 1000)
                            fpsRanges[label] = listOf(minR, maxR)
                        }
                    }
                } catch (_: Throwable) {}
            }

            val maxWidth = try {
                vCaps.supportedWidths.upper.coerceAtLeast(0)
            } catch (_: Throwable) {
                0
            }
            val maxHeight = try {
                vCaps.supportedHeights.upper.coerceAtLeast(0)
            } catch (_: Throwable) {
                0
            }
            val widthAlignment = try {
                vCaps.widthAlignment.coerceAtLeast(1)
            } catch (_: Throwable) {
                2
            }
            val heightAlignment = try {
                vCaps.heightAlignment.coerceAtLeast(1)
            } catch (_: Throwable) {
                2
            }
            val minBitrate = try {
                vCaps.bitrateRange.lower.coerceAtLeast(0)
            } catch (_: Throwable) {
                0
            }
            val maxBitrate = try {
                vCaps.bitrateRange.upper.coerceAtLeast(minBitrate)
            } catch (_: Throwable) {
                minBitrate
            }
            val supportsCbr = try {
                eCaps?.isBitrateModeSupported(MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR) ?: false
            } catch (_: Throwable) {
                false
            }
            val supportsVbr = try {
                eCaps?.isBitrateModeSupported(MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR) ?: false
            } catch (_: Throwable) {
                false
            }

            result[codecKey] = mapOf(
                "codecKey" to codecKey,
                "mimeType" to mime,
                "hardwareAccelerated" to isHw,
                "available" to true,
                "encoderName" to bestInfo.name,
                "maxWidth" to maxWidth,
                "maxHeight" to maxHeight,
                "widthAlignment" to widthAlignment,
                "heightAlignment" to heightAlignment,
                "minFrameRate" to codecMinFps,
                "maxFrameRate" to codecMaxFps,
                "minBitrateBps" to minBitrate,
                "maxBitrateBps" to maxBitrate,
                "supportsCbr" to supportsCbr,
                "supportsVbr" to supportsVbr,
                "supportedMatrix" to matrix,
                "fpsRangeByResolution" to fpsRanges,
            )
        }

        return result
    }

    private fun isAliasEncoder(info: MediaCodecInfo): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                info.isAlias
            } catch (_: Throwable) {
                false
            }
        } else {
            false
        }
    }

    private fun isHardwareEncoder(info: MediaCodecInfo): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return try {
                info.isHardwareAccelerated && !info.isSoftwareOnly
            } catch (_: Throwable) {
                isHardwareEncoderName(info.name)
            }
        }
        return isHardwareEncoderName(info.name)
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(Locale.ROOT, it) }
    }
}
