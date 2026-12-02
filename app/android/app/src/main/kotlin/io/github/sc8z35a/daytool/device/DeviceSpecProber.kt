package io.github.sc8z35a.daytool.device

import android.app.ActivityManager
import android.content.Context
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.os.Build
import java.io.File
import java.security.MessageDigest

/**
 * Probes real device hardware specs and Android MediaCodec encoder capabilities.
 * Never fabricates missing values; returns "取得不可" when OS does not expose a field.
 */
class DeviceSpecProber(private val context: Context) {

    companion object {
        private const val UNAVAILABLE = "取得不可"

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
            } catch (_: Throwable) {}
        }

        val manufacturer = Build.MANUFACTURER?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val model = Build.MODEL?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val device = Build.DEVICE?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val socModel = probeSocModel()
        val androidVersion = Build.VERSION.RELEASE?.takeIf { it.isNotBlank() } ?: UNAVAILABLE
        val sdkInt = Build.VERSION.SDK_INT
        val abis = Build.SUPPORTED_ABIS?.toList() ?: emptyList()
        val cpuCores = Runtime.getRuntime().availableProcessors()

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
                val hwLine = cpuInfo.useLines { lines ->
                    lines.firstOrNull { it.startsWith("Hardware", ignoreCase = true) }
                }
                val parsed = hwLine?.substringAfter(':')?.trim()
                if (!parsed.isNullOrBlank()) return parsed
            }
        } catch (_: Exception) {
            // Ignore unreadable /proc/cpuinfo on hardened SELinux devices
        }

        return Build.HARDWARE?.takeIf {
            it.isNotBlank() && !it.equals("unknown", ignoreCase = true)
        } ?: UNAVAILABLE
    }

    private fun selectBestEncoder(
        candidates: List<MediaCodecInfo>,
        mime: String,
    ): Pair<MediaCodecInfo, MediaCodecInfo.CodecCapabilities>? {
        var bestInfo: MediaCodecInfo? = null
        var bestCaps: MediaCodecInfo.CodecCapabilities? = null
        var bestScore = -1L

        for (info in candidates) {
            val caps = try {
                info.getCapabilitiesForType(mime)
            } catch (_: Throwable) {
                null
            } ?: continue
            val vCaps = caps.videoCapabilities ?: continue
            val area = vCaps.supportedWidths.upper.toLong().coerceAtLeast(0L) *
                vCaps.supportedHeights.upper.toLong().coerceAtLeast(0L)
            val bitrate = vCaps.bitrateRange.upper.toLong().coerceAtLeast(0L)
            val score = area + (bitrate / 1000L)
            if (score > bestScore) {
                bestScore = score
                bestInfo = info
                bestCaps = caps
            }
        }
        return if (bestInfo != null && bestCaps != null) bestInfo to bestCaps else null
    }

    private fun probeCodecs(): Map<String, Map<String, Any?>> {
        val allEncoders = try {
            MediaCodecList(MediaCodecList.ALL_CODECS).codecInfos.filter { it.isEncoder }
        } catch (_: Throwable) {
            emptyList()
        }
        val result = LinkedHashMap<String, Map<String, Any?>>()

        for ((codecKey, mime) in TARGET_CODECS) {
            val matching = allEncoders.filter { info ->
                try {
                    info.supportedTypes.any { it.equals(mime, ignoreCase = true) }
                } catch (_: Throwable) {
                    false
                }
            }

            if (matching.isEmpty()) {
                result[codecKey] = unavailableCodecMap(codecKey, mime)
                continue
            }

            // Prefer true hardware encoders, but fall back to software encoders if HW HAL capabilities fail.
            val hwEncoders = matching.filter { isHardwareEncoder(it) }
            val selected = (if (hwEncoders.isNotEmpty()) selectBestEncoder(hwEncoders, mime) else null)
                ?: selectBestEncoder(matching, mime)

            if (selected == null || selected.second.videoCapabilities == null) {
                result[codecKey] = unavailableCodecMap(codecKey, mime)
                continue
            }

            val bestInfo = selected.first
            val bestCaps = selected.second
            val vCaps = bestCaps.videoCapabilities!!
            val eCaps = bestCaps.encoderCapabilities
            val isHw = isHardwareEncoder(bestInfo)
            val codecMinFps = vCaps.supportedFrameRates.lower.coerceAtLeast(1)
            val codecMaxFps = vCaps.supportedFrameRates.upper.coerceAtLeast(codecMinFps)

            val matrix = LinkedHashMap<String, List<Int>>()
            val fpsRanges = LinkedHashMap<String, List<Int>>()
            for ((label, dims) in STANDARD_RESOLUTIONS) {
                val (w, h) = dims
                val supportedFpsList = STANDARD_FPS.filter { fps ->
                    try {
                        vCaps.areSizeAndRateSupported(w, h, fps.toDouble())
                    } catch (_: Exception) {
                        false
                    }
                }
                matrix[label] = supportedFpsList
                try {
                    if (vCaps.isSizeSupported(w, h)) {
                        val range = vCaps.getSupportedFrameRatesFor(w, h)
                        val rawLower = range.lower
                        val rawUpper = range.upper
                        if (rawLower.isFinite() && rawUpper.isFinite()) {
                            val minR = rawLower.toInt().coerceIn(1, 1000)
                            val maxR = rawUpper.toInt().coerceIn(minR, 1000)
                            fpsRanges[label] = listOf(minR, maxR)
                        }
                    }
                } catch (_: Exception) {}
            }

            result[codecKey] = mapOf(
                "codecKey" to codecKey,
                "mimeType" to mime,
                "hardwareAccelerated" to isHw,
                "available" to true,
                "encoderName" to bestInfo.name,
                "maxWidth" to vCaps.supportedWidths.upper.coerceAtLeast(0),
                "maxHeight" to vCaps.supportedHeights.upper.coerceAtLeast(0),
                "widthAlignment" to vCaps.widthAlignment.coerceAtLeast(2),
                "heightAlignment" to vCaps.heightAlignment.coerceAtLeast(2),
                "minFrameRate" to codecMinFps,
                "maxFrameRate" to codecMaxFps,
                "minBitrateBps" to vCaps.bitrateRange.lower.coerceAtLeast(0),
                "maxBitrateBps" to vCaps.bitrateRange.upper.coerceAtLeast(0),
                "supportsCbr" to (eCaps?.isBitrateModeSupported(
                    MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_CBR,
                ) ?: false),
                "supportsVbr" to (eCaps?.isBitrateModeSupported(
                    MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR,
                ) ?: false),
                "supportedMatrix" to matrix,
                "fpsRangeByResolution" to fpsRanges,
            )
        }

        return result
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

    private fun isHardwareEncoder(info: MediaCodecInfo): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return info.isHardwareAccelerated && !info.isSoftwareOnly && !info.isAlias
        }
        val name = info.name.lowercase()
        val softwarePrefixes = listOf(
            "omx.google.",
            "c2.android.",
            "omx.ffmpeg.",
            "omx.sec.avc.sw.",
            "c2.google.",
        )
        return softwarePrefixes.none { name.startsWith(it) } && !name.contains("software")
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}
