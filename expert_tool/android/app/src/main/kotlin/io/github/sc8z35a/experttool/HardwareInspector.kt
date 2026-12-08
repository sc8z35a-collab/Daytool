package io.github.sc8z35a.experttool

import android.app.Activity
import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.util.DisplayMetrics
import android.view.Display
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.NetworkInterface
import java.util.Collections
import java.util.Locale

class HardwareInspector(private val context: Context) {

    fun probeSystemInfo(activity: Activity?): Map<String, Any> {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(memInfo)

        val statFs = StatFs(Environment.getDataDirectory().path)
        val storageTotal = statFs.totalBytes
        val storageAvail = statFs.availableBytes

        val cores = Runtime.getRuntime().availableProcessors()
        val coreFreqs = (0 until cores).map { idx ->
            mapOf(
                "core" to idx,
                "minKhz" to readLongFile("/sys/devices/system/cpu/cpu$idx/cpufreq/cpuinfo_min_freq"),
                "maxKhz" to readLongFile("/sys/devices/system/cpu/cpu$idx/cpufreq/cpuinfo_max_freq"),
                "curKhz" to readLongFile("/sys/devices/system/cpu/cpu$idx/cpufreq/scaling_cur_freq"),
            )
        }

        val battery = probeBattery()
        val display = probeDisplay(activity)
        val kernel = try {
            File("/proc/version").takeIf { it.canRead() }?.readText()?.trim()
                ?: (System.getProperty("os.version") ?: "")
        } catch (_: Throwable) {
            System.getProperty("os.version") ?: ""
        }

        val socManufacturer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Build.SOC_MANUFACTURER else ""
        val socModel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Build.SOC_MODEL else Build.HARDWARE

        return mapOf(
            "device" to mapOf(
                "manufacturer" to Build.MANUFACTURER,
                "brand" to Build.BRAND,
                "model" to Build.MODEL,
                "device" to Build.DEVICE,
                "board" to Build.BOARD,
                "hardware" to Build.HARDWARE,
                "product" to Build.PRODUCT,
                "socManufacturer" to socManufacturer,
                "socModel" to socModel,
                "abis" to Build.SUPPORTED_ABIS.toList(),
                "fingerprint" to Build.FINGERPRINT,
            ),
            "os" to mapOf(
                "androidRelease" to Build.VERSION.RELEASE,
                "sdkInt" to Build.VERSION.SDK_INT,
                "securityPatch" to Build.VERSION.SECURITY_PATCH,
                "incremental" to Build.VERSION.INCREMENTAL,
                "kernel" to kernel,
                "uptimeMs" to SystemClock.elapsedRealtime(),
                "glEsVersion" to (am?.deviceConfigurationInfo?.glEsVersion ?: "unknown"),
            ),
            "cpu" to mapOf(
                "cores" to cores,
                "frequencies" to coreFreqs,
            ),
            "memory" to mapOf(
                "totalBytes" to memInfo.totalMem,
                "availBytes" to memInfo.availMem,
                "thresholdBytes" to memInfo.threshold,
                "lowMemory" to memInfo.lowMemory,
            ),
            "storage" to mapOf(
                "totalBytes" to storageTotal,
                "availBytes" to storageAvail,
                "usedBytes" to (storageTotal - storageAvail).coerceAtLeast(0L),
            ),
            "battery" to battery,
            "display" to display,
        )
    }

    private fun probeBattery(): Map<String, Any> {
        val intent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = intent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = intent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val pct = if (level >= 0 && scale > 0) (level * 100.0 / scale) else -1.0
        val voltageMv = intent?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) ?: -1
        val tempTenths = intent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE) ?: Int.MIN_VALUE
        val tempC = if (tempTenths != Int.MIN_VALUE) tempTenths / 10.0 else Double.NaN
        val tech = intent?.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY) ?: "unknown"
        val statusCode = intent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val status = when (statusCode) {
            BatteryManager.BATTERY_STATUS_CHARGING -> "Charging"
            BatteryManager.BATTERY_STATUS_DISCHARGING -> "Discharging"
            BatteryManager.BATTERY_STATUS_FULL -> "Full"
            BatteryManager.BATTERY_STATUS_NOT_CHARGING -> "Not Charging"
            else -> "Unknown"
        }
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val currentNowUa = try {
            bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) ?: 0
        } catch (_: Throwable) {
            0
        }
        return mapOf(
            "percent" to pct,
            "voltageMv" to voltageMv,
            "temperatureC" to if (tempC.isNaN()) -999.0 else tempC,
            "currentNowUa" to currentNowUa,
            "status" to status,
            "technology" to tech,
        )
    }

    private fun probeDisplay(activity: Activity?): Map<String, Any> {
        val dm = context.resources.displayMetrics
        val display: Display? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                activity?.display
            } catch (_: Throwable) {
                null
            }
        } else {
            @Suppress("DEPRECATION")
            activity?.windowManager?.defaultDisplay
        }

        val realMetrics = DisplayMetrics()
        if (display != null) {
            @Suppress("DEPRECATION")
            display.getRealMetrics(realMetrics)
        } else {
            realMetrics.setTo(dm)
        }

        val refreshRates = display?.supportedModes
            ?.map { String.format(Locale.ROOT, "%.1f", it.refreshRate) }
            ?.distinct()
            ?: emptyList()

        val hdrList = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && display != null) {
            @Suppress("DEPRECATION")
            val types = display.hdrCapabilities?.supportedHdrTypes ?: IntArray(0)
            types.map { hdrName(it) }
        } else {
            emptyList()
        }

        return mapOf(
            "widthPx" to realMetrics.widthPixels,
            "heightPx" to realMetrics.heightPixels,
            "density" to dm.density.toDouble(),
            "densityDpi" to dm.densityDpi,
            "xdpi" to realMetrics.xdpi.toDouble(),
            "ydpi" to realMetrics.ydpi.toDouble(),
            "refreshRateHz" to (display?.refreshRate?.toDouble() ?: 60.0),
            "supportedRefreshRates" to refreshRates,
            "hdrTypes" to hdrList,
        )
    }

    private fun hdrName(code: Int): String = when (code) {
        Display.HdrCapabilities.HDR_TYPE_DOLBY_VISION -> "Dolby Vision"
        Display.HdrCapabilities.HDR_TYPE_HDR10 -> "HDR10"
        Display.HdrCapabilities.HDR_TYPE_HLG -> "HLG"
        Display.HdrCapabilities.HDR_TYPE_HDR10_PLUS -> "HDR10+"
        else -> "HDR($code)"
    }

    fun probeMediaCodecs(): List<Map<String, Any>> {
        val list = MediaCodecList(MediaCodecList.ALL_CODECS).codecInfos
        return list.map { info ->
            val hw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                info.isHardwareAccelerated
            } else {
                !info.name.lowercase(Locale.ROOT).startsWith("omx.google.") &&
                    !info.name.lowercase(Locale.ROOT).startsWith("c2.android.")
            }
            val swOnly = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) info.isSoftwareOnly else !hw
            val vendor = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) info.isVendor else hw

            val mimeDetails = info.supportedTypes.map { mime ->
                var maxWidth = 0
                var maxHeight = 0
                var maxFps = 0
                var maxBitrate = 0
                var sampleRates = ""
                try {
                    val caps = info.getCapabilitiesForType(mime)
                    val vc = caps.videoCapabilities
                    if (vc != null) {
                        maxWidth = vc.supportedWidths.upper
                        maxHeight = vc.supportedHeights.upper
                        maxFps = vc.supportedFrameRates.upper
                        maxBitrate = vc.bitrateRange.upper
                    }
                    val ac = caps.audioCapabilities
                    if (ac != null) {
                        sampleRates = ac.supportedSampleRateRanges.joinToString(", ") { "${it.lower}-${it.upper}Hz" }
                    }
                } catch (_: Throwable) {}
                mapOf(
                    "mime" to mime,
                    "maxWidth" to maxWidth,
                    "maxHeight" to maxHeight,
                    "maxFps" to maxFps,
                    "maxBitrateBps" to maxBitrate,
                    "sampleRates" to sampleRates,
                )
            }

            mapOf(
                "name" to info.name,
                "isEncoder" to info.isEncoder,
                "isHardware" to hw,
                "isSoftwareOnly" to swOnly,
                "isVendor" to vendor,
                "types" to mimeDetails,
            )
        }
    }

    fun probeNetworkInterfaces(): Map<String, Any> {
        val interfaces = mutableListOf<Map<String, Any>>()
        try {
            val all = Collections.list(NetworkInterface.getNetworkInterfaces())
            for (nif in all) {
                val addrs = nif.interfaceAddresses.mapNotNull { ia ->
                    val addr = ia.address ?: return@mapNotNull null
                    val family = when (addr) {
                        is Inet4Address -> "IPv4"
                        is Inet6Address -> "IPv6"
                        else -> "Other"
                    }
                    mapOf(
                        "family" to family,
                        "address" to (addr.hostAddress ?: ""),
                        "prefixLength" to ia.networkPrefixLength.toInt(),
                    )
                }
                interfaces.add(
                    mapOf(
                        "name" to nif.name,
                        "displayName" to nif.displayName,
                        "isUp" to nif.isUp,
                        "isLoopback" to nif.isLoopback,
                        "mtu" to nif.mtu,
                        "addresses" to addrs,
                    ),
                )
            }
        } catch (_: Throwable) {}

        val transports = mutableListOf<String>()
        var downKbps = 0
        var upKbps = 0
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val active = cm?.activeNetwork
            val caps = active?.let { cm.getNetworkCapabilities(it) }
            if (caps != null) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.add("Wi-Fi")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.add("Cellular")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.add("Ethernet")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) transports.add("VPN")
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) transports.add("Bluetooth")
                downKbps = caps.linkDownstreamBandwidthKbps
                upKbps = caps.linkUpstreamBandwidthKbps
            }
        } catch (_: Throwable) {}

        return mapOf(
            "activeTransports" to transports,
            "downstreamKbps" to downKbps,
            "upstreamKbps" to upKbps,
            "interfaces" to interfaces,
        )
    }

    private fun readLongFile(path: String): Long = try {
        val f = File(path)
        if (f.canRead()) f.readText().trim().toLongOrNull() ?: -1L else -1L
    } catch (_: Throwable) {
        -1L
    }
}
