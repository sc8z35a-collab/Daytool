package io.github.sc8z35a.daytool.radio

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.PersistableBundle
import androidx.core.app.NotificationCompat
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android 16/17+ User-Initiated Data Transfer (UIDT) JobService for downloading
 * and SHA-256 verifying external `.rdpk` instrument packs and `.onnx` models
 * (300-600 MB per station pack) outside foreground-service runtime quotas.
 */
class RadioPackTransferService : JobService() {

    companion object {
        const val JOB_ID_BASE = 46100
        const val EXTRA_URL = "pack_url"
        const val EXTRA_FILENAME = "pack_filename"
        const val EXTRA_SHA256 = "pack_sha256"
        const val EXTRA_ESTIMATED_BYTES = "pack_estimated_bytes"

        private const val CHANNEL_ID = "daytool_radio_pack_transfer"
        private const val NOTIF_ID = 46199
        private const val MAX_REDIRECTS = 3
        private const val MAX_PACK_DOWNLOAD_BYTES = 2L * 1024L * 1024L * 1024L // 2 GiB hard ceiling
        private val DEFAULT_BUNDLED_ASSETS = arrayOf(
            "radio_standard_int8.onnx",
            "radio_ultra_int8.onnx",
            "daytool_radio_starter_40inst_16bit.rdpk",
        )
        private val extractLock = Any()

        private fun atomicReplacePreservingTarget(tmp: File, dest: File): Boolean {
            if (tmp.renameTo(dest)) return true
            val backup = File(dest.parentFile, "${dest.name}.${System.nanoTime()}.bak")
            val movedOld = dest.exists() && dest.renameTo(backup)
            if (tmp.renameTo(dest)) {
                if (movedOld) runCatching { backup.delete() }
                return true
            }
            if (movedOld) runCatching { backup.renameTo(dest) }
            runCatching { tmp.delete() }
            return false
        }

        fun packDirectory(context: Context): File =
            File(context.applicationContext.filesDir, "radio_packs").apply { mkdirs() }

        /**
         * Discovers all safe `.onnx` and `.rdpk` assets bundled under APK `assets/radio/`
         * (e.g. Starter 3.3 MB in slim Play AABs, or Starter + Standard 132 MB + Ultra 463 MB
         * in full offline standalone APKs).
         */
        fun discoverBundledAssetNames(context: Context): List<String> {
            val assets = context.applicationContext.assets
            val listed = runCatching { assets.list("radio")?.toList() }.getOrNull().orEmpty()
            val safe = listed
                .filter { RadioGatePolicy.isSafePackFileName(it) }
                .distinct()
                .sorted()
            return if (safe.isNotEmpty()) safe else DEFAULT_BUNDLED_ASSETS.toList()
        }

        /**
         * Returns the union of already-extracted packs in `filesDir/radio_packs/` and any
         * bundled `.rdpk`/`.onnx` assets inside APK `assets/radio/` so the UI accurately
         * reports bundled offline studio packs as installed even before first playback.
         */
        fun listAvailablePacks(context: Context): List<Pair<String, Long>> {
            val merged = LinkedHashMap<String, Long>()
            val dir = packDirectory(context)
            dir.listFiles()
                ?.filter { it.isFile && RadioGatePolicy.isSafePackFileName(it.name) && it.length() > 0L }
                ?.sortedBy { it.name }
                ?.forEach { merged[it.name] = it.length() }

            val assets = context.applicationContext.assets
            for (name in discoverBundledAssetNames(context)) {
                if (!merged.containsKey(name)) {
                    val assetLen = runCatching {
                        assets.openFd("radio/$name").use { it.length }
                    }.getOrDefault(0L)
                    merged[name] = assetLen.coerceAtLeast(0L)
                }
            }
            return merged.entries.sortedBy { it.key }.map { it.key to it.value }
        }

        /**
         * Thread-safely and idempotently extracts all bundled INT8 ONNX models and `.rdpk`
         * instrument packs from APK `assets/radio/` into `filesDir/radio_packs/` so ONNX Runtime
         * and real studio mmap playback are active immediately on first launch without overwriting
         * newer user-downloaded packs.
         */
        fun ensureBundledAssetsExtracted(context: Context): File = synchronized(extractLock) {
            val dir = packDirectory(context)
            val assets = context.applicationContext.assets
            for (name in discoverBundledAssetNames(context)) {
                val dest = File(dir, name)
                val expectedLen = runCatching {
                    assets.openFd("radio/$name").use { it.length }
                }.getOrDefault(-1L)
                if (dest.isFile && dest.length() > 0L) {
                    if (expectedLen <= 0L || dest.length() == expectedLen) continue
                }
                val tmp = File(dir, "$name.${System.nanoTime()}.extract.tmp")
                runCatching {
                    assets.open("radio/$name").use { input ->
                        FileOutputStream(tmp).use { output ->
                            input.copyTo(output, bufferSize = 256 * 1024)
                            output.flush()
                            runCatching { output.fd.sync() }
                        }
                    }
                    if (tmp.length() > 0L && (expectedLen <= 0L || tmp.length() == expectedLen)) {
                        atomicReplacePreservingTarget(tmp, dest)
                    } else {
                        tmp.delete()
                    }
                }.onFailure {
                    runCatching { tmp.delete() }
                }
            }
            return dir
        }

        /**
         * Schedules a User-Initiated Data Transfer job on Android 14+ (API 34+)
         * or a standard expedited network job on older SDKs.
         */
        fun enqueuePackDownload(
            context: Context,
            url: String,
            fileName: String,
            expectedSha256: String,
            estimatedBytes: Long = 350L * 1024L * 1024L,
        ): Boolean {
            if (!RadioGatePolicy.isAllowedPackUrl(url) ||
                !RadioGatePolicy.isSafePackFileName(fileName) ||
                !RadioGatePolicy.isValidSha256Hex(expectedSha256)
            ) {
                return false
            }

            val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                ?: return false
            val extras = PersistableBundle().apply {
                putString(EXTRA_URL, url.trim())
                putString(EXTRA_FILENAME, fileName.trim())
                putString(EXTRA_SHA256, expectedSha256.trim().lowercase())
                putLong(EXTRA_ESTIMATED_BYTES, estimatedBytes.coerceAtLeast(1024L * 1024L))
            }

            val jobId = JOB_ID_BASE + (fileName.hashCode() and 0xFF)
            val builder = JobInfo.Builder(
                jobId,
                ComponentName(context, RadioPackTransferService::class.java),
            ).setExtras(extras)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val netReq = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    .build()
                builder
                    .setUserInitiated(true)
                    .setRequiredNetwork(netReq)
                    .setEstimatedNetworkBytes(estimatedBytes.coerceAtLeast(1024L * 1024L), 0L)
            } else {
                builder.setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            }

            return scheduler.schedule(builder.build()) == JobScheduler.RESULT_SUCCESS
        }
    }

    private val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "radio-pack-uidt") }
    private val activeCancellations = java.util.concurrent.ConcurrentHashMap<Int, AtomicBoolean>()

    override fun onStartJob(params: JobParameters?): Boolean {
        if (params == null) return false

        val url = params.extras.getString(EXTRA_URL) ?: return false
        val fileName = params.extras.getString(EXTRA_FILENAME) ?: return false
        val expectedSha256 = params.extras.getString(EXTRA_SHA256) ?: return false

        if (!RadioGatePolicy.isAllowedPackUrl(url) ||
            !RadioGatePolicy.isSafePackFileName(fileName) ||
            !RadioGatePolicy.isValidSha256Hex(expectedSha256)
        ) {
            return false
        }

        val cancelToken = AtomicBoolean(false)
        activeCancellations.put(params.jobId, cancelToken)?.set(true)

        ensureNotificationChannel()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching {
                setNotification(
                    params,
                    NOTIF_ID,
                    buildTransferNotification("DAYTOOL Radio パック取得中", fileName, 0),
                    JOB_END_NOTIFICATION_POLICY_DETACH,
                )
            }
        }

        return try {
            executor.execute {
                try {
                    val success = downloadAndVerify(params, url, fileName, expectedSha256, cancelToken)
                    jobFinished(params, !success && !cancelToken.get())
                } finally {
                    activeCancellations.remove(params.jobId, cancelToken)
                }
            }
            true
        } catch (_: Throwable) {
            activeCancellations.remove(params.jobId, cancelToken)
            false
        }
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        if (params != null) {
            activeCancellations[params.jobId]?.set(true)
        } else {
            activeCancellations.values.forEach { it.set(true) }
        }
        return true
    }

    override fun onDestroy() {
        activeCancellations.values.forEach { it.set(true) }
        activeCancellations.clear()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun openWithSafeRedirects(initialUrl: String): HttpURLConnection? {
        var currentUrl = initialUrl
        for (hop in 0..MAX_REDIRECTS) {
            if (!RadioGatePolicy.isAllowedPackUrl(currentUrl)) return null
            val parsed = URL(currentUrl)
            val conn = (parsed.openConnection() as? javax.net.ssl.HttpsURLConnection) ?: return null
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 20_000
            conn.readTimeout = 30_000
            conn.requestMethod = "GET"
            try {
                val code = conn.responseCode
                if (code in 200..299) {
                    return conn
                }
                if (code in setOf(301, 302, 303, 307, 308) && hop < MAX_REDIRECTS) {
                    val rawLoc = conn.getHeaderField("Location")?.trim()
                    conn.disconnect()
                    if (rawLoc.isNullOrEmpty()) return null
                    val resolved = runCatching { URL(parsed, rawLoc).toString() }.getOrNull() ?: return null
                    if (!RadioGatePolicy.isAllowedPackUrl(resolved)) {
                        return null
                    }
                    val nextHost = runCatching { URL(resolved).host }.getOrDefault("")
                    if (!RadioGatePolicy.isAllowedRedirectHost(nextHost)) {
                        return null
                    }
                    currentUrl = resolved
                    continue
                }
                conn.disconnect()
                return null
            } catch (t: Throwable) {
                conn.disconnect()
                throw t
            }
        }
        return null
    }

    private fun downloadAndVerify(
        params: JobParameters,
        urlString: String,
        fileName: String,
        expectedSha256: String,
        cancelToken: AtomicBoolean,
    ): Boolean {
        val dir = packDirectory(this)
        val tmpFile = File(dir, "$fileName.${System.nanoTime()}.part")
        val targetFile = File(dir, fileName)
        var conn: HttpURLConnection? = null
        try {
            conn = openWithSafeRedirects(urlString) ?: return false
            val rawTotalLen = conn.contentLengthLong
            if (rawTotalLen > MAX_PACK_DOWNLOAD_BYTES) {
                return false
            }
            val digest = MessageDigest.getInstance("SHA-256")
            var written = 0L
            var lastPct = -1

            conn.inputStream.use { input ->
                FileOutputStream(tmpFile).use { output ->
                    val buf = ByteArray(64 * 1024)
                    while (!cancelToken.get()) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        written += n
                        if (written > MAX_PACK_DOWNLOAD_BYTES) {
                            throw IllegalStateException("Pack download exceeded size limit")
                        }
                        digest.update(buf, 0, n)
                        output.write(buf, 0, n)
                        val pct = if (rawTotalLen > 0L) {
                            ((written.toDouble() / rawTotalLen.toDouble()) * 100.0).toInt().coerceIn(0, 100)
                        } else {
                            0
                        }
                        if (pct != lastPct && pct % 5 == 0 &&
                            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE
                        ) {
                            lastPct = pct
                            runCatching {
                                setNotification(
                                    params,
                                    NOTIF_ID,
                                    buildTransferNotification("DAYTOOL Radio パック取得中 ($pct%)", fileName, pct),
                                    JOB_END_NOTIFICATION_POLICY_DETACH,
                                )
                            }
                        }
                    }
                    output.flush()
                    runCatching { output.fd.sync() }
                }
            }

            if (cancelToken.get() || written <= 0L) {
                runCatching { tmpFile.delete() }
                return false
            }

            val actualHex = digest.digest().joinToString("") { "%02x".format(it) }
            val expectedNormalized = expectedSha256.trim().lowercase()
            if (!MessageDigest.isEqual(
                    actualHex.toByteArray(Charsets.US_ASCII),
                    expectedNormalized.toByteArray(Charsets.US_ASCII),
                )
            ) {
                runCatching { tmpFile.delete() }
                return false
            }

            return atomicReplacePreservingTarget(tmpFile, targetFile)
        } catch (_: Throwable) {
            runCatching { tmpFile.delete() }
            return false
        } finally {
            conn?.disconnect()
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val ch = NotificationChannel(
                CHANNEL_ID,
                "DAYTOOL Radio 音源パック取得",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildTransferNotification(title: String, subtitle: String, progress: Int): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setContentTitle(title)
            .setContentText(subtitle)
            .setOngoing(progress < 100)
            .setProgress(100, progress, progress == 0)
            .build()
    }
}
