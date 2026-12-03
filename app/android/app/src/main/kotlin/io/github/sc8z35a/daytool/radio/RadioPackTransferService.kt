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
import android.content.Intent
import android.content.ServiceConnection
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import android.os.PersistableBundle
import androidx.core.app.NotificationCompat
import io.github.sc8z35a.daytool.rocintime.RocinTimeGatePolicy
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Android 16/17+ User-Initiated Data Transfer (UIDT) JobService for downloading
 * and SHA-256 verifying external `.rdpk` instrument packs and `.onnx` models
 * (300-600 MB per station pack) outside foreground-service runtime quotas.
 */
class RadioPackTransferService : JobService() {

    private sealed class TransferResult {
        object Success : TransferResult()
        object TransientError : TransferResult()
        object PermanentError : TransferResult()
        object Cancelled : TransferResult()
    }

    companion object {
        const val JOB_ID_BASE = 46100
        const val EXTRA_URL = "pack_url"
        const val EXTRA_FILENAME = "pack_filename"
        const val EXTRA_SHA256 = "pack_sha256"
        const val EXTRA_ESTIMATED_BYTES = "pack_estimated_bytes"

        private const val CHANNEL_ID = "daytool_radio_pack_transfer"
        private const val MAX_REDIRECTS = 3
        private const val MAX_PACK_DOWNLOAD_BYTES = 2L * 1024L * 1024L * 1024L // 2 GiB hard ceiling
        private val DEFAULT_BUNDLED_ASSETS = arrayOf(
            "radio_standard_int8.onnx",
            "radio_ultra_int8.onnx",
            "daytool_radio_starter_40inst_16bit.rdpk",
        )
        private val extractLock = Any()

        private fun userDownloadedMarker(dir: File, fileName: String): File =
            File(dir, ".$fileName.user_downloaded")

        private fun <T> withCrossProcessPackLock(dir: File, block: () -> T): T = synchronized(extractLock) {
            dir.mkdirs()
            val lockFile = File(dir, ".pack.lock")
            var raf: RandomAccessFile? = null
            var fl: java.nio.channels.FileLock? = null
            try {
                raf = RandomAccessFile(lockFile, "rw")
                fl = runCatching { raf.channel.lock() }.getOrNull()
                block()
            } finally {
                runCatching { fl?.release() }
                runCatching { raf?.close() }
            }
        }

        private fun pruneStaleTemps(dir: File) {
            val cutoff = System.currentTimeMillis() - 3_600_000L
            dir.listFiles()?.forEach { f ->
                val name = f.name
                val isTemp = name.endsWith(".part") || name.endsWith(".extract.tmp") || name.endsWith(".bak")
                if (isTemp && f.isFile && f.lastModified() < cutoff) {
                    runCatching { f.delete() }
                }
            }
        }

        private fun atomicReplacePreservingTarget(tmp: File, dest: File): Boolean {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val moved = runCatching {
                    Files.move(
                        tmp.toPath(),
                        dest.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE,
                    )
                    true
                }.getOrDefault(false)
                if (moved) return true
            }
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
                    }.getOrNull() ?: runCatching {
                        // Compressed assets don't support openFd; verify asset actually exists
                        assets.open("radio/$name").use { stream ->
                            val avail = stream.available().toLong()
                            if (avail > 0L) avail else 1L
                        }
                    }.getOrNull()
                    if (assetLen != null && assetLen > 0L) {
                        merged[name] = assetLen
                    }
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
        fun ensureBundledAssetsExtracted(context: Context): File {
            val dir = packDirectory(context)
            return withCrossProcessPackLock(dir) {
                pruneStaleTemps(dir)
                val assets = context.applicationContext.assets
                for (name in discoverBundledAssetNames(context)) {
                    val dest = File(dir, name)
                    // Never clobber a verified user-downloaded pack with an older bundled APK asset.
                    if (dest.isFile && dest.length() > 0L && userDownloadedMarker(dir, name).isFile) {
                        continue
                    }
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
                dir
            }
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
            val trimmedUrl = url.trim()
            val trimmedName = fileName.trim()
            val trimmedSha = expectedSha256.trim().lowercase(Locale.ROOT)
            if (!RadioGatePolicy.isAllowedPackUrl(trimmedUrl) ||
                !RadioGatePolicy.isSafePackFileName(trimmedName) ||
                !RadioGatePolicy.isValidSha256Hex(trimmedSha)
            ) {
                return false
            }

            val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                ?: return false
            val extras = PersistableBundle().apply {
                putString(EXTRA_URL, trimmedUrl)
                putString(EXTRA_FILENAME, trimmedName)
                putString(EXTRA_SHA256, trimmedSha)
                putLong(EXTRA_ESTIMATED_BYTES, estimatedBytes.coerceAtLeast(1024L * 1024L))
            }

            val jobId = JOB_ID_BASE + ((trimmedName.hashCode() and 0x7FFFFFFF) % 4096)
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

            return try {
                scheduler.schedule(builder.build()) == JobScheduler.RESULT_SUCCESS
            } catch (_: SecurityException) {
                false
            } catch (_: IllegalArgumentException) {
                false
            }
        }
    }

    private data class ActiveJob(
        val cancelled: AtomicBoolean = AtomicBoolean(false),
        val connection: AtomicReference<HttpURLConnection?> = AtomicReference(null),
    ) {
        fun cancel() {
            cancelled.set(true)
            runCatching { connection.getAndSet(null)?.disconnect() }
        }
    }

    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "radio-pack-uidt").apply { isDaemon = true }
    }
    private val activeJobs = ConcurrentHashMap<Int, ActiveJob>()

    override fun onStartJob(params: JobParameters?): Boolean {
        if (params == null) return false

        val url = params.extras.getString(EXTRA_URL)?.trim() ?: return false
        val fileName = params.extras.getString(EXTRA_FILENAME)?.trim() ?: return false
        val expectedSha256 = params.extras.getString(EXTRA_SHA256)?.trim()?.lowercase(Locale.ROOT) ?: return false

        if (!RadioGatePolicy.isAllowedPackUrl(url) ||
            !RadioGatePolicy.isSafePackFileName(fileName) ||
            !RadioGatePolicy.isValidSha256Hex(expectedSha256)
        ) {
            return false
        }

        val activeJob = ActiveJob()
        activeJobs.put(params.jobId, activeJob)?.cancel()

        ensureNotificationChannel()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching {
                setNotification(
                    params,
                    params.jobId,
                    buildTransferNotification("DAYTOOL Radio パック取得中", fileName, 0),
                    JOB_END_NOTIFICATION_POLICY_REMOVE,
                )
            }
        }

        return try {
            executor.execute {
                try {
                    val outcome = downloadAndVerify(params, url, fileName, expectedSha256, activeJob)
                    if (outcome == TransferResult.Success) {
                        notifyRunningEnginePacksChanged()
                    }
                    if (!activeJob.cancelled.get()) {
                        jobFinished(params, outcome == TransferResult.TransientError)
                    }
                } finally {
                    activeJobs.remove(params.jobId, activeJob)
                }
            }
            true
        } catch (_: Exception) {
            activeJobs.remove(params.jobId, activeJob)
            false
        }
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        if (params != null) {
            activeJobs.remove(params.jobId)?.cancel()
        } else {
            activeJobs.values.forEach { it.cancel() }
            activeJobs.clear()
        }
        return true
    }

    override fun onDestroy() {
        activeJobs.values.forEach { it.cancel() }
        activeJobs.clear()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun notifyRunningEnginePacksChanged() {
        val latch = CountDownLatch(1)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                try {
                    val proxy = IRadioEngineService.Stub.asInterface(service)
                    runCatching { proxy?.notifyPacksChanged() }
                } finally {
                    latch.countDown()
                }
            }
            override fun onServiceDisconnected(name: ComponentName?) {
                latch.countDown()
            }
            override fun onNullBinding(name: ComponentName?) {
                latch.countDown()
            }
            override fun onBindingDied(name: ComponentName?) {
                latch.countDown()
            }
        }
        val intent = Intent(applicationContext, RadioMediaService::class.java).apply {
            action = RadioMediaService.ACTION_BIND_RADIO_AIDL
        }
        val bound = runCatching {
            // Bind without BIND_AUTO_CREATE so we only notify if the engine process is already live
            applicationContext.bindService(intent, conn, 0)
        }.getOrDefault(false)
        if (bound) {
            runCatching { latch.await(1_500L, TimeUnit.MILLISECONDS) }
            runCatching { applicationContext.unbindService(conn) }
        }
    }

    private fun resolveAndVerifyPublicIps(host: String, network: Network?): Boolean {
        val addrs = try {
            if (network != null) network.getAllByName(host) else InetAddress.getAllByName(host)
        } catch (_: Exception) {
            return false
        }
        if (addrs.isEmpty()) return false
        return addrs.all { RocinTimeGatePolicy.isPublicIpAddress(it) }
    }

    private fun openWithSafeRedirects(
        params: JobParameters,
        initialUrl: String,
        activeJob: ActiveJob,
    ): Pair<HttpURLConnection?, Boolean> {
        var currentUrl = initialUrl
        val jobNetwork: Network? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) params.network else null
        for (hop in 0..MAX_REDIRECTS) {
            if (activeJob.cancelled.get()) return null to false
            if (!RadioGatePolicy.isAllowedPackUrl(currentUrl)) return null to false
            val parsed = URL(currentUrl)
            if (!RadioGatePolicy.isAllowedRedirectHost(parsed.host ?: "")) return null to false
            if (!resolveAndVerifyPublicIps(parsed.host, jobNetwork)) return null to false

            val rawConn = if (jobNetwork != null) {
                jobNetwork.openConnection(parsed)
            } else {
                parsed.openConnection()
            }
            val conn = (rawConn as? javax.net.ssl.HttpsURLConnection) ?: return null to false
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 20_000
            conn.readTimeout = 30_000
            conn.requestMethod = "GET"
            activeJob.connection.set(conn)
            try {
                val code = conn.responseCode
                if (code in 200..299) {
                    return conn to false
                }
                if (code in setOf(301, 302, 303, 307, 308) && hop < MAX_REDIRECTS) {
                    val rawLoc = conn.getHeaderField("Location")?.trim()
                    activeJob.connection.compareAndSet(conn, null)
                    conn.disconnect()
                    if (rawLoc.isNullOrEmpty()) return null to false
                    val resolved = runCatching { URL(parsed, rawLoc).toString() }.getOrNull() ?: return null to false
                    if (!RadioGatePolicy.isAllowedPackUrl(resolved)) {
                        return null to false
                    }
                    val nextHost = runCatching { URL(resolved).host }.getOrDefault("")
                    if (!RadioGatePolicy.isAllowedRedirectHost(nextHost)) {
                        return null to false
                    }
                    currentUrl = resolved
                    continue
                }
                activeJob.connection.compareAndSet(conn, null)
                conn.disconnect()
                val transient = code == 408 || code == 429 || code in 500..599
                return null to transient
            } catch (e: IOException) {
                activeJob.connection.compareAndSet(conn, null)
                conn.disconnect()
                throw e
            }
        }
        return null to false
    }

    private fun downloadAndVerify(
        params: JobParameters,
        urlString: String,
        fileName: String,
        expectedSha256: String,
        activeJob: ActiveJob,
    ): TransferResult {
        val dir = packDirectory(this)
        val tmpFile = File(dir, "$fileName.${System.nanoTime()}.part")
        val targetFile = File(dir, fileName)
        var conn: HttpURLConnection? = null
        try {
            val (opened, isTransient) = openWithSafeRedirects(params, urlString, activeJob)
            if (activeJob.cancelled.get()) return TransferResult.Cancelled
            if (opened == null) {
                return if (isTransient) TransferResult.TransientError else TransferResult.PermanentError
            }
            conn = opened
            val rawTotalLen = conn.contentLengthLong
            if (rawTotalLen > MAX_PACK_DOWNLOAD_BYTES) {
                return TransferResult.PermanentError
            }
            val digest = MessageDigest.getInstance("SHA-256")
            var written = 0L
            var lastPct = -1

            conn.inputStream.use { input ->
                FileOutputStream(tmpFile).use { output ->
                    val buf = ByteArray(64 * 1024)
                    while (!activeJob.cancelled.get()) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (n == 0) continue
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
                                    params.jobId,
                                    buildTransferNotification("DAYTOOL Radio パック取得中 ($pct%)", fileName, pct),
                                    JOB_END_NOTIFICATION_POLICY_REMOVE,
                                )
                            }
                        }
                    }
                    output.flush()
                    runCatching { output.fd.sync() }
                }
            }

            if (activeJob.cancelled.get()) {
                runCatching { tmpFile.delete() }
                return TransferResult.Cancelled
            }
            if (written <= 0L) {
                runCatching { tmpFile.delete() }
                return TransferResult.TransientError
            }

            val actualHex = digest.digest().joinToString("") { "%02x".format(Locale.ROOT, it) }
            val expectedNormalized = expectedSha256.trim().lowercase(Locale.ROOT)
            if (!MessageDigest.isEqual(
                    actualHex.toByteArray(Charsets.US_ASCII),
                    expectedNormalized.toByteArray(Charsets.US_ASCII),
                )
            ) {
                runCatching { tmpFile.delete() }
                return TransferResult.PermanentError
            }

            val replaced = withCrossProcessPackLock(dir) {
                val ok = atomicReplacePreservingTarget(tmpFile, targetFile)
                if (ok) {
                    runCatching { userDownloadedMarker(dir, fileName).writeText(actualHex, Charsets.US_ASCII) }
                }
                ok
            }
            return if (replaced) TransferResult.Success else TransferResult.TransientError
        } catch (_: IOException) {
            runCatching { tmpFile.delete() }
            return if (activeJob.cancelled.get()) TransferResult.Cancelled else TransferResult.TransientError
        } catch (_: Exception) {
            runCatching { tmpFile.delete() }
            return if (activeJob.cancelled.get()) TransferResult.Cancelled else TransferResult.PermanentError
        } finally {
            activeJob.connection.compareAndSet(conn, null)
            runCatching { conn?.disconnect() }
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
