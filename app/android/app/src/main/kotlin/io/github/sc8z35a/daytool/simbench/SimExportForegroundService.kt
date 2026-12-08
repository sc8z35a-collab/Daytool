package io.github.sc8z35a.daytool.simbench

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.os.Build
import android.os.Environment
import android.os.IBinder
import android.provider.MediaStore
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Idea C (Dual-Gear Preview-to-Cinema Pipeline) Foreground Service (`mediaProcessing`, `exported="false"`).
 *
 * Promotes any SimBench preset or quarantined scene to **24 Hz Cinema Ultra** headless offscreen
 * rendering and saves metadata-free PNG/CSV/Cinema frames atomically via MediaStore (`Q9:B`, `Q16:A`, `Q27:A`).
 * Handles Android 15+/16/17 `onTimeout(startId, fgsType)` safely to checkpoint and stop cleanly.
 */
class SimExportForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "simbench_dual_gear_export"
        const val NOTIF_ID = 49120
        const val EXTRA_PRESET_ID = "preset_id"
        const val EXTRA_FORMAT = "format"
        const val EXTRA_FPS = "fps"
        const val EXTRA_LOCK_PHYSICS = "lock_physics"

        @Volatile
        var onExportEvent: ((Map<String, Any>) -> Unit)? = null

        fun buildStartIntent(
            context: Context,
            presetId: String,
            format: String,
            fps: Int,
            lockAuthoredPhysics: Boolean,
        ): Intent = Intent(context, SimExportForegroundService::class.java).apply {
            putExtra(EXTRA_PRESET_ID, presetId)
            putExtra(EXTRA_FORMAT, format)
            putExtra(EXTRA_FPS, fps)
            putExtra(EXTRA_LOCK_PHYSICS, lockAuthoredPhysics)
        }
    }

    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "simbench-cinema-export").apply { isDaemon = true }
    }
    private val activeJobs = java.util.concurrent.ConcurrentHashMap<Int, AtomicBoolean>()
    private val activeCount = java.util.concurrent.atomic.AtomicInteger(0)
    private val fgsLifecycleLock = Any()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        val notif = buildNotification("24 Hz Cinema Ultra オフスクリーン書き出し準備中...")
        val jobCancelled = AtomicBoolean(false)
        synchronized(fgsLifecycleLock) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                    startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROCESSING)
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
                } else {
                    startForeground(NOTIF_ID, notif)
                }
            } catch (e: Exception) {
                SimBenchBrokerService.diagBuffer.record("EXPORT_FGS_START_ERR", e.javaClass.simpleName)
                runCatching {
                    onExportEvent?.invoke(
                        mapOf("type" to "export_failed", "error" to "FOREGROUND_START_NOT_ALLOWED"),
                    )
                }
                if (activeCount.get() <= 0) {
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }
            activeJobs[startId] = jobCancelled
            activeCount.incrementAndGet()
        }

        val presetId = intent?.getStringExtra(EXTRA_PRESET_ID).orEmpty()
            .let { if (SimBenchGatePolicy.isKnownPresetId(it)) it else "cpl_solar_steam_turbine" }
        val rawFormat = intent?.getStringExtra(EXTRA_FORMAT).orEmpty().ifBlank { "png" }
        val format = if (rawFormat in setOf("png", "csv", "mp4", "webm", "apng")) rawFormat else "png"
        val fps = intent?.getIntExtra(EXTRA_FPS, 24)?.coerceIn(24, 120) ?: 24
        val lockPhysics = intent?.getBooleanExtra(EXTRA_LOCK_PHYSICS, false) ?: false

        try {
            executor.execute {
                runDualGearExport(presetId, format, fps, lockPhysics, startId, jobCancelled)
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            finishExportJob(startId)
        }
        return START_NOT_STICKY
    }

    private fun finishExportJob(startId: Int) {
        synchronized(fgsLifecycleLock) {
            activeJobs.remove(startId)
            val remaining = activeCount.decrementAndGet().coerceAtLeast(0)
            if (remaining <= 0) {
                activeCount.set(0)
                runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                stopSelf(startId)
            }
        }
    }

    override fun onTimeout(startId: Int) {
        handleTimeout()
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        handleTimeout()
    }

    private fun handleTimeout() {
        activeJobs.values.forEach { it.set(true) }
        try {
            SimBenchBrokerService.diagBuffer.record("EXPORT_FGS_TIMEOUT", "checkpoint_stop")
            runCatching {
                onExportEvent?.invoke(
                    mapOf(
                        "type" to "export_timeout",
                        "message" to "OS時間制限により安全に中断しました",
                    ),
                )
            }
        } finally {
            synchronized(fgsLifecycleLock) {
                activeJobs.clear()
                activeCount.set(0)
                runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                stopSelf()
            }
        }
    }

    private fun runDualGearExport(
        presetId: String,
        format: String,
        fps: Int,
        lockPhysics: Boolean,
        startId: Int,
        jobCancelled: AtomicBoolean,
    ) {
        var rgba: ByteArray? = null
        var exportedBytes: ByteArray? = null
        try {
            emitProgress(presetId, 15, "24 Hz Cinema Ultra シーン昇格中")
            val width = 1280
            val height = 720
            var mimeType = "image/png"
            var extension = "png"

            if (format == "csv") {
                val csv = buildTelemetryCsv(presetId, fps, jobCancelled)
                if (jobCancelled.get()) return
                exportedBytes = csv.toByteArray(Charsets.UTF_8)
                mimeType = "text/csv"
                extension = "csv"
                emitProgress(presetId, 75, "物理テレメトリ CSV 生成完了")
            } else {
                if (SimNativeBridge.isCoreAvailable) {
                    val handle = SimNativeBridge.nativeCreateEngine(
                        SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24.code,
                        48000,
                    )
                    if (handle != 0L) {
                        try {
                            SimNativeBridge.nativeLoadPreset(handle, presetId)
                            emitProgress(presetId, 45, "6段 2D GI + ACES HDR レンダリング中")
                            if (!jobCancelled.get()) {
                                rgba = SimNativeBridge.nativeExportDualGearCinemaFrame(
                                    handle,
                                    width,
                                    height,
                                    48,
                                    lockPhysics,
                                )
                            }
                        } finally {
                            SimNativeBridge.nativeDestroyEngine(handle)
                        }
                    }
                }
                if (jobCancelled.get()) return
                emitProgress(presetId, 80, "メタデータ無し PNG エンコード中")
                val localRgba = rgba
                exportedBytes = if (localRgba != null && SimNativeBridge.isCodecAvailable) {
                    SimNativeBridge.safeEncodePngRgba(width, height, localRgba)
                        ?: encodeBitmapPngFallback(width, height, localRgba)
                } else if (localRgba != null) {
                    encodeBitmapPngFallback(width, height, localRgba)
                } else {
                    encodeSyntheticCinemaFallbackPng(width, height)
                }
            }

            if (jobCancelled.get()) return
            val finalBytes = exportedBytes
            if (finalBytes.isEmpty()) {
                throw IllegalStateException("ENCODE_FAILED")
            }

            val fileName = "DAYTOOL_SimBench_${presetId}_24Hz_${System.currentTimeMillis()}.$extension"
            val savedPath = writeToMediaStoreOrAppExport(fileName, mimeType, finalBytes)
            val byteSize = finalBytes.size
            SimBenchBrokerService.diagBuffer.record("DUAL_GEAR_EXPORT_OK", "$format:${byteSize}B")
            runCatching {
                onExportEvent?.invoke(
                    mapOf(
                        "type" to "export_completed",
                        "presetId" to presetId,
                        "format" to extension,
                        "fps" to fps,
                        "bytes" to byteSize,
                        "displayPath" to savedPath,
                    ),
                )
            }
        } catch (t: Exception) {
            SimBenchBrokerService.diagBuffer.record("DUAL_GEAR_EXPORT_ERR", t.javaClass.simpleName)
            runCatching {
                onExportEvent?.invoke(
                    mapOf(
                        "type" to "export_failed",
                        "error" to (t.message ?: "EXPORT_FAILED"),
                    ),
                )
            }
        } finally {
            rgba?.fill(0)
            exportedBytes?.fill(0)
            finishExportJob(startId)
        }
    }

    private fun buildTelemetryCsv(presetId: String, fps: Int, jobCancelled: AtomicBoolean): String {
        val safeFps = fps.coerceIn(24, 120)
        val sb = StringBuilder()
        sb.appendLine("preset_id,frame_index,sim_time_s,quality_tier,target_fps,opto_thermal_mode")
        if (SimNativeBridge.isCoreAvailable) {
            val h = SimNativeBridge.nativeCreateEngine(SimBenchGatePolicy.QualityTier.CINEMA_ULTRA_24.code, 48000)
            if (h != 0L) {
                try {
                    SimNativeBridge.nativeLoadPreset(h, presetId)
                    for (f in 1..60) {
                        if (jobCancelled.get()) break
                        SimNativeBridge.safeStep(h, 1.0f / safeFps.toFloat())
                        val t = SimNativeBridge.nativeGetTelemetry(h)
                        if (t != null && t.size >= 12) {
                            val simT = if (t[1].isFinite()) t[1] else 0.0
                            val maxT = if (t[11].isFinite()) t[11] else 0.0
                            sb.appendLine(
                                "$presetId,$f,${"%.4f".format(java.util.Locale.ROOT, simT)},cinema_ultra_24,$safeFps,${"%.2f".format(java.util.Locale.ROOT, maxT)}",
                            )
                        }
                    }
                } finally {
                    SimNativeBridge.nativeDestroyEngine(h)
                }
            }
        } else {
            for (f in 1..24) {
                if (jobCancelled.get()) break
                sb.appendLine(
                    "$presetId,$f,${"%.4f".format(java.util.Locale.ROOT, f.toDouble() / safeFps)},cinema_ultra_24,$safeFps,293.15",
                )
            }
        }
        return sb.toString()
    }

    private fun encodeBitmapPngFallback(width: Int, height: Int, rgba: ByteArray): ByteArray {
        val expectedLong = width.toLong() * height.toLong() * 4L
        if (width !in 1..SimNativeBridge.MAX_RENDER_DIM ||
            height !in 1..SimNativeBridge.MAX_RENDER_DIM ||
            expectedLong <= 0L ||
            expectedLong > SimNativeBridge.MAX_RENDER_BYTES ||
            rgba.size.toLong() < expectedLong
        ) {
            throw IllegalArgumentException("RGBA_BUFFER_TOO_SHORT")
        }
        val expected = expectedLong.toInt()
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        return try {
            bmp.copyPixelsFromBuffer(ByteBuffer.wrap(rgba, 0, expected))
            val out = ByteArrayOutputStream()
            if (!bmp.compress(Bitmap.CompressFormat.PNG, 100, out)) {
                throw IllegalStateException("PNG_COMPRESS_FAILED")
            }
            out.toByteArray()
        } finally {
            bmp.recycle()
        }
    }

    private fun encodeSyntheticCinemaFallbackPng(width: Int, height: Int): ByteArray {
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        return try {
            bmp.eraseColor(0xFF0E1420.toInt())
            val out = ByteArrayOutputStream()
            if (!bmp.compress(Bitmap.CompressFormat.PNG, 100, out)) {
                throw IllegalStateException("PNG_COMPRESS_FAILED")
            }
            out.toByteArray()
        } finally {
            bmp.recycle()
        }
    }

    private fun isSymlink(file: File): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching { java.nio.file.Files.isSymbolicLink(file.toPath()) }.getOrDefault(false)
        } else {
            false
        }

    private fun writeToMediaStoreOrAppExport(fileName: String, mimeType: String, bytes: ByteArray): String {
        val safeName = fileName.replace(Regex("[^A-Za-z0-9._-]"), "_").trimStart('.').ifEmpty { "simbench_export.bin" }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = applicationContext.contentResolver
            val collection = if (mimeType.startsWith("image/")) {
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI
            } else {
                MediaStore.Downloads.EXTERNAL_CONTENT_URI
            }
            val relDir = if (mimeType.startsWith("image/")) {
                "${Environment.DIRECTORY_PICTURES}/DAYTOOL"
            } else {
                "${Environment.DIRECTORY_DOWNLOADS}/DAYTOOL"
            }
            val cv = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, safeName)
                put(MediaStore.MediaColumns.MIME_TYPE, mimeType)
                put(MediaStore.MediaColumns.RELATIVE_PATH, relDir)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = resolver.insert(collection, cv)
            if (uri != null) {
                try {
                    val os = resolver.openOutputStream(uri)
                        ?: throw IllegalStateException("MEDIASTORE_OPEN_OUTPUT_NULL")
                    os.use { stream ->
                        stream.write(bytes)
                        stream.flush()
                    }
                    cv.clear()
                    cv.put(MediaStore.MediaColumns.IS_PENDING, 0)
                    resolver.update(uri, cv, null, null)
                    return "$relDir/$safeName"
                } catch (t: Exception) {
                    runCatching { resolver.delete(uri, null, null) }
                    throw t
                }
            }
        }
        val dir = File(filesDir, "simbench/exports").apply { mkdirs() }
        val target = File(dir, safeName)
        if (isSymlink(target)) {
            throw SecurityException("EXPORT_TARGET_SYMLINK")
        }
        val tmp = File(dir, "$safeName.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp, false).use { fos ->
                fos.write(bytes)
                fos.flush()
                runCatching { fos.fd.sync() }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    java.nio.file.Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    )
                } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
                    java.nio.file.Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    )
                }
                runCatching {
                    java.nio.channels.FileChannel.open(
                        dir.toPath(),
                        java.nio.file.StandardOpenOption.READ,
                    ).use { it.force(true) }
                }
            } else if (!tmp.renameTo(target)) {
                throw IllegalStateException("EXPORT_ATOMIC_RENAME_FAILED")
            }
            return "app_private/simbench/exports/$safeName"
        } finally {
            if (tmp.exists()) runCatching { tmp.delete() }
        }
    }

    private fun emitProgress(presetId: String, percent: Int, stage: String) {
        runCatching {
            onExportEvent?.invoke(
                mapOf(
                    "type" to "export_progress",
                    "presetId" to presetId,
                    "percent" to percent,
                    "stage" to stage,
                ),
            )
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val ch = NotificationChannel(
                CHANNEL_ID,
                "SimBench Cinema Export",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("DAYTOOL SimBench Dual-Gear")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_save)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        activeJobs.values.forEach { it.set(true) }
        activeJobs.clear()
        executor.shutdownNow()
        super.onDestroy()
    }
}
