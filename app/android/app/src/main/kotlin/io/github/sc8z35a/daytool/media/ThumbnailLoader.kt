package io.github.sc8z35a.daytool.media

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.util.LruCache
import android.util.Size
import androidx.exifinterface.media.ExifInterface
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.Locale

/**
 * Memory- and disk-bounded asynchronous thumbnail generator for thousands of timeline clips.
 * Uses Android's ContentResolver.loadThumbnail on API 29+ (handles HEIC/EXIF/video natively)
 * with safe downsampled BitmapFactory/MediaMetadataRetriever fallbacks on API 24-28.
 */
class ThumbnailLoader(private val context: Context) {

    companion object {
        private const val MAX_THUMB_FILE_BYTES = 4L * 1024L * 1024L
        private const val STALE_TMP_MS = 5L * 60L * 1000L
    }

    private val maxMemoryCacheBytes: Int = run {
        val maxHeap = Runtime.getRuntime().maxMemory()
        val sixteenth = (maxHeap / 16L).coerceAtMost(24L * 1024L * 1024L)
        sixteenth.coerceAtLeast(4L * 1024L * 1024L).toInt()
    }

    private val memoryCache = object : LruCache<String, ByteArray>(maxMemoryCacheBytes) {
        override fun sizeOf(key: String, value: ByteArray): Int = value.size
    }

    private val diskCacheDir: File
        get() = File(context.cacheDir, "daytool_thumbs").apply { mkdirs() }

    private val diskLock = Any()
    private val maxDiskCacheBytes = 48L * 1024L * 1024L

    fun loadThumbnail(uriString: String, isVideo: Boolean, sizePx: Int): ByteArray? {
        if (uriString.isBlank()) return null
        // The full-screen image preview asks for 1280 px; the old 512 px cap made it blurry.
        val clampedSize = sizePx.coerceIn(64, 1600)
        val cacheKey = sha256("$uriString|$isVideo|$clampedSize")

        memoryCache.get(cacheKey)?.let { return it }

        val diskFile = File(diskCacheDir, "$cacheKey.jpg")
        val cachedDisk = synchronized(diskLock) {
            val isSymlink = try {
                java.nio.file.Files.isSymbolicLink(diskFile.toPath())
            } catch (_: Throwable) {
                false
            }
            if (!isSymlink && diskFile.isFile && diskFile.length() in 1L..MAX_THUMB_FILE_BYTES) {
                try {
                    val bytes = diskFile.readBytes()
                    diskFile.setLastModified(System.currentTimeMillis())
                    bytes
                } catch (_: Throwable) {
                    runCatching { diskFile.delete() }
                    null
                }
            } else {
                if (diskFile.exists() && (isSymlink || diskFile.length() > MAX_THUMB_FILE_BYTES)) {
                    runCatching { diskFile.delete() }
                }
                null
            }
        }
        if (cachedDisk != null && cachedDisk.isNotEmpty()) {
            memoryCache.put(cacheKey, cachedDisk)
            return cachedDisk
        }

        val rawBitmap = decodeThumbnailBitmap(uriString, isVideo, clampedSize) ?: return null
        val bitmap = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            rawBitmap.config == Bitmap.Config.HARDWARE
        ) {
            try {
                val sw = rawBitmap.copy(Bitmap.Config.ARGB_8888, false)
                if (sw == null) {
                    if (!rawBitmap.isRecycled) rawBitmap.recycle()
                    return null
                }
                if (!rawBitmap.isRecycled) rawBitmap.recycle()
                sw
            } catch (_: Throwable) {
                if (!rawBitmap.isRecycled) rawBitmap.recycle()
                return null
            }
        } else {
            rawBitmap
        }

        val bytes = try {
            ByteArrayOutputStream().use { out ->
                val ok = bitmap.compress(Bitmap.CompressFormat.JPEG, 78, out)
                if (!ok) return null
                out.toByteArray()
            }
        } catch (_: Throwable) {
            return null
        } finally {
            if (!bitmap.isRecycled) bitmap.recycle()
        }
        if (bytes.isEmpty()) return null

        memoryCache.put(cacheKey, bytes)
        writeDiskCache(diskFile, bytes)
        return bytes
    }

    fun clearCache() {
        memoryCache.evictAll()
        synchronized(diskLock) {
            diskCacheDir.listFiles()?.forEach { f ->
                if (f.isFile) runCatching { f.delete() }
            }
        }
    }

    private fun resolveSafeLocalFile(uriString: String, uri: Uri): File {
        val scheme = uri.scheme
        val rawPath = when {
            scheme == null -> uriString
            scheme.equals("file", ignoreCase = true) -> uri.path ?: throw SecurityException("無効な file URI です")
            else -> throw SecurityException("許可されていない URI スキームです: $scheme")
        }
        return MediaPathPolicy.requireSafeLocalInput(
            candidate = File(rawPath),
            appPrivateDataRoot = File(context.applicationInfo.dataDir),
            allowedPrivateSubdirs = listOfNotNull(context.cacheDir, context.externalCacheDir),
        )
    }

    private fun decodeThumbnailBitmap(uriString: String, isVideo: Boolean, sizePx: Int): Bitmap? {
        val uri = Uri.parse(uriString)
        val isContentUri = uri.scheme.equals("content", ignoreCase = true)
        if (isContentUri) {
            MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
        }

        if (isContentUri && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                return context.contentResolver.loadThumbnail(uri, Size(sizePx, sizePx), null)
            } catch (_: Throwable) {
                // Fall through to manual decoder
            }
        }

        return if (isVideo) {
            decodeVideoFrame(uriString, uri, isContentUri, sizePx)
        } else {
            decodeImageThumbnail(uriString, uri, isContentUri, sizePx)
        }
    }

    private fun decodeVideoFrame(uriString: String, uri: Uri, isContentUri: Boolean, sizePx: Int): Bitmap? {
        val retriever = MediaMetadataRetriever()
        return try {
            if (isContentUri) {
                retriever.setDataSource(context, uri)
            } else {
                val safeFile = resolveSafeLocalFile(uriString, uri)
                retriever.setDataSource(safeFile.absolutePath)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                retriever.getScaledFrameAtTime(
                    0L,
                    MediaMetadataRetriever.OPTION_CLOSEST_SYNC,
                    sizePx,
                    sizePx,
                )
            } else {
                val raw = retriever.getFrameAtTime(0L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                raw?.let {
                    try {
                        scaleDownBitmap(it, sizePx)
                    } catch (t: Throwable) {
                        if (!it.isRecycled) it.recycle()
                        throw t
                    }
                }
            }
        } catch (_: Throwable) {
            null
        } finally {
            try {
                retriever.release()
            } catch (_: Throwable) {}
        }
    }

    private fun decodeImageThumbnail(uriString: String, uri: Uri, isContentUri: Boolean, sizePx: Int): Bitmap? {
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            openStream(uriString, uri, isContentUri)?.use { BitmapFactory.decodeStream(it, null, bounds) }

            val srcW = bounds.outWidth
            val srcH = bounds.outHeight
            if (srcW <= 0 || srcH <= 0) {
                // On API 28+ use software ImageDecoder for HEIC/AVIF; on API < 28 bail out safely
                // instead of attempting an unbounded full-resolution decode.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val src = if (isContentUri) {
                        ImageDecoder.createSource(context.contentResolver, uri)
                    } else {
                        ImageDecoder.createSource(resolveSafeLocalFile(uriString, uri))
                    }
                    return ImageDecoder.decodeBitmap(src) { decoder, info, _ ->
                        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                        val w = info.size.width
                        val h = info.size.height
                        val longest = maxOf(w, h)
                        if (w > 0 && h > 0 && longest > sizePx) {
                            val ratio = sizePx.toDouble() / longest.toDouble()
                            decoder.setTargetSize(
                                (w * ratio).toInt().coerceAtLeast(1),
                                (h * ratio).toInt().coerceAtLeast(1),
                            )
                        }
                    }
                }
                return null
            }

            var sampleSize = 1
            while (((srcW / sampleSize) > sizePx * 2 || (srcH / sampleSize) > sizePx * 2) &&
                sampleSize < (1 shl 20)
            ) {
                sampleSize *= 2
            }

            val opts = BitmapFactory.Options().apply {
                inSampleSize = sampleSize
                inPreferredConfig = Bitmap.Config.RGB_565
            }
            val decoded = openStream(uriString, uri, isContentUri)?.use {
                BitmapFactory.decodeStream(it, null, opts)
            } ?: return null

            val oriented = try {
                val orientation = try {
                    openStream(uriString, uri, isContentUri)?.use { stream ->
                        ExifInterface(stream).getAttributeInt(
                            ExifInterface.TAG_ORIENTATION,
                            ExifInterface.ORIENTATION_NORMAL,
                        )
                    } ?: ExifInterface.ORIENTATION_NORMAL
                } catch (_: Throwable) {
                    ExifInterface.ORIENTATION_NORMAL
                }
                applyExifTransform(decoded, orientation).also {
                    if (it !== decoded) decoded.recycle()
                }
            } catch (t: Throwable) {
                if (!decoded.isRecycled) decoded.recycle()
                throw t
            }
            try {
                scaleDownBitmap(oriented, sizePx)
            } catch (t: Throwable) {
                if (!oriented.isRecycled) oriented.recycle()
                throw t
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun openStream(uriString: String, uri: Uri, isContentUri: Boolean) = if (isContentUri) {
        MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
        context.contentResolver.openInputStream(uri)
    } else {
        resolveSafeLocalFile(uriString, uri).takeIf { it.exists() }?.inputStream()
    }

    private fun scaleDownBitmap(bitmap: Bitmap, maxDim: Int): Bitmap {
        val maxCurrent = maxOf(bitmap.width, bitmap.height)
        if (maxCurrent <= maxDim) return bitmap
        val ratio = maxDim.toFloat() / maxCurrent.toFloat()
        val w = (bitmap.width * ratio).toInt().coerceAtLeast(1)
        val h = (bitmap.height * ratio).toInt().coerceAtLeast(1)
        val scaled = Bitmap.createScaledBitmap(bitmap, w, h, true)
        if (scaled !== bitmap) bitmap.recycle()
        return scaled
    }

    private fun applyExifTransform(bitmap: Bitmap, orientation: Int): Bitmap {
        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.setScale(-1f, 1f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.setRotate(180f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> {
                matrix.setRotate(180f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.setRotate(90f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.setRotate(90f)
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.setRotate(-90f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.setRotate(-90f)
            else -> return bitmap
        }
        return Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
    }

    private fun writeDiskCache(target: File, bytes: ByteArray) {
        synchronized(diskLock) {
            val dir = target.parentFile?.apply { mkdirs() } ?: return
            val tmp = File(dir, "${target.name}.${System.nanoTime()}.tmp")
            try {
                tmp.writeBytes(bytes)
                if (!tmp.renameTo(target)) {
                    target.delete()
                    if (!tmp.renameTo(target)) {
                        tmp.delete()
                    }
                }
                trimDiskCacheIfNeeded()
            } catch (_: Throwable) {
                runCatching { tmp.delete() }
            }
        }
    }

    private fun trimDiskCacheIfNeeded() {
        val files = diskCacheDir.listFiles() ?: return
        val now = System.currentTimeMillis()
        // Reclaim stale .tmp files left behind by interrupted writes.
        for (f in files) {
            if (f.isFile && f.name.endsWith(".tmp")) {
                val lm = f.lastModified()
                if (lm > 0L && now - lm > STALE_TMP_MS) {
                    runCatching { f.delete() }
                }
            }
        }
        val entries = files
            .filter { it.isFile && !it.name.endsWith(".tmp") }
            .map { Triple(it, it.lastModified(), it.length()) }
        var total = entries.sumOf { it.third }
        if (total <= maxDiskCacheBytes) return
        val sorted = entries.sortedBy { it.second }
        for ((file, _, len) in sorted) {
            if (total <= maxDiskCacheBytes * 3 / 4) break
            if (file.delete()) {
                total -= len
            }
        }
    }

    private fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(Locale.ROOT, it) }.take(32)
    }
}
