package io.github.sc8z35a.daytool.media

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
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

/**
 * Memory- and disk-bounded asynchronous thumbnail generator for thousands of timeline clips.
 * Uses Android's ContentResolver.loadThumbnail on API 29+ (handles HEIC/EXIF/video natively)
 * with safe downsampled BitmapFactory/MediaMetadataRetriever fallbacks on API 24-28.
 */
class ThumbnailLoader(private val context: Context) {

    private val maxMemoryCacheBytes: Int = run {
        val maxHeap = Runtime.getRuntime().maxMemory()
        val sixteenth = (maxHeap / 16L).coerceAtMost(24L * 1024L * 1024L)
        sixteenth.coerceAtLeast(4L * 1024L * 1024L).toInt()
    }

    private val memoryCache = object : LruCache<String, ByteArray>(maxMemoryCacheBytes) {
        override fun sizeOf(key: String, value: ByteArray): Int = value.size
    }

    private val diskCacheDir: File by lazy {
        File(context.cacheDir, "daytool_thumbs").apply { mkdirs() }
    }

    private val maxDiskCacheBytes = 48L * 1024L * 1024L

    fun loadThumbnail(uriString: String, isVideo: Boolean, sizePx: Int): ByteArray? {
        // The full-screen image preview asks for 1280 px; the old 512 px cap made it blurry.
        val clampedSize = sizePx.coerceIn(64, 1600)
        val cacheKey = sha256("$uriString|$isVideo|$clampedSize")

        memoryCache.get(cacheKey)?.let { return it }

        val diskFile = File(diskCacheDir, "$cacheKey.jpg")
        if (diskFile.exists() && diskFile.length() > 0) {
            try {
                val bytes = diskFile.readBytes()
                diskFile.setLastModified(System.currentTimeMillis())
                memoryCache.put(cacheKey, bytes)
                return bytes
            } catch (_: Exception) {
                diskFile.delete()
            }
        }

        val bitmap = decodeThumbnailBitmap(uriString, isVideo, clampedSize) ?: return null
        val bytes = try {
            ByteArrayOutputStream().use { out ->
                bitmap.compress(Bitmap.CompressFormat.JPEG, 78, out)
                out.toByteArray()
            }
        } finally {
            bitmap.recycle()
        }

        memoryCache.put(cacheKey, bytes)
        writeDiskCache(diskFile, bytes)
        return bytes
    }

    fun clearCache() {
        memoryCache.evictAll()
        diskCacheDir.listFiles()?.forEach { it.delete() }
    }

    private fun decodeThumbnailBitmap(uriString: String, isVideo: Boolean, sizePx: Int): Bitmap? {
        val uri = Uri.parse(uriString)
        val isContentUri = uri.scheme.equals("content", ignoreCase = true)

        if (isContentUri && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                return context.contentResolver.loadThumbnail(uri, Size(sizePx, sizePx), null)
            } catch (_: Exception) {
                // Fall through to manual decoder
            }
        }

        return if (isVideo) {
            decodeVideoFrame(uri, isContentUri, sizePx)
        } else {
            decodeImageThumbnail(uri, isContentUri, sizePx)
        }
    }

    private val diskLock = Any()

    private fun requireSafeLocalFile(rawPath: String): File =
        MediaPathPolicy.requireSafeLocalInput(
            candidate = File(rawPath),
            appPrivateDataRoot = File(context.applicationInfo.dataDir),
            allowedPrivateSubdirs = listOfNotNull(context.cacheDir, context.externalCacheDir),
        )

    private fun decodeVideoFrame(uri: Uri, isContentUri: Boolean, sizePx: Int): Bitmap? {
        val retriever = MediaMetadataRetriever()
        return try {
            if (isContentUri) {
                retriever.setDataSource(context, uri)
            } else {
                val safeFile = requireSafeLocalFile(uri.path ?: uri.toString())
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
                raw?.let { scaleDownBitmap(it, sizePx) }
            }
        } catch (_: Exception) {
            null
        } finally {
            try {
                retriever.release()
            } catch (_: Exception) {}
        }
    }

    private fun decodeImageThumbnail(uri: Uri, isContentUri: Boolean, sizePx: Int): Bitmap? {
        var decoded: Bitmap? = null
        var oriented: Bitmap? = null
        return try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            openStream(uri, isContentUri)?.use { BitmapFactory.decodeStream(it, null, bounds) }

            val srcW = bounds.outWidth
            val srcH = bounds.outHeight
            var sampleSize = 1
            if (srcW > 0 && srcH > 0) {
                while ((srcW / sampleSize) > sizePx * 2 && (srcH / sampleSize) > sizePx * 2) {
                    sampleSize *= 2
                }
            }

            val opts = BitmapFactory.Options().apply {
                inSampleSize = sampleSize
                inPreferredConfig = Bitmap.Config.RGB_565
            }
            decoded = openStream(uri, isContentUri)?.use {
                BitmapFactory.decodeStream(it, null, opts)
            } ?: return null

            val orientation = try {
                openStream(uri, isContentUri)?.use { stream ->
                    ExifInterface(stream).getAttributeInt(
                        ExifInterface.TAG_ORIENTATION,
                        ExifInterface.ORIENTATION_NORMAL,
                    )
                } ?: ExifInterface.ORIENTATION_NORMAL
            } catch (_: Exception) {
                ExifInterface.ORIENTATION_NORMAL
            }

            oriented = applyExifTransform(decoded, orientation)
            if (oriented !== decoded) {
                decoded.recycle()
                decoded = null
            }
            val result = scaleDownBitmap(oriented, sizePx)
            oriented = null
            decoded = null
            result
        } catch (_: Exception) {
            if (oriented != null && !oriented.isRecycled) oriented.recycle()
            if (decoded != null && decoded !== oriented && !decoded.isRecycled) decoded.recycle()
            null
        }
    }

    private fun openStream(uri: Uri, isContentUri: Boolean) = if (isContentUri) {
        context.contentResolver.openInputStream(uri)
    } else {
        requireSafeLocalFile(uri.path ?: uri.toString()).takeIf { it.exists() && it.isFile }?.inputStream()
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
        val tmp = File(diskCacheDir, "${target.name}.${System.nanoTime()}.tmp")
        try {
            tmp.writeBytes(bytes)
            if (!tmp.renameTo(target)) {
                tmp.delete()
            } else {
                trimDiskCacheIfNeeded()
            }
        } catch (_: Exception) {
            tmp.delete()
        }
    }

    private fun trimDiskCacheIfNeeded() {
        synchronized(diskLock) {
            val files = diskCacheDir.listFiles()?.filter { it.isFile && !it.name.endsWith(".tmp") } ?: return
            var total = files.sumOf { it.length() }
            if (total <= maxDiskCacheBytes) return
            val sorted = files.sortedBy { it.lastModified() }
            for (file in sorted) {
                if (total <= maxDiskCacheBytes * 3 / 4) break
                val len = file.length()
                if (file.delete()) {
                    total -= len
                }
            }
        }
    }

    private fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(32)
    }
}
