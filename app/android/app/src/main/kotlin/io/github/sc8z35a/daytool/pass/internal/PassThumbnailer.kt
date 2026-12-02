package io.github.sc8z35a.daytool.pass.internal

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.MediaMetadataRetriever
import android.os.Build
import androidx.exifinterface.media.ExifInterface
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * Small JPEG thumbnails and basic dimensions of a file being imported, decoded in memory
 * only (no OS thumbnail cache, nothing written to disk). The thumbnail is a fresh JPEG:
 * no metadata of the original survives in it. It is encrypted by the Rust core.
 */
object PassThumbnailer {
    private const val MAX_EDGE = 384

    data class Probe(val thumbnail: ByteArray?, val width: Int, val height: Int, val durationMs: Long)

    fun probe(file: File, kind: String): Probe = try {
        when (kind) {
            "jpeg", "png" -> image(file)
            "mp4", "mov" -> video(file)
            else -> Probe(null, 0, 0, 0)
        }
    } catch (_: Throwable) {
        Probe(null, 0, 0, 0)
    }

    private class WipingByteArrayOutputStream : ByteArrayOutputStream() {
        fun wipe() {
            buf.fill(0)
            count = 0
        }
    }

    internal fun videoSampleTimeUs(durationMs: Long): Long {
        if (durationMs <= 0L) return 0L
        val halfUs = (durationMs.coerceAtMost(Long.MAX_VALUE / 1000L) * 1000L) / 2L
        return minOf(1_000_000L, halfUs)
    }

    internal fun exifSwapsDimensions(orientation: Int): Boolean = when (orientation) {
        ExifInterface.ORIENTATION_ROTATE_90,
        ExifInterface.ORIENTATION_ROTATE_270,
        ExifInterface.ORIENTATION_TRANSPOSE,
        ExifInterface.ORIENTATION_TRANSVERSE,
        -> true
        else -> false
    }

    private fun image(file: File): Probe {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.path, bounds)
        val w = bounds.outWidth
        val h = bounds.outHeight
        if (w <= 0 || h <= 0) return Probe(null, 0, 0, 0)
        var sample = 1
        while (sample <= (Int.MAX_VALUE / 2) && (w / (sample * 2) >= MAX_EDGE || h / (sample * 2) >= MAX_EDGE)) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        val decoded = BitmapFactory.decodeFile(file.path, opts) ?: return Probe(null, w, h, 0)
        val orientation = try {
            ExifInterface(file.path).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
        } catch (_: Throwable) {
            ExifInterface.ORIENTATION_NORMAL
        }
        val thumb = encode(decoded, orientation)
        val (dw, dh) = if (exifSwapsDimensions(orientation)) h to w else w to h
        return Probe(thumb, dw, dh, 0)
    }

    private fun video(file: File): Probe {
        val r = MediaMetadataRetriever()
        try {
            r.setDataSource(file.path)
            val w = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull()?.coerceAtLeast(0) ?: 0
            val h = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull()?.coerceAtLeast(0) ?: 0
            val rawRot = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0
            val rot = ((rawRot % 360) + 360) % 360
            val dur = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
            val sampleUs = videoSampleTimeUs(dur)
            fun grabFrame(timeUs: Long): Bitmap? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                r.getScaledFrameAtTime(timeUs, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, MAX_EDGE, MAX_EDGE)
            } else {
                r.getFrameAtTime(timeUs, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
            }
            val frame = grabFrame(sampleUs) ?: if (sampleUs != 0L) grabFrame(0L) else null
            val (dw, dh) = if (rot == 90 || rot == 270) h to w else w to h
            return Probe(frame?.let { encode(it, ExifInterface.ORIENTATION_NORMAL) }, dw, dh, dur)
        } finally {
            try {
                r.release()
            } catch (_: Throwable) {}
        }
    }

    private fun encode(src: Bitmap, exifOrientation: Int): ByteArray? {
        var out: Bitmap? = null
        val buf = WipingByteArrayOutputStream()
        try {
            val maxDim = maxOf(src.width, src.height)
            if (src.width <= 0 || src.height <= 0 || maxDim <= 0) return null
            val rawScale = minOf(1f, MAX_EDGE.toFloat() / maxDim)
            val minSafeScale = 1f / minOf(src.width, src.height).toFloat()
            val scale = maxOf(rawScale, minSafeScale).coerceAtMost(1f)
            val m = Matrix().apply {
                postScale(scale, scale)
                when (exifOrientation) {
                    ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> postScale(-1f, 1f)
                    ExifInterface.ORIENTATION_ROTATE_180 -> postRotate(180f)
                    ExifInterface.ORIENTATION_FLIP_VERTICAL -> postScale(1f, -1f)
                    ExifInterface.ORIENTATION_TRANSPOSE -> {
                        postRotate(90f)
                        postScale(-1f, 1f)
                    }
                    ExifInterface.ORIENTATION_ROTATE_90 -> postRotate(90f)
                    ExifInterface.ORIENTATION_TRANSVERSE -> {
                        postRotate(270f)
                        postScale(-1f, 1f)
                    }
                    ExifInterface.ORIENTATION_ROTATE_270 -> postRotate(270f)
                }
            }
            out = Bitmap.createBitmap(src, 0, 0, src.width, src.height, m, true)
            if (!out.compress(Bitmap.CompressFormat.JPEG, 80, buf)) return null
            return buf.toByteArray()
        } catch (_: Throwable) {
            return null
        } finally {
            buf.wipe()
            if (out != null && out !== src && !out.isRecycled) out.recycle()
            if (!src.isRecycled) src.recycle()
        }
    }
}
