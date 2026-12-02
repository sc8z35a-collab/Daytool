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
        val rotation = try {
            when (ExifInterface(file.path).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)) {
                ExifInterface.ORIENTATION_ROTATE_90 -> 90f
                ExifInterface.ORIENTATION_ROTATE_180 -> 180f
                ExifInterface.ORIENTATION_ROTATE_270 -> 270f
                else -> 0f
            }
        } catch (_: Throwable) {
            0f
        }
        val thumb = encode(decoded, rotation)
        val (dw, dh) = if (rotation == 90f || rotation == 270f) h to w else w to h
        return Probe(thumb, dw, dh, 0)
    }

    private fun video(file: File): Probe {
        val r = MediaMetadataRetriever()
        try {
            r.setDataSource(file.path)
            val w = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull() ?: 0
            val h = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull() ?: 0
            val rot = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0
            val dur = r.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0
            val frame = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                r.getScaledFrameAtTime(1_000_000, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, MAX_EDGE, MAX_EDGE)
            } else {
                r.getFrameAtTime(1_000_000, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
            }
            val (dw, dh) = if (rot == 90 || rot == 270) h to w else w to h
            return Probe(frame?.let { encode(it, 0f) }, dw, dh, dur)
        } finally {
            try {
                r.release()
            } catch (_: Throwable) {}
        }
    }

    private fun encode(src: Bitmap, rotation: Float): ByteArray? {
        var out: Bitmap? = null
        try {
            val maxDim = maxOf(src.width, src.height)
            if (src.width <= 0 || src.height <= 0 || maxDim <= 0) return null
            val scale = minOf(1f, MAX_EDGE.toFloat() / maxDim)
            val m = Matrix().apply {
                postScale(scale, scale)
                if (rotation != 0f) postRotate(rotation)
            }
            out = Bitmap.createBitmap(src, 0, 0, src.width, src.height, m, true)
            val buf = ByteArrayOutputStream()
            if (!out.compress(Bitmap.CompressFormat.JPEG, 80, buf)) return null
            return buf.toByteArray()
        } finally {
            if (out != null && out !== src && !out.isRecycled) out.recycle()
            if (!src.isRecycled) src.recycle()
        }
    }
}
