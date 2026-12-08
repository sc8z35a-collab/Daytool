package io.github.sc8z35a.daytool.media

import android.app.Service
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ColorSpace
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.media.MediaFormat
import android.media.MediaMetadataRetriever
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import androidx.exifinterface.media.ExifInterface
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Secua Z2 L13 (Tier-1 Disposable Zero-Privilege Sandbox, Novel Idea #2 / Q21:A).
 *
 * Runs inside an Android `android:isolatedProcess="true"` service (`exported="false"`).
 * The OS assigns an ephemeral isolated UID with ZERO permissions, ZERO access to
 * AndroidKeyStore, ZERO access to `/data/data/...` (Bucket PASS vault, encrypted SQLite DB,
 * session tokens), ZERO network access, and ZERO external storage access.
 *
 * Untrusted user media enters ONLY via a read-only [ParcelFileDescriptor] passed over
 * Binder IPC, and pre-decoded 8-bit sRGB PNG output leaves ONLY via a write-only
 * [ParcelFileDescriptor]. Even a native parser RCE in EXIF/HEIC/AVIF/MP4 metadata parsing
 * cannot read secrets or persist across jobs.
 */
class MediaIsolatedWorkerService : Service() {

    companion object {
        const val MSG_PROBE_VIDEO = 1001
        const val MSG_PROBE_IMAGE = 1002
        const val MSG_PREDECODE_IMAGE = 1003

        const val EXTRA_INPUT_FD = "input_fd"
        const val EXTRA_OUTPUT_FD = "output_fd"
        const val EXTRA_MAX_DIMENSION = "max_dimension"

        const val RESULT_OK = "ok"
        const val RESULT_ERROR = "error"
        const val RESULT_WIDTH = "width"
        const val RESULT_HEIGHT = "height"
        const val RESULT_DURATION_MS = "duration_ms"
        const val RESULT_HAS_AUDIO = "has_audio"
        const val RESULT_ROTATION = "rotation"
        const val RESULT_EXIF_ORIENTATION = "exif_orientation"
        const val RESULT_IS_HDR = "is_hdr"
        private const val MAX_PREDECODE_DIMENSION = 8192
        internal const val MAX_ISOLATED_IMAGE_BYTES = 128 * 1024 * 1024

        internal fun normalizeRotationDegrees(raw: Int): Int = ((raw % 360) + 360) % 360
    }

    private lateinit var workerThread: HandlerThread
    private lateinit var incomingHandler: IncomingHandler
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        workerThread = HandlerThread("daytool-isolated-media").apply { start() }
        incomingHandler = IncomingHandler(workerThread.looper)
        messenger = Messenger(incomingHandler)
    }

    override fun onBind(intent: android.content.Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        if (::incomingHandler.isInitialized) {
            incomingHandler.removeCallbacksAndMessages(null)
        }
        if (::workerThread.isInitialized) {
            workerThread.quitSafely()
        }
        super.onDestroy()
    }

    private class IncomingHandler(looper: Looper) : Handler(looper) {
        override fun handleMessage(msg: Message) {
            val data = msg.data ?: Bundle()
            val replyTo = msg.replyTo
            if (replyTo == null) {
                closeQuietly(getFd(data, EXTRA_INPUT_FD))
                closeQuietly(getFd(data, EXTRA_OUTPUT_FD))
                return
            }
            val response = Bundle()
            try {
                when (msg.what) {
                    MSG_PROBE_VIDEO -> {
                        closeQuietly(getFd(data, EXTRA_OUTPUT_FD))
                        handleProbeVideo(data, response)
                    }
                    MSG_PROBE_IMAGE -> {
                        closeQuietly(getFd(data, EXTRA_OUTPUT_FD))
                        handleProbeImage(data, response)
                    }
                    MSG_PREDECODE_IMAGE -> handlePredecodeImage(data, response)
                    else -> {
                        closeQuietly(getFd(data, EXTRA_INPUT_FD))
                        closeQuietly(getFd(data, EXTRA_OUTPUT_FD))
                        response.putBoolean(RESULT_OK, false)
                        response.putString(RESULT_ERROR, "unknown_op")
                    }
                }
            } catch (t: Throwable) {
                response.putBoolean(RESULT_OK, false)
                response.putString(RESULT_ERROR, "${t.javaClass.simpleName}: ${t.message ?: "error"}")
            }
            try {
                val reply = Message.obtain(null, msg.what).apply { this.data = response }
                replyTo.send(reply)
            } catch (_: Throwable) {}
        }

        private fun closeQuietly(pfd: ParcelFileDescriptor?) {
            try {
                pfd?.close()
            } catch (_: Throwable) {}
        }

        private fun getFd(bundle: Bundle, key: String): ParcelFileDescriptor? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                bundle.getParcelable(key, ParcelFileDescriptor::class.java)
            } else {
                @Suppress("DEPRECATION")
                bundle.getParcelable(key)
            }

        private fun handleProbeVideo(data: Bundle, out: Bundle) {
            val pfd = getFd(data, EXTRA_INPUT_FD)
                ?: throw IllegalArgumentException("missing input_fd")
            pfd.use { fd ->
                val retriever = MediaMetadataRetriever()
                try {
                    retriever.setDataSource(fd.fileDescriptor)
                    val rawW = (retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)
                        ?.toIntOrNull() ?: 0).coerceAtLeast(0)
                    val rawH = (retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)
                        ?.toIntOrNull() ?: 0).coerceAtLeast(0)
                    val rot = normalizeRotationDegrees(
                        retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)
                            ?.toIntOrNull() ?: 0,
                    )
                    val durMs = (retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
                        ?.toLongOrNull() ?: 0L).coerceAtLeast(0L)
                    val audioMeta = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_HAS_AUDIO)
                    val hasAudio = audioMeta != null && audioMeta.equals("yes", ignoreCase = true)
                    var isHdr = false
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        val colorTransfer = retriever
                            .extractMetadata(MediaMetadataRetriever.METADATA_KEY_COLOR_TRANSFER)
                            ?.toIntOrNull()
                        val colorStandard = retriever
                            .extractMetadata(MediaMetadataRetriever.METADATA_KEY_COLOR_STANDARD)
                            ?.toIntOrNull()
                        if (colorTransfer == MediaFormat.COLOR_TRANSFER_ST2084 ||
                            colorTransfer == MediaFormat.COLOR_TRANSFER_HLG ||
                            colorStandard == MediaFormat.COLOR_STANDARD_BT2020
                        ) {
                            isHdr = true
                        }
                    }
                    val (w, h) = if ((rot == 90 || rot == 270) && rawW > 0 && rawH > 0) rawH to rawW else rawW to rawH
                    out.putBoolean(RESULT_OK, true)
                    out.putInt(RESULT_WIDTH, w)
                    out.putInt(RESULT_HEIGHT, h)
                    out.putLong(RESULT_DURATION_MS, durMs)
                    out.putBoolean(RESULT_HAS_AUDIO, hasAudio)
                    out.putInt(RESULT_ROTATION, rot)
                    out.putBoolean(RESULT_IS_HDR, isHdr)
                } finally {
                    try {
                        retriever.release()
                    } catch (_: Throwable) {}
                }
            }
        }

        private fun handleProbeImage(data: Bundle, out: Bundle) {
            val pfd = getFd(data, EXTRA_INPUT_FD)
                ?: throw IllegalArgumentException("missing input_fd")
            pfd.use { fd ->
                var orientation = ExifInterface.ORIENTATION_NORMAL
                try {
                    ParcelFileDescriptor.dup(fd.fileDescriptor).use { exifDup ->
                        FileInputStream(exifDup.fileDescriptor).use { fis ->
                            try {
                                fis.channel.position(0L)
                            } catch (_: Throwable) {}
                            orientation = ExifInterface(fis).getAttributeInt(
                                ExifInterface.TAG_ORIENTATION,
                                ExifInterface.ORIENTATION_NORMAL,
                            )
                        }
                    }
                } catch (_: Throwable) {}

                val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                try {
                    ParcelFileDescriptor.dup(fd.fileDescriptor).use { dup ->
                        FileInputStream(dup.fileDescriptor).use { fis ->
                            try {
                                fis.channel.position(0L)
                            } catch (_: Throwable) {}
                            BitmapFactory.decodeStream(fis, null, opts)
                        }
                    }
                } catch (_: Throwable) {}

                var w = opts.outWidth.coerceAtLeast(0)
                var h = opts.outHeight.coerceAtLeast(0)
                var decodedViaImageDecoder = false

                // Keep HEIC/AVIF header probing inside the isolated sandbox on API 28+ instead of
                // forcing MediaPickerHandler to fall back to in-process ImageDecoder.
                if ((w == 0 || h == 0) && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    try {
                        val bytes = ParcelFileDescriptor.dup(fd.fileDescriptor).use { dup ->
                            FileInputStream(dup.fileDescriptor).use { fis ->
                                try {
                                    fis.channel.position(0L)
                                } catch (_: Throwable) {}
                                readBounded(fis, MAX_ISOLATED_IMAGE_BYTES)
                            }
                        }
                        val src = ImageDecoder.createSource(java.nio.ByteBuffer.wrap(bytes))
                        val bmp = ImageDecoder.decodeBitmap(src) { decoder, info, _ ->
                            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                            w = info.size.width.coerceAtLeast(0)
                            h = info.size.height.coerceAtLeast(0)
                            decoder.setTargetSize(1, 1)
                        }
                        try {
                            decodedViaImageDecoder = w > 0 && h > 0
                        } finally {
                            if (!bmp.isRecycled) bmp.recycle()
                        }
                    } catch (_: Throwable) {}
                }

                val rot = when (orientation) {
                    ExifInterface.ORIENTATION_ROTATE_90, ExifInterface.ORIENTATION_TRANSPOSE -> 90
                    ExifInterface.ORIENTATION_ROTATE_180, ExifInterface.ORIENTATION_FLIP_VERTICAL -> 180
                    ExifInterface.ORIENTATION_ROTATE_270, ExifInterface.ORIENTATION_TRANSVERSE -> 270
                    else -> 0
                }
                if (!decodedViaImageDecoder && (rot == 90 || rot == 270) && w > 0 && h > 0) {
                    val tmp = w
                    w = h
                    h = tmp
                }
                val ok = w > 0 && h > 0
                out.putBoolean(RESULT_OK, ok)
                if (!ok) {
                    out.putString(RESULT_ERROR, "isolated image bounds decode returned 0x0")
                }
                out.putInt(RESULT_WIDTH, w)
                out.putInt(RESULT_HEIGHT, h)
                out.putInt(RESULT_ROTATION, rot)
                out.putInt(RESULT_EXIF_ORIENTATION, orientation)
            }
        }

        private fun readBounded(fis: FileInputStream, maxBytes: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                if (n > maxBytes - total) {
                    throw IllegalArgumentException("isolated image input exceeds ${maxBytes / (1024 * 1024)} MiB cap")
                }
                total += n
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }

        private fun handlePredecodeImage(data: Bundle, out: Bundle) {
            val inPfd = getFd(data, EXTRA_INPUT_FD)
            val outPfd = getFd(data, EXTRA_OUTPUT_FD)
            if (inPfd == null || outPfd == null) {
                closeQuietly(inPfd)
                closeQuietly(outPfd)
                throw IllegalArgumentException(if (inPfd == null) "missing input_fd" else "missing output_fd")
            }
            val requestedCap = data.getInt(EXTRA_MAX_DIMENSION, 0).takeIf { it > 0 }
            val effectiveCap = (requestedCap ?: MAX_PREDECODE_DIMENSION).coerceIn(2, MAX_PREDECODE_DIMENSION)

            inPfd.use { inputFd ->
                outPfd.use { outputFd ->
                    // Dup the PFD before wrapping in FileInputStream so closing the stream never
                    // triggers Android 11+ fdsan double-close SIGABRT on inputFd.
                    val bytes = ParcelFileDescriptor.dup(inputFd.fileDescriptor).use { dupIn ->
                        FileInputStream(dupIn.fileDescriptor).use { fis ->
                            try {
                                fis.channel.position(0L)
                            } catch (_: Throwable) {}
                            readBounded(fis, MAX_ISOLATED_IMAGE_BYTES)
                        }
                    }
                    val bitmap: Bitmap = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        val source = ImageDecoder.createSource(java.nio.ByteBuffer.wrap(bytes))
                        ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
                            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                            decoder.setTargetColorSpace(ColorSpace.get(ColorSpace.Named.SRGB))
                            val w = info.size.width
                            val h = info.size.height
                            val longest = maxOf(w, h)
                            if (w > 0 && h > 0 && longest > effectiveCap) {
                                val scale = effectiveCap.toDouble() / longest.toDouble()
                                decoder.setTargetSize(
                                    (w * scale).toInt().coerceAtLeast(2),
                                    (h * scale).toInt().coerceAtLeast(2),
                                )
                            }
                        }
                    } else {
                        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
                        val decodeOpts = BitmapFactory.Options()
                        if (bounds.outWidth > 0 && bounds.outHeight > 0) {
                            var sample = 1
                            var longest = maxOf(bounds.outWidth, bounds.outHeight)
                            while (longest / 2 >= effectiveCap && sample < (1 shl 20)) {
                                sample *= 2
                                longest /= 2
                            }
                            decodeOpts.inSampleSize = sample
                        }
                        val raw = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts)
                            ?: throw IllegalStateException("isolated image decode failed")
                        val rotated = try {
                            val orientation = try {
                                ExifInterface(bytes.inputStream()).getAttributeInt(
                                    ExifInterface.TAG_ORIENTATION,
                                    ExifInterface.ORIENTATION_NORMAL,
                                )
                            } catch (_: Throwable) {
                                ExifInterface.ORIENTATION_NORMAL
                            }
                            applyExifOrientation(raw, orientation).also {
                                if (it !== raw) raw.recycle()
                            }
                        } catch (t: Throwable) {
                            if (!raw.isRecycled) raw.recycle()
                            throw t
                        }
                        val rotLongest = maxOf(rotated.width, rotated.height)
                        if (rotLongest > effectiveCap) {
                            try {
                                val scale = effectiveCap.toDouble() / rotLongest.toDouble()
                                val scaled = Bitmap.createScaledBitmap(
                                    rotated,
                                    (rotated.width * scale).toInt().coerceAtLeast(2),
                                    (rotated.height * scale).toInt().coerceAtLeast(2),
                                    true,
                                )
                                if (scaled !== rotated) rotated.recycle()
                                scaled
                            } catch (t: Throwable) {
                                if (!rotated.isRecycled) rotated.recycle()
                                throw t
                            }
                        } else {
                            rotated
                        }
                    }
                    try {
                        val compressed = ParcelFileDescriptor.dup(outputFd.fileDescriptor).use { dupOut ->
                            FileOutputStream(dupOut.fileDescriptor).use { fos ->
                                val ok = bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
                                fos.flush()
                                try {
                                    fos.fd.sync()
                                } catch (_: Throwable) {}
                                ok
                            }
                        }
                        if (!compressed) {
                            throw IllegalStateException("isolated PNG compression failed")
                        }
                        out.putBoolean(RESULT_OK, true)
                        out.putInt(RESULT_WIDTH, bitmap.width)
                        out.putInt(RESULT_HEIGHT, bitmap.height)
                    } finally {
                        if (!bitmap.isRecycled) bitmap.recycle()
                    }
                }
            }
        }

        private fun applyExifOrientation(bitmap: Bitmap, orientation: Int): Bitmap {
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
    }
}
