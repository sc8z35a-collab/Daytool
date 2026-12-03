package io.github.sc8z35a.daytool.pass.internal

import android.content.Context
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.view.Surface
import androidx.annotation.OptIn
import androidx.media3.common.AudioAttributes
import androidx.media3.common.C
import androidx.media3.common.MediaItem
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.common.VideoSize
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import androidx.media3.exoplayer.DefaultRenderersFactory
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.mediacodec.MediaCodecInfo
import androidx.media3.exoplayer.mediacodec.MediaCodecSelector
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import io.flutter.view.TextureRegistry
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Media3 data source that decrypts the requested range in the Rust core (256 KiB chunks,
 * random access for seeking). No temporary file, no plaintext on disk.
 */
@OptIn(UnstableApi::class)
class PassEncryptedMediaDataSource(private val handle: Long) : BaseDataSource(/* isNetwork = */ false) {
    private var uri: Uri? = null
    private var position = 0L
    private var bytesRemaining = 0L
    private var opened = false

    override fun open(dataSpec: DataSpec): Long {
        if (handle <= 0L) {
            throw IOException("Invalid PASS media stream handle")
        }
        if (!PassNativeBridge.isAvailable) {
            throw IOException("PASS native library unavailable")
        }
        if (dataSpec.position < 0L) {
            throw androidx.media3.datasource.DataSourceException(PlaybackException.ERROR_CODE_IO_READ_POSITION_OUT_OF_RANGE)
        }
        if (dataSpec.length != C.LENGTH_UNSET.toLong() && dataSpec.length < 0L) {
            throw IOException("Invalid negative DataSpec length: ${dataSpec.length}")
        }
        transferInitializing(dataSpec)
        val size = try {
            PassNativeBridge.nativeMediaStreamSize(handle)
        } catch (t: Throwable) {
            throw IOException("PASS media stream unavailable", t)
        }
        if (size < 0) throw IOException("PASS media stream closed (vault locked)")
        val startPos = dataSpec.position
        if (startPos > size) {
            throw androidx.media3.datasource.DataSourceException(PlaybackException.ERROR_CODE_IO_READ_POSITION_OUT_OF_RANGE)
        }
        uri = dataSpec.uri
        position = startPos
        bytesRemaining = if (dataSpec.length != C.LENGTH_UNSET.toLong()) {
            minOf(dataSpec.length, size - position)
        } else {
            size - position
        }
        opened = true
        transferStarted(dataSpec)
        return bytesRemaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (!opened) throw IOException("PASS media data source is not open")
        if (handle <= 0L) throw IOException("Invalid PASS media stream handle")
        if (!PassNativeBridge.isAvailable) throw IOException("PASS native library unavailable")
        if (offset < 0 || length < 0 || offset > buffer.size - length) {
            throw IndexOutOfBoundsException("Invalid read range: offset=$offset length=$length size=${buffer.size}")
        }
        if (length == 0) return 0
        if (bytesRemaining <= 0L) return C.RESULT_END_OF_INPUT
        val toRead = minOf(length.toLong(), bytesRemaining).toInt()
        val n = try {
            PassNativeBridge.nativeDecryptMediaRange(handle, position, buffer, offset, toRead)
        } catch (t: Throwable) {
            throw IOException("PASS media read failed", t)
        }
        if (n < 0) throw IOException("PASS media stream closed (vault locked)")
        if (n == 0) return C.RESULT_END_OF_INPUT
        if (n > toRead) throw IOException("PASS media read returned $n > requested $toRead")
        position += n
        bytesRemaining -= n
        bytesTransferred(n)
        return n
    }

    override fun getUri(): Uri? = uri

    override fun close() {
        uri = null
        if (opened) {
            opened = false
            transferEnded()
        }
    }
}

/**
 * In-memory playback of an encrypted vault video on a Flutter texture (`SurfaceTexture`
 * under FLAG_SECURE):
 * - `ALLOW_CAPTURE_BY_NONE`: no app and not the system can record the audio;
 * - no `MediaSession`, no media notification, no AVRCP metadata;
 * - optional low-attack-surface mode: only AOSP software decoders
 *   (`softwareOnly && !vendor`), keeping vendor hardware codec drivers out of the path;
 * - starts muted (configurable); unmuting without a private output is confirmed in Dart;
 * - released synchronously by the instant lock.
 */
@OptIn(UnstableApi::class)
class PassVideoPlayer(
    private val context: Context,
    private val textures: TextureRegistry,
    private val emit: (Map<String, Any?>) -> Unit,
) {
    private class Entry(
        val player: ExoPlayer,
        val texture: TextureRegistry.SurfaceTextureEntry,
        val surface: Surface,
        val streamHandle: Long,
        val closeStream: (Long) -> Unit,
        val listener: Player.Listener,
        val released: AtomicBoolean = AtomicBoolean(false),
    )

    private val mainHandler = Handler(Looper.getMainLooper())
    private val entriesLock = Any()
    private val entries = HashMap<Long, Entry>()

    private fun runOnMain(block: () -> Unit) {
        if (Looper.myLooper() === Looper.getMainLooper()) {
            block()
        } else {
            mainHandler.post(block)
        }
    }

    fun open(streamHandle: Long, softwareOnly: Boolean, startMuted: Boolean, closeStream: (Long) -> Unit): Map<String, Any> {
        require(streamHandle > 0L) { "Invalid PASS media stream handle: $streamHandle" }
        val selector = MediaCodecSelector { mime, secure, tunneling ->
            val all: List<MediaCodecInfo> = MediaCodecSelector.DEFAULT.getDecoderInfos(mime, secure, tunneling)
            if (softwareOnly) {
                // Fail-closed: never fall back to vendor hardware decoders when softwareOnly is requested.
                val aosp = all.filter { it.softwareOnly && !it.vendor }
                aosp.ifEmpty { all.filter { it.softwareOnly } }
            } else {
                all
            }
        }
        val renderers = DefaultRenderersFactory(context)
            .setMediaCodecSelector(selector)
            .setEnableDecoderFallback(true)
        val attrs = AudioAttributes.Builder()
            .setUsage(C.USAGE_MEDIA)
            .setContentType(C.AUDIO_CONTENT_TYPE_MOVIE)
            .setAllowedCapturePolicy(C.ALLOW_CAPTURE_BY_NONE)
            .build()
        var player: ExoPlayer? = null
        var texture: TextureRegistry.SurfaceTextureEntry? = null
        var surface: Surface? = null
        try {
            val p = ExoPlayer.Builder(context, renderers)
                .setAudioAttributes(attrs, /* handleAudioFocus = */ false)
                .setHandleAudioBecomingNoisy(true)
                .build()
            player = p
            val tex = textures.createSurfaceTexture()
            texture = tex
            val surf = Surface(tex.surfaceTexture())
            surface = surf
            val id = tex.id()
            val released = AtomicBoolean(false)
            p.setVideoSurface(surf)
            p.volume = if (startMuted) 0f else 1f
            val source = ProgressiveMediaSource.Factory(DataSource.Factory { PassEncryptedMediaDataSource(streamHandle) })
                .createMediaSource(MediaItem.fromUri(Uri.parse("passvault://media/$streamHandle")))
            p.setMediaSource(source)
            val listener = object : Player.Listener {
                override fun onVideoSizeChanged(videoSize: VideoSize) {
                    if (released.get()) return
                    if (videoSize.width <= 0 || videoSize.height <= 0) return
                    try {
                        tex.surfaceTexture().setDefaultBufferSize(videoSize.width, videoSize.height)
                    } catch (_: Throwable) {
                        return
                    }
                    emit(
                        mapOf(
                            "type" to "videoSize",
                            "textureId" to id,
                            "width" to videoSize.width,
                            "height" to videoSize.height,
                            "rotation" to videoSize.unappliedRotationDegrees,
                        ),
                    )
                }

                override fun onPlaybackStateChanged(playbackState: Int) {
                    if (released.get()) return
                    emit(
                        mapOf(
                            "type" to "videoState",
                            "textureId" to id,
                            "state" to when (playbackState) {
                                Player.STATE_READY -> "ready"
                                Player.STATE_BUFFERING -> "buffering"
                                Player.STATE_ENDED -> "ended"
                                else -> "idle"
                            },
                            "durationMs" to p.duration.coerceAtLeast(0),
                        ),
                    )
                }

                override fun onPlayerError(error: PlaybackException) {
                    if (released.get()) return
                    emit(mapOf("type" to "videoError", "textureId" to id, "message" to (error.errorCodeName)))
                }

                override fun onIsPlayingChanged(isPlaying: Boolean) {
                    if (released.get()) return
                    emit(mapOf("type" to "videoPlaying", "textureId" to id, "playing" to isPlaying))
                }
            }
            p.addListener(listener)
            p.prepare()
            synchronized(entriesLock) {
                entries[id] = Entry(p, tex, surf, streamHandle, closeStream, listener, released)
            }
            return mapOf("textureId" to id, "muted" to startMuted)
        } catch (t: Throwable) {
            try {
                player?.clearVideoSurface()
            } catch (_: Throwable) {}
            try {
                player?.release()
            } catch (_: Throwable) {}
            try {
                surface?.release()
            } catch (_: Throwable) {}
            try {
                texture?.release()
            } catch (_: Throwable) {}
            throw t
        }
    }

    fun play(id: Long) {
        val e = synchronized(entriesLock) { entries[id] } ?: return
        if (e.released.get()) return
        try {
            e.player.play()
        } catch (_: Throwable) {}
    }

    fun pause(id: Long) {
        val e = synchronized(entriesLock) { entries[id] } ?: return
        if (e.released.get()) return
        try {
            e.player.pause()
        } catch (_: Throwable) {}
    }

    fun seekTo(id: Long, ms: Long) {
        val e = synchronized(entriesLock) { entries[id] } ?: return
        if (e.released.get()) return
        try {
            e.player.seekTo(ms.coerceAtLeast(0))
        } catch (_: Throwable) {}
    }

    fun setMuted(id: Long, muted: Boolean) {
        val e = synchronized(entriesLock) { entries[id] } ?: return
        if (e.released.get()) return
        try {
            e.player.volume = if (muted) 0f else 1f
        } catch (_: Throwable) {}
    }

    fun status(id: Long): Map<String, Any> {
        val e = synchronized(entriesLock) { entries[id] } ?: return mapOf("open" to false)
        if (e.released.get()) return mapOf("open" to false)
        return try {
            val p = e.player
            mapOf(
                "open" to true,
                "positionMs" to p.currentPosition.coerceAtLeast(0),
                "durationMs" to p.duration.coerceAtLeast(0),
                "playing" to p.isPlaying,
                "muted" to (p.volume == 0f),
            )
        } catch (_: Throwable) {
            mapOf("open" to false)
        }
    }

    /** Audio leak risk (headset removed / becoming noisy): pause and mute everything. */
    fun pauseAndMuteAll() {
        val snapshot = synchronized(entriesLock) { entries.values.toList() }
        runOnMain {
            for (e in snapshot) {
                if (e.released.get()) continue
                try {
                    e.player.pause()
                } catch (_: Throwable) {}
                try {
                    e.player.volume = 0f
                } catch (_: Throwable) {}
            }
        }
    }

    fun dispose(id: Long) {
        val e = synchronized(entriesLock) { entries.remove(id) } ?: return
        release(e)
    }

    /** Synchronous stream close + main-looper ExoPlayer/Surface/Texture release used by instant lock. */
    fun disposeAll() {
        val all = synchronized(entriesLock) {
            entries.values.toList().also { entries.clear() }
        }
        all.forEach { release(it) }
    }

    fun isOpen(): Boolean = synchronized(entriesLock) { entries.isNotEmpty() }

    private fun release(e: Entry) {
        if (!e.released.compareAndSet(false, true)) return
        // Immediately revoke native decrypted stream handle even from background threads.
        try {
            e.closeStream(e.streamHandle)
        } catch (_: Throwable) {}
        // ExoPlayer, Surface, and Flutter SurfaceTextureEntry must be torn down on the main looper.
        runOnMain {
            try {
                e.player.removeListener(e.listener)
            } catch (_: Throwable) {}
            try {
                e.player.stop()
            } catch (_: Throwable) {}
            try {
                e.player.clearVideoSurface()
            } catch (_: Throwable) {}
            try {
                e.player.release()
            } catch (_: Throwable) {}
            try {
                e.surface.release()
            } catch (_: Throwable) {}
            try {
                e.texture.release()
            } catch (_: Throwable) {}
        }
    }
}
