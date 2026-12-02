package io.github.sc8z35a.daytool.pass.internal

import android.content.Context
import android.net.Uri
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
        if (dataSpec.position < 0L) {
            throw androidx.media3.datasource.DataSourceException(PlaybackException.ERROR_CODE_IO_READ_POSITION_OUT_OF_RANGE)
        }
        if (dataSpec.length != C.LENGTH_UNSET.toLong() && dataSpec.length < 0L) {
            throw IOException("Invalid negative DataSpec length: ${dataSpec.length}")
        }
        uri = dataSpec.uri
        transferInitializing(dataSpec)
        val size = PassNativeBridge.nativeMediaStreamSize(handle)
        if (size < 0) throw IOException("PASS media stream closed (vault locked)")
        position = dataSpec.position
        if (position > size) {
            throw androidx.media3.datasource.DataSourceException(PlaybackException.ERROR_CODE_IO_READ_POSITION_OUT_OF_RANGE)
        }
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
        if (offset < 0 || length < 0 || offset > buffer.size - length) {
            throw IndexOutOfBoundsException("Invalid read range: offset=$offset length=$length size=${buffer.size}")
        }
        if (length == 0) return 0
        if (bytesRemaining == 0L) return C.RESULT_END_OF_INPUT
        val toRead = minOf(length.toLong(), bytesRemaining).toInt()
        val n = PassNativeBridge.nativeDecryptMediaRange(handle, position, buffer, offset, toRead)
        if (n < 0) throw IOException("PASS media stream closed (vault locked)")
        if (n == 0) return C.RESULT_END_OF_INPUT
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
    )

    private val entriesLock = Any()
    private val entries = HashMap<Long, Entry>()

    fun open(streamHandle: Long, softwareOnly: Boolean, startMuted: Boolean, closeStream: (Long) -> Unit): Map<String, Any> {
        val selector = MediaCodecSelector { mime, secure, tunneling ->
            val all: List<MediaCodecInfo> = MediaCodecSelector.DEFAULT.getDecoderInfos(mime, secure, tunneling)
            if (softwareOnly) {
                val aosp = all.filter { it.softwareOnly && !it.vendor }
                aosp.ifEmpty { all }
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
            p.setVideoSurface(surf)
            p.volume = if (startMuted) 0f else 1f
            val source = ProgressiveMediaSource.Factory(DataSource.Factory { PassEncryptedMediaDataSource(streamHandle) })
                .createMediaSource(MediaItem.fromUri(Uri.parse("passvault://media/$streamHandle")))
            p.setMediaSource(source)
            p.addListener(object : Player.Listener {
                override fun onVideoSizeChanged(videoSize: VideoSize) {
                    tex.surfaceTexture().setDefaultBufferSize(videoSize.width.coerceAtLeast(1), videoSize.height.coerceAtLeast(1))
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
                    emit(mapOf("type" to "videoError", "textureId" to id, "message" to (error.errorCodeName)))
                }

                override fun onIsPlayingChanged(isPlaying: Boolean) {
                    emit(mapOf("type" to "videoPlaying", "textureId" to id, "playing" to isPlaying))
                }
            })
            p.prepare()
            synchronized(entriesLock) {
                entries[id] = Entry(p, tex, surf, streamHandle, closeStream)
            }
            return mapOf("textureId" to id, "muted" to startMuted)
        } catch (t: Throwable) {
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
        synchronized(entriesLock) { entries[id]?.player }?.play()
    }

    fun pause(id: Long) {
        synchronized(entriesLock) { entries[id]?.player }?.pause()
    }

    fun seekTo(id: Long, ms: Long) {
        synchronized(entriesLock) { entries[id]?.player }?.seekTo(ms.coerceAtLeast(0))
    }

    fun setMuted(id: Long, muted: Boolean) {
        synchronized(entriesLock) { entries[id]?.player }?.volume = if (muted) 0f else 1f
    }

    fun status(id: Long): Map<String, Any> {
        val p = synchronized(entriesLock) { entries[id]?.player } ?: return mapOf("open" to false)
        return mapOf(
            "open" to true,
            "positionMs" to p.currentPosition.coerceAtLeast(0),
            "durationMs" to p.duration.coerceAtLeast(0),
            "playing" to p.isPlaying,
            "muted" to (p.volume == 0f),
        )
    }

    /** Audio leak risk (headset removed / becoming noisy): pause and mute everything. */
    fun pauseAndMuteAll() {
        val snapshot = synchronized(entriesLock) { entries.values.toList() }
        for (e in snapshot) {
            e.player.pause()
            e.player.volume = 0f
        }
    }

    fun dispose(id: Long) {
        val e = synchronized(entriesLock) { entries.remove(id) } ?: return
        release(e)
    }

    /** Synchronous release used by the instant lock. */
    fun disposeAll() {
        val all = synchronized(entriesLock) {
            entries.values.toList().also { entries.clear() }
        }
        all.forEach { release(it) }
    }

    fun isOpen(): Boolean = synchronized(entriesLock) { entries.isNotEmpty() }

    private fun release(e: Entry) {
        try {
            e.player.stop()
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
        try {
            e.closeStream(e.streamHandle)
        } catch (_: Throwable) {}
    }
}
