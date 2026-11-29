package io.github.sc8z35a.daytool.media

import android.content.Context
import android.media.MediaMetadataRetriever
import android.media.MediaPlayer
import android.net.Uri
import android.os.Build
import android.view.Surface
import io.flutter.view.TextureRegistry
import java.util.concurrent.ConcurrentHashMap

/**
 * Zero-dependency GPU-accelerated video playback manager backed by Flutter's TextureRegistry
 * and Android's native MediaPlayer. Directly supports `content://` (SAF/MediaStore) and local files.
 */
class NativeVideoPlayerManager(
    private val context: Context,
    private val textureRegistry: TextureRegistry,
) {
    private data class PlayerEntry(
        val textureEntry: TextureRegistry.SurfaceTextureEntry,
        val surface: Surface,
        val player: MediaPlayer,
        var width: Int,
        var height: Int,
        var durationMs: Int,
    )

    private val players = ConcurrentHashMap<Long, PlayerEntry>()

    fun open(uriString: String): Map<String, Any> {
        val textureEntry = textureRegistry.createSurfaceTexture()
        val surfaceTexture = textureEntry.surfaceTexture()
        val surface = Surface(surfaceTexture)
        val player = MediaPlayer()

        try {
            val uri = Uri.parse(uriString)
            if (uri.scheme.equals("content", ignoreCase = true)) {
                player.setDataSource(context, uri)
            } else {
                player.setDataSource(uri.path ?: uriString)
            }
            player.setSurface(surface)
            player.prepare()

            var width = player.videoWidth
            var height = player.videoHeight
            val durationMs = player.duration.coerceAtLeast(0)

            // Adjust aspect ratio for video rotation metadata when MediaPlayer reports raw coded size
            val rotation = probeVideoRotation(uriString)
            if ((rotation == 90 || rotation == 270) && width > 0 && height > 0) {
                // Only swap if MediaPlayer returned raw landscape dimensions for a portrait-rotated clip
                // Note: SurfaceTexture applies transform matrix visually, so Flutter AspectRatio needs display W/H
                val tmp = width
                width = height
                height = tmp
            }

            if (width > 0 && height > 0) {
                surfaceTexture.setDefaultBufferSize(width, height)
            }

            val id = textureEntry.id()
            players[id] = PlayerEntry(
                textureEntry = textureEntry,
                surface = surface,
                player = player,
                width = width,
                height = height,
                durationMs = durationMs,
            )

            return mapOf(
                "textureId" to id,
                "width" to width,
                "height" to height,
                "durationMs" to durationMs,
            )
        } catch (t: Throwable) {
            try {
                player.release()
            } catch (_: Throwable) {}
            try {
                surface.release()
            } catch (_: Throwable) {}
            try {
                textureEntry.release()
            } catch (_: Throwable) {}
            throw t
        }
    }

    fun play(textureId: Long) {
        val entry = players[textureId] ?: return
        if (!entry.player.isPlaying) {
            entry.player.start()
        }
    }

    fun pause(textureId: Long) {
        val entry = players[textureId] ?: return
        if (entry.player.isPlaying) {
            entry.player.pause()
        }
    }

    fun seekTo(textureId: Long, positionMs: Int) {
        val entry = players[textureId] ?: return
        val clamped = positionMs.coerceIn(0, entry.durationMs.coerceAtLeast(0))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            entry.player.seekTo(clamped.toLong(), MediaPlayer.SEEK_CLOSEST)
        } else {
            entry.player.seekTo(clamped)
        }
    }

    fun setVolume(textureId: Long, volume: Float) {
        val entry = players[textureId] ?: return
        val v = volume.coerceIn(0f, 1f)
        entry.player.setVolume(v, v)
    }

    fun setLooping(textureId: Long, looping: Boolean) {
        val entry = players[textureId] ?: return
        entry.player.isLooping = looping
    }

    fun getStatus(textureId: Long): Map<String, Any> {
        val entry = players[textureId]
            ?: return mapOf("positionMs" to 0, "durationMs" to 0, "isPlaying" to false)
        return try {
            mapOf(
                "positionMs" to entry.player.currentPosition.coerceAtLeast(0),
                "durationMs" to entry.durationMs,
                "isPlaying" to entry.player.isPlaying,
            )
        } catch (_: Throwable) {
            mapOf("positionMs" to 0, "durationMs" to entry.durationMs, "isPlaying" to false)
        }
    }

    fun pauseAll() {
        for (entry in players.values) {
            try {
                if (entry.player.isPlaying) entry.player.pause()
            } catch (_: Throwable) {}
        }
    }

    fun dispose(textureId: Long) {
        val entry = players.remove(textureId) ?: return
        releaseEntry(entry)
    }

    fun disposeAll() {
        val all = players.values.toList()
        players.clear()
        for (entry in all) {
            releaseEntry(entry)
        }
    }

    private fun releaseEntry(entry: PlayerEntry) {
        try {
            if (entry.player.isPlaying) entry.player.stop()
        } catch (_: Throwable) {}
        try {
            entry.player.release()
        } catch (_: Throwable) {}
        try {
            entry.surface.release()
        } catch (_: Throwable) {}
        try {
            entry.textureEntry.release()
        } catch (_: Throwable) {}
    }

    private fun probeVideoRotation(uriString: String): Int {
        val retriever = MediaMetadataRetriever()
        return try {
            val uri = Uri.parse(uriString)
            if (uri.scheme.equals("content", ignoreCase = true)) {
                retriever.setDataSource(context, uri)
            } else {
                retriever.setDataSource(uri.path ?: uriString)
            }
            retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0
        } catch (_: Throwable) {
            0
        } finally {
            try {
                retriever.release()
            } catch (_: Throwable) {}
        }
    }
}
