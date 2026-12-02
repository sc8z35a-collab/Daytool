package io.github.sc8z35a.daytool.media

import android.content.Context
import android.media.MediaMetadataRetriever
import android.media.MediaPlayer
import android.net.Uri
import android.os.Build
import android.view.Surface
import io.flutter.view.TextureRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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

    /** A decoder that is ready to play but not yet attached to a Flutter texture. */
    private class Prepared(
        val player: MediaPlayer,
        val width: Int,
        val height: Int,
        val durationMs: Int,
    ) {
        /** Set on the main thread once a [PlayerEntry] owns [player]. */
        var owned = false
    }

    /** Set by [disposeAll]: a preview still opening must not register a texture after it. */
    @Volatile
    private var closed = false

    /**
     * Opens [uriString] for preview.
     *
     * Reading the file and setting up the decoder are slow, so they run on an I/O thread.
     * The Flutter texture is created on the main thread: FlutterJNI.registerTexture only
     * accepts the main thread, and creating it on the I/O thread made every preview fail
     * with "Methods marked with @UiThread must be executed on the main thread".
     */
    suspend fun open(uriString: String): Map<String, Any> {
        val prepared = withContext(Dispatchers.IO) { prepare(uriString) }
        try {
            return withContext(Dispatchers.Main) { attach(prepared) }
        } catch (t: Throwable) {
            // Not handed to an entry (failure, or the activity went away): release it here
            if (!prepared.owned) releaseQuietly(prepared.player)
            throw t
        }
    }

    /** I/O thread: data source, decoder and display size (rotation applied). */
    private fun prepare(uriString: String): Prepared {
        val player = MediaPlayer()
        try {
            val uri = Uri.parse(uriString)
            if (uri.scheme.equals("content", ignoreCase = true)) {
                player.setDataSource(context, uri)
            } else {
                val safeFile = requireSafeLocalFile(uri.path ?: uriString)
                player.setDataSource(safeFile.absolutePath)
            }
            player.prepare()

            var width = player.videoWidth
            var height = player.videoHeight
            val durationMs = player.duration.coerceAtLeast(0)

            // MediaPlayer reports the coded size; a portrait clip stored rotated needs
            // its display size swapped for Flutter's AspectRatio (the SurfaceTexture
            // transform rotates the picture itself).
            val rotation = probeVideoRotation(uriString)
            if ((rotation == 90 || rotation == 270) && width > 0 && height > 0) {
                val tmp = width
                width = height
                height = tmp
            }
            return Prepared(player, width, height, durationMs)
        } catch (t: Throwable) {
            releaseQuietly(player)
            throw t
        }
    }

    private fun requireSafeLocalFile(rawPath: String): java.io.File =
        MediaPathPolicy.requireSafeLocalInput(
            candidate = java.io.File(rawPath),
            appPrivateDataRoot = java.io.File(context.applicationInfo.dataDir),
            allowedPrivateSubdirs = listOfNotNull(context.cacheDir, context.externalCacheDir),
        )

    /** Main thread: Flutter texture + Surface, attached to the prepared decoder. */
    private fun attach(prepared: Prepared): Map<String, Any> {
        check(!closed) { "video player closed" }
        val textureEntry = textureRegistry.createSurfaceTexture()
        val surfaceTexture = textureEntry.surfaceTexture()
        val surface = Surface(surfaceTexture)
        try {
            if (prepared.width > 0 && prepared.height > 0) {
                surfaceTexture.setDefaultBufferSize(prepared.width, prepared.height)
            }
            prepared.player.setSurface(surface)

            val id = textureEntry.id()
            players[id] = PlayerEntry(
                textureEntry = textureEntry,
                surface = surface,
                player = prepared.player,
                width = prepared.width,
                height = prepared.height,
                durationMs = prepared.durationMs,
            )
            prepared.owned = true

            return mapOf(
                "textureId" to id,
                "width" to prepared.width,
                "height" to prepared.height,
                "durationMs" to prepared.durationMs,
            )
        } catch (t: Throwable) {
            try {
                surface.release()
            } catch (_: Throwable) {}
            try {
                textureEntry.release()
            } catch (_: Throwable) {}
            throw t
        }
    }

    private fun releaseQuietly(player: MediaPlayer) {
        try {
            player.release()
        } catch (_: Throwable) {}
    }

    fun play(textureId: Long) {
        val entry = players[textureId] ?: return
        try {
            if (!entry.player.isPlaying) {
                entry.player.start()
            }
        } catch (_: IllegalStateException) {}
    }

    fun pause(textureId: Long) {
        val entry = players[textureId] ?: return
        try {
            if (entry.player.isPlaying) {
                entry.player.pause()
            }
        } catch (_: IllegalStateException) {}
    }

    fun seekTo(textureId: Long, positionMs: Int) {
        val entry = players[textureId] ?: return
        val clamped = positionMs.coerceIn(0, entry.durationMs.coerceAtLeast(0))
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                entry.player.seekTo(clamped.toLong(), MediaPlayer.SEEK_CLOSEST)
            } else {
                entry.player.seekTo(clamped)
            }
        } catch (_: IllegalStateException) {}
    }

    fun setVolume(textureId: Long, volume: Float) {
        val entry = players[textureId] ?: return
        val v = if (volume.isFinite()) volume.coerceIn(0f, 1f) else 1f
        try {
            entry.player.setVolume(v, v)
        } catch (_: IllegalStateException) {}
    }

    fun setLooping(textureId: Long, looping: Boolean) {
        val entry = players[textureId] ?: return
        try {
            entry.player.isLooping = looping
        } catch (_: IllegalStateException) {}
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
        closed = true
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
                val safeFile = requireSafeLocalFile(uri.path ?: uriString)
                retriever.setDataSource(safeFile.absolutePath)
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
