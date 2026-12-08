package io.github.sc8z35a.daytool.media

import android.content.Context
import android.media.MediaMetadataRetriever
import android.media.MediaPlayer
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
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
    companion object {
        private const val MAX_CONCURRENT_PLAYERS = 16

        internal fun normalizeRotation(raw: Int): Int = ((raw % 360) + 360) % 360
        internal fun sanitizeVolume(volume: Float): Float =
            if (!volume.isFinite()) 1f else volume.coerceIn(0f, 1f)
    }

    private data class PlayerEntry(
        val textureEntry: TextureRegistry.SurfaceTextureEntry,
        val surface: Surface,
        val player: MediaPlayer,
        var width: Int,
        var height: Int,
        var durationMs: Int,
    ) {
        val lock = Any()
        @Volatile
        var released = false
    }

    private val players = ConcurrentHashMap<Long, PlayerEntry>()
    private val lifecycleLock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())

    /** A decoder that is ready to play but not yet attached to a Flutter texture. */
    private class Prepared(
        val player: MediaPlayer,
        val width: Int,
        val height: Int,
        val durationMs: Int,
    ) {
        /** Set on the main thread once a [PlayerEntry] owns [player]. */
        @Volatile
        var owned = false
    }

    /** Set by [disposeAll]: a preview still opening must not register a texture after it. */
    @Volatile
    private var closed = false

    private fun resolveSafeLocalPath(uriString: String, uri: Uri): String {
        val scheme = uri.scheme
        val rawPath = when {
            scheme == null -> uriString
            scheme.equals("file", ignoreCase = true) -> uri.path ?: throw SecurityException("無効な file URI です")
            else -> throw SecurityException("許可されていない URI スキームです: $scheme")
        }
        return MediaPathPolicy.requireSafeLocalInput(
            candidate = java.io.File(rawPath),
            appPrivateDataRoot = java.io.File(context.applicationInfo.dataDir),
            allowedPrivateSubdirs = listOfNotNull(context.cacheDir, context.externalCacheDir),
        ).absolutePath
    }

    /**
     * Opens [uriString] for preview.
     *
     * Reading the file and setting up the decoder are slow, so they run on an I/O thread.
     * The Flutter texture is created on the main thread: FlutterJNI.registerTexture only
     * accepts the main thread, and creating it on the I/O thread made every preview fail
     * with "Methods marked with @UiThread must be executed on the main thread".
     */
    suspend fun open(uriString: String): Map<String, Any> {
        check(!closed) { "video player closed" }
        require(uriString.isNotBlank()) { "video uri is blank" }
        check(players.size < MAX_CONCURRENT_PLAYERS) { "too many active video players" }
        val preparedRef = java.util.concurrent.atomic.AtomicReference<Prepared?>(null)
        val attachedIdRef = java.util.concurrent.atomic.AtomicLong(-1L)
        try {
            val prepared = withContext(Dispatchers.IO) {
                prepare(uriString).also { preparedRef.set(it) }
            }
            return withContext(Dispatchers.Main) { attach(prepared, attachedIdRef) }
        } catch (t: Throwable) {
            // If attach() already registered an entry right as the coroutine cancelled, dispose it cleanly.
            val attachedId = attachedIdRef.getAndSet(-1L)
            if (attachedId >= 0L) {
                dispose(attachedId)
            } else {
                // Not handed to an entry (failure, cancellation, or activity gone): release it here.
                val p = preparedRef.getAndSet(null)
                if (p != null && !p.owned) releaseQuietly(p.player)
            }
            throw t
        }
    }

    /** I/O thread: data source, decoder and display size (rotation applied). */
    private fun prepare(uriString: String): Prepared {
        check(!closed) { "video player closed" }
        val player = MediaPlayer()
        try {
            player.setOnErrorListener { _, _, _ -> true }
            val uri = Uri.parse(uriString)
            if (uri.scheme.equals("content", ignoreCase = true)) {
                MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
                player.setDataSource(context, uri)
            } else {
                player.setDataSource(resolveSafeLocalPath(uriString, uri))
            }
            player.prepare()

            var width = player.videoWidth.coerceAtLeast(0)
            var height = player.videoHeight.coerceAtLeast(0)
            val durationMs = player.duration.coerceAtLeast(0)

            // MediaPlayer reports the coded size; a portrait clip stored rotated needs
            // its display size swapped for Flutter's AspectRatio (the SurfaceTexture
            // transform rotates the picture itself).
            val rotation = normalizeRotation(probeVideoRotation(uriString))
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

    /** Main thread: Flutter texture + Surface, attached to the prepared decoder. */
    private fun attach(
        prepared: Prepared,
        attachedIdRef: java.util.concurrent.atomic.AtomicLong,
    ): Map<String, Any> {
        synchronized(lifecycleLock) {
            check(!closed) { "video player closed" }
            check(players.size < MAX_CONCURRENT_PLAYERS) { "too many active video players" }
            val textureEntry = textureRegistry.createSurfaceTexture()
            var surface: Surface? = null
            try {
                val surfaceTexture = textureEntry.surfaceTexture()
                surface = Surface(surfaceTexture)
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
                attachedIdRef.set(id)

                return mapOf(
                    "textureId" to id,
                    "width" to prepared.width,
                    "height" to prepared.height,
                    "durationMs" to prepared.durationMs,
                )
            } catch (t: Throwable) {
                try {
                    prepared.player.setSurface(null)
                } catch (_: Throwable) {}
                try {
                    surface?.release()
                } catch (_: Throwable) {}
                try {
                    textureEntry.release()
                } catch (_: Throwable) {}
                throw t
            }
        }
    }

    private fun releaseQuietly(player: MediaPlayer) {
        try {
            player.setSurface(null)
        } catch (_: Throwable) {}
        try {
            player.release()
        } catch (_: Throwable) {}
    }

    fun play(textureId: Long) {
        val entry = players[textureId] ?: return
        synchronized(entry.lock) {
            if (entry.released) return
            try {
                if (!entry.player.isPlaying) {
                    entry.player.start()
                }
            } catch (_: IllegalStateException) {}
        }
    }

    fun pause(textureId: Long) {
        val entry = players[textureId] ?: return
        synchronized(entry.lock) {
            if (entry.released) return
            try {
                if (entry.player.isPlaying) {
                    entry.player.pause()
                }
            } catch (_: IllegalStateException) {}
        }
    }

    fun seekTo(textureId: Long, positionMs: Int) {
        val entry = players[textureId] ?: return
        synchronized(entry.lock) {
            if (entry.released) return
            val clamped = if (entry.durationMs > 0) {
                positionMs.coerceIn(0, entry.durationMs)
            } else {
                positionMs.coerceAtLeast(0)
            }
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    entry.player.seekTo(clamped.toLong(), MediaPlayer.SEEK_CLOSEST)
                } else {
                    entry.player.seekTo(clamped)
                }
            } catch (_: IllegalStateException) {}
        }
    }

    fun setVolume(textureId: Long, volume: Float) {
        val entry = players[textureId] ?: return
        val v = sanitizeVolume(volume)
        synchronized(entry.lock) {
            if (entry.released) return
            try {
                entry.player.setVolume(v, v)
            } catch (_: IllegalStateException) {}
        }
    }

    fun setLooping(textureId: Long, looping: Boolean) {
        val entry = players[textureId] ?: return
        synchronized(entry.lock) {
            if (entry.released) return
            try {
                entry.player.isLooping = looping
            } catch (_: IllegalStateException) {}
        }
    }

    fun getStatus(textureId: Long): Map<String, Any> {
        val entry = players[textureId]
            ?: return mapOf("positionMs" to 0, "durationMs" to 0, "isPlaying" to false)
        synchronized(entry.lock) {
            if (entry.released) {
                return mapOf("positionMs" to 0, "durationMs" to entry.durationMs, "isPlaying" to false)
            }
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
    }

    fun pauseAll() {
        for (entry in players.values) {
            synchronized(entry.lock) {
                if (entry.released) continue
                try {
                    if (entry.player.isPlaying) entry.player.pause()
                } catch (_: Throwable) {}
            }
        }
    }

    fun dispose(textureId: Long) {
        val entry = synchronized(lifecycleLock) { players.remove(textureId) } ?: return
        releaseEntry(entry)
    }

    fun disposeAll() {
        val toRelease = synchronized(lifecycleLock) {
            closed = true
            val drained = ArrayList<PlayerEntry>(players.size)
            for (key in players.keys.toList()) {
                players.remove(key)?.let(drained::add)
            }
            drained
        }
        for (entry in toRelease) {
            releaseEntry(entry)
        }
    }

    private fun releaseEntry(entry: PlayerEntry) {
        synchronized(entry.lock) {
            if (entry.released) return
            entry.released = true
            try {
                entry.player.setSurface(null)
            } catch (_: Throwable) {}
            try {
                if (entry.player.isPlaying) entry.player.stop()
            } catch (_: Throwable) {}
            try {
                entry.player.release()
            } catch (_: Throwable) {}
            try {
                entry.surface.release()
            } catch (_: Throwable) {}
            val releaseTexture = Runnable {
                try {
                    entry.textureEntry.release()
                } catch (_: Throwable) {}
            }
            if (Looper.myLooper() === Looper.getMainLooper()) {
                releaseTexture.run()
            } else {
                mainHandler.post(releaseTexture)
            }
        }
    }

    private fun probeVideoRotation(uriString: String): Int {
        val retriever = MediaMetadataRetriever()
        return try {
            val uri = Uri.parse(uriString)
            if (uri.scheme.equals("content", ignoreCase = true)) {
                MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
                retriever.setDataSource(context, uri)
            } else {
                retriever.setDataSource(resolveSafeLocalPath(uriString, uri))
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
