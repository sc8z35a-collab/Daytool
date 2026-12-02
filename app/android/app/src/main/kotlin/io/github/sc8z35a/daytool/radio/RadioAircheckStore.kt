package io.github.sc8z35a.daytool.radio

import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Manages real-time lossless FLAC aircheck recordings in `MediaStore.Audio`
 * (`Music/DAYTOOL Radio/`) using Android's `IS_PENDING` atomic commit workflow
 * and orphan recovery after unexpected process deaths.
 */
class RadioAircheckStore(private val context: Context) {

    companion object {
        const val RELATIVE_SUBDIR = "DAYTOOL Radio"
        const val MIME_FLAC = "audio/flac"
    }

    data class PendingAircheck(
        val displayName: String,
        val uri: Uri?,
        val fallbackFile: File?,
        val pfd: ParcelFileDescriptor,
    )

    data class SavedAircheckInfo(
        val displayName: String,
        val uriString: String,
        val sizeBytes: Long,
        val dateAddedSec: Long,
    )

    fun createPendingFlac(stationLabel: String): PendingAircheck {
        val safeStation = stationLabel
            .replace(Regex("[^A-Za-z0-9_ -]"), "")
            .trim()
            .replace(Regex("\\s+"), "_")
            .take(28)
            .ifEmpty { "Radio" }
        val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val displayName = "DAYTOOL_Radio_${safeStation}_${ts}.flac"

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Audio.Media.DISPLAY_NAME, displayName)
                put(MediaStore.Audio.Media.MIME_TYPE, MIME_FLAC)
                put(MediaStore.Audio.Media.IS_MUSIC, 1)
                put(
                    MediaStore.Audio.Media.RELATIVE_PATH,
                    "${Environment.DIRECTORY_MUSIC}/$RELATIVE_SUBDIR",
                )
                put(MediaStore.Audio.Media.IS_PENDING, 1)
            }
            val resolver = context.contentResolver
            val uri = resolver.insert(MediaStore.Audio.Media.EXTERNAL_CONTENT_URI, values)
            if (uri != null) {
                val pfd = try {
                    resolver.openFileDescriptor(uri, "rw")
                } catch (_: Throwable) {
                    runCatching { resolver.delete(uri, null, null) }
                    null
                }
                if (pfd != null) {
                    return PendingAircheck(
                        displayName = displayName,
                        uri = uri,
                        fallbackFile = null,
                        pfd = pfd,
                    )
                }
                runCatching { resolver.delete(uri, null, null) }
            }
        }

        // Fallback to app-scoped external music dir if MediaStore insert fails
        val dir = File(
            context.getExternalFilesDir(Environment.DIRECTORY_MUSIC) ?: context.filesDir,
            RELATIVE_SUBDIR,
        ).apply { mkdirs() }
        var file = File(dir, displayName)
        var uniqueName = displayName
        var attempt = 1
        while (file.exists() && attempt < 1_000) {
            uniqueName = "DAYTOOL_Radio_${safeStation}_${ts}_${attempt}.flac"
            file = File(dir, uniqueName)
            attempt++
        }
        val pfd = ParcelFileDescriptor.open(
            file,
            ParcelFileDescriptor.MODE_CREATE or
                ParcelFileDescriptor.MODE_READ_WRITE or
                ParcelFileDescriptor.MODE_TRUNCATE,
        )
        return PendingAircheck(
            displayName = uniqueName,
            uri = Uri.fromFile(file),
            fallbackFile = file,
            pfd = pfd,
        )
    }

    fun finalizePending(pending: PendingAircheck): String {
        runCatching { pending.pfd.close() }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            pending.uri != null &&
            pending.fallbackFile == null
        ) {
            val values = ContentValues().apply {
                put(MediaStore.Audio.Media.IS_PENDING, 0)
            }
            runCatching {
                context.contentResolver.update(pending.uri, values, null, null)
            }
        }
        return pending.uri?.toString() ?: pending.fallbackFile?.absolutePath ?: ""
    }

    fun abortPending(pending: PendingAircheck) {
        runCatching { pending.pfd.close() }
        if (pending.uri != null && pending.fallbackFile == null) {
            runCatching { context.contentResolver.delete(pending.uri, null, null) }
        }
        pending.fallbackFile?.let { runCatching { it.delete() } }
    }

    /**
     * Releases or removes stale `IS_PENDING=1` DAYTOOL Radio FLAC entries left behind
     * by an abrupt OS kill (LMK / battery cut) so recovered recordings remain accessible.
     */
    fun recoverOrphanedPendingRecordings(): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return 0
        var recovered = 0
        val resolver = context.contentResolver
        val projection = arrayOf(
            MediaStore.Audio.Media._ID,
            MediaStore.Audio.Media.SIZE,
        )
        val selection = "${MediaStore.Audio.Media.IS_PENDING} = 1 AND " +
            "${MediaStore.Audio.Media.DISPLAY_NAME} LIKE ?"
        val args = arrayOf("DAYTOOL_Radio_%.flac")

        runCatching {
            val baseUri = MediaStore.Audio.Media.EXTERNAL_CONTENT_URI
            val queryUri = MediaStore.setIncludePending(baseUri)
            resolver.query(queryUri, projection, selection, args, null)?.use { cursor ->
                val idIdx = cursor.getColumnIndex(MediaStore.Audio.Media._ID)
                val sizeIdx = cursor.getColumnIndex(MediaStore.Audio.Media.SIZE)
                if (idIdx < 0 || sizeIdx < 0) return@use
                while (cursor.moveToNext()) {
                    val id = cursor.getLong(idIdx)
                    val size = if (cursor.isNull(sizeIdx)) 0L else cursor.getLong(sizeIdx)
                    val itemUri = ContentUris.withAppendedId(baseUri, id)
                    if (size > 4096L) {
                        val cv = ContentValues().apply { put(MediaStore.Audio.Media.IS_PENDING, 0) }
                        if (runCatching { resolver.update(itemUri, cv, null, null) }.getOrDefault(0) > 0) {
                            recovered++
                        }
                    } else {
                        runCatching { resolver.delete(itemUri, null, null) }
                    }
                }
            }
        }
        return recovered
    }

    fun listSavedAirchecks(limit: Int = 25): List<SavedAircheckInfo> {
        val safeLimit = limit.coerceIn(0, 500)
        if (safeLimit == 0) return emptyList()
        val out = mutableListOf<SavedAircheckInfo>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val projection = arrayOf(
                MediaStore.Audio.Media._ID,
                MediaStore.Audio.Media.DISPLAY_NAME,
                MediaStore.Audio.Media.SIZE,
                MediaStore.Audio.Media.DATE_ADDED,
            )
            val selection = "${MediaStore.Audio.Media.IS_PENDING} = 0 AND " +
                "${MediaStore.Audio.Media.DISPLAY_NAME} LIKE ?"
            val args = arrayOf("DAYTOOL_Radio_%.flac")
            val sort = "${MediaStore.Audio.Media.DATE_ADDED} DESC"
            runCatching {
                resolver.query(
                    MediaStore.Audio.Media.EXTERNAL_CONTENT_URI,
                    projection,
                    selection,
                    args,
                    sort,
                )?.use { cursor ->
                    val idIdx = cursor.getColumnIndex(MediaStore.Audio.Media._ID)
                    val nameIdx = cursor.getColumnIndex(MediaStore.Audio.Media.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(MediaStore.Audio.Media.SIZE)
                    val dateIdx = cursor.getColumnIndex(MediaStore.Audio.Media.DATE_ADDED)
                    if (idIdx < 0 || nameIdx < 0 || sizeIdx < 0 || dateIdx < 0) return@use
                    while (cursor.moveToNext() && out.size < safeLimit) {
                        val id = cursor.getLong(idIdx)
                        val uri = ContentUris.withAppendedId(
                            MediaStore.Audio.Media.EXTERNAL_CONTENT_URI,
                            id,
                        )
                        out.add(
                            SavedAircheckInfo(
                                displayName = cursor.getString(nameIdx) ?: "aircheck.flac",
                                uriString = uri.toString(),
                                sizeBytes = cursor.getLong(sizeIdx),
                                dateAddedSec = cursor.getLong(dateIdx),
                            ),
                        )
                    }
                }
            }
        }
        return out
    }
}
