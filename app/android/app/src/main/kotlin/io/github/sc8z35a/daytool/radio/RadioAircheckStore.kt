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
        val ts = SimpleDateFormat("yyyyMMdd_HHmmss_SSS", Locale.US).format(Date())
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
            val uri = runCatching {
                resolver.insert(MediaStore.Audio.Media.EXTERNAL_CONTENT_URI, values)
            }.getOrNull()
            if (uri != null) {
                val pfd = try {
                    resolver.openFileDescriptor(uri, "rw")
                } catch (_: Exception) {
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
        val canonicalDir = dir.canonicalFile
        val dirPrefix = if (canonicalDir.path.endsWith(File.separator)) {
            canonicalDir.path
        } else {
            canonicalDir.path + File.separator
        }

        var uniqueName = displayName
        var file: File? = null
        for (attempt in 0 until 1_000) {
            val candidateName = if (attempt == 0) {
                displayName
            } else {
                "DAYTOOL_Radio_${safeStation}_${ts}_${attempt}.flac"
            }
            val candidate = File(canonicalDir, candidateName).canonicalFile
            if (!candidate.path.startsWith(dirPrefix)) {
                throw SecurityException("Aircheck fallback path escaped target directory")
            }
            if (runCatching { candidate.createNewFile() }.getOrDefault(false)) {
                uniqueName = candidateName
                file = candidate
                break
            }
        }
        val targetFile = file ?: throw java.io.IOException("Failed to allocate unique aircheck fallback file")
        val pfd = try {
            ParcelFileDescriptor.open(
                targetFile,
                ParcelFileDescriptor.MODE_READ_WRITE or ParcelFileDescriptor.MODE_TRUNCATE,
            )
        } catch (e: Exception) {
            runCatching { targetFile.delete() }
            throw e
        }
        return PendingAircheck(
            displayName = uniqueName,
            uri = Uri.fromFile(targetFile),
            fallbackFile = targetFile,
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
            val updated = runCatching {
                context.contentResolver.update(pending.uri, values, null, null)
            }.getOrDefault(0)
            if (updated <= 0) {
                return ""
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
    fun recoverOrphanedPendingRecordings(excludeUri: Uri? = null): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return 0
        var recovered = 0
        val resolver = context.contentResolver
        val projection = arrayOf(
            MediaStore.Audio.Media._ID,
            MediaStore.Audio.Media.SIZE,
            MediaStore.Audio.Media.DATE_MODIFIED,
        )
        val cutoffSec = (System.currentTimeMillis() / 1000L) - 60L
        val selection = "${MediaStore.Audio.Media.IS_PENDING} = 1 AND " +
            "${MediaStore.Audio.Media.OWNER_PACKAGE_NAME} = ? AND " +
            "${MediaStore.Audio.Media.RELATIVE_PATH} LIKE ? AND " +
            "${MediaStore.Audio.Media.DISPLAY_NAME} LIKE ? ESCAPE '\\' AND " +
            "${MediaStore.Audio.Media.DATE_MODIFIED} < ?"
        val args = arrayOf(
            context.packageName,
            "${Environment.DIRECTORY_MUSIC}/$RELATIVE_SUBDIR%",
            "DAYTOOL\\_Radio\\_%.flac",
            cutoffSec.toString(),
        )

        runCatching {
            val baseUri = MediaStore.Audio.Media.EXTERNAL_CONTENT_URI
            val queryUri = MediaStore.setIncludePending(baseUri)
            resolver.query(queryUri, projection, selection, args, null)?.use { cursor ->
                val idIdx = cursor.getColumnIndex(MediaStore.Audio.Media._ID)
                val sizeIdx = cursor.getColumnIndex(MediaStore.Audio.Media.SIZE)
                if (idIdx < 0) return@use
                while (cursor.moveToNext()) {
                    val id = cursor.getLong(idIdx)
                    val itemUri = ContentUris.withAppendedId(baseUri, id)
                    if (excludeUri != null && itemUri == excludeUri) continue
                    // MediaStore.SIZE is often 0 while IS_PENDING=1; stat the underlying FD for true size.
                    val statSize = runCatching {
                        resolver.openFileDescriptor(itemUri, "r")?.use { it.statSize }
                    }.getOrNull()
                    val cursorSize = if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) cursor.getLong(sizeIdx) else 0L
                    val actualSize = if (statSize != null && statSize >= 0L) statSize else cursorSize
                    if (actualSize > 4096L) {
                        val cv = ContentValues().apply { put(MediaStore.Audio.Media.IS_PENDING, 0) }
                        if (runCatching { resolver.update(itemUri, cv, null, null) }.getOrDefault(0) > 0) {
                            recovered++
                        }
                    } else if (statSize != null && statSize in 0L..4096L) {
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
                "${MediaStore.Audio.Media.OWNER_PACKAGE_NAME} = ? AND " +
                "${MediaStore.Audio.Media.DISPLAY_NAME} LIKE ? ESCAPE '\\'"
            val args = arrayOf(context.packageName, "DAYTOOL\\_Radio\\_%.flac")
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
        // Include fallback airchecks stored in app-scoped external/internal storage
        val fallbackDirs = listOfNotNull(
            context.getExternalFilesDir(Environment.DIRECTORY_MUSIC)?.let { File(it, RELATIVE_SUBDIR) },
            File(context.filesDir, RELATIVE_SUBDIR),
        ).distinctBy { runCatching { it.canonicalPath }.getOrDefault(it.absolutePath) }
        val seenUris = out.mapTo(HashSet()) { it.uriString }
        for (dir in fallbackDirs) {
            if (!dir.isDirectory) continue
            dir.listFiles()
                ?.filter { it.isFile && it.name.startsWith("DAYTOOL_Radio_") && it.name.endsWith(".flac") && it.length() > 0L }
                ?.forEach { file ->
                    val uriStr = Uri.fromFile(file).toString()
                    if (seenUris.add(uriStr)) {
                        out.add(
                            SavedAircheckInfo(
                                displayName = file.name,
                                uriString = uriStr,
                                sizeBytes = file.length(),
                                dateAddedSec = file.lastModified() / 1000L,
                            ),
                        )
                    }
                }
        }
        return out.sortedByDescending { it.dateAddedSec }.take(safeLimit)
    }
}
