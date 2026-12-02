package io.github.sc8z35a.daytool.rocintime

import android.app.PendingIntent
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.provider.MediaStore
import android.provider.OpenableColumns
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Streaming storage & SAF/MediaStore helper for Rocin'Time.
 *
 * - Uses 256 KiB streaming buffers (never buffers multi-GiB videos in JVM heap).
 * - Checks free storage (`neededBytes + 1 GiB`) before sealing.
 * - Exports `.zip` capsules and unlocked files to `MediaStore.Downloads` with `IS_PENDING`.
 * - Builds system-approved `MediaStore.createDeleteRequest()` PendingIntents for post-seal
 *   original media deletion on Android 11+ (API 30+ / 36+).
 */
class RocinTimeStorageHelper(private val context: Context) {

    companion object {
        const val WORK_DIR_NAME = "rocintime_work"
        const val SAFETY_FREE_MARGIN_BYTES: Long = 1024L * 1024L * 1024L // 1 GiB
        private const val IO_BUF_SIZE = 256 * 1024

        internal fun computeRequiredFreeBytes(estimatedCapsuleBytes: Long): Long {
            val safeEst = estimatedCapsuleBytes.coerceAtLeast(0L)
            return if (safeEst > Long.MAX_VALUE - SAFETY_FREE_MARGIN_BYTES) {
                Long.MAX_VALUE
            } else {
                safeEst + SAFETY_FREE_MARGIN_BYTES
            }
        }

        internal fun checkFreeSpace(availableBytes: Long, estimatedCapsuleBytes: Long) {
            val required = computeRequiredFreeBytes(estimatedCapsuleBytes)
            if (availableBytes <= 0L || availableBytes < required) {
                val needMb = required / (1024L * 1024L)
                val availMb = availableBytes.coerceAtLeast(0L) / (1024L * 1024L)
                throw IllegalStateException(
                    "空きストレージが不足しています（必要目安: ${needMb} MiB / 空き: ${availMb} MiB）。不要ファイルを整理してから再実行してください。",
                )
            }
        }

        internal fun sanitizeLeafName(raw: String): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\').trim()
            if (base.isEmpty() || base == "." || base == "..") return "capsule_item"
            val cleaned = base
                .replace(Regex("[^A-Za-z0-9._\\-\\p{L}]"), "_")
                .replace("..", "_")
                .trimStart('.')
            if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") return "capsule_item"
            return cleaned.take(120)
        }
    }

    data class StagedFileInfo(
        val uriString: String,
        val displayName: String,
        val mimeType: String,
        val sizeBytes: Long,
        val entryType: Int, // 1=TextUtf8, 2=Jpeg, 3=Video
    )

    fun workDir(): File = File(context.cacheDir, WORK_DIR_NAME).apply { mkdirs() }

    fun cleanWorkDir() {
        runCatching {
            val dir = File(context.cacheDir, WORK_DIR_NAME)
            if (dir.exists()) {
                dir.deleteRecursively()
            }
        }
    }

    fun availableSpaceBytes(): Long {
        return try {
            val st = StatFs(context.cacheDir.absolutePath)
            st.availableBytes
        } catch (_: Throwable) {
            0L
        }
    }

    fun assertFreeSpace(estimatedCapsuleBytes: Long) {
        checkFreeSpace(availableSpaceBytes(), estimatedCapsuleBytes)
    }

    private fun requireContentUri(uri: Uri) {
        if (!uri.scheme.equals("content", ignoreCase = true)) {
            throw SecurityException("許可されていない URI スキームです（content:// のみ許可）")
        }
    }

    fun queryUriMetadata(uri: Uri): StagedFileInfo {
        requireContentUri(uri)
        var name = "item"
        var size = 0L
        val cr = context.contentResolver
        val mime = runCatching { cr.getType(uri) }.getOrNull() ?: "application/octet-stream"
        var cursor: Cursor? = null
        try {
            cursor = runCatching {
                cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            }.getOrNull()
            if (cursor != null && cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) name = cursor.getString(nameIdx)
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx).coerceAtLeast(0L)
            }
        } finally {
            runCatching { cursor?.close() }
        }
        val lower = name.lowercase()
        val entryType = when {
            mime.startsWith("image/jpeg") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> 2
            mime.startsWith("video/") || lower.endsWith(".mp4") || lower.endsWith(".mov") || lower.endsWith(".m4v") -> 3
            else -> 1
        }
        return StagedFileInfo(
            uriString = uri.toString(),
            displayName = sanitizeLeafName(name),
            mimeType = mime,
            sizeBytes = size,
            entryType = entryType,
        )
    }

    fun copyUriToFile(uri: Uri, dest: File, maxBytes: Long = Long.MAX_VALUE): Long {
        requireContentUri(uri)
        require(maxBytes >= 0L) { "maxBytes must be non-negative" }
        val cr = context.contentResolver
        val input = cr.openInputStream(uri)
            ?: throw IllegalStateException("選択したファイルを開けませんでした: $uri")
        var total = 0L
        try {
            input.use { src ->
                FileOutputStream(dest).use { dst ->
                    val buf = ByteArray(IO_BUF_SIZE)
                    while (total < maxBytes) {
                        val toRead = minOf(buf.size.toLong(), maxBytes - total).toInt()
                        val n = src.read(buf, 0, toRead)
                        if (n <= 0) break
                        dst.write(buf, 0, n)
                        total += n
                    }
                    dst.flush()
                }
            }
            return total
        } catch (t: Throwable) {
            runCatching { dest.delete() }
            throw t
        }
    }

    fun exportFileToDownloads(
        sourceFile: File,
        displayName: String,
        mimeType: String,
        subFolder: String = "DAYTOOL/RocinTime",
    ): Map<String, Any> {
        val safeName = sanitizeLeafName(displayName)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                put(MediaStore.Downloads.MIME_TYPE, mimeType)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/$subFolder")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val itemUri = resolver.insert(collection, values)
                ?: throw IllegalStateException("Download/$subFolder へのファイル登録に失敗しました")
            try {
                resolver.openOutputStream(itemUri)?.use { out ->
                    FileInputStream(sourceFile).use { inp ->
                        val buf = ByteArray(IO_BUF_SIZE)
                        while (true) {
                            val n = inp.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                        }
                        out.flush()
                    }
                } ?: throw IllegalStateException("出力ストリームを開けませんでした")
                resolver.update(
                    itemUri,
                    ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) },
                    null,
                    null,
                )
            } catch (t: Throwable) {
                runCatching { resolver.delete(itemUri, null, null) }
                throw t
            }
            val actualName = runCatching {
                resolver.query(itemUri, arrayOf(MediaStore.Downloads.DISPLAY_NAME), null, null, null)?.use { c ->
                    val idx = c.getColumnIndex(MediaStore.Downloads.DISPLAY_NAME)
                    if (idx >= 0 && c.moveToFirst() && !c.isNull(idx)) c.getString(idx) else null
                }
            }.getOrNull()?.takeIf { it.isNotBlank() } ?: safeName
            return mapOf(
                "uri" to itemUri.toString(),
                "displayName" to actualName,
                "relativePath" to "Download/$subFolder/$actualName",
                "sizeBytes" to sourceFile.length(),
            )
        }
        throw IllegalStateException("Rocin'Time は Android 16 (API 36+) 専用です")
    }

    /**
     * Builds a system-approved MediaStore delete dialog PendingIntent for original media URIs
     * after capsule export + readback verification succeeds.
     */
    fun buildDeleteRequest(uriStrings: List<String>): PendingIntent? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
        val mediaUris = uriStrings.mapNotNull { s ->
            runCatching { Uri.parse(s) }.getOrNull()?.takeIf {
                it.scheme == "content" && it.authority == MediaStore.AUTHORITY
            }
        }
        if (mediaUris.isEmpty()) return null
        return runCatching {
            MediaStore.createDeleteRequest(context.contentResolver, mediaUris)
        }.getOrNull()
    }
}
