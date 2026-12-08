package io.github.sc8z35a.daytool.plugin

import android.app.Activity
import android.content.ClipData
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.media.MediaScannerConnection
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.core.content.FileProvider
import io.github.sc8z35a.daytool.media.MediaPathPolicy
import java.io.File
import java.io.FileOutputStream

/**
 * Dedicated FileProvider subclass: a unique class name avoids manifest-merger conflicts with
 * libraries that also declare androidx.core.content.FileProvider. It only exposes
 * cache/plugin_exports/ (see res/xml/daytool_file_paths.xml).
 */
class PluginFileProvider : FileProvider()

/**
 * Saves / shares the android-play-forge ZIP packages bundled in the app assets.
 * Same safety design as MediaStoreExporter:
 *  - API 29+: MediaStore.Downloads → Download/DAYTOOL/ with IS_PENDING (no permission needed)
 *  - API 24-28: public Download/DAYTOOL/ + MediaScanner (WRITE_EXTERNAL_STORAGE is requested by
 *    MainActivity at runtime before calling saveZipToDownloads)
 *  - Share: a temporary copy in cache/plugin_exports/ exposed read-only through PluginFileProvider.
 */
class PluginPackageExporter(private val context: Context) {

    companion object {
        const val EXPORT_DIR = "plugin_exports"
        const val MIME_ZIP = "application/zip"
        const val MIME_MARKDOWN = "text/markdown"
        private const val MAX_BYTES = 32 * 1024 * 1024
        private const val STALE_EXPORT_MS = 24L * 60 * 60 * 1000
        private const val STALE_TMP_MS = 60L * 60 * 1000
        private const val MAX_SUBJECT_CHARS = 200
        private const val MAX_TEXT_CHARS = 4096
        private val SAFE_NAME = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\\.(zip|md)$")
        private val CONTROL_CHARS = Regex("[\\u0000-\\u001F\\u007F]")
        private val TEXT_CONTROL_CHARS = Regex("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F]")
        private val exportLock = Any()

        fun authority(context: Context): String = "${context.packageName}.fileprovider"

        /** Pure sanitizer for plugin export file names (.zip / .md allowlist, no path traversal). */
        fun sanitizeFileName(fileName: String): String {
            val trimmed = fileName.trim()
            if (trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") || !SAFE_NAME.matches(trimmed)) {
                return "android-play-forge.zip"
            }
            return trimmed
        }

        /** Maps a sanitized plugin artifact filename to its exact MIME type. */
        fun mimeTypeFor(fileName: String): String {
            return if (fileName.trim().endsWith(".md", ignoreCase = true)) MIME_MARKDOWN else MIME_ZIP
        }

        internal fun sanitizeSubject(raw: String): String {
            val cleaned = CONTROL_CHARS.replace(raw, " ").trim().take(MAX_SUBJECT_CHARS)
            return cleaned.ifEmpty { "android-play-forge" }
        }

        internal fun sanitizeShareText(raw: String?): String? {
            if (raw == null) return null
            val cleaned = TEXT_CONTROL_CHARS.replace(raw, "").trim().take(MAX_TEXT_CHARS)
            return cleaned.ifEmpty { null }
        }
        internal fun buildPreviousCopySelection(
            name: String,
            excludeRowId: Long?,
        ): Pair<String, Array<String>> {
            val relNoSlash = "${Environment.DIRECTORY_DOWNLOADS}/DAYTOOL"
            val relWithSlash = "$relNoSlash/"
            return if (excludeRowId != null && excludeRowId >= 0L) {
                "${MediaStore.Downloads.DISPLAY_NAME}=? AND (${MediaStore.Downloads.RELATIVE_PATH}=? OR ${MediaStore.Downloads.RELATIVE_PATH}=?) AND ${MediaStore.Downloads._ID}!=?" to
                    arrayOf(name, relWithSlash, relNoSlash, excludeRowId.toString())
            } else {
                "${MediaStore.Downloads.DISPLAY_NAME}=? AND (${MediaStore.Downloads.RELATIVE_PATH}=? OR ${MediaStore.Downloads.RELATIVE_PATH}=?)" to
                    arrayOf(name, relWithSlash, relNoSlash)
            }
        }
    }

    /** API 24-28 write to the public Download folder, which needs WRITE_EXTERNAL_STORAGE. */
    fun requiresLegacyWritePermission(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    fun saveZipToDownloads(bytes: ByteArray, fileName: String): Map<String, Any> {
        val name = sanitize(fileName)
        val mime = mimeTypeFor(name)
        require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES) { "ファイルサイズが不正です (${bytes.size} bytes)" }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return synchronized(exportLock) {
                val resolver = context.contentResolver
                val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)

                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, name)
                    put(MediaStore.Downloads.MIME_TYPE, mime)
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/DAYTOOL")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val itemUri = resolver.insert(collection, values)
                    ?: throw IllegalStateException("Download フォルダへの登録に失敗しました。")
                try {
                    resolver.openOutputStream(itemUri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                        if (out is FileOutputStream) {
                            try {
                                out.fd.sync()
                            } catch (_: Throwable) {}
                        }
                    } ?: throw IllegalStateException("Download フォルダへの書き込みを開始できませんでした。")
                    val updated = resolver.update(
                        itemUri,
                        ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) },
                        null,
                        null,
                    )
                    if (updated <= 0) {
                        throw IllegalStateException("Download フォルダの公開状態の更新に失敗しました。")
                    }
                } catch (t: Throwable) {
                    runCatching { resolver.delete(itemUri, null, null) }
                    throw t
                }
                val newId = runCatching { android.content.ContentUris.parseId(itemUri) }.getOrNull()
                if (newId != null && newId >= 0L) {
                    deleteOwnPreviousCopy(name, excludeRowId = newId)
                }
                val finalName = try {
                    resolver.query(
                        itemUri,
                        arrayOf(MediaStore.Downloads.DISPLAY_NAME),
                        null,
                        null,
                        null,
                    )?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
                } catch (_: Exception) {
                    null
                } ?: name
                mapOf(
                    "uri" to itemUri.toString(),
                    "displayName" to finalName,
                    "relativePath" to "Download/DAYTOOL/$finalName",
                    "sizeBytes" to bytes.size.toLong(),
                )
            }
        }

        if (Environment.getExternalStorageState() != Environment.MEDIA_MOUNTED) {
            throw IllegalStateException("外部ストレージがマウントされていないため保存できません。")
        }
        @Suppress("DEPRECATION")
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val dir = File(downloads, "DAYTOOL")
        if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
            throw IllegalStateException("Download/DAYTOOL フォルダを作成できませんでした。")
        }
        if (!dir.isDirectory) {
            throw IllegalStateException("Download/DAYTOOL が有効なフォルダではありません。")
        }
        val dest: File
        val writtenSize: Long
        synchronized(exportLock) {
            dest = MediaPathPolicy.requireContainedWithin(File(dir, name), listOf(dir))
            val partial = MediaPathPolicy.requireContainedWithin(
                File(dir, "$name.${System.nanoTime()}.part"),
                listOf(dir),
            )
            try {
                FileOutputStream(partial, false).use { fos ->
                    fos.write(bytes)
                    fos.flush()
                    try {
                        fos.fd.sync()
                    } catch (_: Throwable) {}
                }
                if (!partial.renameTo(dest)) {
                    dest.delete()
                    if (!partial.renameTo(dest)) {
                        throw IllegalStateException("Download/DAYTOOL への保存に失敗しました。")
                    }
                }
                writtenSize = dest.length()
            } catch (t: Throwable) {
                runCatching { partial.delete() }
                throw t
            }
        }
        MediaScannerConnection.scanFile(context, arrayOf(dest.absolutePath), arrayOf(mime), null)
        return mapOf(
            "uri" to dest.toURI().toString(),
            "displayName" to name,
            "relativePath" to "Download/DAYTOOL/$name",
            "sizeBytes" to writtenSize,
        )
    }

    /** Writes a temporary copy and opens the system share sheet (Drive, PC transfer, chat, files...). */
    fun shareZipFile(activity: Activity, bytes: ByteArray, fileName: String, subject: String, text: String?) {
        activity.startActivity(prepareShareIntent(bytes, fileName, subject, text))
    }

    /** Disk work only (call off the main thread); returns the chooser intent to start on the UI thread. */
    fun prepareShareIntent(bytes: ByteArray, fileName: String, subject: String, text: String?): Intent {
        val name = sanitize(fileName)
        val mime = mimeTypeFor(name)
        val safeSubject = sanitizeSubject(subject)
        val safeText = sanitizeShareText(text)
        require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES) { "ファイルサイズが不正です (${bytes.size} bytes)" }

        val dir = File(context.cacheDir, EXPORT_DIR)
        if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
            throw IllegalStateException("共有用一時フォルダを作成できませんでした。")
        }
        if (!dir.isDirectory) {
            throw IllegalStateException("共有用一時フォルダが有効ではありません。")
        }
        val file: File
        synchronized(exportLock) {
            sweepStaleExports(dir)
            file = MediaPathPolicy.requireContainedWithin(File(dir, name), listOf(dir))
            val tmp = MediaPathPolicy.requireContainedWithin(
                File(dir, "$name.${System.nanoTime()}.tmp"),
                listOf(dir),
            )
            try {
                FileOutputStream(tmp, false).use { fos ->
                    fos.write(bytes)
                    fos.flush()
                    try {
                        fos.fd.sync()
                    } catch (_: Throwable) {}
                }
                if (!tmp.renameTo(file)) {
                    file.delete()
                    if (!tmp.renameTo(file)) {
                        throw IllegalStateException("共有用一時ファイルの保存に失敗しました。")
                    }
                }
            } catch (t: Throwable) {
                runCatching { tmp.delete() }
                throw t
            }
        }

        val uri = FileProvider.getUriForFile(context, authority(context), file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, safeSubject)
            if (safeText != null) putExtra(Intent.EXTRA_TEXT, safeText)
            clipData = ClipData.newRawUri(name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return Intent.createChooser(send, safeSubject).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    private fun sanitize(fileName: String): String = sanitizeFileName(fileName)

    /** Re-saving replaces DAYTOOL's own previous copy instead of piling up "name (1).zip" files. */
    private fun deleteOwnPreviousCopy(name: String, excludeRowId: Long?) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        runCatching {
            val (selection, args) = buildPreviousCopySelection(name, excludeRowId)
            context.contentResolver.delete(
                MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY),
                selection,
                args,
            )
        }
    }

    private fun sweepStaleExports(dir: File) {
        val now = System.currentTimeMillis()
        dir.listFiles()?.forEach { f ->
            if (!f.isFile) return@forEach
            val lm = f.lastModified()
            if (lm <= 0L) return@forEach
            val threshold = if (f.name.endsWith(".tmp")) STALE_TMP_MS else STALE_EXPORT_MS
            if (now - lm > threshold) {
                runCatching { f.delete() }
            }
        }
    }
}
