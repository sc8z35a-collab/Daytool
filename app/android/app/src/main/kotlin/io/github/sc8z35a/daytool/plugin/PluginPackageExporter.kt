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
import java.io.File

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
        private val SAFE_NAME = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\\.(zip|md)$")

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
            return if (fileName.endsWith(".md", ignoreCase = true)) MIME_MARKDOWN else MIME_ZIP
        }
    }

    /** API 24-28 write to the public Download folder, which needs WRITE_EXTERNAL_STORAGE. */
    fun requiresLegacyWritePermission(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    fun saveZipToDownloads(bytes: ByteArray, fileName: String): Map<String, Any> {
        val name = sanitize(fileName)
        val mime = mimeTypeFor(name)
        require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES) { "ファイルサイズが不正です (${bytes.size} bytes)" }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            deleteOwnPreviousCopy(name)

            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, mime)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/DAYTOOL")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val itemUri = resolver.insert(collection, values)
                ?: throw IllegalStateException("Download フォルダへの登録に失敗しました。")
            try {
                resolver.openOutputStream(itemUri)?.use { it.write(bytes) }
                    ?: throw IllegalStateException("Download フォルダへの書き込みを開始できませんでした。")
                resolver.update(itemUri, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null)
            } catch (t: Throwable) {
                runCatching { resolver.delete(itemUri, null, null) }
                throw t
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
            return mapOf(
                "uri" to itemUri.toString(),
                "displayName" to finalName,
                "relativePath" to "Download/DAYTOOL/$finalName",
                "sizeBytes" to bytes.size.toLong(),
            )
        }

        @Suppress("DEPRECATION")
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val dir = File(downloads, "DAYTOOL").apply { mkdirs() }
        val dest = File(dir, name)
        val partial = File(dir, "$name.${System.nanoTime()}.part")
        try {
            partial.writeBytes(bytes)
            if (!partial.renameTo(dest)) {
                dest.delete()
                if (!partial.renameTo(dest)) {
                    throw IllegalStateException("Download/DAYTOOL への保存に失敗しました。")
                }
            }
        } catch (t: Throwable) {
            runCatching { partial.delete() }
            throw t
        }
        MediaScannerConnection.scanFile(context, arrayOf(dest.absolutePath), arrayOf(mime), null)
        return mapOf(
            "uri" to dest.toURI().toString(),
            "displayName" to name,
            "relativePath" to "Download/DAYTOOL/$name",
            "sizeBytes" to dest.length(),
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
        require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES) { "ファイルサイズが不正です (${bytes.size} bytes)" }
        val dir = File(context.cacheDir, EXPORT_DIR).apply { mkdirs() }
        sweepStaleExports(dir)
        val file = File(dir, name)
        val tmp = File(dir, "$name.${System.nanoTime()}.tmp")
        try {
            tmp.writeBytes(bytes)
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

        val uri = FileProvider.getUriForFile(context, authority(context), file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, subject)
            if (!text.isNullOrBlank()) putExtra(Intent.EXTRA_TEXT, text)
            clipData = ClipData.newRawUri(name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return Intent.createChooser(send, subject).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    private fun sanitize(fileName: String): String = sanitizeFileName(fileName)

    /** Re-saving replaces DAYTOOL's own previous copy instead of piling up "name (1).zip" files. */
    private fun deleteOwnPreviousCopy(name: String) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        runCatching {
            context.contentResolver.delete(
                MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY),
                "${MediaStore.Downloads.DISPLAY_NAME}=? AND ${MediaStore.Downloads.RELATIVE_PATH}=?",
                arrayOf(name, "${Environment.DIRECTORY_DOWNLOADS}/DAYTOOL/"),
            )
        }
    }

    private fun sweepStaleExports(dir: File) {
        val now = System.currentTimeMillis()
        dir.listFiles()?.forEach { f ->
            if (now - f.lastModified() > STALE_EXPORT_MS) f.delete()
        }
    }
}
