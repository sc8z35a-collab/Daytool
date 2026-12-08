package io.github.sc8z35a.daytool.media

import android.content.ContentValues
import android.content.Context
import android.media.MediaScannerConnection
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.Locale

/**
 * Exports finalized video files into Android's public Movies/DAYTOOL/ directory
 * with instant Gallery visibility via MediaStore IS_PENDING (API 29+) or MediaScanner (API 24-28).
 */
class MediaStoreExporter(private val context: Context) {

    companion object {
        private val legacyExportLock = Any()
        private val CONTROL_AND_BIDI = Regex("[\\u0000-\\u001F\\u007F\\p{Cf}]")
        private val ILLEGAL_FS_CHARS = Regex("[<>:\"|?*]")

        internal const val MAX_DISPLAY_NAME_UTF8_BYTES = 180

        private fun truncateUtf8Bytes(s: String, maxBytes: Int): String {
            if (maxBytes <= 0 || s.isEmpty()) return ""
            var byteCount = 0
            var i = 0
            while (i < s.length) {
                val cp = s.codePointAt(i)
                val cpBytes = when {
                    cp <= 0x7F -> 1
                    cp <= 0x7FF -> 2
                    cp <= 0xFFFF -> 3
                    else -> 4
                }
                if (byteCount + cpBytes > maxBytes) break
                byteCount += cpBytes
                i += Character.charCount(cp)
            }
            return s.substring(0, i)
        }

        internal fun sanitizeDisplayName(rawName: String): String {
            val leaf = rawName.substringAfterLast('/').substringAfterLast('\\').trim()
            if (leaf.isEmpty() || leaf == "." || leaf == "..") {
                return "DAYTOOL_export.mp4"
            }
            val cleaned = leaf
                .replace(CONTROL_AND_BIDI, "")
                .replace("..", "_")
                .replace(ILLEGAL_FS_CHARS, "_")
                .trimStart('.')
                .trimEnd('.')
                .trim()
            if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") {
                return "DAYTOOL_export.mp4"
            }
            if (cleaned.length <= MAX_DISPLAY_NAME_UTF8_BYTES &&
                cleaned.toByteArray(Charsets.UTF_8).size <= MAX_DISPLAY_NAME_UTF8_BYTES
            ) {
                return cleaned
            }
            val dot = cleaned.lastIndexOf('.')
            val rawExt = if (dot > 0 && cleaned.length - dot in 2..12) cleaned.substring(dot) else ""
            val ext = if (rawExt.toByteArray(Charsets.UTF_8).size <= 24) rawExt else ""
            val extBytes = ext.toByteArray(Charsets.UTF_8).size
            val stemSource = if (ext.isNotEmpty()) cleaned.substring(0, dot) else cleaned
            val stemMaxBytes = (MAX_DISPLAY_NAME_UTF8_BYTES - extBytes).coerceAtLeast(1)
            val stem = truncateUtf8Bytes(stemSource, stemMaxBytes).trimEnd('.').trim()
            val combined = (stem.ifEmpty { "DAYTOOL_export" } + ext).trimEnd('.').trim()
            return if (combined.isEmpty() || combined == "." || combined == "..") {
                "DAYTOOL_export.mp4"
            } else {
                combined
            }
        }

        internal fun sanitizeVideoMimeType(rawMime: String): String {
            val normalized = rawMime.trim().substringBefore(';').trim().lowercase(Locale.ROOT)
            return if (normalized.startsWith("video/") && normalized.length in 7..64 &&
                normalized.all { it in 'a'..'z' || it in '0'..'9' || it in "/.+-" }
            ) {
                normalized
            } else {
                "video/mp4"
            }
        }
    }

    /** API 24-28 writes the public Movies directory directly and needs WRITE_EXTERNAL_STORAGE. */
    fun requiresLegacyWritePermission(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    fun saveVideoToGallery(
        sourceFilePath: String,
        displayName: String,
        mimeType: String,
    ): Map<String, Any> {
        val safeName = sanitizeDisplayName(displayName)
        val safeMime = sanitizeVideoMimeType(mimeType)
        val sourceFile = MediaPathPolicy.requireSafeLocalInput(
            candidate = File(sourceFilePath),
            appPrivateDataRoot = File(context.applicationInfo.dataDir),
            allowedPrivateSubdirs = listOfNotNull(context.cacheDir, context.externalCacheDir),
        )
        require(sourceFile.exists() && sourceFile.isFile) {
            "出力ファイルが見つかりません"
        }

        val sizeBytes = sourceFile.length()
        require(sizeBytes > 0L) {
            "出力ファイルが空のため保存できません"
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.Video.Media.DISPLAY_NAME, safeName)
                put(MediaStore.Video.Media.MIME_TYPE, safeMime)
                put(MediaStore.Video.Media.RELATIVE_PATH, "${Environment.DIRECTORY_MOVIES}/DAYTOOL")
                put(MediaStore.Video.Media.IS_PENDING, 1)
            }

            val collection = MediaStore.Video.Media.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            val itemUri = resolver.insert(collection, values)
                ?: throw IllegalStateException("MediaStore への登録に失敗しました。")

            try {
                resolver.openOutputStream(itemUri)?.use { out ->
                    FileInputStream(sourceFile).use { input ->
                        input.copyTo(out, bufferSize = 256 * 1024)
                    }
                    out.flush()
                } ?: throw IllegalStateException("MediaStore 出力ストリームを開けませんでした。")

                val publish = ContentValues().apply {
                    put(MediaStore.Video.Media.IS_PENDING, 0)
                }
                val updated = resolver.update(itemUri, publish, null, null)
                if (updated <= 0) {
                    throw IllegalStateException("MediaStore 動画の公開状態更新に失敗しました。")
                }

                // MediaStore renames duplicates ("name (1).mp4"): report the real name.
                val finalName = try {
                    resolver.query(
                        itemUri,
                        arrayOf(MediaStore.Video.Media.DISPLAY_NAME),
                        null,
                        null,
                        null,
                    )?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
                } catch (_: Exception) {
                    null
                } ?: safeName

                return mapOf(
                    "uri" to itemUri.toString(),
                    "displayName" to finalName,
                    "relativePath" to "Movies/DAYTOOL/$finalName",
                    "sizeBytes" to sizeBytes,
                )
            } catch (t: Throwable) {
                try {
                    resolver.delete(itemUri, null, null)
                } catch (_: Throwable) {}
                throw t
            }
        } else {
            if (Environment.getExternalStorageState() != Environment.MEDIA_MOUNTED) {
                throw IllegalStateException("外部ストレージがマウントされていないため保存できません。")
            }
            @Suppress("DEPRECATION")
            val moviesDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_MOVIES)
            val targetDir = File(moviesDir, "DAYTOOL")
            if (!targetDir.exists() && !targetDir.mkdirs() && !targetDir.isDirectory) {
                throw IllegalStateException("Movies/DAYTOOL フォルダを作成できませんでした。")
            }
            if (!targetDir.isDirectory) {
                throw IllegalStateException("Movies/DAYTOOL が有効なフォルダではありません。")
            }

            val destFile = synchronized(legacyExportLock) {
                // Never overwrite an earlier export that has the same name (custom patterns
                // without {time} repeat): add " (n)" like MediaStore does on API 29+.
                var resolvedDest = MediaPathPolicy.requireContainedWithin(
                    target = uniqueFile(targetDir, safeName),
                    allowedRoots = listOf(targetDir),
                )
                val tmpFile = MediaPathPolicy.requireContainedWithin(
                    target = File(targetDir, "${resolvedDest.name}.${System.nanoTime()}.part"),
                    allowedRoots = listOf(targetDir),
                )

                try {
                    FileInputStream(sourceFile).use { input ->
                        FileOutputStream(tmpFile, false).use { out ->
                            input.copyTo(out, bufferSize = 256 * 1024)
                            out.flush()
                            try {
                                out.fd.sync()
                            } catch (_: Throwable) {}
                        }
                    }
                    if (resolvedDest.exists()) {
                        resolvedDest = MediaPathPolicy.requireContainedWithin(
                            target = uniqueFile(targetDir, safeName),
                            allowedRoots = listOf(targetDir),
                        )
                    }
                    if (!tmpFile.renameTo(resolvedDest)) {
                        throw IllegalStateException("Movies/DAYTOOL への動画保存に失敗しました。")
                    }
                } catch (t: Throwable) {
                    runCatching { tmpFile.delete() }
                    throw t
                }
                resolvedDest
            }

            MediaScannerConnection.scanFile(
                context,
                arrayOf(destFile.absolutePath),
                arrayOf(safeMime),
                null,
            )

            return mapOf(
                "uri" to destFile.toURI().toString(),
                "displayName" to destFile.name,
                "relativePath" to "Movies/DAYTOOL/${destFile.name}",
                "sizeBytes" to destFile.length(),
            )
        }
    }

    private fun uniqueFile(dir: File, name: String): File {
        var candidate = File(dir, name)
        if (!candidate.exists()) return candidate
        val dot = name.lastIndexOf('.')
        val base = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var n = 1
        while (candidate.exists() && n < 10000) {
            candidate = File(dir, "$base ($n)$ext")
            n++
        }
        if (candidate.exists()) {
            candidate = File(dir, "${base}_${System.currentTimeMillis()}_${java.util.UUID.randomUUID().toString().take(8)}$ext")
        }
        return candidate
    }
}
