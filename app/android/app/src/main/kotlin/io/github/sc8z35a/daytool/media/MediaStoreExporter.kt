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
import java.util.UUID

/**
 * Exports finalized video files into Android's public Movies/DAYTOOL/ directory
 * with instant Gallery visibility via MediaStore IS_PENDING (API 29+) or MediaScanner (API 24-28).
 */
class MediaStoreExporter(private val context: Context) {

    companion object {
        fun sanitizeDisplayName(raw: String): String {
            val cleaned = raw.trim()
                .replace('/', '_')
                .replace('\\', '_')
                .replace("\u0000", "")
                .filter { it.code >= 0x20 && it.code != 0x7F }
                .trimStart('.')
            if (cleaned.isEmpty() || cleaned == "." || cleaned == ".." || cleaned.contains("..")) {
                return "DAYTOOL_export.mp4"
            }
            return cleaned.take(180)
        }
    }

    /** API 24-28 writes the public Movies directory directly and needs WRITE_EXTERNAL_STORAGE. */
    fun requiresLegacyWritePermission(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    fun saveVideoToGallery(
        sourceFilePath: String,
        displayName: String,
        mimeType: String,
    ): Map<String, Any> {
        val allowedRoots = listOfNotNull(context.cacheDir, context.externalCacheDir)
        val sourceFile = MediaPathPolicy.requireSafeLocalInput(
            candidate = File(sourceFilePath),
            appPrivateDataRoot = File(context.applicationInfo.dataDir),
            allowedPrivateSubdirs = allowedRoots,
        )
        require(sourceFile.exists() && sourceFile.isFile) {
            "出力ファイルが見つかりません: $sourceFilePath"
        }
        val safeDisplayName = sanitizeDisplayName(displayName)

        val sizeBytes = sourceFile.length()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.Video.Media.DISPLAY_NAME, safeDisplayName)
                put(MediaStore.Video.Media.MIME_TYPE, mimeType)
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
                } ?: throw IllegalStateException("MediaStore 出力ストリームを開けませんでした。")

                val publish = ContentValues().apply {
                    put(MediaStore.Video.Media.IS_PENDING, 0)
                }
                resolver.update(itemUri, publish, null, null)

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
                } ?: safeDisplayName

                return mapOf(
                    "uri" to itemUri.toString(),
                    "displayName" to finalName,
                    "relativePath" to "Movies/DAYTOOL/$finalName",
                    "sizeBytes" to sizeBytes,
                )
            } catch (e: Exception) {
                try {
                    resolver.delete(itemUri, null, null)
                } catch (_: Exception) {}
                throw e
            }
        } else {
            @Suppress("DEPRECATION")
            val moviesDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_MOVIES)
            val targetDir = File(moviesDir, "DAYTOOL").apply { mkdirs() }
            // Never overwrite an earlier export that has the same name (custom patterns
            // without {time} repeat): add " (n)" like MediaStore does on API 29+.
            val destFile = MediaPathPolicy.requireContainedWithin(
                target = uniqueFile(targetDir, safeDisplayName),
                allowedRoots = listOf(targetDir),
            )

            try {
                FileInputStream(sourceFile).use { input ->
                    FileOutputStream(destFile).use { out ->
                        input.copyTo(out, bufferSize = 256 * 1024)
                    }
                }
            } catch (e: Exception) {
                destFile.delete()
                throw e
            }

            MediaScannerConnection.scanFile(
                context,
                arrayOf(destFile.absolutePath),
                arrayOf(mimeType),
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
            candidate = File(dir, "${base}_${UUID.randomUUID().toString().take(8)}$ext")
        }
        return candidate
    }
}
