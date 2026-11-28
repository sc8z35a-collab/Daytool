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

/**
 * Exports finalized video files into Android's public Movies/DAYTOOL/ directory
 * with instant Gallery visibility via MediaStore IS_PENDING (API 29+) or MediaScanner (API 24-28).
 */
class MediaStoreExporter(private val context: Context) {

    fun saveVideoToGallery(
        sourceFilePath: String,
        displayName: String,
        mimeType: String,
    ): Map<String, Any> {
        val sourceFile = File(sourceFilePath)
        require(sourceFile.exists() && sourceFile.isFile) {
            "出力ファイルが見つかりません: $sourceFilePath"
        }

        val sizeBytes = sourceFile.length()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.Video.Media.DISPLAY_NAME, displayName)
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

                return mapOf(
                    "uri" to itemUri.toString(),
                    "displayName" to displayName,
                    "relativePath" to "Movies/DAYTOOL/$displayName",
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
            val destFile = File(targetDir, displayName)

            FileInputStream(sourceFile).use { input ->
                FileOutputStream(destFile).use { out ->
                    input.copyTo(out, bufferSize = 256 * 1024)
                }
            }

            MediaScannerConnection.scanFile(
                context,
                arrayOf(destFile.absolutePath),
                arrayOf(mimeType),
                null,
            )

            return mapOf(
                "uri" to destFile.toURI().toString(),
                "displayName" to displayName,
                "relativePath" to destFile.absolutePath,
                "sizeBytes" to destFile.length(),
            )
        }
    }
}
