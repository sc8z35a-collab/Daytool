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
import java.nio.file.Files
import java.util.Locale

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
        const val MAX_LEAF_UTF8_BYTES = 180
        private const val IO_BUF_SIZE = 256 * 1024
        private const val SPACE_RECHECK_INTERVAL_BYTES = 16L * 1024L * 1024L
        private val SAFE_SUBFOLDER_SEG = Regex("^[A-Za-z0-9._\\-]{1,64}$")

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

        /** Surrogate-pair and UTF-8 multi-byte safe truncation so filenames never exceed filesystem NAME_MAX (255 bytes). */
        internal fun truncateUtf8Bytes(s: String, maxBytes: Int): String {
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

        internal fun sanitizeLeafName(raw: String): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\').trim()
            if (base.isEmpty() || base == "." || base == "..") return "capsule_item"
            val cleaned = base
                .replace(Regex("[^A-Za-z0-9._\\-\\p{L}]"), "_")
                .replace("..", "_")
                .trimStart('.')
                .trimEnd('.')
            if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") return "capsule_item"
            if (cleaned.length <= 120 && cleaned.toByteArray(Charsets.UTF_8).size <= MAX_LEAF_UTF8_BYTES) return cleaned
            val dot = cleaned.lastIndexOf('.')
            val rawExt = if (dot > 0 && cleaned.length - dot in 2..12) cleaned.substring(dot) else ""
            val ext = if (rawExt.toByteArray(Charsets.UTF_8).size <= 32) rawExt else ""
            val extBytes = ext.toByteArray(Charsets.UTF_8).size
            val stemSource = if (ext.isNotEmpty()) cleaned.substring(0, dot) else cleaned
            val stemMaxChars = (120 - ext.length).coerceAtLeast(1)
            val stemMaxBytes = (MAX_LEAF_UTF8_BYTES - extBytes).coerceAtLeast(1)
            val charTrimmed = if (stemSource.length > stemMaxChars) {
                var cut = stemMaxChars
                if (cut > 0 && Character.isHighSurrogate(stemSource[cut - 1])) cut--
                stemSource.substring(0, cut)
            } else {
                stemSource
            }
            val stem = truncateUtf8Bytes(charTrimmed, stemMaxBytes).trimEnd('.')
            val combined = (stem.ifEmpty { "capsule_item" } + ext).trimEnd('.')
            return combined.ifEmpty { "capsule_item" }
        }

        internal fun sanitizeSubFolder(raw: String): String {
            val parts = raw.replace('\\', '/').split('/').map { it.trim() }.filter { it.isNotEmpty() }
            if (parts.isEmpty()) return "DAYTOOL/RocinTime"
            val valid = parts.all { it != "." && it != ".." && SAFE_SUBFOLDER_SEG.matches(it) }
            if (!valid) throw SecurityException("無効な保存先サブフォルダ指定です")
            return parts.joinToString("/")
        }

        internal fun isForbiddenInternalAuthority(authority: String?, ownPackage: String): Boolean {
            if (authority.isNullOrBlank()) return true
            val pkgLower = ownPackage.trim().lowercase(Locale.ROOT)
            if (pkgLower.isEmpty()) return true
            val authLower = authority.trim().lowercase(Locale.ROOT)
            if (authLower.contains('@') || authLower.contains(':') || authLower.any { it.code < 0x20 || it.isWhitespace() }) {
                return true
            }
            return authLower == pkgLower || authLower.startsWith("$pkgLower.")
        }

        internal fun isSymbolicLinkSafe(file: File): Boolean = try {
            Files.isSymbolicLink(file.toPath())
        } catch (_: LinkageError) {
            try {
                val st = android.system.Os.lstat(file.path)
                android.system.OsConstants.S_ISLNK(st.st_mode)
            } catch (e: android.system.ErrnoException) {
                e.errno != android.system.OsConstants.ENOENT
            } catch (_: Throwable) {
                true
            }
        } catch (_: Throwable) {
            true
        }

        internal fun deleteRecursivelyNoSymlink(target: File) {
            try {
                if (isSymbolicLinkSafe(target)) {
                    target.delete()
                    return
                }
                if (target.isDirectory) {
                    target.listFiles()?.forEach { deleteRecursivelyNoSymlink(it) }
                }
                target.delete()
            } catch (_: Throwable) {}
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
                deleteRecursivelyNoSymlink(dir)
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
        if (isForbiddenInternalAuthority(uri.authority, context.packageName)) {
            throw SecurityException("アプリ内部プロバイダ URI は許可されていません")
        }
        val segments = uri.pathSegments.orEmpty()
        if (segments.any { it == ".." || it.indexOf('\u0000') >= 0 }) {
            throw SecurityException("不正な URI パスです")
        }
    }

    fun queryUriMetadata(uri: Uri): StagedFileInfo {
        requireContentUri(uri)
        var name = "item"
        var size = 0L
        val cr = context.contentResolver
        val mime = runCatching { cr.getType(uri) }.getOrNull()?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
        var cursor: Cursor? = null
        try {
            cursor = runCatching {
                cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            }.getOrNull()
            if (cursor != null && cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                    cursor.getString(nameIdx)?.takeIf { it.isNotBlank() }?.let { name = it }
                }
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx).coerceAtLeast(0L)
            }
        } finally {
            runCatching { cursor?.close() }
        }
        val lower = name.lowercase(Locale.ROOT)
        val mimeLower = mime.lowercase(Locale.ROOT)
        val entryType = when {
            mimeLower.startsWith("image/jpeg") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> 2
            mimeLower.startsWith("video/") || lower.endsWith(".mp4") || lower.endsWith(".mov") || lower.endsWith(".m4v") -> 3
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

    fun copyUriToFile(
        uri: Uri,
        dest: File,
        maxBytes: Long = Long.MAX_VALUE,
        failOnLimitExceeded: Boolean = false,
        isCancelled: () -> Boolean = { false },
    ): Long {
        requireContentUri(uri)
        require(maxBytes >= 0L) { "maxBytes must be non-negative" }
        if (isSymbolicLinkSafe(dest)) {
            throw SecurityException("出力先にシンボリックリンクは指定できません")
        }
        val cr = context.contentResolver
        val input = cr.openInputStream(uri)
            ?: throw IllegalStateException("選択したファイルを開けませんでした: $uri")
        var total = 0L
        var nextSpaceCheckAt = SPACE_RECHECK_INTERVAL_BYTES
        val buf = ByteArray(IO_BUF_SIZE)
        try {
            input.use { src ->
                FileOutputStream(dest).use { dst ->
                    while (total < maxBytes) {
                        if (isCancelled() || Thread.currentThread().isInterrupted) {
                            throw InterruptedException("処理がキャンセルされました")
                        }
                        val toRead = minOf(buf.size.toLong(), maxBytes - total).toInt()
                        val n = src.read(buf, 0, toRead)
                        if (n < 0) break
                        if (n == 0) continue
                        dst.write(buf, 0, n)
                        total += n
                        if (total >= nextSpaceCheckAt) {
                            nextSpaceCheckAt = if (total > Long.MAX_VALUE - SPACE_RECHECK_INTERVAL_BYTES) {
                                Long.MAX_VALUE
                            } else {
                                total + SPACE_RECHECK_INTERVAL_BYTES
                            }
                            if (availableSpaceBytes() < SAFETY_FREE_MARGIN_BYTES) {
                                throw IllegalStateException("コピー中に空きストレージ安全マージン（1 GiB）を下回ったため中断しました")
                            }
                        }
                    }
                    if (failOnLimitExceeded && total == maxBytes && src.read() >= 0) {
                        throw IllegalStateException("入力ファイルが上限サイズ（$maxBytes bytes）を超えています")
                    }
                    dst.flush()
                    runCatching { dst.fd.sync() }
                }
            }
            return total
        } catch (t: Throwable) {
            runCatching { if (!isSymbolicLinkSafe(dest)) dest.delete() }
            throw t
        } finally {
            buf.fill(0)
        }
    }

    fun exportFileToDownloads(
        sourceFile: File,
        displayName: String,
        mimeType: String,
        subFolder: String = "DAYTOOL/RocinTime",
        isCancelled: () -> Boolean = { false },
    ): Map<String, Any> {
        if (!sourceFile.isFile || isSymbolicLinkSafe(sourceFile)) {
            throw SecurityException("書き出し元ファイルが不正またはシンボリックリンクです")
        }
        val safeName = sanitizeLeafName(displayName)
        val safeSubFolder = sanitizeSubFolder(subFolder)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                put(MediaStore.Downloads.MIME_TYPE, mimeType)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/$safeSubFolder")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val itemUri = resolver.insert(collection, values)
                ?: throw IllegalStateException("Download/$safeSubFolder へのファイル登録に失敗しました")
            val expectedBytes = sourceFile.length()
            var bytesWritten = 0L
            val buf = ByteArray(IO_BUF_SIZE)
            try {
                resolver.openOutputStream(itemUri)?.use { out ->
                    FileInputStream(sourceFile).use { inp ->
                        while (true) {
                            if (isCancelled() || Thread.currentThread().isInterrupted) {
                                throw InterruptedException("書き出しがキャンセルされました")
                            }
                            val n = inp.read(buf)
                            if (n < 0) break
                            if (n == 0) continue
                            out.write(buf, 0, n)
                            bytesWritten += n
                        }
                        out.flush()
                    }
                } ?: throw IllegalStateException("出力ストリームを開けませんでした")
                if (bytesWritten != expectedBytes) {
                    throw IllegalStateException("書き出しサイズ不一致 ($bytesWritten != $expectedBytes)")
                }
                val updated = resolver.update(
                    itemUri,
                    ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) },
                    null,
                    null,
                )
                if (updated <= 0) {
                    throw IllegalStateException("Download/$safeSubFolder の公開確定 (IS_PENDING=0) に失敗しました")
                }
            } catch (t: Throwable) {
                runCatching { resolver.delete(itemUri, null, null) }
                throw t
            } finally {
                buf.fill(0)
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
                "relativePath" to "Download/$safeSubFolder/$actualName",
                "sizeBytes" to bytesWritten,
            )
        }
        throw IllegalStateException("Rocin'Time は Android 16 (API 36+) 専用です")
    }

    /**
     * Builds a system-approved MediaStore delete dialog PendingIntent for original media URIs
     * after capsule export + readback verification succeeds. Resolves SAF document URIs to
     * MediaStore URIs via [MediaStore.getMediaUri] on Android 11+.
     */
    fun buildDeleteRequest(uriStrings: List<String>): PendingIntent? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
        val mediaUris = uriStrings.mapNotNull { s ->
            val parsed = runCatching { Uri.parse(s) }.getOrNull() ?: return@mapNotNull null
            if (!parsed.scheme.equals("content", ignoreCase = true)) return@mapNotNull null
            if (isForbiddenInternalAuthority(parsed.authority, context.packageName)) return@mapNotNull null
            val resolved = if (parsed.authority == MediaStore.AUTHORITY) {
                parsed
            } else {
                runCatching { MediaStore.getMediaUri(context, parsed) }.getOrNull()
            }
            resolved?.takeIf {
                it.scheme.equals("content", ignoreCase = true) && it.authority == MediaStore.AUTHORITY
            }
        }.distinct()
        if (mediaUris.isEmpty()) return null
        return runCatching {
            MediaStore.createDeleteRequest(context.contentResolver, mediaUris)
        }.getOrNull()
    }
}
