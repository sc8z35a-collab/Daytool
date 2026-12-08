package io.github.sc8z35a.daytool.media

import android.app.Activity
import android.content.ContentUris
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ColorSpace
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.media.MediaFormat
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.exifinterface.media.ExifInterface
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Handles all 3 media import pathways without hitting Android's 1MB Binder IPC limit:
 *  1. SAF Multi-Select (ACTION_OPEN_DOCUMENT + EXTRA_ALLOW_MULTIPLE)
 *  2. SAF Folder Tree Bulk Import (ACTION_OPEN_DOCUMENT_TREE + paginated cursor session)
 *  3. In-App MediaStore Paginated Picker (buckets + paged queries)
 *
 * Also handles:
 *  - Accurate orientation-adjusted metadata probing (EXIF + video rotation + HDR detection)
 *  - Android ImageDecoder fallback pre-decoding for HEIC/HEIF/AVIF/RAW/EXIF-rotated images
 *  - Safe POSIX local input staging for FFmpeg without FFmpegKit's unsafe `saf:` protocol
 */
class MediaPickerHandler(private val context: Context) {

    companion object {
        const val REQ_PICK_DOCUMENTS = 42001
        const val REQ_PICK_TREE = 42002

        private const val EXPORT_COPY_BUFFER_BYTES = 256 * 1024
        private const val MIN_FREE_STORAGE_MARGIN_BYTES = 64L * 1024L * 1024L
        private const val MAX_TREE_SCAN_ITEMS = 50_000
        private const val MAX_TREE_SESSIONS = 16
        private const val MAX_EXPORT_COPY_BYTES = 32L * 1024L * 1024L * 1024L
        private const val MAX_PREDECODE_DIMENSION = 8192
        private const val MAX_STAGE_BASENAME_CHARS = 80

        private val IMAGE_EXTENSIONS = setOf(
            "jpg", "jpeg", "png", "webp", "gif", "bmp", "heic", "heif",
            "avif", "tif", "tiff", "dng", "raw", "ico",
        )
        private val VIDEO_EXTENSIONS = setOf(
            "mp4", "mov", "m4v", "mkv", "webm", "avi", "3gp", "3g2",
            "ts", "mts", "m2ts", "flv", "wmv", "mpeg", "mpg", "ogv",
        )
        private val PREDECODE_PREFERRED_EXTENSIONS = setOf(
            "heic", "heif", "avif", "dng", "raw", "webp", "tif", "tiff", "bmp", "ico",
        )

        internal fun classifyMediaKindStatic(mimeType: String, fileName: String): String? {
            val lowerMime = mimeType.lowercase(Locale.ROOT)
            if (lowerMime.startsWith("image/")) return "image"
            if (lowerMime.startsWith("video/")) return "video"
            val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
            if (ext in IMAGE_EXTENSIONS) return "image"
            if (ext in VIDEO_EXTENSIONS) return "video"
            return null
        }

        internal fun computeRequiredMegabytesCeil(requiredBytes: Long): Long {
            val clamped = requiredBytes.coerceAtLeast(0L)
            val mib = 1024L * 1024L
            return (clamped / mib) + if (clamped % mib > 0L) 1L else 0L
        }

        internal fun computeHasMore(offset: Int, returnedCount: Int, totalCount: Int): Boolean {
            return offset.coerceAtLeast(0).toLong() + returnedCount.coerceAtLeast(0).toLong() <
                totalCount.coerceAtLeast(0).toLong()
        }

        internal fun normalizeRotation(raw: Int): Int = ((raw % 360) + 360) % 360
    }

    private data class TreeScanSession(
        val items: List<Map<String, Any?>>,
        val seq: Long,
    )

    private val sessionLock = Any()
    private val sessionSeq = AtomicLong(0L)
    private val treeSessions = ConcurrentHashMap<String, TreeScanSession>()

    private fun storeImportSession(items: List<Map<String, Any?>>): String {
        synchronized(sessionLock) {
            while (treeSessions.size >= MAX_TREE_SESSIONS) {
                val oldest = treeSessions.entries.minByOrNull { it.value.seq }?.key ?: break
                treeSessions.remove(oldest)
            }
            val sessionId = UUID.randomUUID().toString()
            treeSessions[sessionId] = TreeScanSession(items, sessionSeq.incrementAndGet())
            return sessionId
        }
    }

    fun buildOpenDocumentsIntent(): Intent {
        return Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("image/*", "video/*"))
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }
    }

    fun buildOpenTreeIntent(): Intent {
        return Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }
    }

    /**
     * Parses SAF multi-select result into a paginated session ID so even large selections
     * never exceed Flutter MethodChannel / Binder payload limits.
     */
    fun handleOpenDocumentsResult(resultCode: Int, data: Intent?): Map<String, Any>? {
        if (resultCode != Activity.RESULT_OK || data == null) return null

        val uris = ArrayList<Uri>()
        val clipData = data.clipData
        if (clipData != null) {
            for (i in 0 until clipData.itemCount) {
                clipData.getItemAt(i)?.uri?.let { uris.add(it) }
            }
        } else {
            data.data?.let { uris.add(it) }
        }

        if (uris.isEmpty()) return null

        val items = ArrayList<Map<String, Any?>>(uris.size)
        for (uri in uris) {
            tryPersistReadPermission(uri)
            val meta = probeUriLightweight(uri)
            if (meta != null) items.add(meta)
        }

        val sessionId = storeImportSession(items)
        return mapOf(
            "sessionId" to sessionId,
            "totalCount" to items.size,
        )
    }

    /**
     * Scans a SAF folder tree recursively using DocumentsContract ContentResolver queries
     * (substantially faster than DocumentFile.listFiles on thousands of files) and stores
     * the results in a paginated native session.
     */
    fun handleOpenTreeResult(resultCode: Int, data: Intent?): Map<String, Any>? {
        if (resultCode != Activity.RESULT_OK || data == null) return null
        val treeUri = data.data ?: return null
        tryPersistReadPermission(treeUri)

        val rootDocId = try {
            DocumentsContract.getTreeDocumentId(treeUri)
        } catch (_: Throwable) {
            return null
        }
        val collected = ArrayList<Map<String, Any?>>()
        val stack = ArrayDeque<String>()
        val visitedDirs = HashSet<String>()
        stack.addLast(rootDocId)
        visitedDirs.add(rootDocId)

        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
        )

        val resolver = context.contentResolver
        while (stack.isNotEmpty() && collected.size < MAX_TREE_SCAN_ITEMS) {
            val parentDocId = stack.removeFirst()
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
            try {
                resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                    val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                    val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
                    val sizeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)

                    while (cursor.moveToNext() && collected.size < MAX_TREE_SCAN_ITEMS) {
                        val docId = if (idIdx >= 0 && !cursor.isNull(idIdx)) cursor.getString(idIdx) else continue
                        if (docId.isNullOrEmpty()) continue
                        val name = if (nameIdx >= 0 && !cursor.isNull(nameIdx)) cursor.getString(nameIdx) ?: "media" else "media"
                        val mime = if (mimeIdx >= 0 && !cursor.isNull(mimeIdx)) cursor.getString(mimeIdx) ?: "" else ""
                        val size = if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) cursor.getLong(sizeIdx).coerceAtLeast(0L) else 0L

                        if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                            if (visitedDirs.size < MAX_TREE_SCAN_ITEMS && visitedDirs.add(docId)) {
                                stack.addLast(docId)
                            }
                            continue
                        }

                        val mediaKind = classifyMediaKind(mime, name) ?: continue
                        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                        collected.add(
                            mapOf(
                                "uri" to docUri.toString(),
                                "displayName" to name,
                                "mimeType" to mime.ifBlank { guessMimeFromName(name) },
                                "mediaType" to mediaKind,
                                "sizeBytes" to size,
                                "width" to 0,
                                "height" to 0,
                                "durationMs" to 0,
                                "hasAudio" to (mediaKind == "video"),
                                "rotationDegrees" to 0,
                                "exifOrientation" to 1,
                                "isHdr" to false,
                                "requiresImagePredecode" to (mediaKind == "image" && shouldPredecodeImage(name, mime, 1)),
                                "metadataProbed" to false,
                            ),
                        )
                    }
                }
            } catch (_: Exception) {
                // Continue scanning remaining directories if one subdir is inaccessible
            }
        }

        // Deterministic sort by display name so numbered image sequences stay ordered
        collected.sortBy { (it["displayName"] as? String)?.lowercase(Locale.ROOT) ?: "" }

        val sessionId = storeImportSession(collected)
        return mapOf(
            "sessionId" to sessionId,
            "totalCount" to collected.size,
        )
    }

    fun readImportSessionPage(sessionId: String, offset: Int, limit: Int): Map<String, Any> {
        val session = treeSessions[sessionId]
            ?: return mapOf("items" to emptyList<Map<String, Any?>>(), "hasMore" to false, "totalCount" to 0)
        val total = session.items.size
        val safeOffset = offset.coerceIn(0, total)
        val safeLimit = limit.coerceIn(1, 500)
        val safeEnd = (safeOffset.toLong() + safeLimit.toLong()).coerceAtMost(total.toLong()).toInt()
        val slice = ArrayList(session.items.subList(safeOffset, safeEnd))
        return mapOf(
            "items" to slice,
            "hasMore" to (safeEnd < total),
            "totalCount" to total,
        )
    }

    fun closeImportSession(sessionId: String) {
        synchronized(sessionLock) {
            treeSessions.remove(sessionId)
        }
    }

    /**
     * Lists MediaStore albums/buckets containing images and/or videos.
     */
    fun listMediaBuckets(): List<Map<String, Any>> {
        val resolver = context.contentResolver
        val filesUri = MediaStore.Files.getContentUri("external")
        val projection = arrayOf(
            MediaStore.MediaColumns.BUCKET_ID,
            MediaStore.MediaColumns.BUCKET_DISPLAY_NAME,
            MediaStore.Files.FileColumns.MEDIA_TYPE,
        )
        val selection = "${MediaStore.Files.FileColumns.MEDIA_TYPE} IN (?, ?)"
        val selectionArgs = arrayOf(
            MediaStore.Files.FileColumns.MEDIA_TYPE_IMAGE.toString(),
            MediaStore.Files.FileColumns.MEDIA_TYPE_VIDEO.toString(),
        )

        val counts = LinkedHashMap<String, Int>()
        val names = LinkedHashMap<String, String>()
        var totalCount = 0

        resolver.query(filesUri, projection, selection, selectionArgs, null)?.use { cursor ->
            val bucketIdIdx = cursor.getColumnIndex(MediaStore.MediaColumns.BUCKET_ID)
            val bucketNameIdx = cursor.getColumnIndex(MediaStore.MediaColumns.BUCKET_DISPLAY_NAME)
            while (cursor.moveToNext()) {
                totalCount++
                val bucketId = if (bucketIdIdx >= 0 && !cursor.isNull(bucketIdIdx)) cursor.getString(bucketIdIdx) ?: "unknown" else "unknown"
                val bucketName = if (bucketNameIdx >= 0 && !cursor.isNull(bucketNameIdx)) cursor.getString(bucketNameIdx) ?: "その他" else "その他"
                counts[bucketId] = (counts[bucketId] ?: 0) + 1
                names.putIfAbsent(bucketId, bucketName)
            }
        }

        val result = ArrayList<Map<String, Any>>()
        result.add(mapOf("bucketId" to "__ALL__", "name" to "すべて", "count" to totalCount))
        counts.entries
            .sortedByDescending { it.value }
            .forEach { (id, count) ->
                result.add(
                    mapOf(
                        "bucketId" to id,
                        "name" to (names[id] ?: "その他"),
                        "count" to count,
                    ),
                )
            }
        return result
    }

    /**
     * Queries a paginated slice of device images/videos from MediaStore.
     */
    fun queryMediaStorePage(
        bucketId: String?,
        mediaFilter: String,
        offset: Int,
        limit: Int,
    ): Map<String, Any> {
        val resolver = context.contentResolver
        val filesUri = MediaStore.Files.getContentUri("external")

        val projection = arrayOf(
            MediaStore.Files.FileColumns._ID,
            MediaStore.Files.FileColumns.DISPLAY_NAME,
            MediaStore.Files.FileColumns.MIME_TYPE,
            MediaStore.Files.FileColumns.MEDIA_TYPE,
            MediaStore.Files.FileColumns.SIZE,
            MediaStore.Files.FileColumns.WIDTH,
            MediaStore.Files.FileColumns.HEIGHT,
            MediaStore.Video.Media.DURATION,
            MediaStore.MediaColumns.ORIENTATION,
        )

        val whereClauses = ArrayList<String>()
        val whereArgs = ArrayList<String>()

        when (mediaFilter) {
            "image" -> {
                whereClauses.add("${MediaStore.Files.FileColumns.MEDIA_TYPE} = ?")
                whereArgs.add(MediaStore.Files.FileColumns.MEDIA_TYPE_IMAGE.toString())
            }
            "video" -> {
                whereClauses.add("${MediaStore.Files.FileColumns.MEDIA_TYPE} = ?")
                whereArgs.add(MediaStore.Files.FileColumns.MEDIA_TYPE_VIDEO.toString())
            }
            else -> {
                whereClauses.add("${MediaStore.Files.FileColumns.MEDIA_TYPE} IN (?, ?)")
                whereArgs.add(MediaStore.Files.FileColumns.MEDIA_TYPE_IMAGE.toString())
                whereArgs.add(MediaStore.Files.FileColumns.MEDIA_TYPE_VIDEO.toString())
            }
        }

        if (!bucketId.isNullOrBlank() && bucketId != "__ALL__") {
            whereClauses.add("${MediaStore.MediaColumns.BUCKET_ID} = ?")
            whereArgs.add(bucketId)
        }

        val selection = whereClauses.joinToString(" AND ")
        val sortOrder = "${MediaStore.Files.FileColumns.DATE_ADDED} DESC, ${MediaStore.Files.FileColumns._ID} DESC"

        val safeLimit = limit.coerceIn(1, 200)
        val safeOffset = offset.coerceAtLeast(0)
        val items = ArrayList<Map<String, Any?>>(safeLimit)
        var totalCount = 0

        resolver.query(filesUri, projection, selection, whereArgs.toTypedArray(), sortOrder)?.use { cursor ->
            totalCount = cursor.count.coerceAtLeast(0)
            if (safeOffset < totalCount && cursor.moveToPosition(safeOffset)) {
                val idIdx = cursor.getColumnIndex(MediaStore.Files.FileColumns._ID)
                val nameIdx = cursor.getColumnIndex(MediaStore.Files.FileColumns.DISPLAY_NAME)
                val mimeIdx = cursor.getColumnIndex(MediaStore.Files.FileColumns.MIME_TYPE)
                val typeIdx = cursor.getColumnIndex(MediaStore.Files.FileColumns.MEDIA_TYPE)
                val sizeIdx = cursor.getColumnIndex(MediaStore.Files.FileColumns.SIZE)
                val widthIdx = cursor.getColumnIndex(MediaStore.Files.FileColumns.WIDTH)
                val heightIdx = cursor.getColumnIndex(MediaStore.Files.FileColumns.HEIGHT)
                val durIdx = cursor.getColumnIndex(MediaStore.Video.Media.DURATION)
                val orientIdx = cursor.getColumnIndex(MediaStore.MediaColumns.ORIENTATION)

                if (idIdx >= 0 && typeIdx >= 0) {
                    var taken = 0
                    do {
                        if (cursor.isNull(idIdx) || cursor.isNull(typeIdx)) continue
                        val id = cursor.getLong(idIdx)
                        val mediaTypeInt = cursor.getInt(typeIdx)
                        val isVideo = mediaTypeInt == MediaStore.Files.FileColumns.MEDIA_TYPE_VIDEO
                        val contentUri = if (isVideo) {
                            ContentUris.withAppendedId(MediaStore.Video.Media.EXTERNAL_CONTENT_URI, id)
                        } else {
                            ContentUris.withAppendedId(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id)
                        }
                        val name = if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                            cursor.getString(nameIdx) ?: (if (isVideo) "video_$id.mp4" else "image_$id.jpg")
                        } else {
                            if (isVideo) "video_$id.mp4" else "image_$id.jpg"
                        }
                        val mime = if (mimeIdx >= 0 && !cursor.isNull(mimeIdx)) {
                            cursor.getString(mimeIdx) ?: guessMimeFromName(name)
                        } else {
                            guessMimeFromName(name)
                        }
                        val size = if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) cursor.getLong(sizeIdx).coerceAtLeast(0L) else 0L
                        var w = if (widthIdx >= 0 && !cursor.isNull(widthIdx)) cursor.getInt(widthIdx).coerceAtLeast(0) else 0
                        var h = if (heightIdx >= 0 && !cursor.isNull(heightIdx)) cursor.getInt(heightIdx).coerceAtLeast(0) else 0
                        val durMs = if (isVideo && durIdx >= 0 && !cursor.isNull(durIdx)) cursor.getLong(durIdx).coerceAtLeast(0L) else 0L
                        val rot = if (orientIdx >= 0 && !cursor.isNull(orientIdx)) normalizeRotation(cursor.getInt(orientIdx)) else 0

                        if ((rot == 90 || rot == 270) && w > 0 && h > 0) {
                            val tmp = w
                            w = h
                            h = tmp
                        }

                        val exifFromRot = when (rot) {
                            90 -> ExifInterface.ORIENTATION_ROTATE_90
                            180 -> ExifInterface.ORIENTATION_ROTATE_180
                            270 -> ExifInterface.ORIENTATION_ROTATE_270
                            else -> ExifInterface.ORIENTATION_NORMAL
                        }

                        items.add(
                            mapOf(
                                "uri" to contentUri.toString(),
                                "displayName" to name,
                                "mimeType" to mime,
                                "mediaType" to if (isVideo) "video" else "image",
                                "sizeBytes" to size,
                                "width" to w,
                                "height" to h,
                                "durationMs" to durMs,
                                "hasAudio" to isVideo,
                                "rotationDegrees" to rot,
                                "exifOrientation" to exifFromRot,
                                "isHdr" to false,
                                "requiresImagePredecode" to (!isVideo && shouldPredecodeImage(name, mime, exifFromRot)),
                                "metadataProbed" to false,
                            ),
                        )
                        taken++
                    } while (taken < safeLimit && cursor.moveToNext())
                }
            }
        }

        return mapOf(
            "items" to items,
            "totalCount" to totalCount,
            "hasMore" to computeHasMore(safeOffset, items.size, totalCount),
        )
    }

    /**
     * Deeply probes a single media URI for exact dimensions (rotation/EXIF corrected),
     * duration, audio presence, rotation degrees, EXIF orientation, and 10-bit HDR color transfer.
     */
    fun probeClipMetadata(uriString: String, mediaTypeHint: String?): Map<String, Any?> {
        val uri = Uri.parse(uriString)
        val isContentUri = uri.scheme.equals("content", ignoreCase = true)
        if (isContentUri) {
            MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
        }

        var displayName = uri.lastPathSegment ?: "media"
        var sizeBytes = 0L
        var mimeType = ""

        if (isContentUri) {
            mimeType = try {
                context.contentResolver.getType(uri) ?: ""
            } catch (_: Throwable) {
                ""
            }
            try {
                context.contentResolver.query(
                    uri,
                    arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                    null,
                    null,
                    null,
                )?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                            displayName = cursor.getString(nameIdx)
                        }
                        if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                            sizeBytes = cursor.getLong(sizeIdx).coerceAtLeast(0L)
                        }
                    }
                }
            } catch (_: Exception) {}
        } else {
            val file = requireSafeLocalInputUri(uriString, uri)
            if (file.exists()) {
                displayName = file.name
                sizeBytes = file.length().coerceAtLeast(0L)
            }
        }

        if (mimeType.isBlank()) {
            mimeType = guessMimeFromName(displayName)
        }

        val kind = mediaTypeHint ?: classifyMediaKind(mimeType, displayName) ?: "image"
        return if (kind == "video") {
            probeVideoMetadata(uriString, uri, isContentUri, displayName, mimeType, sizeBytes)
        } else {
            probeImageMetadata(uriString, uri, isContentUri, displayName, mimeType, sizeBytes)
        }
    }

    private fun approvedStagingRoots(): List<File> =
        listOfNotNull(context.cacheDir, context.externalCacheDir)

    private fun requireSafeLocalInputFile(rawPath: String): File =
        MediaPathPolicy.requireSafeLocalInput(
            candidate = File(rawPath),
            appPrivateDataRoot = File(context.applicationInfo.dataDir),
            allowedPrivateSubdirs = approvedStagingRoots(),
        )

    private fun requireSafeLocalInputUri(uriString: String, uri: Uri): File {
        val scheme = uri.scheme
        val rawPath = when {
            scheme == null -> uriString
            scheme.equals("file", ignoreCase = true) -> uri.path ?: throw SecurityException("無効な file URI です")
            else -> throw SecurityException("許可されていない URI スキームです: $scheme")
        }
        return requireSafeLocalInputFile(rawPath)
    }

    private fun requireSafeStagingTarget(rawPath: String): File =
        MediaPathPolicy.requireContainedWithin(
            target = File(rawPath),
            allowedRoots = approvedStagingRoots(),
        )

    /**
     * Resolves a media URI into a real local POSIX file path readable by FFmpeg
     * without FFmpegKit's `saf:` protocol (which causes JNI SIGSEGV on detached
     * input_thread pthreads and fails on repeated opens).
     *
     * Resolution order:
     *  1. Local `file://` or plain path readable directly (and for images, no `%` in path)
     *     -> zero-copy (`isTempCopy = false`).
     *  2. MediaStore `content://media/...` video whose `DATA` path is directly readable
     *     -> zero-copy (`isTempCopy = false`).
     *  3. All other `content://` URIs (images, SAF documents/trees, Android 14+ selected
     *     access, SD cards, cloud providers, or non-directly-readable MediaStore items)
     *     -> verify free storage (>= size + 64MB) and stream-copy with a 256KB buffer
     *     into `targetDirPath/<baseName>.<ext>` (`isTempCopy = true`).
     */
    fun prepareInputFileForExport(
        uriString: String,
        targetDirPath: String,
        baseName: String,
        isVideo: Boolean,
        displayNameHint: String?,
        mimeTypeHint: String?,
    ): Map<String, Any> {
        val uri = Uri.parse(uriString)
        val isContentUri = uri.scheme.equals("content", ignoreCase = true)
        if (isContentUri) {
            MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
        }

        // 1. Direct local file path (`file://` or plain path)
        if (!isContentUri) {
            val localFile = requireSafeLocalInputUri(uriString, uri)
            if (canOpenFileDirectly(localFile) && (isVideo || !localFile.absolutePath.contains('%'))) {
                return mapOf(
                    "path" to localFile.absolutePath,
                    "isTempCopy" to false,
                    "sizeBytes" to localFile.length(),
                )
            }
        }

        // 2. Zero-copy direct path for readable MediaStore videos
        if (isContentUri && isVideo && uri.authority == "media") {
            val directFile = queryReadableMediaStoreFile(uri)
            if (directFile != null) {
                return mapOf(
                    "path" to directFile.absolutePath,
                    "isTempCopy" to false,
                    "sizeBytes" to directFile.length(),
                )
            }
        }

        // 3. Stream copy into export work directory with 256KB buffer (O(1) RAM)
        var displayName = displayNameHint?.takeIf { it.isNotBlank() }
        var expectedSize = 0L
        var mimeType = mimeTypeHint?.takeIf { it.isNotBlank() } ?: ""

        if (isContentUri) {
            if (mimeType.isBlank()) {
                mimeType = try {
                    context.contentResolver.getType(uri) ?: ""
                } catch (_: Throwable) {
                    ""
                }
            }
            try {
                context.contentResolver.query(
                    uri,
                    arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                    null,
                    null,
                    null,
                )?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (displayName.isNullOrBlank() && nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                            displayName = cursor.getString(nameIdx)
                        }
                        if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                            expectedSize = cursor.getLong(sizeIdx).coerceAtLeast(0L)
                        }
                    }
                }
            } catch (_: Exception) {}
        } else {
            val localFile = requireSafeLocalInputUri(uriString, uri)
            if (localFile.exists()) {
                if (displayName.isNullOrBlank()) displayName = localFile.name
                expectedSize = localFile.length().coerceAtLeast(0L)
            }
        }

        val resolvedDisplayName = displayName
            ?.takeIf { it.isNotBlank() }
            ?: uri.lastPathSegment
            ?: if (isVideo) "clip.mp4" else "image.jpg"
        if (mimeType.isBlank()) {
            mimeType = guessMimeFromName(resolvedDisplayName)
        }
        if (expectedSize > MAX_EXPORT_COPY_BYTES) {
            throw IllegalStateException("入力ファイルサイズが上限を超えました: $resolvedDisplayName")
        }

        val targetDir = requireSafeStagingTarget(targetDirPath)
        targetDir.mkdirs()

        // Verify sufficient free disk space (expectedSize + 64MB safety margin, overflow-safe)
        val clampedExpected = expectedSize.coerceIn(0L, MAX_EXPORT_COPY_BYTES)
        val requiredBytes = clampedExpected + MIN_FREE_STORAGE_MARGIN_BYTES
        val availableBytes = try {
            StatFs(targetDir.absolutePath).availableBytes
        } catch (_: Throwable) {
            Long.MAX_VALUE
        }
        if (availableBytes < requiredBytes) {
            val reqMb = computeRequiredMegabytesCeil(requiredBytes)
            val availMb = availableBytes.coerceAtLeast(0L) / (1024L * 1024L)
            throw IllegalStateException(
                "ストレージの空き容量が不足しています（必要: 約${reqMb}MB / 空き: 約${availMb}MB）。不要なファイルを整理してから再試行してください。",
            )
        }

        val safeBase = baseName.replace(Regex("[^a-zA-Z0-9_-]"), "_").take(MAX_STAGE_BASENAME_CHARS).ifBlank { "in_clip" }
        val safeExt = resolveSafeExtension(resolvedDisplayName, mimeType, isVideo)
        val outFile = MediaPathPolicy.requireContainedWithin(
            target = File(targetDir, "$safeBase.$safeExt"),
            allowedRoots = approvedStagingRoots(),
        )
        val tmpPart = MediaPathPolicy.requireContainedWithin(
            target = File(targetDir, "$safeBase.${System.nanoTime()}.part"),
            allowedRoots = approvedStagingRoots(),
        )

        var copiedBytes = 0L
        try {
            val inputStream = openInputStream(uriString, uri, isContentUri)
                ?: throw IllegalStateException("入力ファイルを開けませんでした: $resolvedDisplayName")
            inputStream.use { input ->
                FileOutputStream(tmpPart, false).use { output ->
                    val buffer = ByteArray(EXPORT_COPY_BUFFER_BYTES)
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        copiedBytes += read
                        if (copiedBytes > MAX_EXPORT_COPY_BYTES) {
                            throw IllegalStateException("入力ファイルサイズが上限を超えました: $resolvedDisplayName")
                        }
                        output.write(buffer, 0, read)
                    }
                    output.flush()
                }
            }
            if (copiedBytes <= 0L) {
                throw IllegalStateException("入力ファイルが空のため読み込めませんでした: $resolvedDisplayName")
            }
            if (!tmpPart.renameTo(outFile)) {
                outFile.delete()
                if (!tmpPart.renameTo(outFile)) {
                    throw IllegalStateException("ステージング一時ファイルの反映に失敗しました: $resolvedDisplayName")
                }
            }
        } catch (t: Throwable) {
            runCatching { if (tmpPart.exists()) tmpPart.delete() }
            runCatching { if (outFile.exists()) outFile.delete() }
            throw t
        }

        return mapOf(
            "path" to outFile.absolutePath,
            "isTempCopy" to true,
            "sizeBytes" to copiedBytes,
        )
    }

    private fun canOpenFileDirectly(file: File): Boolean {
        if (!file.exists() || !file.isFile || !file.canRead()) return false
        return try {
            FileInputStream(file).use { it.read() }
            true
        } catch (_: Throwable) {
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun queryReadableMediaStoreFile(uri: Uri): File? {
        return try {
            context.contentResolver.query(
                uri,
                arrayOf(MediaStore.MediaColumns.DATA),
                null,
                null,
                null,
            )?.use { cursor ->
                if (!cursor.moveToFirst()) return null
                val dataIdx = cursor.getColumnIndex(MediaStore.MediaColumns.DATA)
                if (dataIdx < 0 || cursor.isNull(dataIdx)) return null
                val dataPath = cursor.getString(dataIdx)
                if (dataPath.isNullOrBlank()) return null
                val candidate = requireSafeLocalInputFile(dataPath)
                if (canOpenFileDirectly(candidate)) candidate else null
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun resolveSafeExtension(
        displayName: String?,
        mimeType: String?,
        isVideo: Boolean,
    ): String {
        val rawFromName = displayName
            ?.takeIf { it.contains('.') }
            ?.substringAfterLast('.', "")
            ?.lowercase(Locale.ROOT)
            ?.replace(Regex("[^a-z0-9]"), "")
            ?.takeIf { it.length in 1..8 }
        if (rawFromName != null && (rawFromName in IMAGE_EXTENSIONS || rawFromName in VIDEO_EXTENSIONS)) {
            return rawFromName
        }

        val lowerMime = mimeType?.lowercase(Locale.ROOT)?.substringBefore(';')?.trim() ?: ""
        val fromMimeMap = MimeTypeMap.getSingleton()
            .getExtensionFromMimeType(lowerMime)
            ?.lowercase(Locale.ROOT)
            ?.replace(Regex("[^a-z0-9]"), "")
            ?.takeIf { it.length in 1..8 }
        if (fromMimeMap != null) {
            return fromMimeMap
        }

        return when (lowerMime) {
            "image/jpeg" -> "jpg"
            "image/png" -> "png"
            "image/webp" -> "webp"
            "image/gif" -> "gif"
            "image/heic" -> "heic"
            "image/heif" -> "heif"
            "image/avif" -> "avif"
            "video/mp4" -> "mp4"
            "video/quicktime" -> "mov"
            "video/x-matroska" -> "mkv"
            "video/webm" -> "webm"
            "video/3gpp" -> "3gp"
            else -> rawFromName ?: if (isVideo) "mp4" else "jpg"
        }
    }

    /**
     * Pre-decodes HEIC/HEIF/AVIF/RAW/WebP/EXIF-rotated images into a clean,
     * orientation-corrected 8-bit sRGB PNG using Android's ImageDecoder (API 28+)
     * or BitmapFactory + ExifInterface (API 24-27).
     */
    fun predecodeImageToFile(uriString: String, targetPath: String, maxDimension: Int?): Map<String, Any> {
        val uri = Uri.parse(uriString)
        val isContentUri = uri.scheme.equals("content", ignoreCase = true)
        if (isContentUri) {
            MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
        }
        val outFile = requireSafeStagingTarget(targetPath)
        outFile.parentFile?.mkdirs()
        val effectiveCap = (maxDimension?.takeIf { it > 0 } ?: MAX_PREDECODE_DIMENSION)
            .coerceIn(2, MAX_PREDECODE_DIMENSION)

        // Secua Z2 L13 (Tier-1): attempt zero-privilege isolatedProcess pre-decode over read-only/write-only FDs first.
        val isoTmp = File(outFile.parentFile, "${outFile.name}.${System.nanoTime()}.iso.tmp")
        var isolatedOutcome: MediaIsolationCoordinator.IsolatedJobOutcome? = null
        try {
            openReadOnlyPfd(uriString, uri, isContentUri)?.use { inPfd ->
                ParcelFileDescriptor.open(
                    isoTmp,
                    ParcelFileDescriptor.MODE_CREATE or
                        ParcelFileDescriptor.MODE_TRUNCATE or
                        ParcelFileDescriptor.MODE_WRITE_ONLY,
                ).use { outPfd ->
                    isolatedOutcome = MediaIsolationCoordinator.runIsolatedJobDetailed(
                        context = context,
                        what = MediaIsolatedWorkerService.MSG_PREDECODE_IMAGE,
                        inputFd = inPfd,
                        outputFd = outPfd,
                        maxDimension = effectiveCap,
                    )
                }
            }
            // Check size and rename only AFTER outPfd is closed so FUSE/sdcardfs metadata is flushed.
            val outcome = isolatedOutcome
            if (outcome is MediaIsolationCoordinator.IsolatedJobOutcome.Success &&
                isoTmp.exists() &&
                isoTmp.length() > 0L
            ) {
                if (isoTmp.renameTo(outFile) || (outFile.delete() && isoTmp.renameTo(outFile))) {
                    return mapOf(
                        "path" to outFile.absolutePath,
                        "width" to outcome.bundle.getInt(MediaIsolatedWorkerService.RESULT_WIDTH, 0),
                        "height" to outcome.bundle.getInt(MediaIsolatedWorkerService.RESULT_HEIGHT, 0),
                    )
                }
            }
            // Fail closed whenever the isolated worker crashed, timed out, or explicitly rejected the file.
            if (outcome != null && !MediaIsolationCoordinator.shouldAllowInProcessFallback(outcome) &&
                outcome !is MediaIsolationCoordinator.IsolatedJobOutcome.Success
            ) {
                throw SecurityException("隔離メディアワーカーが入力画像を拒否または異常終了しました ($outcome)")
            }
        } catch (se: SecurityException) {
            throw se
        } catch (_: Throwable) {
            // Fall back to in-process software ImageDecoder/BitmapFactory ONLY if isolated bind was unavailable.
        } finally {
            if (isoTmp.exists()) runCatching { isoTmp.delete() }
        }

        // Enforce the same 128 MiB image ceiling on the BindUnavailable fallback path.
        assertImageSizeWithinFallbackCap(uriString, uri, isContentUri)

        val bitmap: Bitmap = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val source = if (isContentUri) {
                ImageDecoder.createSource(context.contentResolver, uri)
            } else {
                ImageDecoder.createSource(requireSafeLocalInputUri(uriString, uri))
            }
            ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
                decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                decoder.setTargetColorSpace(ColorSpace.get(ColorSpace.Named.SRGB))
                val w = info.size.width
                val h = info.size.height
                val longest = maxOf(w, h)
                if (w > 0 && h > 0 && longest > effectiveCap) {
                    val scale = effectiveCap.toDouble() / longest.toDouble()
                    decoder.setTargetSize(
                        (w * scale).toInt().coerceAtLeast(2),
                        (h * scale).toInt().coerceAtLeast(2),
                    )
                }
            }
        } else {
            val decodeOpts = BitmapFactory.Options()
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            openInputStream(uriString, uri, isContentUri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
            if (bounds.outWidth > 0 && bounds.outHeight > 0) {
                var sampleSize = 1
                var longest = maxOf(bounds.outWidth, bounds.outHeight)
                while (longest / 2 >= effectiveCap && sampleSize < (1 shl 20)) {
                    sampleSize *= 2
                    longest /= 2
                }
                decodeOpts.inSampleSize = sampleSize
            }
            val raw = openInputStream(uriString, uri, isContentUri)?.use {
                BitmapFactory.decodeStream(it, null, decodeOpts)
            } ?: throw IllegalStateException("画像をデコードできませんでした: $uriString")
            val rotated = try {
                val orientation = try {
                    openInputStream(uriString, uri, isContentUri)?.use {
                        ExifInterface(it).getAttributeInt(
                            ExifInterface.TAG_ORIENTATION,
                            ExifInterface.ORIENTATION_NORMAL,
                        )
                    } ?: ExifInterface.ORIENTATION_NORMAL
                } catch (_: Throwable) {
                    ExifInterface.ORIENTATION_NORMAL
                }
                applyExifOrientation(raw, orientation).also {
                    if (it !== raw) raw.recycle()
                }
            } catch (t: Throwable) {
                if (!raw.isRecycled) raw.recycle()
                throw t
            }
            val rotLongest = maxOf(rotated.width, rotated.height)
            if (rotLongest > effectiveCap) {
                try {
                    val scale = effectiveCap.toDouble() / rotLongest.toDouble()
                    val scaled = Bitmap.createScaledBitmap(
                        rotated,
                        (rotated.width * scale).toInt().coerceAtLeast(2),
                        (rotated.height * scale).toInt().coerceAtLeast(2),
                        true,
                    )
                    if (scaled !== rotated) rotated.recycle()
                    scaled
                } catch (t: Throwable) {
                    if (!rotated.isRecycled) rotated.recycle()
                    throw t
                }
            } else {
                rotated
            }
        }

        val tmpOut = File(outFile.parentFile, "${outFile.name}.${System.nanoTime()}.tmp")
        try {
            val ok = FileOutputStream(tmpOut).use { fos ->
                val compressed = bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
                fos.flush()
                compressed
            }
            if (!ok) {
                throw IllegalStateException("PNG 書き出しに失敗しました")
            }
            if (!tmpOut.renameTo(outFile)) {
                outFile.delete()
                if (!tmpOut.renameTo(outFile)) {
                    throw IllegalStateException("PNG 一時ファイルの反映に失敗しました")
                }
            }
            return mapOf(
                "path" to outFile.absolutePath,
                "width" to bitmap.width,
                "height" to bitmap.height,
            )
        } catch (t: Throwable) {
            runCatching { tmpOut.delete() }
            throw t
        } finally {
            if (!bitmap.isRecycled) bitmap.recycle()
        }
    }

    private fun assertImageSizeWithinFallbackCap(uriString: String, uri: Uri, isContentUri: Boolean) {
        val capBytes = MediaIsolatedWorkerService.MAX_ISOLATED_IMAGE_BYTES.toLong()
        val statSize = if (isContentUri) {
            openReadOnlyPfd(uriString, uri, true)?.use { it.statSize } ?: -1L
        } else {
            val f = requireSafeLocalInputUri(uriString, uri)
            if (f.exists()) f.length() else -1L
        }
        if (statSize > capBytes) {
            throw SecurityException("画像サイズが上限 ($capBytes bytes) を超えているため処理を拒否しました")
        }
    }

    private fun openReadOnlyPfd(uriString: String, uri: Uri, isContentUri: Boolean): ParcelFileDescriptor? = try {
        if (isContentUri) {
            MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
            context.contentResolver.openFileDescriptor(uri, "r")
        } else {
            val safeFile = requireSafeLocalInputUri(uriString, uri)
            if (safeFile.exists()) {
                ParcelFileDescriptor.open(safeFile, ParcelFileDescriptor.MODE_READ_ONLY)
            } else {
                null
            }
        }
    } catch (se: SecurityException) {
        throw se
    } catch (_: Throwable) {
        null
    }

    private fun probeUriLightweight(uri: Uri): Map<String, Any?>? {
        if (uri.scheme.equals("content", ignoreCase = true)) {
            MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
        }
        val mime = try {
            context.contentResolver.getType(uri) ?: ""
        } catch (_: Throwable) {
            ""
        }
        var name = uri.lastPathSegment ?: "media"
        var size = 0L
        try {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null,
            )?.use { c ->
                if (c.moveToFirst()) {
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val si = c.getColumnIndex(OpenableColumns.SIZE)
                    if (ni >= 0 && !c.isNull(ni)) name = c.getString(ni)
                    if (si >= 0 && !c.isNull(si)) size = c.getLong(si).coerceAtLeast(0L)
                }
            }
        } catch (_: Exception) {}

        val effectiveMime = mime.ifBlank { guessMimeFromName(name) }
        val kind = classifyMediaKind(effectiveMime, name) ?: return null
        return mapOf(
            "uri" to uri.toString(),
            "displayName" to name,
            "mimeType" to effectiveMime,
            "mediaType" to kind,
            "sizeBytes" to size,
            "width" to 0,
            "height" to 0,
            "durationMs" to 0,
            "hasAudio" to (kind == "video"),
            "rotationDegrees" to 0,
            "exifOrientation" to 1,
            "isHdr" to false,
            "requiresImagePredecode" to (kind == "image" && shouldPredecodeImage(name, effectiveMime, 1)),
            "metadataProbed" to false,
        )
    }

    private fun probeVideoMetadata(
        uriString: String,
        uri: Uri,
        isContentUri: Boolean,
        displayName: String,
        mimeType: String,
        sizeBytes: Long,
    ): Map<String, Any?> {
        // Secua Z2 L13 (Tier-1): probe untrusted container metadata in zero-privilege isolatedProcess first.
        var allowFallback = false
        try {
            val pfd = openReadOnlyPfd(uriString, uri, isContentUri)
            if (pfd != null) {
                pfd.use { inPfd ->
                    when (
                        val outcome = MediaIsolationCoordinator.runIsolatedJobDetailed(
                            context = context,
                            what = MediaIsolatedWorkerService.MSG_PROBE_VIDEO,
                            inputFd = inPfd,
                        )
                    ) {
                        is MediaIsolationCoordinator.IsolatedJobOutcome.Success -> {
                            val isolated = outcome.bundle
                            return mapOf(
                                "uri" to uri.toString(),
                                "displayName" to displayName,
                                "mimeType" to mimeType,
                                "mediaType" to "video",
                                "sizeBytes" to sizeBytes,
                                "width" to isolated.getInt(MediaIsolatedWorkerService.RESULT_WIDTH, 0),
                                "height" to isolated.getInt(MediaIsolatedWorkerService.RESULT_HEIGHT, 0),
                                "durationMs" to isolated.getLong(MediaIsolatedWorkerService.RESULT_DURATION_MS, 0L),
                                "hasAudio" to isolated.getBoolean(MediaIsolatedWorkerService.RESULT_HAS_AUDIO, false),
                                "rotationDegrees" to isolated.getInt(MediaIsolatedWorkerService.RESULT_ROTATION, 0),
                                "exifOrientation" to 1,
                                "isHdr" to isolated.getBoolean(MediaIsolatedWorkerService.RESULT_IS_HDR, false),
                                "colorTransfer" to 0,
                                "colorStandard" to 0,
                                "requiresImagePredecode" to false,
                                "metadataProbed" to true,
                            )
                        }
                        is MediaIsolationCoordinator.IsolatedJobOutcome.BindUnavailable -> {
                            allowFallback = true
                        }
                        else -> {
                            // Fail closed: worker crashed, timed out, or rejected container — NEVER invoke
                            // native MediaMetadataRetriever inside the privileged main process.
                            return mapOf(
                                "uri" to uri.toString(),
                                "displayName" to displayName,
                                "mimeType" to mimeType,
                                "mediaType" to "video",
                                "sizeBytes" to sizeBytes,
                                "width" to 0,
                                "height" to 0,
                                "durationMs" to 0L,
                                "hasAudio" to false,
                                "rotationDegrees" to 0,
                                "exifOrientation" to 1,
                                "isHdr" to false,
                                "colorTransfer" to 0,
                                "colorStandard" to 0,
                                "requiresImagePredecode" to false,
                                "metadataProbed" to false,
                            )
                        }
                    }
                }
            } else {
                allowFallback = true
            }
        } catch (se: SecurityException) {
            throw se
        } catch (_: Throwable) {
            allowFallback = false
        }

        if (!allowFallback) {
            return mapOf(
                "uri" to uri.toString(),
                "displayName" to displayName,
                "mimeType" to mimeType,
                "mediaType" to "video",
                "sizeBytes" to sizeBytes,
                "width" to 0,
                "height" to 0,
                "durationMs" to 0L,
                "hasAudio" to false,
                "rotationDegrees" to 0,
                "exifOrientation" to 1,
                "isHdr" to false,
                "colorTransfer" to 0,
                "colorStandard" to 0,
                "requiresImagePredecode" to false,
                "metadataProbed" to false,
            )
        }

        var width = 0
        var height = 0
        var durationMs = 0L
        var rotation = 0
        var hasAudio = false
        var isHdr = false
        var colorTransfer = 0
        var colorStandard = 0

        val retriever = MediaMetadataRetriever()
        try {
            if (isContentUri) {
                MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
                retriever.setDataSource(context, uri)
            } else {
                retriever.setDataSource(requireSafeLocalInputUri(uriString, uri).absolutePath)
            }
            width = (retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull() ?: 0).coerceAtLeast(0)
            height = (retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull() ?: 0).coerceAtLeast(0)
            durationMs = (retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L).coerceAtLeast(0L)
            rotation = normalizeRotation(retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0)
            val audioMeta = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_HAS_AUDIO)
            hasAudio = audioMeta != null && audioMeta.equals("yes", ignoreCase = true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                colorTransfer = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_COLOR_TRANSFER)?.toIntOrNull() ?: 0
                colorStandard = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_COLOR_STANDARD)?.toIntOrNull() ?: 0
                if (colorTransfer == MediaFormat.COLOR_TRANSFER_ST2084 ||
                    colorTransfer == MediaFormat.COLOR_TRANSFER_HLG ||
                    colorStandard == MediaFormat.COLOR_STANDARD_BT2020
                ) {
                    isHdr = true
                }
            }
        } catch (_: Throwable) {
            // Leave defaults when retriever cannot parse exotic containers (FFmpeg handles them)
        } finally {
            try {
                retriever.release()
            } catch (_: Throwable) {}
        }

        // Normalize display dimensions according to rotation metadata
        if ((rotation == 90 || rotation == 270) && width > 0 && height > 0) {
            val tmp = width
            width = height
            height = tmp
        }

        return mapOf(
            "uri" to uri.toString(),
            "displayName" to displayName,
            "mimeType" to mimeType,
            "mediaType" to "video",
            "sizeBytes" to sizeBytes,
            "width" to width,
            "height" to height,
            "durationMs" to durationMs,
            "hasAudio" to hasAudio,
            "rotationDegrees" to rotation,
            "exifOrientation" to 1,
            "isHdr" to isHdr,
            "colorTransfer" to colorTransfer,
            "colorStandard" to colorStandard,
            "requiresImagePredecode" to false,
            "metadataProbed" to true,
        )
    }

    private fun probeImageMetadata(
        uriString: String,
        uri: Uri,
        isContentUri: Boolean,
        displayName: String,
        mimeType: String,
        sizeBytes: Long,
    ): Map<String, Any?> {
        // Secua Z2 L13 (Tier-1): probe untrusted image EXIF/bounds in isolatedProcess first.
        var allowFallback = false
        try {
            val pfd = openReadOnlyPfd(uriString, uri, isContentUri)
            if (pfd != null) {
                pfd.use { inPfd ->
                    when (
                        val outcome = MediaIsolationCoordinator.runIsolatedJobDetailed(
                            context = context,
                            what = MediaIsolatedWorkerService.MSG_PROBE_IMAGE,
                            inputFd = inPfd,
                        )
                    ) {
                        is MediaIsolationCoordinator.IsolatedJobOutcome.Success -> {
                            val isolated = outcome.bundle
                            val w = isolated.getInt(MediaIsolatedWorkerService.RESULT_WIDTH, 0)
                            val h = isolated.getInt(MediaIsolatedWorkerService.RESULT_HEIGHT, 0)
                            if (w > 0 && h > 0) {
                                val orient = isolated.getInt(
                                    MediaIsolatedWorkerService.RESULT_EXIF_ORIENTATION,
                                    ExifInterface.ORIENTATION_NORMAL,
                                )
                                val rot = isolated.getInt(MediaIsolatedWorkerService.RESULT_ROTATION, 0)
                                return mapOf(
                                    "uri" to uri.toString(),
                                    "displayName" to displayName,
                                    "mimeType" to mimeType,
                                    "mediaType" to "image",
                                    "sizeBytes" to sizeBytes,
                                    "width" to w,
                                    "height" to h,
                                    "durationMs" to 0,
                                    "hasAudio" to false,
                                    "rotationDegrees" to rot,
                                    "exifOrientation" to orient,
                                    "isHdr" to false,
                                    "requiresImagePredecode" to shouldPredecodeImage(displayName, mimeType, orient),
                                    "metadataProbed" to true,
                                )
                            }
                        }
                        is MediaIsolationCoordinator.IsolatedJobOutcome.BindUnavailable -> {
                            allowFallback = true
                        }
                        else -> {
                            // Fail closed: worker crashed, timed out, or rejected image — do not run
                            // native BitmapFactory/ExifInterface/ImageDecoder in the privileged main process.
                            return mapOf(
                                "uri" to uri.toString(),
                                "displayName" to displayName,
                                "mimeType" to mimeType,
                                "mediaType" to "image",
                                "sizeBytes" to sizeBytes,
                                "width" to 0,
                                "height" to 0,
                                "durationMs" to 0,
                                "hasAudio" to false,
                                "rotationDegrees" to 0,
                                "exifOrientation" to ExifInterface.ORIENTATION_NORMAL,
                                "isHdr" to false,
                                "requiresImagePredecode" to false,
                                "metadataProbed" to false,
                            )
                        }
                    }
                }
            } else {
                allowFallback = true
            }
        } catch (se: SecurityException) {
            throw se
        } catch (_: Throwable) {
            allowFallback = false
        }

        if (!allowFallback) {
            return mapOf(
                "uri" to uri.toString(),
                "displayName" to displayName,
                "mimeType" to mimeType,
                "mediaType" to "image",
                "sizeBytes" to sizeBytes,
                "width" to 0,
                "height" to 0,
                "durationMs" to 0,
                "hasAudio" to false,
                "rotationDegrees" to 0,
                "exifOrientation" to ExifInterface.ORIENTATION_NORMAL,
                "isHdr" to false,
                "requiresImagePredecode" to false,
                "metadataProbed" to false,
            )
        }

        if (sizeBytes > MediaIsolatedWorkerService.MAX_ISOLATED_IMAGE_BYTES.toLong()) {
            return mapOf(
                "uri" to uri.toString(),
                "displayName" to displayName,
                "mimeType" to mimeType,
                "mediaType" to "image",
                "sizeBytes" to sizeBytes,
                "width" to 0,
                "height" to 0,
                "durationMs" to 0,
                "hasAudio" to false,
                "rotationDegrees" to 0,
                "exifOrientation" to ExifInterface.ORIENTATION_NORMAL,
                "isHdr" to false,
                "requiresImagePredecode" to false,
                "metadataProbed" to false,
            )
        }

        var width = 0
        var height = 0
        var exifOrientation = ExifInterface.ORIENTATION_NORMAL

        try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            openInputStream(uriString, uri, isContentUri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
            width = bounds.outWidth.coerceAtLeast(0)
            height = bounds.outHeight.coerceAtLeast(0)
        } catch (_: Throwable) {}

        try {
            openInputStream(uriString, uri, isContentUri)?.use { stream ->
                exifOrientation = ExifInterface(stream).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
            }
        } catch (_: Throwable) {}

        // If BitmapFactory failed to read dimensions (e.g. HEIC/AVIF), read header via ImageDecoder
        var decodeFallbackNeeded = shouldPredecodeImage(displayName, mimeType, exifOrientation)
        if ((width == 0 || height == 0) && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            decodeFallbackNeeded = true
            try {
                val src = if (isContentUri) {
                    MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
                    ImageDecoder.createSource(context.contentResolver, uri)
                } else {
                    ImageDecoder.createSource(requireSafeLocalInputUri(uriString, uri))
                }
                val bmp = ImageDecoder.decodeBitmap(src) { decoder, info, _ ->
                    decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                    width = info.size.width.coerceAtLeast(0)
                    height = info.size.height.coerceAtLeast(0)
                    decoder.setTargetSize(1, 1)
                }
                try {
                    // Header dimensions captured in callback above.
                } finally {
                    if (!bmp.isRecycled) bmp.recycle()
                }
            } catch (_: Throwable) {}
        } else if (exifOrientation == ExifInterface.ORIENTATION_ROTATE_90 ||
            exifOrientation == ExifInterface.ORIENTATION_ROTATE_270 ||
            exifOrientation == ExifInterface.ORIENTATION_TRANSPOSE ||
            exifOrientation == ExifInterface.ORIENTATION_TRANSVERSE
        ) {
            val tmp = width
            width = height
            height = tmp
        }

        val rotationDegrees = when (exifOrientation) {
            ExifInterface.ORIENTATION_ROTATE_90, ExifInterface.ORIENTATION_TRANSPOSE -> 90
            ExifInterface.ORIENTATION_ROTATE_180, ExifInterface.ORIENTATION_FLIP_VERTICAL -> 180
            ExifInterface.ORIENTATION_ROTATE_270, ExifInterface.ORIENTATION_TRANSVERSE -> 270
            else -> 0
        }

        return mapOf(
            "uri" to uri.toString(),
            "displayName" to displayName,
            "mimeType" to mimeType,
            "mediaType" to "image",
            "sizeBytes" to sizeBytes,
            "width" to width,
            "height" to height,
            "durationMs" to 0,
            "hasAudio" to false,
            "rotationDegrees" to rotationDegrees,
            "exifOrientation" to exifOrientation,
            "isHdr" to false,
            "requiresImagePredecode" to decodeFallbackNeeded,
            "metadataProbed" to true,
        )
    }

    private fun shouldPredecodeImage(displayName: String, mimeType: String, exifOrientation: Int): Boolean {
        if (exifOrientation != ExifInterface.ORIENTATION_NORMAL &&
            exifOrientation != ExifInterface.ORIENTATION_UNDEFINED
        ) {
            return true
        }
        val lowerMime = mimeType.lowercase(Locale.ROOT)
        if (lowerMime.contains("heic") ||
            lowerMime.contains("heif") ||
            lowerMime.contains("avif") ||
            lowerMime.contains("webp") ||
            lowerMime.contains("dng") ||
            lowerMime.contains("tiff")
        ) {
            return true
        }
        val ext = displayName.substringAfterLast('.', "").lowercase(Locale.ROOT)
        return ext in PREDECODE_PREFERRED_EXTENSIONS
    }

    private fun applyExifOrientation(bitmap: Bitmap, orientation: Int): Bitmap {
        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.setScale(-1f, 1f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.setRotate(180f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> {
                matrix.setRotate(180f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.setRotate(90f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.setRotate(90f)
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.setRotate(-90f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.setRotate(-90f)
            else -> return bitmap
        }
        return Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
    }

    private fun openInputStream(uriString: String, uri: Uri, isContentUri: Boolean) = if (isContentUri) {
        MediaPathPolicy.requireSafeContentUri(uri, context.packageName)
        context.contentResolver.openInputStream(uri)
    } else {
        requireSafeLocalInputUri(uriString, uri).takeIf { it.exists() }?.inputStream()
    }

    private fun tryPersistReadPermission(uri: Uri) {
        try {
            context.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION,
            )
        } catch (_: Exception) {
            // Some SAF providers do not support persistable grants; transient grant still works
        }
    }

    private fun classifyMediaKind(mimeType: String, fileName: String): String? =
        classifyMediaKindStatic(mimeType, fileName)

    private fun guessMimeFromName(fileName: String): String {
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }
}
