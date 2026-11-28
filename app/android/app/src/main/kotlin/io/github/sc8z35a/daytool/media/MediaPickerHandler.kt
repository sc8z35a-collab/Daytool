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
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.exifinterface.media.ExifInterface
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Handles all 3 media import pathways without hitting Android's 1MB Binder IPC limit:
 *  1. SAF Multi-Select (ACTION_OPEN_DOCUMENT + EXTRA_ALLOW_MULTIPLE)
 *  2. SAF Folder Tree Bulk Import (ACTION_OPEN_DOCUMENT_TREE + paginated cursor session)
 *  3. In-App MediaStore Paginated Picker (buckets + paged queries)
 *
 * Also handles:
 *  - Accurate orientation-adjusted metadata probing (EXIF + video rotation + HDR detection)
 *  - Android ImageDecoder fallback pre-decoding for HEIC/HEIF/AVIF/RAW/EXIF-rotated images
 */
class MediaPickerHandler(private val context: Context) {

    companion object {
        const val REQ_PICK_DOCUMENTS = 42001
        const val REQ_PICK_TREE = 42002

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
    }

    private data class TreeScanSession(
        val items: List<Map<String, Any?>>,
    )

    private val treeSessions = ConcurrentHashMap<String, TreeScanSession>()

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

        val sessionId = UUID.randomUUID().toString()
        treeSessions[sessionId] = TreeScanSession(items)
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

        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val collected = ArrayList<Map<String, Any?>>()
        val stack = ArrayDeque<String>()
        stack.addLast(rootDocId)

        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
        )

        val resolver = context.contentResolver
        while (stack.isNotEmpty()) {
            val parentDocId = stack.removeFirst()
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
            try {
                resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                    val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                    val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
                    val sizeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)

                    while (cursor.moveToNext()) {
                        val docId = if (idIdx >= 0) cursor.getString(idIdx) else continue
                        val name = if (nameIdx >= 0) cursor.getString(nameIdx) ?: "media" else "media"
                        val mime = if (mimeIdx >= 0) cursor.getString(mimeIdx) ?: "" else ""
                        val size = if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) cursor.getLong(sizeIdx) else 0L

                        if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                            stack.addLast(docId)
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
                                "requiresImagePredecode" to shouldPredecodeImage(name, mime, 1),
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
        collected.sortBy { (it["displayName"] as? String)?.lowercase() ?: "" }

        val sessionId = UUID.randomUUID().toString()
        treeSessions[sessionId] = TreeScanSession(collected)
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
        val safeEnd = (safeOffset + limit.coerceIn(1, 500)).coerceAtMost(total)
        val slice = session.items.subList(safeOffset, safeEnd)
        return mapOf(
            "items" to slice,
            "hasMore" to (safeEnd < total),
            "totalCount" to total,
        )
    }

    fun closeImportSession(sessionId: String) {
        treeSessions.remove(sessionId)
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
                val bucketId = if (bucketIdIdx >= 0) cursor.getString(bucketIdIdx) ?: "unknown" else "unknown"
                val bucketName = if (bucketNameIdx >= 0) cursor.getString(bucketNameIdx) ?: "その他" else "その他"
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
            totalCount = cursor.count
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

                var taken = 0
                do {
                    val id = cursor.getLong(idIdx)
                    val mediaTypeInt = cursor.getInt(typeIdx)
                    val isVideo = mediaTypeInt == MediaStore.Files.FileColumns.MEDIA_TYPE_VIDEO
                    val contentUri = if (isVideo) {
                        ContentUris.withAppendedId(MediaStore.Video.Media.EXTERNAL_CONTENT_URI, id)
                    } else {
                        ContentUris.withAppendedId(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id)
                    }
                    val name = cursor.getString(nameIdx) ?: (if (isVideo) "video_$id.mp4" else "image_$id.jpg")
                    val mime = cursor.getString(mimeIdx) ?: guessMimeFromName(name)
                    val size = if (!cursor.isNull(sizeIdx)) cursor.getLong(sizeIdx) else 0L
                    var w = if (!cursor.isNull(widthIdx)) cursor.getInt(widthIdx) else 0
                    var h = if (!cursor.isNull(heightIdx)) cursor.getInt(heightIdx) else 0
                    val durMs = if (isVideo && durIdx >= 0 && !cursor.isNull(durIdx)) cursor.getLong(durIdx) else 0L
                    val rot = if (orientIdx >= 0 && !cursor.isNull(orientIdx)) cursor.getInt(orientIdx) else 0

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

        return mapOf(
            "items" to items,
            "totalCount" to totalCount,
            "hasMore" to (safeOffset + items.size < totalCount),
        )
    }

    /**
     * Deeply probes a single media URI for exact dimensions (rotation/EXIF corrected),
     * duration, audio presence, rotation degrees, EXIF orientation, and 10-bit HDR color transfer.
     */
    fun probeClipMetadata(uriString: String, mediaTypeHint: String?): Map<String, Any?> {
        val uri = Uri.parse(uriString)
        val isContentUri = uri.scheme.equals("content", ignoreCase = true)

        var displayName = uri.lastPathSegment ?: "media"
        var sizeBytes = 0L
        var mimeType = ""

        if (isContentUri) {
            mimeType = context.contentResolver.getType(uri) ?: ""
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
                            sizeBytes = cursor.getLong(sizeIdx)
                        }
                    }
                }
            } catch (_: Exception) {}
        } else {
            val file = File(uri.path ?: uriString)
            if (file.exists()) {
                displayName = file.name
                sizeBytes = file.length()
            }
        }

        if (mimeType.isBlank()) {
            mimeType = guessMimeFromName(displayName)
        }

        val kind = mediaTypeHint ?: classifyMediaKind(mimeType, displayName) ?: "image"
        return if (kind == "video") {
            probeVideoMetadata(uri, isContentUri, displayName, mimeType, sizeBytes)
        } else {
            probeImageMetadata(uri, isContentUri, displayName, mimeType, sizeBytes)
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
        val outFile = File(targetPath)
        outFile.parentFile?.mkdirs()

        val bitmap: Bitmap = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val source = if (isContentUri) {
                ImageDecoder.createSource(context.contentResolver, uri)
            } else {
                ImageDecoder.createSource(File(uri.path ?: uriString))
            }
            ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
                decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                decoder.setTargetColorSpace(ColorSpace.get(ColorSpace.Named.SRGB))
                if (maxDimension != null && maxDimension > 0) {
                    val w = info.size.width
                    val h = info.size.height
                    val longest = maxOf(w, h)
                    if (longest > maxDimension) {
                        val scale = maxDimension.toFloat() / longest.toFloat()
                        decoder.setTargetSize(
                            (w * scale).toInt().coerceAtLeast(2),
                            (h * scale).toInt().coerceAtLeast(2),
                        )
                    }
                }
            }
        } else {
            val raw = openInputStream(uri, isContentUri)?.use { BitmapFactory.decodeStream(it) }
                ?: throw IllegalStateException("画像をデコードできませんでした: $uriString")
            val orientation = openInputStream(uri, isContentUri)?.use {
                ExifInterface(it).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
            } ?: ExifInterface.ORIENTATION_NORMAL
            val rotated = applyExifOrientation(raw, orientation)
            if (rotated !== raw) raw.recycle()
            if (maxDimension != null && maxDimension > 0 && maxOf(rotated.width, rotated.height) > maxDimension) {
                val scale = maxDimension.toFloat() / maxOf(rotated.width, rotated.height).toFloat()
                val scaled = Bitmap.createScaledBitmap(
                    rotated,
                    (rotated.width * scale).toInt().coerceAtLeast(2),
                    (rotated.height * scale).toInt().coerceAtLeast(2),
                    true,
                )
                if (scaled !== rotated) rotated.recycle()
                scaled
            } else {
                rotated
            }
        }

        try {
            FileOutputStream(outFile).use { fos ->
                bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
            }
            return mapOf(
                "path" to outFile.absolutePath,
                "width" to bitmap.width,
                "height" to bitmap.height,
            )
        } finally {
            bitmap.recycle()
        }
    }

    private fun probeUriLightweight(uri: Uri): Map<String, Any?>? {
        val mime = context.contentResolver.getType(uri) ?: ""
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
                    if (si >= 0 && !c.isNull(si)) size = c.getLong(si)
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
        uri: Uri,
        isContentUri: Boolean,
        displayName: String,
        mimeType: String,
        sizeBytes: Long,
    ): Map<String, Any?> {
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
                retriever.setDataSource(context, uri)
            } else {
                retriever.setDataSource(uri.path ?: uri.toString())
            }
            width = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull() ?: 0
            height = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull() ?: 0
            durationMs = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L
            rotation = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0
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
        } catch (_: Exception) {
            // Leave defaults when retriever cannot parse exotic containers (FFmpeg handles them)
        } finally {
            try {
                retriever.release()
            } catch (_: Exception) {}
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
        uri: Uri,
        isContentUri: Boolean,
        displayName: String,
        mimeType: String,
        sizeBytes: Long,
    ): Map<String, Any?> {
        var width = 0
        var height = 0
        var exifOrientation = ExifInterface.ORIENTATION_NORMAL

        try {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            openInputStream(uri, isContentUri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
            width = bounds.outWidth.coerceAtLeast(0)
            height = bounds.outHeight.coerceAtLeast(0)
        } catch (_: Exception) {}

        try {
            openInputStream(uri, isContentUri)?.use { stream ->
                exifOrientation = ExifInterface(stream).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
            }
        } catch (_: Exception) {}

        // If BitmapFactory failed to read dimensions (e.g. HEIC/AVIF), read header via ImageDecoder
        var decodeFallbackNeeded = shouldPredecodeImage(displayName, mimeType, exifOrientation)
        if ((width == 0 || height == 0) && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            decodeFallbackNeeded = true
            try {
                val src = if (isContentUri) {
                    ImageDecoder.createSource(context.contentResolver, uri)
                } else {
                    ImageDecoder.createSource(File(uri.path ?: uri.toString()))
                }
                val bmp = ImageDecoder.decodeBitmap(src) { decoder, info, _ ->
                    width = info.size.width
                    height = info.size.height
                    decoder.setTargetSampleSize(16)
                }
                bmp.recycle()
            } catch (_: Exception) {}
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
            ExifInterface.ORIENTATION_ROTATE_90 -> 90
            ExifInterface.ORIENTATION_ROTATE_180 -> 180
            ExifInterface.ORIENTATION_ROTATE_270 -> 270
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
        val lowerMime = mimeType.lowercase()
        if (lowerMime.contains("heic") ||
            lowerMime.contains("heif") ||
            lowerMime.contains("avif") ||
            lowerMime.contains("webp") ||
            lowerMime.contains("dng") ||
            lowerMime.contains("tiff")
        ) {
            return true
        }
        val ext = displayName.substringAfterLast('.', "").lowercase()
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

    private fun openInputStream(uri: Uri, isContentUri: Boolean) = if (isContentUri) {
        context.contentResolver.openInputStream(uri)
    } else {
        File(uri.path ?: uri.toString()).takeIf { it.exists() }?.inputStream()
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

    private fun classifyMediaKind(mimeType: String, fileName: String): String? {
        val lowerMime = mimeType.lowercase()
        if (lowerMime.startsWith("image/")) return "image"
        if (lowerMime.startsWith("video/")) return "video"
        val ext = fileName.substringAfterLast('.', "").lowercase()
        if (ext in IMAGE_EXTENSIONS) return "image"
        if (ext in VIDEO_EXTENSIONS) return "video"
        return null
    }

    private fun guessMimeFromName(fileName: String): String {
        val ext = fileName.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }
}
