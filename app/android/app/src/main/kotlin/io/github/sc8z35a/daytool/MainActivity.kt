package io.github.sc8z35a.daytool

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import io.github.sc8z35a.daytool.device.DeviceSpecProber
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.media.MediaPickerHandler
import io.github.sc8z35a.daytool.media.MediaStoreExporter
import io.github.sc8z35a.daytool.media.ThumbnailLoader
import io.github.sc8z35a.daytool.service.ExportForegroundService
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

class MainActivity : FlutterActivity() {

    companion object {
        private const val CH_DEVICE_SPEC = "io.github.sc8z35a.daytool/device_spec"
        private const val CH_MEDIA_PICKER = "io.github.sc8z35a.daytool/media_picker"
        private const val CH_EXPORT_SERVICE = "io.github.sc8z35a.daytool/export_service"
        private const val CH_EXPORT_EVENTS = "io.github.sc8z35a.daytool/export_events"
        private const val CH_DIAGNOSTICS = "io.github.sc8z35a.daytool/diagnostics"

        private const val REQ_MEDIA_PERMISSIONS = 43001
        private const val REQ_NOTIFICATION_PERMISSION = 43002
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    @OptIn(ExperimentalCoroutinesApi::class)
    private val thumbDispatcher = Dispatchers.IO.limitedParallelism(3)

    private lateinit var deviceSpecProber: DeviceSpecProber
    private lateinit var mediaPickerHandler: MediaPickerHandler
    private lateinit var thumbnailLoader: ThumbnailLoader
    private lateinit var mediaStoreExporter: MediaStoreExporter

    private var pendingPickerResult: MethodChannel.Result? = null
    private var pendingPermissionResult: MethodChannel.Result? = null
    private var pendingNotifPermissionResult: MethodChannel.Result? = null
    private var exportEventSink: EventChannel.EventSink? = null

    @Volatile
    private var isActivityResumed: Boolean = false
    private var resumeWaiter: CompletableDeferred<Unit>? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        CrashRecorder.installUncaughtExceptionHandler(applicationContext)

        deviceSpecProber = DeviceSpecProber(applicationContext)
        mediaPickerHandler = MediaPickerHandler(applicationContext)
        thumbnailLoader = ThumbnailLoader(applicationContext)
        mediaStoreExporter = MediaStoreExporter(applicationContext)

        val messenger = flutterEngine.dartExecutor.binaryMessenger

        // 1. Device Spec & MediaCodecList Channel
        MethodChannel(messenger, CH_DEVICE_SPEC).setMethodCallHandler { call, result ->
            when (call.method) {
                "probeDeviceSpec" -> {
                    scope.launch {
                        try {
                            val data = withContext(Dispatchers.IO) { deviceSpecProber.probe() }
                            result.success(data)
                        } catch (e: Exception) {
                            result.error("PROBE_FAILED", e.message, null)
                        }
                    }
                }
                else -> result.notImplemented()
            }
        }

        // 2. Media Picker, Metadata Probe, ImageDecoder Fallback & Thumbnail Channel
        MethodChannel(messenger, CH_MEDIA_PICKER).setMethodCallHandler { call, result ->
            when (call.method) {
                "pickDocuments" -> {
                    if (pendingPickerResult != null) {
                        result.error("PICKER_BUSY", "ファイル選択が既に進行中です", null)
                        return@setMethodCallHandler
                    }
                    pendingPickerResult = result
                    @Suppress("DEPRECATION")
                    startActivityForResult(
                        mediaPickerHandler.buildOpenDocumentsIntent(),
                        MediaPickerHandler.REQ_PICK_DOCUMENTS,
                    )
                }
                "pickFolderTree" -> {
                    if (pendingPickerResult != null) {
                        result.error("PICKER_BUSY", "フォルダ選択が既に進行中です", null)
                        return@setMethodCallHandler
                    }
                    pendingPickerResult = result
                    @Suppress("DEPRECATION")
                    startActivityForResult(
                        mediaPickerHandler.buildOpenTreeIntent(),
                        MediaPickerHandler.REQ_PICK_TREE,
                    )
                }
                "readImportSessionPage" -> {
                    val sessionId = call.argument<String>("sessionId") ?: ""
                    val offset = call.argument<Int>("offset") ?: 0
                    val limit = call.argument<Int>("limit") ?: 200
                    scope.launch {
                        val page = withContext(Dispatchers.IO) {
                            mediaPickerHandler.readImportSessionPage(sessionId, offset, limit)
                        }
                        result.success(page)
                    }
                }
                "closeImportSession" -> {
                    val sessionId = call.argument<String>("sessionId") ?: ""
                    mediaPickerHandler.closeImportSession(sessionId)
                    result.success(null)
                }
                "requestMediaPermissions" -> {
                    handleMediaPermissionRequest(result)
                }
                "listMediaBuckets" -> {
                    scope.launch {
                        try {
                            val buckets = withContext(Dispatchers.IO) {
                                mediaPickerHandler.listMediaBuckets()
                            }
                            result.success(buckets)
                        } catch (e: Exception) {
                            result.error("MEDIASTORE_ERROR", e.message, null)
                        }
                    }
                }
                "queryMediaStorePage" -> {
                    val bucketId = call.argument<String>("bucketId")
                    val mediaFilter = call.argument<String>("mediaFilter") ?: "all"
                    val offset = call.argument<Int>("offset") ?: 0
                    val limit = call.argument<Int>("limit") ?: 120
                    scope.launch {
                        try {
                            val page = withContext(Dispatchers.IO) {
                                mediaPickerHandler.queryMediaStorePage(bucketId, mediaFilter, offset, limit)
                            }
                            result.success(page)
                        } catch (e: Exception) {
                            result.error("MEDIASTORE_ERROR", e.message, null)
                        }
                    }
                }
                "probeClipMetadata" -> {
                    val uri = call.argument<String>("uri") ?: ""
                    val mediaTypeHint = call.argument<String>("mediaType")
                    scope.launch {
                        try {
                            val meta = withContext(Dispatchers.IO) {
                                mediaPickerHandler.probeClipMetadata(uri, mediaTypeHint)
                            }
                            result.success(meta)
                        } catch (e: Exception) {
                            result.error("PROBE_CLIP_FAILED", e.message, null)
                        }
                    }
                }
                "predecodeImage" -> {
                    val uri = call.argument<String>("uri") ?: ""
                    val targetPath = call.argument<String>("targetPath") ?: ""
                    val maxDimension = call.argument<Int>("maxDimension")
                    scope.launch {
                        try {
                            val info = withContext(Dispatchers.IO) {
                                mediaPickerHandler.predecodeImageToFile(uri, targetPath, maxDimension)
                            }
                            result.success(info)
                        } catch (e: Exception) {
                            result.error("PREDECODE_FAILED", e.message, null)
                        }
                    }
                }
                "prepareInputForExport" -> {
                    val uri = call.argument<String>("uri") ?: ""
                    val targetDirPath = call.argument<String>("targetDirPath") ?: ""
                    val baseName = call.argument<String>("baseName") ?: "in_clip"
                    val isVideo = call.argument<Boolean>("isVideo") ?: false
                    val displayName = call.argument<String>("displayName")
                    val mimeType = call.argument<String>("mimeType")
                    scope.launch {
                        try {
                            val info = withContext(Dispatchers.IO) {
                                mediaPickerHandler.prepareInputFileForExport(
                                    uriString = uri,
                                    targetDirPath = targetDirPath,
                                    baseName = baseName,
                                    isVideo = isVideo,
                                    displayNameHint = displayName,
                                    mimeTypeHint = mimeType,
                                )
                            }
                            result.success(info)
                        } catch (e: Exception) {
                            result.error("PREPARE_INPUT_FAILED", e.message, null)
                        }
                    }
                }
                "loadThumbnail" -> {
                    val uri = call.argument<String>("uri") ?: ""
                    val isVideo = call.argument<Boolean>("isVideo") ?: false
                    val sizePx = call.argument<Int>("sizePx") ?: 160
                    scope.launch {
                        val bytes = withContext(thumbDispatcher) {
                            thumbnailLoader.loadThumbnail(uri, isVideo, sizePx)
                        }
                        result.success(bytes)
                    }
                }
                "clearThumbnailCache" -> {
                    scope.launch {
                        withContext(Dispatchers.IO) { thumbnailLoader.clearCache() }
                        result.success(null)
                    }
                }
                else -> result.notImplemented()
            }
        }

        // 3. Export Foreground Service (crash-hardened fallback) + MediaStore Exporter Channel
        MethodChannel(messenger, CH_EXPORT_SERVICE).setMethodCallHandler { call, result ->
            when (call.method) {
                "requestNotificationPermission" -> {
                    handleNotificationPermissionRequest(result)
                }
                "startForegroundExport" -> {
                    val title = call.argument<String>("title") ?: "DAYTOOL 書き出し中"
                    val subtitle = call.argument<String>("subtitle") ?: "準備中..."
                    val progress = call.argument<Int>("progress") ?: 0
                    val elapsedSec = call.argument<Int>("elapsedSec") ?: 0
                    scope.launch {
                        if (!isActivityResumed) {
                            val waiter = CompletableDeferred<Unit>()
                            resumeWaiter = waiter
                            withTimeoutOrNull(800L) { waiter.await() }
                            if (resumeWaiter === waiter) {
                                resumeWaiter = null
                            }
                        }
                        if (!isActivityResumed) {
                            CrashRecorder.recordExportStage(
                                applicationContext,
                                "fgs_fallback",
                                "activity_not_resumed",
                            )
                            result.success(false)
                            return@launch
                        }
                        val started = ExportForegroundService.startSafely(
                            context = applicationContext,
                            title = title,
                            subtitle = subtitle,
                            progress = progress,
                            elapsedSec = elapsedSec,
                        )
                        result.success(started)
                    }
                }
                "updateForegroundExport" -> {
                    ExportForegroundService.updateNotificationSafely(
                        context = applicationContext,
                        title = call.argument<String>("title") ?: "DAYTOOL 書き出し中",
                        subtitle = call.argument<String>("subtitle") ?: "",
                        progress = call.argument<Int>("progress") ?: 0,
                        elapsedSec = call.argument<Int>("elapsedSec") ?: 0,
                    )
                    result.success(true)
                }
                "stopForegroundExport" -> {
                    ExportForegroundService.stopSafely(applicationContext)
                    result.success(true)
                }
                "saveVideoToMediaStore" -> {
                    val sourcePath = call.argument<String>("sourcePath") ?: ""
                    val displayName = call.argument<String>("displayName") ?: "DAYTOOL_export.mp4"
                    val mimeType = call.argument<String>("mimeType") ?: "video/mp4"
                    scope.launch {
                        try {
                            val saved = withContext(Dispatchers.IO) {
                                mediaStoreExporter.saveVideoToGallery(sourcePath, displayName, mimeType)
                            }
                            result.success(saved)
                        } catch (e: Exception) {
                            result.error("MEDIASTORE_SAVE_FAILED", e.message, null)
                        }
                    }
                }
                else -> result.notImplemented()
            }
        }

        // 4. Foreground Service Event Stream (Cancel button / Android 15 FGS timeout)
        EventChannel(messenger, CH_EXPORT_EVENTS).setStreamHandler(
            object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    exportEventSink = events
                    ExportForegroundService.onEventCallback = { payload ->
                        runOnUiThread {
                            try {
                                exportEventSink?.success(payload)
                            } catch (_: Throwable) {}
                        }
                    }
                }

                override fun onCancel(arguments: Any?) {
                    exportEventSink = null
                    ExportForegroundService.onEventCallback = null
                }
            },
        )

        // 5. Crash Diagnostics & Export Stage Trace Channel
        MethodChannel(messenger, CH_DIAGNOSTICS).setMethodCallHandler { call, result ->
            when (call.method) {
                "getDiagnostics" -> {
                    scope.launch {
                        val data = withContext(Dispatchers.IO) {
                            CrashRecorder.getDiagnostics(applicationContext)
                        }
                        result.success(data)
                    }
                }
                "markCrashRead" -> {
                    scope.launch {
                        withContext(Dispatchers.IO) {
                            CrashRecorder.markCrashRead(applicationContext)
                        }
                        result.success(true)
                    }
                }
                "clearDiagnostics" -> {
                    scope.launch {
                        withContext(Dispatchers.IO) {
                            CrashRecorder.clearDiagnostics(applicationContext)
                        }
                        result.success(true)
                    }
                }
                "resetExportStageLog" -> {
                    val header = call.argument<String>("header") ?: ""
                    CrashRecorder.resetExportStageLog(applicationContext, header)
                    result.success(true)
                }
                "recordExportStage" -> {
                    val stage = call.argument<String>("stage") ?: "unknown"
                    val detail = call.argument<String>("detail") ?: ""
                    CrashRecorder.recordExportStage(applicationContext, stage, detail)
                    result.success(true)
                }
                "recordDartFatal" -> {
                    val source = call.argument<String>("source") ?: "dart"
                    val errorText = call.argument<String>("error") ?: ""
                    val stackText = call.argument<String>("stack") ?: ""
                    CrashRecorder.recordDartFatal(applicationContext, source, errorText, stackText)
                    result.success(true)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun handleMediaPermissionRequest(result: MethodChannel.Result) {
        val perms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
            )
        } else {
            arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        }

        val allGranted = perms.all {
            ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
        }
        if (allGranted) {
            result.success(true)
            return
        }

        pendingPermissionResult = result
        try {
            ActivityCompat.requestPermissions(this, perms, REQ_MEDIA_PERMISSIONS)
        } catch (t: Throwable) {
            pendingPermissionResult = null
            CrashRecorder.recordNonFatal(applicationContext, "media_permission_request_error", t)
            result.success(false)
        }
    }

    private fun handleNotificationPermissionRequest(result: MethodChannel.Result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            result.success(true)
            return
        }
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) {
            result.success(true)
            return
        }
        if (pendingNotifPermissionResult != null) {
            result.success(false)
            return
        }
        pendingNotifPermissionResult = result
        try {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                REQ_NOTIFICATION_PERMISSION,
            )
        } catch (t: Throwable) {
            pendingNotifPermissionResult = null
            CrashRecorder.recordNonFatal(applicationContext, "notif_permission_request_error", t)
            result.success(false)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == MediaPickerHandler.REQ_PICK_DOCUMENTS ||
            requestCode == MediaPickerHandler.REQ_PICK_TREE
        ) {
            val callback = pendingPickerResult ?: return
            pendingPickerResult = null
            scope.launch {
                try {
                    val res = withContext(Dispatchers.IO) {
                        if (requestCode == MediaPickerHandler.REQ_PICK_DOCUMENTS) {
                            mediaPickerHandler.handleOpenDocumentsResult(resultCode, data)
                        } else {
                            mediaPickerHandler.handleOpenTreeResult(resultCode, data)
                        }
                    }
                    callback.success(res)
                } catch (e: Exception) {
                    callback.error("PICKER_PARSE_FAILED", e.message, null)
                }
            }
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_MEDIA_PERMISSIONS) {
            val cb = pendingPermissionResult
            pendingPermissionResult = null
            val granted = grantResults.any { it == PackageManager.PERMISSION_GRANTED }
            cb?.success(granted)
        } else if (requestCode == REQ_NOTIFICATION_PERMISSION) {
            val cb = pendingNotifPermissionResult
            pendingNotifPermissionResult = null
            val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
            cb?.success(granted)
        }
    }

    override fun onResume() {
        super.onResume()
        isActivityResumed = true
        resumeWaiter?.complete(Unit)
        resumeWaiter = null
    }

    override fun onPause() {
        isActivityResumed = false
        super.onPause()
    }

    override fun onDestroy() {
        isActivityResumed = false
        resumeWaiter?.cancel()
        resumeWaiter = null
        ExportForegroundService.onEventCallback = null
        scope.cancel()
        super.onDestroy()
    }
}
