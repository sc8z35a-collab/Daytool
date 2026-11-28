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
import io.github.sc8z35a.daytool.media.MediaPickerHandler
import io.github.sc8z35a.daytool.media.MediaStoreExporter
import io.github.sc8z35a.daytool.media.ThumbnailLoader
import io.github.sc8z35a.daytool.service.ExportForegroundService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : FlutterActivity() {

    companion object {
        private const val CH_DEVICE_SPEC = "io.github.sc8z35a.daytool/device_spec"
        private const val CH_MEDIA_PICKER = "io.github.sc8z35a.daytool/media_picker"
        private const val CH_EXPORT_SERVICE = "io.github.sc8z35a.daytool/export_service"
        private const val CH_EXPORT_EVENTS = "io.github.sc8z35a.daytool/export_events"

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

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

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

        // 3. Export Foreground Service + MediaStore Exporter Channel
        MethodChannel(messenger, CH_EXPORT_SERVICE).setMethodCallHandler { call, result ->
            when (call.method) {
                "requestNotificationPermission" -> {
                    handleNotificationPermissionRequest(result)
                }
                "startForegroundExport" -> {
                    val intent = Intent(this, ExportForegroundService::class.java).apply {
                        action = ExportForegroundService.ACTION_START
                        putExtra(ExportForegroundService.EXTRA_TITLE, call.argument<String>("title") ?: "DAYTOOL 書き出し中")
                        putExtra(ExportForegroundService.EXTRA_SUBTITLE, call.argument<String>("subtitle") ?: "準備中...")
                        putExtra(ExportForegroundService.EXTRA_PROGRESS, call.argument<Int>("progress") ?: 0)
                        putExtra(ExportForegroundService.EXTRA_ELAPSED_SEC, call.argument<Int>("elapsedSec") ?: 0)
                    }
                    ContextCompat.startForegroundService(this, intent)
                    result.success(true)
                }
                "updateForegroundExport" -> {
                    val intent = Intent(this, ExportForegroundService::class.java).apply {
                        action = ExportForegroundService.ACTION_UPDATE
                        putExtra(ExportForegroundService.EXTRA_TITLE, call.argument<String>("title") ?: "DAYTOOL 書き出し中")
                        putExtra(ExportForegroundService.EXTRA_SUBTITLE, call.argument<String>("subtitle") ?: "")
                        putExtra(ExportForegroundService.EXTRA_PROGRESS, call.argument<Int>("progress") ?: 0)
                        putExtra(ExportForegroundService.EXTRA_ELAPSED_SEC, call.argument<Int>("elapsedSec") ?: 0)
                    }
                    startService(intent)
                    result.success(true)
                }
                "stopForegroundExport" -> {
                    val intent = Intent(this, ExportForegroundService::class.java).apply {
                        action = ExportForegroundService.ACTION_STOP
                    }
                    startService(intent)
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
                            exportEventSink?.success(payload)
                        }
                    }
                }

                override fun onCancel(arguments: Any?) {
                    exportEventSink = null
                    ExportForegroundService.onEventCallback = null
                }
            },
        )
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
        ActivityCompat.requestPermissions(this, perms, REQ_MEDIA_PERMISSIONS)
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
        pendingNotifPermissionResult = result
        ActivityCompat.requestPermissions(
            this,
            arrayOf(Manifest.permission.POST_NOTIFICATIONS),
            REQ_NOTIFICATION_PERMISSION,
        )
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
            // Accept full or partial visual media access on Android 14+
            val granted = grantResults.any { it == PackageManager.PERMISSION_GRANTED }
            cb?.success(granted)
        } else if (requestCode == REQ_NOTIFICATION_PERMISSION) {
            val cb = pendingNotifPermissionResult
            pendingNotifPermissionResult = null
            val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
            cb?.success(granted)
        }
    }

    override fun onDestroy() {
        ExportForegroundService.onEventCallback = null
        scope.cancel()
        super.onDestroy()
    }
}
