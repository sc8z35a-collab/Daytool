package io.github.sc8z35a.daytool

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.github.sc8z35a.daytool.cashdrive.CashDriveChannelHandler
import io.github.sc8z35a.daytool.device.DeviceSpecProber
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.itizu.ItizuChannelHandler
import io.github.sc8z35a.daytool.mangan.SsManganChannelHandler
import io.github.sc8z35a.daytool.media.MediaPickerHandler
import io.github.sc8z35a.daytool.media.MediaStoreExporter
import io.github.sc8z35a.daytool.media.NativeVideoPlayerManager
import io.github.sc8z35a.daytool.media.ThumbnailLoader
import io.github.sc8z35a.daytool.pass.PassVaultChannelHandler
import io.github.sc8z35a.daytool.pass.internal.PassSecureClipboard
import io.github.sc8z35a.daytool.plugin.PluginPackageExporter
import io.github.sc8z35a.daytool.radio.RadioChannelHandler
import io.github.sc8z35a.daytool.rocintime.RocinTimeChannelHandler
import io.github.sc8z35a.daytool.security.SecurityEngine
import io.github.sc8z35a.daytool.service.ExportForegroundService
import io.github.sc8z35a.daytool.simbench.SimBenchChannelHandler
import kotlinx.coroutines.CancellationException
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
        private const val CH_SECURITY = "io.github.sc8z35a.daytool/security"
        private const val CH_SECURITY_EVENTS = "io.github.sc8z35a.daytool/security_events"
        private const val CH_VIDEO_PLAYER = "io.github.sc8z35a.daytool/video_player"
        private const val CH_PLUGIN_EXPORTER = "io.github.sc8z35a.daytool/plugin_exporter"

        private const val REQ_MEDIA_PERMISSIONS = 43001
        private const val REQ_NOTIFICATION_PERMISSION = 43002
        private const val REQ_LEGACY_WRITE_PERMISSION = 43003
        private const val CLIPBOARD_AUTO_CLEAR_MS = 30_000L
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val mainHandler = Handler(Looper.getMainLooper())
    private var sensitiveClipboard: PassSecureClipboard? = null
    private var screenCaptureCallback: Any? = null

    @OptIn(ExperimentalCoroutinesApi::class)
    private val thumbDispatcher = Dispatchers.IO.limitedParallelism(3)

    private lateinit var deviceSpecProber: DeviceSpecProber
    private lateinit var mediaPickerHandler: MediaPickerHandler
    private lateinit var thumbnailLoader: ThumbnailLoader
    private lateinit var mediaStoreExporter: MediaStoreExporter
    private lateinit var securityEngine: SecurityEngine
    private var videoPlayerManager: NativeVideoPlayerManager? = null
    private lateinit var pluginExporter: PluginPackageExporter

    /** Bucket PASS 2026 vault channel (instant-lock hooks below). */
    private var passHandler: PassVaultChannelHandler? = null

    /** Rocin'Time v1.0 10-year fixed digital time capsule channel (API 36+/64-bit runtime gate). */
    private var rocinTimeHandler: RocinTimeChannelHandler? = null

    /** DAYTOOL Radio (:radio_engine isolated ephemeral broadcast channel, API 36+/64-bit gate). */
    private var radioHandler: RadioChannelHandler? = null

    /** Country Itizu: rural Aichi offline cycling lock-in & high-precision GNSS channel. */
    private var itizuHandler: ItizuChannelHandler? = null

    /** Cash Drive APP v1.0 isolated archive & runner channel (:cash_drive + isolatedProcess quarantine). */
    private var cashDriveHandler: CashDriveChannelHandler? = null

    /** SS Mangan (Security Secret Mangan) isolated ephemeral search & WebView channel (:ss_mangan). */
    private var ssManganHandler: SsManganChannelHandler? = null

    /** SimBench v1.0 (Tool #9) isolated 2D physics/fluid/optics sandbox channel (:sim_worker). */
    private var simBenchHandler: SimBenchChannelHandler? = null

    /** Work waiting for the API 24-28 WRITE_EXTERNAL_STORAGE permission dialog. */
    private class PendingLegacyPermission(val onGranted: () -> Unit, val onDenied: () -> Unit)
    private var pendingLegacyPermission: PendingLegacyPermission? = null

    private fun hasLegacyWritePermission(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
            PackageManager.PERMISSION_GRANTED

    /**
     * Runs [onGranted] once WRITE_EXTERNAL_STORAGE is available on API 24-28 (immediately on
     * API 29+ or when already granted). Returns false when another request is still pending.
     */
    private fun withLegacyWritePermission(onGranted: () -> Unit, onDenied: () -> Unit): Boolean {
        if (hasLegacyWritePermission()) {
            onGranted()
            return true
        }
        if (pendingLegacyPermission != null) return false
        pendingLegacyPermission = PendingLegacyPermission(onGranted, onDenied)
        try {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE),
                REQ_LEGACY_WRITE_PERMISSION,
            )
        } catch (t: Throwable) {
            pendingLegacyPermission = null
            CrashRecorder.recordNonFatal(applicationContext, "legacy_write_permission_request_error", t)
            onDenied()
        }
        return true
    }

    private var pendingPickerResult: MethodChannel.Result? = null
    private var pendingPermissionResult: MethodChannel.Result? = null
    private var pendingNotifPermissionResult: MethodChannel.Result? = null
    private var exportEventSink: EventChannel.EventSink? = null
    private var securityEventSink: EventChannel.EventSink? = null

    @Volatile
    private var isActivityResumed: Boolean = false
    private val resumeWaitersLock = Any()
    private val resumeWaiters = mutableListOf<CompletableDeferred<Unit>>()

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        CrashRecorder.installUncaughtExceptionHandler(applicationContext)
        SecurityEngine.applyTapjackingDefense(this)
        SecurityEngine.applyOverlayHiding(this)
        SecurityEngine.refreshActivityWindowState(this)

        deviceSpecProber = DeviceSpecProber(applicationContext)
        mediaPickerHandler = MediaPickerHandler(applicationContext)
        thumbnailLoader = ThumbnailLoader(applicationContext)
        mediaStoreExporter = MediaStoreExporter(applicationContext)
        securityEngine = SecurityEngine(applicationContext)
        sensitiveClipboard?.release()
        sensitiveClipboard = PassSecureClipboard(applicationContext)
        videoPlayerManager?.disposeAll()
        videoPlayerManager = NativeVideoPlayerManager(applicationContext, flutterEngine.renderer)

        val messenger = flutterEngine.dartExecutor.binaryMessenger

        // 0. Bucket PASS 2026 (vault, strict gate, instant lock)
        passHandler?.dispose()
        passHandler = PassVaultChannelHandler(this, messenger, flutterEngine.renderer, securityEngine)
        securityEngine.onCriticalDetected = { reason ->
            runOnUiThread {
                if (isDestroyed || isFinishing) return@runOnUiThread
                SecurityEngine.setScreenProtection(this, true)
                passHandler?.forceLockNow("security_lockdown:$reason")
                itizuHandler?.onCriticalSecurityDetected(reason)
                cashDriveHandler?.forceTerminateForSecurityLockdown(reason)
                ssManganHandler?.forceTerminateForSecurityLockdown(reason)
                simBenchHandler?.forceTerminateForSecurityLockdown(reason)
            }
        }

        // 0b. Rocin'Time v1.0 (10-year fixed digital time capsule)
        rocinTimeHandler?.dispose()
        rocinTimeHandler = RocinTimeChannelHandler(this, messenger, securityEngine)

        // 0c. DAYTOOL Radio (isolated :radio_engine ephemeral broadcast service)
        radioHandler?.dispose()
        radioHandler = RadioChannelHandler(this, messenger)

        // 0d. Country Itizu (rural Aichi non-resettable offline cycling map)
        itizuHandler?.dispose()
        itizuHandler = ItizuChannelHandler(this, messenger, securityEngine)

        // 0e. Cash Drive APP v1.0 (isolated :cash_drive runner + isolatedProcess .cdsave quarantine)
        cashDriveHandler?.dispose()
        cashDriveHandler = CashDriveChannelHandler(
            activity = this,
            messenger = messenger,
            securityEngine = securityEngine,
            lockPassVaultNow = { reason -> passHandler?.forceLockNow(reason) },
        )

        // 0f. SS Mangan (Security Secret Mangan: isolated :ss_mangan ephemeral search + Airlock + isolatedProcess quarantine)
        ssManganHandler?.dispose()
        ssManganHandler = SsManganChannelHandler(
            activity = this,
            messenger = messenger,
            securityEngine = securityEngine,
            lockPassVaultNow = { reason -> passHandler?.forceLockNow(reason) },
        )

        // 0g. SimBench v1.0 (Tool #9: isolated :sim_worker 2D physics/fluid/optics + isolatedProcess quarantine)
        simBenchHandler?.dispose()
        simBenchHandler = SimBenchChannelHandler(
            activity = this,
            messenger = messenger,
            securityEngine = securityEngine,
            lockPassVaultNow = { reason -> passHandler?.forceLockNow(reason) },
        )

        // 1. Device Spec & MediaCodecList Channel
        MethodChannel(messenger, CH_DEVICE_SPEC).setMethodCallHandler { call, result ->
            when (call.method) {
                "probeDeviceSpec" -> {
                    scope.launch {
                        try {
                            val data = withContext(Dispatchers.IO) { deviceSpecProber.probe() }
                            result.success(data)
                        } catch (e: CancellationException) {
                            throw e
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
                    try {
                        @Suppress("DEPRECATION")
                        startActivityForResult(
                            mediaPickerHandler.buildOpenDocumentsIntent(),
                            MediaPickerHandler.REQ_PICK_DOCUMENTS,
                        )
                    } catch (_: ActivityNotFoundException) {
                        pendingPickerResult = null
                        result.error("PICKER_UNAVAILABLE", "ファイル選択アプリが見つかりません", null)
                    } catch (e: Exception) {
                        pendingPickerResult = null
                        CrashRecorder.recordNonFatal(applicationContext, "media_picker_launch_failed", e)
                        result.error("PICKER_LAUNCH_FAILED", e.message, null)
                    }
                }
                "pickFolderTree" -> {
                    if (pendingPickerResult != null) {
                        result.error("PICKER_BUSY", "フォルダ選択が既に進行中です", null)
                        return@setMethodCallHandler
                    }
                    pendingPickerResult = result
                    try {
                        @Suppress("DEPRECATION")
                        startActivityForResult(
                            mediaPickerHandler.buildOpenTreeIntent(),
                            MediaPickerHandler.REQ_PICK_TREE,
                        )
                    } catch (_: ActivityNotFoundException) {
                        pendingPickerResult = null
                        result.error("PICKER_UNAVAILABLE", "フォルダ選択アプリが見つかりません", null)
                    } catch (e: Exception) {
                        pendingPickerResult = null
                        CrashRecorder.recordNonFatal(applicationContext, "media_picker_launch_failed", e)
                        result.error("PICKER_LAUNCH_FAILED", e.message, null)
                    }
                }
                "readImportSessionPage" -> {
                    val sessionId = call.argument<String>("sessionId") ?: ""
                    val offset = call.argument<Int>("offset") ?: 0
                    val limit = call.argument<Int>("limit") ?: 200
                    scope.launch {
                        try {
                            val page = withContext(Dispatchers.IO) {
                                mediaPickerHandler.readImportSessionPage(sessionId, offset, limit)
                            }
                            result.success(page)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("IMPORT_SESSION_ERROR", e.message, null)
                        }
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
                        } catch (e: CancellationException) {
                            throw e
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
                        } catch (e: CancellationException) {
                            throw e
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
                        } catch (e: CancellationException) {
                            throw e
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
                        } catch (e: CancellationException) {
                            throw e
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
                        } catch (e: CancellationException) {
                            throw e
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
                        try {
                            val bytes = withContext(thumbDispatcher) {
                                thumbnailLoader.loadThumbnail(uri, isVideo, sizePx)
                            }
                            result.success(bytes)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("THUMBNAIL_FAILED", e.message, null)
                        }
                    }
                }
                "clearThumbnailCache" -> {
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) { thumbnailLoader.clearCache() }
                            result.success(null)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("THUMBNAIL_CACHE_FAILED", e.message, null)
                        }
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
                            synchronized(resumeWaitersLock) {
                                if (!isActivityResumed) {
                                    resumeWaiters.add(waiter)
                                } else {
                                    waiter.complete(Unit)
                                }
                            }
                            try {
                                withTimeoutOrNull(800L) { waiter.await() }
                            } finally {
                                synchronized(resumeWaitersLock) {
                                    resumeWaiters.remove(waiter)
                                }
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
                "notifyExportFinished" -> {
                    val title = call.argument<String>("title") ?: "DAYTOOL 書き出し完了"
                    val body = call.argument<String>("body") ?: ""
                    ExportForegroundService.notifyExportFinishedSafely(applicationContext, title, body)
                    result.success(true)
                }
                "moveTaskToBack" -> {
                    moveTaskToBack(true)
                    result.success(true)
                }
                "finishActivity" -> {
                    finish()
                    result.success(true)
                }
                "ensureLegacyWritePermission" -> {
                    // Asked before an export starts so a denial never wastes the encode.
                    val started = withLegacyWritePermission(
                        onGranted = { result.success(true) },
                        onDenied = { result.success(false) },
                    )
                    if (!started) result.success(false)
                }
                "saveVideoToMediaStore" -> {
                    val sourcePath = call.argument<String>("sourcePath") ?: ""
                    val displayName = call.argument<String>("displayName") ?: "DAYTOOL_export.mp4"
                    val mimeType = call.argument<String>("mimeType") ?: "video/mp4"
                    val save = {
                        scope.launch {
                            try {
                                val saved = withContext(Dispatchers.IO) {
                                    mediaStoreExporter.saveVideoToGallery(sourcePath, displayName, mimeType)
                                }
                                result.success(saved)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                result.error("MEDIASTORE_SAVE_FAILED", e.message, null)
                            }
                        }
                        Unit
                    }
                    val started = withLegacyWritePermission(
                        onGranted = { save() },
                        onDenied = {
                            result.error(
                                "PERMISSION_DENIED",
                                "ムービーへの保存が許可されていません（設定 → アプリ → DAYTOOL → 権限 → ストレージ）",
                                null,
                            )
                        },
                    )
                    if (!started) {
                        result.error("PERMISSION_BUSY", "保存の許可を確認中です", null)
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
                "getAppVersion" -> {
                    try {
                        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
                        } else {
                            @Suppress("DEPRECATION")
                            packageManager.getPackageInfo(packageName, 0)
                        }
                        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            info.longVersionCode
                        } else {
                            @Suppress("DEPRECATION")
                            info.versionCode.toLong()
                        }
                        result.success(mapOf("versionName" to (info.versionName ?: ""), "versionCode" to code))
                    } catch (e: Exception) {
                        result.error("VERSION_UNAVAILABLE", e.message, null)
                    }
                }
                "getDiagnostics" -> {
                    scope.launch {
                        try {
                            val data = withContext(Dispatchers.IO) {
                                CrashRecorder.getDiagnostics(applicationContext)
                            }
                            result.success(data)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("DIAGNOSTICS_FAILED", e.message, null)
                        }
                    }
                }
                "markCrashRead" -> {
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) {
                                CrashRecorder.markCrashRead(applicationContext)
                            }
                            result.success(true)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("DIAGNOSTICS_FAILED", e.message, null)
                        }
                    }
                }
                "clearDiagnostics" -> {
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) {
                                CrashRecorder.clearDiagnostics(applicationContext)
                            }
                            result.success(true)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("DIAGNOSTICS_FAILED", e.message, null)
                        }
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

        // 6. Enterprise Multi-Layer Security Engine Channel
        MethodChannel(messenger, CH_SECURITY).setMethodCallHandler { call, result ->
            when (call.method) {
                "runFullAudit" -> {
                    val stepDelayMs = (call.argument<Number>("stepDelayMs")?.toLong() ?: 45L).coerceIn(0L, 120L)
                    val facts = clientFactsOf(call)
                    scope.launch {
                        try {
                            val report = withContext(Dispatchers.IO) {
                                securityEngine.runAudit(stepDelayMs = stepDelayMs, clientFacts = facts) { event ->
                                    runOnUiThread {
                                        try {
                                            securityEventSink?.success(event)
                                        } catch (_: Throwable) {}
                                    }
                                }
                            }
                            result.success(report)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("SECURITY_AUDIT_FAILED", e.message, null)
                        }
                    }
                }
                "runQuickSilentAudit" -> {
                    val facts = clientFactsOf(call)
                    scope.launch {
                        try {
                            val report = withContext(Dispatchers.IO) {
                                securityEngine.runAudit(stepDelayMs = 0L, clientFacts = facts, onStepProgress = null)
                            }
                            result.success(report)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("SECURITY_AUDIT_FAILED", e.message, null)
                        }
                    }
                }
                "getSecurityPosture" -> {
                    scope.launch {
                        try {
                            val posture = withContext(Dispatchers.IO) {
                                securityEngine.getSecurityPostureSummary()
                            }
                            result.success(posture)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("SECURITY_POSTURE_FAILED", e.message, null)
                        }
                    }
                }
                "setScreenProtection" -> {
                    val enabled = call.argument<Boolean>("enabled") ?: false
                    SecurityEngine.setScreenProtection(this, enabled)
                    result.success(true)
                }
                "getDeviceBindingPublicKey" -> {
                    scope.launch {
                        try {
                            val key = withContext(Dispatchers.IO) {
                                securityEngine.deviceBinding.publicKeySpkiBase64()
                            }
                            result.success(key)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("DEVICE_KEY_FAILED", e.message, null)
                        }
                    }
                }
                "signDeviceProof" -> {
                    val message = call.argument<String>("message") ?: ""
                    scope.launch {
                        try {
                            val signature = withContext(Dispatchers.IO) {
                                securityEngine.deviceBinding.signProof(message)
                            }
                            result.success(signature)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("SIGN_PROOF_FAILED", e.message, null)
                        }
                    }
                }
                "copySensitiveText" -> {
                    // Secua Z2 L16: diagnostics copied to the clipboard are flagged sensitive
                    // (hidden from Android 13+ preview overlay) and auto-cleared after 30s,
                    // even if DAYTOOL is backgrounded on Android 10+.
                    val text = call.argument<String>("text") ?: ""
                    val label = call.argument<String>("label") ?: "DAYTOOL"
                    try {
                        val cb = sensitiveClipboard ?: PassSecureClipboard(applicationContext).also {
                            sensitiveClipboard = it
                        }
                        if (!cb.copy(text, label)) {
                            result.error("CLIPBOARD_FAILED", "Clipboard service unavailable", null)
                        } else {
                            SecurityEngine.sensitiveClipboardGuardActive.set(true)
                            result.success(true)
                        }
                    } catch (e: Exception) {
                        result.error("CLIPBOARD_FAILED", e.message, null)
                    }
                }
                "computeIntegrityHmac" -> {
                    val payload = call.argument<String>("payload") ?: ""
                    scope.launch {
                        try {
                            val mac = withContext(Dispatchers.IO) {
                                securityEngine.computeIntegrityHmac(payload)
                            }
                            result.success(mac)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("HMAC_SIGN_FAILED", e.message, null)
                        }
                    }
                }
                "verifyIntegrityHmac" -> {
                    val payload = call.argument<String>("payload") ?: ""
                    val expectedHex = call.argument<String>("expectedHex") ?: ""
                    scope.launch {
                        try {
                            val ok = withContext(Dispatchers.IO) {
                                securityEngine.verifyIntegrityHmac(payload, expectedHex)
                            }
                            result.success(ok)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("HMAC_VERIFY_FAILED", e.message, null)
                        }
                    }
                }
                "signDpopProof" -> {
                    val htm = call.argument<String>("htm") ?: ""
                    val htu = call.argument<String>("htu") ?: ""
                    val ath = call.argument<String>("ath")
                    scope.launch {
                        try {
                            val proof = withContext(Dispatchers.IO) {
                                securityEngine.deviceBinding.signDpopProof(
                                    htm = htm,
                                    htu = htu,
                                    ath = ath,
                                    allowInsecureLocalhost = BuildConfig.DEBUG,
                                )
                            }
                            result.success(proof)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("DPOP_SIGN_FAILED", e.message, null)
                        }
                    }
                }
                "exportAttestationChain" -> {
                    val challenge = call.argument<String>("challenge") ?: ""
                    scope.launch {
                        try {
                            val chain = withContext(Dispatchers.IO) {
                                securityEngine.deviceBinding.generateAttestedKeyAndExportChain(
                                    challenge.toByteArray(Charsets.UTF_8),
                                )
                            }
                            result.success(chain)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("ATTESTATION_EXPORT_FAILED", e.message, null)
                        }
                    }
                }
                "requestPlayIntegrityToken" -> {
                    val requestHash = call.argument<String>("requestHash") ?: ""
                    scope.launch {
                        try {
                            val token = withContext(Dispatchers.IO) {
                                securityEngine.playIntegrity.requestToken(requestHash)
                            }
                            result.success(token)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("PLAY_INTEGRITY_FAILED", e.message, null)
                        }
                    }
                }
                "derivePersistentSubkey" -> {
                    val ikmHex = call.argument<String>("ikmHex") ?: ""
                    val domain = call.argument<String>("domain") ?: ""
                    scope.launch {
                        try {
                            val derived = withContext(Dispatchers.IO) {
                                securityEngine.derivePersistentSubkey(ikmHex, domain)
                            }
                            result.success(derived)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("DERIVE_SUBKEY_FAILED", e.message, null)
                        }
                    }
                }
                "appendSecuaAuditEvent" -> {
                    val eventCode = call.argument<String>("eventCode") ?: ""
                    val severity = call.argument<String>("severity") ?: "safe"
                    val layer = call.argument<String>("layer") ?: "L22"
                    val detail = call.argument<String>("detail") ?: ""
                    scope.launch {
                        try {
                            val entry = withContext(Dispatchers.IO) {
                                securityEngine.appendSecuaAuditEvent(
                                    eventCode = eventCode,
                                    severity = severity,
                                    layer = layer,
                                    detail = detail,
                                )
                            }
                            result.success(entry)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("AUDIT_APPEND_FAILED", e.message, null)
                        }
                    }
                }
                "verifySecuaAuditChain" -> {
                    scope.launch {
                        try {
                            val report = withContext(Dispatchers.IO) {
                                securityEngine.verifySecuaAuditChain()
                            }
                            result.success(report)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("AUDIT_VERIFY_FAILED", e.message, null)
                        }
                    }
                }
                else -> result.notImplemented()
            }
        }

        EventChannel(messenger, CH_SECURITY_EVENTS).setStreamHandler(
            object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    securityEventSink = events
                }

                override fun onCancel(arguments: Any?) {
                    securityEventSink = null
                }
            },
        )

        // android-play-forge plugin package exporter (Download/DAYTOOL save + share sheet)
        pluginExporter = PluginPackageExporter(applicationContext)
        MethodChannel(messenger, CH_PLUGIN_EXPORTER).setMethodCallHandler { call, result ->
            val bytes = call.argument<ByteArray>("bytes")
            val fileName = call.argument<String>("fileName") ?: "android-play-forge.zip"
            if (call.method != "savePluginZipToDownloads" && call.method != "sharePluginZip") {
                result.notImplemented()
                return@setMethodCallHandler
            }
            if (bytes == null || bytes.isEmpty()) {
                result.error("PLUGIN_BYTES_MISSING", "ZIP データがありません", null)
                return@setMethodCallHandler
            }
            when (call.method) {
                "savePluginZipToDownloads" -> {
                    val save = {
                        scope.launch {
                            try {
                                val saved = withContext(Dispatchers.IO) {
                                    pluginExporter.saveZipToDownloads(bytes, fileName)
                                }
                                result.success(saved)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                CrashRecorder.recordNonFatal(applicationContext, "plugin_zip_save_failed", e)
                                result.error("PLUGIN_SAVE_FAILED", e.message, null)
                            }
                        }
                        Unit
                    }
                    val started = if (!pluginExporter.requiresLegacyWritePermission()) {
                        save()
                        true
                    } else {
                        withLegacyWritePermission(
                            onGranted = { save() },
                            onDenied = {
                                result.error(
                                    "PERMISSION_DENIED",
                                    "保存の許可が得られませんでした。「共有」から送るか、設定でストレージの許可をオンにしてください",
                                    null,
                                )
                            },
                        )
                    }
                    if (!started) {
                        result.error("PERMISSION_BUSY", "保存の許可を確認中です", null)
                    }
                }
                "sharePluginZip" -> {
                    val subject = call.argument<String>("subject") ?: "android-play-forge"
                    val text = call.argument<String>("text")
                    scope.launch {
                        try {
                            // Write the temporary cache copy off the main thread, then open the chooser.
                            val chooser = withContext(Dispatchers.IO) {
                                pluginExporter.prepareShareIntent(bytes, fileName, subject, text)
                            }
                            if (isFinishing || isDestroyed) {
                                result.error("PLUGIN_SHARE_FAILED", "画面が終了しました", null)
                                return@launch
                            }
                            startActivity(chooser)
                            result.success(true)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: ActivityNotFoundException) {
                            result.error("NO_SHARE_TARGET", "共有できるアプリが見つかりません", null)
                        } catch (e: Exception) {
                            CrashRecorder.recordNonFatal(applicationContext, "plugin_zip_share_failed", e)
                            result.error("PLUGIN_SHARE_FAILED", e.message, null)
                        }
                    }
                }
            }
        }

        // 7. Native GPU Texture Video Player Channel
        MethodChannel(messenger, CH_VIDEO_PLAYER).setMethodCallHandler { call, result ->
            val manager = videoPlayerManager
            if (manager == null) {
                result.error("PLAYER_UNAVAILABLE", "Video player manager is not initialized", null)
                return@setMethodCallHandler
            }
            when (call.method) {
                "open" -> {
                    val uri = call.argument<String>("uri") ?: ""
                    scope.launch {
                        try {
                            // Decoder setup on an I/O thread, the Flutter texture on main
                            val info = manager.open(uri)
                            result.success(info)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            result.error("VIDEO_OPEN_FAILED", e.message, null)
                        }
                    }
                }
                "play" -> {
                    val id = call.argument<Number>("textureId")?.toLong() ?: -1L
                    manager.play(id)
                    result.success(true)
                }
                "pause" -> {
                    val id = call.argument<Number>("textureId")?.toLong() ?: -1L
                    manager.pause(id)
                    result.success(true)
                }
                "seekTo" -> {
                    val id = call.argument<Number>("textureId")?.toLong() ?: -1L
                    val positionMs = call.argument<Number>("positionMs")?.toInt() ?: 0
                    manager.seekTo(id, positionMs)
                    result.success(true)
                }
                "setVolume" -> {
                    val id = call.argument<Number>("textureId")?.toLong() ?: -1L
                    val volume = call.argument<Number>("volume")?.toFloat() ?: 1f
                    manager.setVolume(id, volume)
                    result.success(true)
                }
                "setLooping" -> {
                    val id = call.argument<Number>("textureId")?.toLong() ?: -1L
                    val looping = call.argument<Boolean>("looping") ?: false
                    manager.setLooping(id, looping)
                    result.success(true)
                }
                "getStatus" -> {
                    val id = call.argument<Number>("textureId")?.toLong() ?: -1L
                    result.success(manager.getStatus(id))
                }
                "dispose" -> {
                    val id = call.argument<Number>("textureId")?.toLong() ?: -1L
                    manager.dispose(id)
                    result.success(true)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun handleMediaPermissionRequest(result: MethodChannel.Result) {
        val fullPerms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
            )
        } else {
            arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        }

        val allGranted = fullPerms.all {
            ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
        }
        if (allGranted) {
            result.success(true)
            return
        }

        if (pendingPermissionResult != null) {
            result.success(false)
            return
        }

        val requestPerms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
                Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED,
            )
        } else {
            fullPerms
        }

        pendingPermissionResult = result
        try {
            ActivityCompat.requestPermissions(this, requestPerms, REQ_MEDIA_PERMISSIONS)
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
        if (rocinTimeHandler?.onActivityResult(requestCode, resultCode, data) == true) {
            return
        }
        if (itizuHandler?.onActivityResult(requestCode, resultCode, data) == true) {
            return
        }
        if (cashDriveHandler?.onActivityResult(requestCode, resultCode, data) == true) {
            return
        }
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
                } catch (e: CancellationException) {
                    throw e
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
        if (itizuHandler?.onRequestPermissionsResult(requestCode, grantResults) == true) {
            return
        }
        if (requestCode == REQ_MEDIA_PERMISSIONS) {
            val cb = pendingPermissionResult
            pendingPermissionResult = null
            val granted = grantResults.any { it == PackageManager.PERMISSION_GRANTED } ||
                (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
                    ContextCompat.checkSelfPermission(
                        this,
                        Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED,
                    ) == PackageManager.PERMISSION_GRANTED)
            cb?.success(granted)
        } else if (requestCode == REQ_NOTIFICATION_PERMISSION) {
            val cb = pendingNotifPermissionResult
            pendingNotifPermissionResult = null
            val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
            cb?.success(granted)
        } else if (requestCode == REQ_LEGACY_WRITE_PERMISSION) {
            val pending = pendingLegacyPermission
            pendingLegacyPermission = null
            val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
            if (pending != null) {
                if (granted) pending.onGranted() else pending.onDenied()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        registerScreenCaptureDetection()
    }

    override fun onResume() {
        super.onResume()
        isActivityResumed = true
        SecurityEngine.applyTapjackingDefense(this)
        SecurityEngine.applyOverlayHiding(this)
        SecurityEngine.refreshActivityWindowState(this)
        val toComplete = synchronized(resumeWaitersLock) {
            val copy = resumeWaiters.toList()
            resumeWaiters.clear()
            copy
        }
        toComplete.forEach { it.complete(Unit) }
    }

    override fun onPause() {
        // PASS instant lock first: keys and plaintext are wiped before anything else runs.
        passHandler?.forceLockNow("pause")
        isActivityResumed = false
        videoPlayerManager?.pauseAll()
        super.onPause()
    }

    override fun onStop() {
        unregisterScreenCaptureDetection()
        passHandler?.forceLockNow("stop")
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        // Notification shade, system dialogs, call screens: any focus loss locks PASS.
        if (!hasFocus) passHandler?.forceLockNow("focus_lost")
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        passHandler?.onUserInteraction()
    }

    override fun onDestroy() {
        sensitiveClipboard?.clearIfOurs()
        sensitiveClipboard?.release()
        sensitiveClipboard = null
        unregisterScreenCaptureDetection()
        if (::securityEngine.isInitialized) {
            securityEngine.onCriticalDetected = null
        }
        itizuHandler?.dispose()
        itizuHandler = null
        rocinTimeHandler?.dispose()
        rocinTimeHandler = null
        radioHandler?.dispose()
        radioHandler = null
        cashDriveHandler?.dispose()
        cashDriveHandler = null
        ssManganHandler?.dispose()
        ssManganHandler = null
        simBenchHandler?.dispose()
        simBenchHandler = null
        passHandler?.dispose()
        passHandler = null
        isActivityResumed = false
        val toCancel = synchronized(resumeWaitersLock) {
            val copy = resumeWaiters.toList()
            resumeWaiters.clear()
            copy
        }
        toCancel.forEach { it.cancel() }
        pendingPickerResult?.let {
            try {
                it.error("ACTIVITY_DESTROYED", "画面が終了しました", null)
            } catch (_: Throwable) {}
        }
        pendingPickerResult = null
        pendingPermissionResult?.let {
            try {
                it.success(false)
            } catch (_: Throwable) {}
        }
        pendingPermissionResult = null
        pendingNotifPermissionResult?.let {
            try {
                it.success(false)
            } catch (_: Throwable) {}
        }
        pendingNotifPermissionResult = null
        pendingLegacyPermission?.let {
            try {
                it.onDenied()
            } catch (_: Throwable) {}
        }
        pendingLegacyPermission = null
        exportEventSink = null
        ExportForegroundService.onEventCallback = null
        securityEventSink = null
        videoPlayerManager?.disposeAll()
        videoPlayerManager = null
        scope.cancel()
        super.onDestroy()
    }

    /** Secua Z2 L16: registers Android 14+ ScreenCaptureCallback for zero-PII capture auditing. */
    private fun registerScreenCaptureDetection() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        if (screenCaptureCallback != null) return
        try {
            val cb = Activity.ScreenCaptureCallback {
                passHandler?.forceLockNow("screen_capture_detected")
                if (::securityEngine.isInitialized) {
                    scope.launch(Dispatchers.IO) {
                        try {
                            securityEngine.appendSecuaAuditEvent(
                                eventCode = "SCREEN_CAPTURE_DETECTED",
                                severity = "warning",
                                layer = "L16",
                                detail = "android_screen_capture_callback",
                            )
                        } catch (_: Throwable) {}
                    }
                }
            }
            registerScreenCaptureCallback(mainExecutor, cb)
            screenCaptureCallback = cb
            SecurityEngine.screenCaptureCallbackRegistered.set(true)
        } catch (_: Throwable) {
            SecurityEngine.screenCaptureCallbackRegistered.set(false)
        }
    }

    private fun unregisterScreenCaptureDetection() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        val cb = screenCaptureCallback as? Activity.ScreenCaptureCallback ?: return
        screenCaptureCallback = null
        try {
            unregisterScreenCaptureCallback(cb)
        } catch (_: Throwable) {}
        SecurityEngine.screenCaptureCallbackRegistered.set(false)
    }

    /** Build facts only the Dart side knows (obfuscation, encrypted DB, manifest pin, TLS pinning) for the audit. */
    private fun clientFactsOf(call: MethodCall): SecurityEngine.ClientFacts =
        SecurityEngine.ClientFacts(
            dartObfuscated = call.argument<Boolean>("dartObfuscated") ?: false,
            tlsPinningEnabled = call.argument<Boolean>("tlsPinning") ?: false,
            signedIn = call.argument<Boolean>("signedIn") ?: false,
            sessionDeviceBound = call.argument<Boolean>("sessionDeviceBound") ?: false,
            encryptedDbActive = call.argument<Boolean>("encryptedDbActive") ?: false,
            pluginManifestPinned = call.argument<Boolean>("pluginManifestPinned") ?: false,
        )
}
