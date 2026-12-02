package io.github.sc8z35a.daytool.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import io.github.sc8z35a.daytool.MainActivity
import io.github.sc8z35a.daytool.R
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder

/**
 * Crash-hardened Foreground Service keeping long-running media concatenation alive.
 *
 * Android 14 / 15 (`targetSdk = 35`) compliance & safety guarantees:
 * - Uses dedicated monochrome vector drawables (`ic_stat_daytool_export`, `ic_stat_daytool_cancel`)
 *   so OEM notification builders never crash on adaptive or system icon resources.
 * - Starts via standard `context.startService()` while the host Activity is RESUMED and then
 *   promotes via `ServiceCompat.startForeground()` inside `onStartCommand()`. This structurally
 *   eliminates Android 8-15 `ForegroundServiceDidNotStartInTimeException` if FGS promotion fails
 *   or if the export finishes/cancels before `onStartCommand()` runs.
 * - Strictly matches AndroidManifest `foregroundServiceType="mediaProcessing|dataSync"`
 *   (`MEDIA_PROCESSING` on API 35+, `DATA_SYNC` on API 34, fallback to `DATA_SYNC` if needed).
 * - Never crashes the host process if OS/OEM policies block FGS startup
 *   (`ForegroundServiceStartNotAllowedException`, `SecurityException`, etc.):
 *   records diagnostic details and gracefully falls back to foreground-only execution.
 * - Routes the notification cancel action through private `ExportCancelReceiver`
 *   (`PendingIntent.getBroadcast`) instead of `PendingIntent.getService`.
 * - Updates notifications directly via `NotificationManager` and stops via `stopService()`,
 *   never calling `startService()` from background states.
 */
class ExportForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "daytool_export_progress"
        const val NOTIFICATION_ID = 41001

        const val ACTION_START = "io.github.sc8z35a.daytool.action.EXPORT_START"
        const val ACTION_CANCEL_REQUESTED = "io.github.sc8z35a.daytool.action.EXPORT_CANCEL_REQUESTED"

        const val EXTRA_TITLE = "title"
        const val EXTRA_SUBTITLE = "subtitle"
        const val EXTRA_PROGRESS = "progress"
        const val EXTRA_ELAPSED_SEC = "elapsedSec"

        @Volatile
        var isForegroundActive: Boolean = false

        @Volatile
        var onEventCallback: ((Map<String, Any>) -> Unit)? = null

        fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                try {
                    val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                        ?: return
                    val channel = NotificationChannel(
                        CHANNEL_ID,
                        "動画書き出し進捗",
                        NotificationManager.IMPORTANCE_LOW,
                    ).apply {
                        description = "バックグラウンドでのメディア連結処理の進捗を表示します"
                        setShowBadge(false)
                    }
                    nm.createNotificationChannel(channel)
                } catch (t: Throwable) {
                    CrashRecorder.recordNonFatal(context, "fgs_channel_error", t)
                }
            }
        }

        fun buildNotification(
            context: Context,
            title: String,
            subtitle: String,
            progress: Int,
            elapsedSec: Int,
            indeterminate: Boolean = false,
        ): Notification {
            val launchIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val contentPi = PendingIntent.getActivity(
                context,
                0,
                launchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val cancelIntent = Intent(context, ExportCancelReceiver::class.java).apply {
                action = ACTION_CANCEL_REQUESTED
            }
            val cancelPi = PendingIntent.getBroadcast(
                context,
                1,
                cancelIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

            val mins = (elapsedSec.coerceAtLeast(0)) / 60
            val secs = (elapsedSec.coerceAtLeast(0)) % 60
            val elapsedStr = "%02d:%02d".format(mins, secs)
            val clamped = progress.coerceIn(0, 100)
            val detail = if (subtitle.isNotBlank()) {
                "$subtitle  •  $clamped%  •  $elapsedStr"
            } else {
                "$clamped%  •  $elapsedStr"
            }

            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_daytool_export)
                .setContentTitle(title)
                .setContentText(detail)
                .setContentIntent(contentPi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setSilent(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setProgress(100, clamped, indeterminate)
                .addAction(R.drawable.ic_stat_daytool_cancel, "キャンセル", cancelPi)
                // TEPPEKI L16: the lock screen shows only a generic line, not the details
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPublicVersion(
                    NotificationCompat.Builder(context, CHANNEL_ID)
                        .setSmallIcon(R.drawable.ic_stat_daytool_export)
                        .setContentTitle("DAYTOOL")
                        .setContentText("処理中")
                        .setOngoing(true)
                        .setSilent(true)
                        .build(),
                )
                .build()
        }

        /**
         * Safely requests service start via standard `startService()` (called while the app
         * is in foreground) and promotes to foreground inside `onStartCommand()`.
         * Returns false (never throws) when blocked so export continues in foreground-only mode.
         */
        fun startSafely(
            context: Context,
            title: String,
            subtitle: String,
            progress: Int,
            elapsedSec: Int,
        ): Boolean {
            return try {
                ensureChannel(context)
                val intent = Intent(context, ExportForegroundService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_TITLE, title)
                    putExtra(EXTRA_SUBTITLE, subtitle)
                    putExtra(EXTRA_PROGRESS, progress)
                    putExtra(EXTRA_ELAPSED_SEC, elapsedSec)
                }
                val started = context.startService(intent) != null
                if (!started) {
                    isForegroundActive = false
                }
                started
            } catch (t: Throwable) {
                isForegroundActive = false
                CrashRecorder.recordNonFatal(context, "fgs_start_service_fallback", t)
                CrashRecorder.recordExportStage(
                    context,
                    "fgs_fallback",
                    "${t::class.java.simpleName}: ${t.message}",
                )
                false
            }
        }

        /**
         * Handles notification cancel requests from `ExportCancelReceiver` safely
         * even if the service has already stopped or the app is backgrounded.
         */
        fun dispatchCancelRequested(context: Context) {
            val callback = onEventCallback
            if (callback == null) {
                if (isForegroundActive) {
                    stopSafely(context)
                }
                return
            }
            try {
                callback.invoke(mapOf("type" to "cancel_requested"))
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(context, "fgs_cancel_callback_error", t)
            }
            if (!isForegroundActive) return
            try {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                nm?.notify(
                    NOTIFICATION_ID,
                    buildNotification(
                        context,
                        "DAYTOOL",
                        "キャンセル中...",
                        0,
                        0,
                        indeterminate = true,
                    ),
                )
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(context, "fgs_cancel_notify_error", t)
            }
        }

        /**
         * Updates the active progress notification directly via NotificationManager.
         * Never calls `startService()` so it cannot trigger Android 8+ background service crashes.
         */
        fun updateNotificationSafely(
            context: Context,
            title: String,
            subtitle: String,
            progress: Int,
            elapsedSec: Int,
        ) {
            if (!isForegroundActive) return
            try {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                    ?: return
                val notif = buildNotification(context, title, subtitle, progress, elapsedSec)
                nm.notify(NOTIFICATION_ID, notif)
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(context, "fgs_update_notification_error", t)
            }
        }

        const val RESULT_CHANNEL_ID = "daytool_export_result"
        const val RESULT_NOTIFICATION_ID = 41002

        /**
         * Posts a clean completion or failure notification after background export finishes.
         */
        fun notifyExportFinishedSafely(
            context: Context,
            title: String,
            body: String,
        ) {
            try {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                    ?: return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    val ch = NotificationChannel(
                        RESULT_CHANNEL_ID,
                        "動画書き出し完了通知",
                        NotificationManager.IMPORTANCE_DEFAULT,
                    ).apply {
                        description = "バックグラウンド書き出し完了時に通知します"
                    }
                    nm.createNotificationChannel(ch)
                }
                val launchIntent = Intent(context, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                val pi = PendingIntent.getActivity(
                    context,
                    2,
                    launchIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                val notif = NotificationCompat.Builder(context, RESULT_CHANNEL_ID)
                    .setSmallIcon(R.drawable.ic_stat_daytool_export)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                    // TEPPEKI L16: the file name / folder is not shown on the lock screen
                    .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                    .setPublicVersion(
                        NotificationCompat.Builder(context, RESULT_CHANNEL_ID)
                            .setSmallIcon(R.drawable.ic_stat_daytool_export)
                            .setContentTitle("DAYTOOL")
                            .setContentText("書き出しが終わりました")
                            .setAutoCancel(true)
                            .build(),
                    )
                    .build()
                nm.notify(RESULT_NOTIFICATION_ID, notif)
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(context, "fgs_result_notify_error", t)
            }
        }

        /**
         * Stops the Foreground Service safely via `stopService()` (safe from any lifecycle state).
         */
        fun stopSafely(context: Context) {
            isForegroundActive = false
            try {
                context.stopService(Intent(context, ExportForegroundService::class.java))
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(context, "fgs_stop_service_error", t)
            }
            try {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                nm?.cancel(NOTIFICATION_ID)
            } catch (_: Throwable) {}
        }
    }

    private val wakeLockMonitor = Any()
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel(this)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                val title = intent.getStringExtra(EXTRA_TITLE) ?: "DAYTOOL 書き出し中"
                val subtitle = intent.getStringExtra(EXTRA_SUBTITLE) ?: "準備中..."
                val progress = intent.getIntExtra(EXTRA_PROGRESS, 0)
                val elapsed = intent.getIntExtra(EXTRA_ELAPSED_SEC, 0)

                if (!promoteToForegroundSafely(title, subtitle, progress, elapsed)) {
                    // Fallback gracefully to foreground-only execution without crashing the app.
                    // Safe because the service was launched with standard `startService()`.
                    isForegroundActive = false
                    releaseWakeLock()
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                acquireWakeLock()
            }
            ACTION_CANCEL_REQUESTED -> {
                dispatchCancelRequested(this)
                if (!isForegroundActive) {
                    stopSelf(startId)
                }
            }
            else -> {
                // System null intent or unexpected action: stop safely without throwing
                if (!isForegroundActive) {
                    stopSelf(startId)
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15 (API 35+) enforces a runtime ceiling on mediaProcessing FGS.
        try {
            onEventCallback?.invoke(
                mapOf(
                    "type" to "fgs_timeout",
                    "fgsType" to fgsType,
                ),
            )
        } catch (t: Throwable) {
            CrashRecorder.recordNonFatal(this, "fgs_timeout_callback_error", t)
        } finally {
            stopForegroundAndCleanup()
        }
    }

    override fun onDestroy() {
        isForegroundActive = false
        releaseWakeLock()
        try {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        } catch (_: Throwable) {}
        super.onDestroy()
    }

    private fun promoteToForegroundSafely(
        title: String,
        subtitle: String,
        progress: Int,
        elapsed: Int,
    ): Boolean {
        val notification = try {
            ensureChannel(this)
            buildNotification(this, title, subtitle, progress, elapsed)
        } catch (t: Throwable) {
            CrashRecorder.recordNonFatal(this, "fgs_build_notification_failed", t)
            CrashRecorder.recordExportStage(
                this,
                "fgs_fallback",
                "buildNotification: ${t::class.java.simpleName}: ${t.message}",
            )
            return false
        }

        // Android 15 (API 35+): try declared mediaProcessing first, fallback to dataSync if rejected
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            try {
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROCESSING,
                )
                isForegroundActive = true
                return true
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(this, "fgs_media_processing_failed_trying_datasync", t)
                try {
                    ServiceCompat.startForeground(
                        this,
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
                    )
                    isForegroundActive = true
                    return true
                } catch (t2: Throwable) {
                    CrashRecorder.recordNonFatal(this, "fgs_datasync_fallback_failed", t2)
                    CrashRecorder.recordExportStage(
                        this,
                        "fgs_fallback",
                        "startForeground(API35): ${t2::class.java.simpleName}: ${t2.message}",
                    )
                    return false
                }
            }
        }

        // Android 14 (API 34): declared dataSync
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            return try {
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
                )
                isForegroundActive = true
                true
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(this, "fgs_startForeground_api34_failed", t)
                CrashRecorder.recordExportStage(
                    this,
                    "fgs_fallback",
                    "startForeground(API34): ${t::class.java.simpleName}: ${t.message}",
                )
                false
            }
        }

        // Android 7 - 13 (API 24 - 33)
        return try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, 0)
            isForegroundActive = true
            true
        } catch (t: Throwable) {
            CrashRecorder.recordNonFatal(this, "fgs_startForeground_legacy_failed", t)
            CrashRecorder.recordExportStage(
                this,
                "fgs_fallback",
                "startForeground(legacy): ${t::class.java.simpleName}: ${t.message}",
            )
            false
        }
    }

    private fun stopForegroundAndCleanup() {
        isForegroundActive = false
        releaseWakeLock()
        try {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        } catch (_: Throwable) {}
        try {
            stopSelf()
        } catch (_: Throwable) {}
    }

    private fun acquireWakeLock() {
        synchronized(wakeLockMonitor) {
            try {
                val existing = wakeLock
                if (existing != null) {
                    // Renew the 6-hour safety ceiling on chained exports (non-reference-counted).
                    existing.acquire(6L * 60L * 60L * 1000L)
                    return
                }
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DAYTOOL:ExportWakeLock").apply {
                    setReferenceCounted(false)
                    // Safety ceiling 6 hours (matches Android 15 mediaProcessing quota)
                    acquire(6L * 60L * 60L * 1000L)
                }
            } catch (t: Throwable) {
                CrashRecorder.recordNonFatal(this, "fgs_wakelock_acquire_error", t)
            }
        }
    }

    private fun releaseWakeLock() {
        synchronized(wakeLockMonitor) {
            try {
                if (wakeLock?.isHeld == true) {
                    wakeLock?.release()
                }
            } catch (_: Throwable) {}
            wakeLock = null
        }
    }
}
