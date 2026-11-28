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

/**
 * Foreground Service keeping long-running media concatenation alive in the background.
 * Displays real-time progress %, phase text, elapsed mm:ss, and a Cancel notification action.
 * Handles Android 15 `mediaProcessing` FGS type and `onTimeout()` gracefully.
 */
class ExportForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "daytool_export_progress"
        const val NOTIFICATION_ID = 41001

        const val ACTION_START = "io.github.sc8z35a.daytool.action.EXPORT_START"
        const val ACTION_UPDATE = "io.github.sc8z35a.daytool.action.EXPORT_UPDATE"
        const val ACTION_STOP = "io.github.sc8z35a.daytool.action.EXPORT_STOP"
        const val ACTION_CANCEL_REQUESTED = "io.github.sc8z35a.daytool.action.EXPORT_CANCEL_REQUESTED"

        const val EXTRA_TITLE = "title"
        const val EXTRA_SUBTITLE = "subtitle"
        const val EXTRA_PROGRESS = "progress"
        const val EXTRA_ELAPSED_SEC = "elapsedSec"

        @Volatile
        var onEventCallback: ((Map<String, Any>) -> Unit)? = null
    }

    private var wakeLock: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                acquireWakeLock()
                val title = intent.getStringExtra(EXTRA_TITLE) ?: "DAYTOOL 書き出し中"
                val subtitle = intent.getStringExtra(EXTRA_SUBTITLE) ?: "準備中..."
                val progress = intent.getIntExtra(EXTRA_PROGRESS, 0)
                val elapsed = intent.getIntExtra(EXTRA_ELAPSED_SEC, 0)
                val notif = buildNotification(title, subtitle, progress, elapsed)
                startForegroundCompat(notif)
            }
            ACTION_UPDATE -> {
                val title = intent.getStringExtra(EXTRA_TITLE) ?: "DAYTOOL 書き出し中"
                val subtitle = intent.getStringExtra(EXTRA_SUBTITLE) ?: ""
                val progress = intent.getIntExtra(EXTRA_PROGRESS, 0)
                val elapsed = intent.getIntExtra(EXTRA_ELAPSED_SEC, 0)
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(NOTIFICATION_ID, buildNotification(title, subtitle, progress, elapsed))
            }
            ACTION_CANCEL_REQUESTED -> {
                onEventCallback?.invoke(mapOf("type" to "cancel_requested"))
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(
                    NOTIFICATION_ID,
                    buildNotification("DAYTOOL", "キャンセル中...", 0, 0, indeterminate = true),
                )
            }
            ACTION_STOP -> {
                stopForegroundAndCleanup()
            }
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15 (API 35+) enforces a runtime ceiling on mediaProcessing FGS.
        // Notify Dart to cancel & clean up temp files safely before stopping the service.
        onEventCallback?.invoke(
            mapOf(
                "type" to "fgs_timeout",
                "fgsType" to fgsType,
            ),
        )
        stopForegroundAndCleanup()
    }

    override fun onDestroy() {
        releaseWakeLock()
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        val serviceType = when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM ->
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROCESSING
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE ->
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            else -> 0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, serviceType)
    }

    private fun stopForegroundAndCleanup() {
        releaseWakeLock()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "動画書き出し進捗",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "バックグラウンドでのメディア連結処理の進捗を表示します"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(
        title: String,
        subtitle: String,
        progress: Int,
        elapsedSec: Int,
        indeterminate: Boolean = false,
    ): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPi = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val cancelIntent = Intent(this, ExportForegroundService::class.java).apply {
            action = ACTION_CANCEL_REQUESTED
        }
        val cancelPi = PendingIntent.getService(
            this,
            1,
            cancelIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val mins = elapsedSec / 60
        val secs = elapsedSec % 60
        val elapsedStr = "%02d:%02d".format(mins, secs)
        val clamped = progress.coerceIn(0, 100)
        val detail = if (subtitle.isNotBlank()) {
            "$subtitle  •  $clamped%  •  $elapsedStr"
        } else {
            "$clamped%  •  $elapsedStr"
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_media_play)
            .setContentTitle(title)
            .setContentText(detail)
            .setContentIntent(contentPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setProgress(100, clamped, indeterminate)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "キャンセル", cancelPi)
            .build()
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DAYTOOL:ExportWakeLock").apply {
            setReferenceCounted(false)
            // Safety ceiling 6 hours (matches Android 15 mediaProcessing quota)
            acquire(6L * 60L * 60L * 1000L)
        }
    }

    private fun releaseWakeLock() {
        try {
            if (wakeLock?.isHeld == true) {
                wakeLock?.release()
            }
        } catch (_: Exception) {}
        wakeLock = null
    }
}
