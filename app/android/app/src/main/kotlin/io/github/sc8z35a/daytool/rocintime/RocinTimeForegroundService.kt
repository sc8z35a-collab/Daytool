package io.github.sc8z35a.daytool.rocintime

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
import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNativeBridge

/**
 * Android 16/17 (`targetSdk = 36`) compliant `mediaProcessing` Foreground Service for long-running
 * Rocin'Time streaming seal, scrub/repair, and unlock jobs (1 GiB–10 GiB+ videos).
 *
 * - Implements mandatory `onTimeout(startId, fgsType)` to cooperatively cancel Rust streaming
 *   work via `RocinTimeNativeBridge.nativeRequestCancel()` and stop itself immediately.
 * - Exposes `PowerManager.getCurrentThermalStatus()` readings for thermal throttling telemetry.
 * - Notification uses `VISIBILITY_PRIVATE` with generic lock-screen text (never exposes filenames).
 */
class RocinTimeForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "daytool_rocintime_progress"
        const val NOTIFICATION_ID = 44001

        const val ACTION_START = "io.github.sc8z35a.daytool.action.ROCINTIME_START"
        const val EXTRA_TITLE = "title"
        const val EXTRA_SUBTITLE = "subtitle"
        const val EXTRA_PROGRESS = "progress"

        @Volatile
        var isForegroundActive: Boolean = false

        @Volatile
        var onTimeoutCallback: ((Int) -> Unit)? = null

        data class ThermalSnapshot(
            val statusCode: Int,
            val label: String,
            val shouldThrottle: Boolean,
        )

        fun readThermalStatus(context: Context): ThermalSnapshot {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                return ThermalSnapshot(0, "none", false)
            }
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                ?: return ThermalSnapshot(0, "unknown", false)
            val code = runCatching { pm.currentThermalStatus }.getOrDefault(0)
            val label = when (code) {
                PowerManager.THERMAL_STATUS_NONE -> "normal"
                PowerManager.THERMAL_STATUS_LIGHT -> "light"
                PowerManager.THERMAL_STATUS_MODERATE -> "moderate"
                PowerManager.THERMAL_STATUS_SEVERE -> "severe"
                PowerManager.THERMAL_STATUS_CRITICAL -> "critical"
                PowerManager.THERMAL_STATUS_EMERGENCY -> "emergency"
                PowerManager.THERMAL_STATUS_SHUTDOWN -> "shutdown"
                else -> "status_$code"
            }
            return ThermalSnapshot(
                statusCode = code,
                label = label,
                shouldThrottle = code >= PowerManager.THERMAL_STATUS_MODERATE,
            )
        }

        fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                runCatching {
                    val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                        ?: return
                    val ch = NotificationChannel(
                        CHANNEL_ID,
                        "Rocin'Time 処理進捗",
                        NotificationManager.IMPORTANCE_LOW,
                    ).apply {
                        description = "タイムカプセルの暗号化・修復・解錠処理の進捗を表示します"
                        setShowBadge(false)
                    }
                    nm.createNotificationChannel(ch)
                }
            }
        }

        fun buildNotification(
            context: Context,
            title: String,
            subtitle: String,
            progress: Int,
        ): Notification {
            val launchIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val contentPi = PendingIntent.getActivity(
                context,
                4401,
                launchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val clamped = progress.coerceIn(0, 100)
            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_daytool_export)
                .setContentTitle(title)
                .setContentText(if (subtitle.isNotBlank()) "$subtitle  •  $clamped%" else "$clamped%")
                .setContentIntent(contentPi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setSilent(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setProgress(100, clamped, clamped == 0)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPublicVersion(
                    NotificationCompat.Builder(context, CHANNEL_ID)
                        .setSmallIcon(R.drawable.ic_stat_daytool_export)
                        .setContentTitle("DAYTOOL")
                        .setContentText("暗号処理中")
                        .setOngoing(true)
                        .setSilent(true)
                        .build(),
                )
                .build()
        }

        fun startSafely(context: Context, title: String, subtitle: String): Boolean {
            return try {
                ensureChannel(context)
                val intent = Intent(context, RocinTimeForegroundService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_TITLE, title)
                    putExtra(EXTRA_SUBTITLE, subtitle)
                    putExtra(EXTRA_PROGRESS, 0)
                }
                val started = context.startService(intent) != null
                if (!started) {
                    isForegroundActive = false
                }
                started
            } catch (t: Throwable) {
                isForegroundActive = false
                CrashRecorder.recordNonFatal(context, "rocintime_fgs_start_fallback", t)
                false
            }
        }

        fun updateProgressSafely(context: Context, title: String, subtitle: String, progress: Int) {
            if (!isForegroundActive) return
            runCatching {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                    ?: return
                nm.notify(NOTIFICATION_ID, buildNotification(context, title, subtitle, progress))
            }
        }

        fun stopSafely(context: Context) {
            isForegroundActive = false
            runCatching { context.stopService(Intent(context, RocinTimeForegroundService::class.java)) }
            runCatching {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                nm?.cancel(NOTIFICATION_ID)
            }
        }
    }

    private val wakeLockLock = Any()
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action != ACTION_START) {
            if (!isForegroundActive) stopSelf(startId)
            return START_NOT_STICKY
        }
        val title = intent.getStringExtra(EXTRA_TITLE) ?: "Rocin'Time 処理中"
        val subtitle = intent.getStringExtra(EXTRA_SUBTITLE) ?: "暗号化ストリーム実行中..."
        val progress = intent.getIntExtra(EXTRA_PROGRESS, 0)
        ensureChannel(this)
        val notification = buildNotification(this, title, subtitle, progress)
        val promoted = try {
            val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROCESSING
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            } else {
                0
            }
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgsType)
            isForegroundActive = true
            true
        } catch (t: Throwable) {
            isForegroundActive = false
            CrashRecorder.recordNonFatal(this, "rocintime_fgs_promote_failed", t)
            false
        }
        if (!promoted) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        acquireWakeLock()
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15/16/17 mandatory mediaProcessing timeout handler: cooperatively cancel native
        // work and terminate foreground service within the OS grace window.
        try {
            if (RocinTimeNativeBridge.isAvailable) {
                runCatching { RocinTimeNativeBridge.nativeRequestCancel() }
            }
            runCatching { onTimeoutCallback?.invoke(fgsType) }
        } finally {
            isForegroundActive = false
            releaseWakeLock()
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            runCatching { stopSelf() }
        }
    }

    override fun onDestroy() {
        isForegroundActive = false
        releaseWakeLock()
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
        super.onDestroy()
    }

    private fun acquireWakeLock() = synchronized(wakeLockLock) {
        runCatching {
            val existing = wakeLock
            if (existing != null) {
                existing.acquire(6L * 60L * 60L * 1000L)
                return@synchronized
            }
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return@synchronized
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DAYTOOL:RocinTimeWakeLock").apply {
                setReferenceCounted(false)
                acquire(6L * 60L * 60L * 1000L)
            }
        }
    }

    private fun releaseWakeLock() = synchronized(wakeLockLock) {
        runCatching {
            val existing = wakeLock
            if (existing != null && existing.isHeld) existing.release()
        }
        wakeLock = null
    }
}
