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
import java.util.concurrent.atomic.AtomicLong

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
        private const val EXTRA_GENERATION = "session_generation"
        private const val MAX_TITLE_CHARS = 120
        private const val MAX_SUBTITLE_CHARS = 240
        private val CONTROL_CHARS = Regex("[\\u0000-\\u001F\\u007F]")

        private val sessionGeneration = AtomicLong(0L)
        private val notificationLock = Any()

        internal fun sanitizeNotifText(raw: String, maxChars: Int): String =
            CONTROL_CHARS.replace(raw, " ").trim().take(maxChars)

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
            val safeTitle = sanitizeNotifText(title, MAX_TITLE_CHARS).ifEmpty { "Rocin'Time" }
            val safeSubtitle = sanitizeNotifText(subtitle, MAX_SUBTITLE_CHARS)
            val launchIntent = Intent(context, MainActivity::class.java).apply {
                setPackage(context.packageName)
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
                .setContentTitle(safeTitle)
                .setContentText(if (safeSubtitle.isNotBlank()) "$safeSubtitle  •  $clamped%" else "$clamped%")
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
            val gen = sessionGeneration.incrementAndGet()
            return try {
                ensureChannel(context)
                val intent = Intent(context, RocinTimeForegroundService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_TITLE, sanitizeNotifText(title, MAX_TITLE_CHARS))
                    putExtra(EXTRA_SUBTITLE, sanitizeNotifText(subtitle, MAX_SUBTITLE_CHARS))
                    putExtra(EXTRA_PROGRESS, 0)
                    putExtra(EXTRA_GENERATION, gen)
                }
                val started = context.startService(intent) != null
                if (!started) {
                    synchronized(notificationLock) {
                        if (sessionGeneration.get() == gen) {
                            isForegroundActive = false
                        }
                    }
                }
                started
            } catch (t: Throwable) {
                synchronized(notificationLock) {
                    if (sessionGeneration.get() == gen) {
                        isForegroundActive = false
                    }
                }
                CrashRecorder.recordNonFatal(context, "rocintime_fgs_start_fallback", t)
                false
            }
        }

        fun updateProgressSafely(context: Context, title: String, subtitle: String, progress: Int) {
            synchronized(notificationLock) {
                if (!isForegroundActive) return
                runCatching {
                    val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                        ?: return
                    nm.notify(NOTIFICATION_ID, buildNotification(context, title, subtitle, progress))
                }
            }
        }

        fun stopSafely(context: Context) {
            sessionGeneration.incrementAndGet()
            synchronized(notificationLock) {
                isForegroundActive = false
                runCatching { context.stopService(Intent(context, RocinTimeForegroundService::class.java)) }
                runCatching {
                    val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                    nm?.cancel(NOTIFICATION_ID)
                }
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
        val intentGen = intent.getLongExtra(EXTRA_GENERATION, -1L)
        if (intentGen != sessionGeneration.get()) {
            if (!isForegroundActive) stopSelf(startId)
            return START_NOT_STICKY
        }
        val title = intent.getStringExtra(EXTRA_TITLE) ?: "Rocin'Time 処理中"
        val subtitle = intent.getStringExtra(EXTRA_SUBTITLE) ?: "暗号化ストリーム実行中..."
        val progress = intent.getIntExtra(EXTRA_PROGRESS, 0)
        ensureChannel(this)
        val notification = buildNotification(this, title, subtitle, progress)
        val promoted = synchronized(notificationLock) {
            if (intentGen != sessionGeneration.get()) {
                false
            } else {
                try {
                    val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROCESSING
                    } else {
                        0
                    }
                    ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgsType)
                    isForegroundActive = true
                    true
                } catch (t: Throwable) {
                    isForegroundActive = false
                    runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
                    runCatching {
                        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                        nm?.cancel(NOTIFICATION_ID)
                    }
                    CrashRecorder.recordNonFatal(this, "rocintime_fgs_promote_failed", t)
                    false
                }
            }
        }
        if (!promoted) {
            releaseWakeLock()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        acquireWakeLock(intentGen)
        return START_NOT_STICKY
    }

    private fun handleTimeout(@Suppress("UNUSED_PARAMETER") startId: Int, fgsType: Int) {
        sessionGeneration.incrementAndGet()
        try {
            if (RocinTimeNativeBridge.isLoaded) {
                runCatching { RocinTimeNativeBridge.nativeRequestCancel() }
            }
            runCatching { onTimeoutCallback?.invoke(fgsType) }
        } finally {
            synchronized(notificationLock) {
                isForegroundActive = false
                runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
                runCatching {
                    val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                    nm?.cancel(NOTIFICATION_ID)
                }
            }
            releaseWakeLock()
            // Always stop unconditionally on FGS timeout so a newer startId cannot suppress stopSelf.
            runCatching { stopSelf() }
        }
    }

    override fun onTimeout(startId: Int) {
        handleTimeout(startId, 0)
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15/16/17 mandatory mediaProcessing timeout handler: cooperatively cancel native
        // work and terminate foreground service within the OS grace window.
        handleTimeout(startId, fgsType)
    }

    override fun onDestroy() {
        synchronized(notificationLock) {
            isForegroundActive = false
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            runCatching {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                nm?.cancel(NOTIFICATION_ID)
            }
        }
        releaseWakeLock()
        super.onDestroy()
    }

    private fun acquireWakeLock(expectedGen: Long) = synchronized(wakeLockLock) {
        if (!isForegroundActive || expectedGen != sessionGeneration.get()) return@synchronized
        try {
            val existing = wakeLock
            if (existing != null) {
                existing.acquire(6L * 60L * 60L * 1000L)
                return@synchronized
            }
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return@synchronized
            val wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DAYTOOL:RocinTimeWakeLock").apply {
                setReferenceCounted(false)
            }
            wl.acquire(6L * 60L * 60L * 1000L)
            wakeLock = wl
        } catch (_: Throwable) {
            releaseWakeLock()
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
