package io.github.sc8z35a.daytool.itizu

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import io.github.sc8z35a.daytool.MainActivity

/**
 * Q8:A + Q34:A: Android 16/17+ compliant `location` Foreground Service for active Country Itizu
 * cycling sessions.
 *
 * Security & OS compliance:
 * - Started ONLY from an active foreground user context (WIU capability granted).
 * - Uses standard NotificationChannel audio for arrival notification to comply with Android 17
 *   background audio hardening (never starts raw AudioTrack/MediaPlayer in background).
 * - Short-window PARTIAL_WAKE_LOCK (max 5s) is used strictly for atomic arrival seal commits.
 */
class ItizuLocationForegroundService : Service() {

    companion object {
        const val CHANNEL_TRACKING_ID = "daytool_itizu_tracking_v1"
        const val CHANNEL_ARRIVAL_ID = "daytool_itizu_arrival_v1"
        const val NOTIF_TRACKING_ID = 46011
        const val NOTIF_ARRIVAL_ID = 46012
        const val NOTIF_BOOT_REMINDER_ID = 46013

        const val ACTION_START_OR_UPDATE = "io.github.sc8z35a.daytool.itizu.START_OR_UPDATE"
        const val ACTION_STOP = "io.github.sc8z35a.daytool.itizu.STOP"

        const val EXTRA_TITLE = "title"
        const val EXTRA_SUBTITLE = "subtitle"

        @Volatile
        var isForegroundActive: Boolean = false
            private set

        fun ensureChannels(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return

            if (nm.getNotificationChannel(CHANNEL_TRACKING_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_TRACKING_ID,
                    "Country Itizu 測位・到達監視",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = "愛知の目的地までの300m圏内到達を画面消灯中も自動検知します"
                    setShowBadge(false)
                }
                nm.createNotificationChannel(ch)
            }

            if (nm.getNotificationChannel(CHANNEL_ARRIVAL_ID) == null) {
                val defaultSound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                val ch = NotificationChannel(
                    CHANNEL_ARRIVAL_ID,
                    "Country Itizu 目的地到達通知",
                    NotificationManager.IMPORTANCE_HIGH,
                ).apply {
                    description = "半径300m圏内への到達・ロック解除を通知します"
                    enableVibration(true)
                    setSound(
                        defaultSound,
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build(),
                    )
                }
                nm.createNotificationChannel(ch)
            }
        }

        private fun buildTrackingNotificationStatic(context: Context, title: String, subtitle: String): Notification {
            ensureChannels(context)
            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val pi = PendingIntent.getActivity(
                context,
                46021,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            return NotificationCompat.Builder(context, CHANNEL_TRACKING_ID)
                .setSmallIcon(android.R.drawable.ic_menu_compass)
                .setContentTitle(title)
                .setContentText(subtitle)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setCategory(NotificationCompat.CATEGORY_NAVIGATION)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setContentIntent(pi)
                .build()
        }

        fun startOrUpdateSafely(context: Context, title: String, subtitle: String): Boolean {
            return try {
                ensureChannels(context)
                val intent = Intent(context, ItizuLocationForegroundService::class.java).apply {
                    action = ACTION_START_OR_UPDATE
                    putExtra(EXTRA_TITLE, title)
                    putExtra(EXTRA_SUBTITLE, subtitle)
                }
                val comp = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
                comp != null
            } catch (_: Throwable) {
                false
            }
        }

        fun updateNotificationIfActive(context: Context, title: String, subtitle: String) {
            if (!isForegroundActive) return
            runCatching {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
                nm.notify(NOTIF_TRACKING_ID, buildTrackingNotificationStatic(context, title, subtitle))
            }
        }

        fun stopSafely(context: Context) {
            isForegroundActive = false
            runCatching {
                context.stopService(Intent(context, ItizuLocationForegroundService::class.java))
            }
        }

        /**
         * Posts arrival completion alert via Android's NotificationChannel audio/vibration
         * (compliant with Android 17 background audio hardening).
         */
        fun notifyArrivalUnlocked(context: Context, spotName: String, modeLabel: String, distM: Double) {
            runCatching {
                ensureChannels(context)
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
                val openIntent = Intent(context, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                val pi = PendingIntent.getActivity(
                    context,
                    46020,
                    openIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                val safeDistM = if (distM.isFinite() && distM >= 0.0) distM.toInt() else 0
                val notif = NotificationCompat.Builder(context, CHANNEL_ARRIVAL_ID)
                    .setSmallIcon(android.R.drawable.ic_menu_mylocation)
                    .setContentTitle("到達ロック解除: $spotName")
                    .setContentText("直線 ${safeDistM}m（$modeLabel）— 次のGOボタンが解放されました")
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setAutoCancel(true)
                    .setContentIntent(pi)
                    .build()
                nm.notify(NOTIF_ARRIVAL_ID, notif)
            }
        }

        /**
         * Runs [block] under a bounded 5-second PARTIAL_WAKE_LOCK strictly for atomic commit durability.
         */
        inline fun <T> withBoundedCommitWakeLock(context: Context, block: () -> T): T {
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val wl = runCatching {
                pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "daytool:itizu_atomic_commit")?.apply {
                    setReferenceCounted(false)
                    acquire(5_000L)
                }
            }.getOrNull()
            return try {
                block()
            } finally {
                runCatching {
                    if (wl != null && wl.isHeld) wl.release()
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || intent.action == ACTION_STOP) {
            isForegroundActive = false
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val title = intent.getStringExtra(EXTRA_TITLE) ?: "Country Itizu 測位中"
        val subtitle = intent.getStringExtra(EXTRA_SUBTITLE) ?: "GNSS 衛星を捕捉中..."
        val notif = buildTrackingNotificationStatic(this, title, subtitle)
        try {
            val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION
            } else {
                0
            }
            ServiceCompat.startForeground(this, NOTIF_TRACKING_ID, notif, fgsType)
            isForegroundActive = true
        } catch (_: Throwable) {
            isForegroundActive = false
            stopSelf(startId)
            return START_NOT_STICKY
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        isForegroundActive = false
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
        super.onDestroy()
    }
}
