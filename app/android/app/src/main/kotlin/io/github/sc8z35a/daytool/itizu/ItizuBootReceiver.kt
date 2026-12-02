package io.github.sc8z35a.daytool.itizu

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import io.github.sc8z35a.daytool.MainActivity
import java.io.File

/**
 * Q1:A + Q34:A: Post-reboot / post-update integrity anchor verifier.
 *
 * CRITICAL ANDROID 14–17 COMPLIANCE:
 * Never calls `startForegroundService()` with `location` FGS from `BOOT_COMPLETED` (prohibited
 * without While-In-Use context). Instead verifies the hardware-sealed anchor file and posts a
 * standard non-FGS notification so tapping brings DAYTOOL to foreground (granting WIU) and
 * resumes GNSS tracking cleanly.
 */
class ItizuBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        runCatching {
            val appCtx = context.applicationContext ?: context
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.N) {
                val um = appCtx.getSystemService(Context.USER_SERVICE) as? android.os.UserManager
                if (um != null && !um.isUserUnlocked) return
            }
            val keys = ItizuKeystoreManager()
            val store = ItizuAnchorFileStore(File(appCtx.filesDir, "itizu_vault"), keys)
            val (status, snapshot) = store.read()
            if (status == ItizuAnchorReadStatus.OK && snapshot != null && snapshot.isLocked) {
                postResumeReminder(
                    context = appCtx,
                    title = "Country Itizu 目的地ロック継続中",
                    body = "${snapshot.spotName}（${snapshot.municipality}）— タップして測位を再開",
                )
            } else if (status == ItizuAnchorReadStatus.INVALID) {
                postResumeReminder(
                    context = appCtx,
                    title = "Country Itizu 整合性警告",
                    body = "再起動後のアンカー検証で異常を検出しました。アプリを開いて確認してください。",
                )
            }
        }
    }

    private fun postResumeReminder(context: Context, title: String, body: String) {
        runCatching {
            ItizuLocationForegroundService.ensureChannels(context)
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val pi = PendingIntent.getActivity(
                context,
                46022,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val notif = NotificationCompat.Builder(context, ItizuLocationForegroundService.CHANNEL_TRACKING_ID)
                .setSmallIcon(android.R.drawable.ic_menu_compass)
                .setContentTitle(title)
                .setContentText(body)
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build()
            nm.notify(ItizuLocationForegroundService.NOTIF_BOOT_REMINDER_ID, notif)
        }
    }
}
