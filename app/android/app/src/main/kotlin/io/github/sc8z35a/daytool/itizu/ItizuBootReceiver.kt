package io.github.sc8z35a.daytool.itizu

import android.Manifest
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import io.github.sc8z35a.daytool.MainActivity
import java.io.File
import java.util.concurrent.Executors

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
    companion object {
        private val bootExecutor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "itizu-boot-verify").apply { isDaemon = true }
        }
    }

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val appCtx = context.applicationContext ?: context
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val um = appCtx.getSystemService(Context.USER_SERVICE) as? UserManager
            if (um != null && !um.isUserUnlocked) return
        }
        val pendingResult = goAsync()
        try {
            bootExecutor.execute {
                try {
                    val keys = ItizuKeystoreManager()
                    val store = ItizuAnchorFileStore(File(appCtx.filesDir, "itizu_vault"), keys)
                    val (status, snapshot) = store.read()
                    when {
                        status == ItizuAnchorReadStatus.INVALID ||
                            (status == ItizuAnchorReadStatus.OK && snapshot != null && snapshot.tamperHalted) -> {
                            postResumeReminder(
                                context = appCtx,
                                title = "Country Itizu 整合性警告",
                                body = "再起動後のアンカー検証で異常を検出しました。アプリを開いて確認してください。",
                            )
                        }
                        status == ItizuAnchorReadStatus.OK && snapshot != null && snapshot.isLocked -> {
                            postResumeReminder(
                                context = appCtx,
                                title = "Country Itizu 目的地ロック継続中",
                                body = "${snapshot.spotName}（${snapshot.municipality}）— タップして測位を再開",
                            )
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    pendingResult.finish()
                }
            }
        } catch (_: Exception) {
            pendingResult.finish()
        }
    }

    private fun postResumeReminder(context: Context, title: String, body: String) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            ItizuLocationForegroundService.ensureChannels(context)
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val openIntent = Intent(context, MainActivity::class.java).apply {
                setPackage(context.packageName)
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
        } catch (_: Exception) {
        }
    }
}
