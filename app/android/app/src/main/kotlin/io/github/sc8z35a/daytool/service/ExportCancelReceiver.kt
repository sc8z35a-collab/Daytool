package io.github.sc8z35a.daytool.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Private receiver handling the "キャンセル" notification action button.
 *
 * Using a BroadcastReceiver instead of `PendingIntent.getService` prevents
 * Android 8+ `IllegalStateException` / background start crashes when a user
 * taps the cancel action right as or after the export service stops.
 */
class ExportCancelReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == ExportForegroundService.ACTION_CANCEL_REQUESTED) {
            ExportForegroundService.dispatchCancelRequested(context.applicationContext ?: context)
        }
    }
}
