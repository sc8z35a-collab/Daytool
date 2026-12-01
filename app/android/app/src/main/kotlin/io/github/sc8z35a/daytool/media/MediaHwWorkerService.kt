package io.github.sc8z35a.daytool.media

import android.app.Service
import android.content.Intent
import android.media.MediaCodecList
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process

/**
 * Secua Z2 L13 (Tier-2 Dedicated Hardware Media Worker Process, Novel Idea #2 / Q21:A).
 *
 * Runs inside a dedicated private Android process (`android:process=":media_worker"`,
 * `android:exported="false"`). Unlike `isolatedProcess="true"`, `:media_worker` can talk to
 * Android's hardware `MediaCodec` HAL / GPU surfaces while maintaining full address-space
 * separation from the main UI / Flutter / Bucket PASS vault process (zero references to
 * `PassVaultService`, `DeviceBindingKeys`, or `SecureSessionStore`).
 */
class MediaHwWorkerService : Service() {

    companion object {
        const val MSG_HEALTH_AND_CODECS = 2001

        const val RESULT_OK = "ok"
        const val RESULT_PID = "pid"
        const val RESULT_HW_ENCODER_COUNT = "hw_encoder_count"
    }

    private lateinit var workerThread: HandlerThread
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        workerThread = HandlerThread("daytool-hw-media-worker").apply { start() }
        messenger = Messenger(IncomingHandler(workerThread.looper))
    }

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        workerThread.quitSafely()
        super.onDestroy()
    }

    private class IncomingHandler(looper: Looper) : Handler(looper) {
        override fun handleMessage(msg: Message) {
            val replyTo = msg.replyTo ?: return
            val response = Bundle()
            try {
                when (msg.what) {
                    MSG_HEALTH_AND_CODECS -> {
                        val codecs = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos
                        val hwEncoders = codecs.count { info ->
                            info.isEncoder && !info.name.lowercase().startsWith("omx.google.") &&
                                !info.name.lowercase().startsWith("c2.android.")
                        }
                        response.putBoolean(RESULT_OK, true)
                        response.putInt(RESULT_PID, Process.myPid())
                        response.putInt(RESULT_HW_ENCODER_COUNT, hwEncoders)
                    }
                    else -> response.putBoolean(RESULT_OK, false)
                }
            } catch (_: Throwable) {
                response.putBoolean(RESULT_OK, false)
            }
            try {
                replyTo.send(Message.obtain(null, msg.what).apply { data = response })
            } catch (_: Throwable) {}
        }
    }
}
