package io.github.sc8z35a.daytool

import android.app.Application
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioManager
import android.os.Build
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge

/**
 * Custom Application class registering the native UncaughtExceptionHandler
 * and applying early process hardening (`PR_SET_DUMPABLE=0` in release builds,
 * Secua Z2 L4, and audio capture block L16) at earliest process startup.
 */
class DaytoolApplication : Application() {
    override fun onCreate() {
        CrashRecorder.installUncaughtExceptionHandler(this)
        super.onCreate()
        if (!BuildConfig.DEBUG && PassNativeBridge.isAvailable) {
            try {
                PassNativeBridge.nativeHardenProcess()
            } catch (_: Throwable) {
                // Non-fatal if native core is absent on an unsupported ABI; audit catches it.
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager
                am?.allowedCapturePolicy = AudioAttributes.ALLOW_CAPTURE_BY_NONE
            } catch (_: Throwable) {
                // Safe no-op in zero-privilege isolatedProcess workers.
            }
        }
        val isMainProcess = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            Application.getProcessName() == packageName
        } else {
            true
        }
        if (isMainProcess) {
            CrashRecorder.pruneExpiredDiagnostics(this)
            CrashRecorder.captureHistoricalExitIfNeeded(this)
        }
    }
}
