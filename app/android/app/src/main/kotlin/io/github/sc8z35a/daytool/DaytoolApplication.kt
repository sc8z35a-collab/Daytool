package io.github.sc8z35a.daytool

import android.app.Application
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge

/**
 * Custom Application class registering the native UncaughtExceptionHandler
 * and applying early process hardening (`PR_SET_DUMPABLE=0` in release builds,
 * Secua Z2 L4) at earliest process startup.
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
        CrashRecorder.pruneExpiredDiagnostics(this)
        CrashRecorder.captureHistoricalExitIfNeeded(this)
    }
}
