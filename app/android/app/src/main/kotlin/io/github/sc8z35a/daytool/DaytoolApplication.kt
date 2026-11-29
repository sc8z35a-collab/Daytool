package io.github.sc8z35a.daytool

import android.app.Application
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder

/**
 * Custom Application class registering the native UncaughtExceptionHandler
 * at earliest process startup so any uncaught JVM/Kotlin crash is persisted to
 * `last_crash.txt` before delegating to the OS crash handler.
 */
class DaytoolApplication : Application() {
    override fun onCreate() {
        CrashRecorder.installUncaughtExceptionHandler(this)
        super.onCreate()
        CrashRecorder.captureHistoricalExitIfNeeded(this)
    }
}
