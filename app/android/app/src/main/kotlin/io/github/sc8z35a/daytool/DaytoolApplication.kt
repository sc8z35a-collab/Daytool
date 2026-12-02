package io.github.sc8z35a.daytool

import android.app.Application
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioManager
import android.os.Build
import android.webkit.WebView
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import java.io.File

/**
 * Custom Application class registering process-scoped crash handling, enforcing
 * WebView process boundaries (main process: `WebView.disableWebView()` so V8/WASM
 * JIT `rwxp` pages can never trip Secua Z2 L6; `:cash_drive`: dedicated suffix
 * `setDataDirectorySuffix("cash_drive")`), and applying early process hardening
 * (`PR_SET_DUMPABLE=0` in release builds, Secua Z2 L4, and audio capture block L16).
 */
class DaytoolApplication : Application() {

    companion object {
        const val CASH_DRIVE_PROCESS_SUFFIX = ":cash_drive"
        const val SS_MANGAN_PROCESS_SUFFIX = ":ss_mangan"
        const val SIM_WORKER_PROCESS_SUFFIX = ":sim_worker"

        /** True when the main process successfully disabled WebView initialization (API 28+). */
        @Volatile
        var mainProcessWebViewDisabled: Boolean = false
            private set

        /** True when `:cash_drive` configured its dedicated WebView data directory suffix. */
        @Volatile
        var cashDriveWebViewSuffixApplied: Boolean = false
            private set

        /** True when `:ss_mangan` configured its dedicated WebView data directory suffix. */
        @Volatile
        var ssManganWebViewSuffixApplied: Boolean = false
            private set

        /** True when `:sim_worker` disabled WebView initialization (API 28+). */
        @Volatile
        var simWorkerWebViewDisabled: Boolean = false
            private set

        fun currentProcessName(context: Context): String {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val p = try {
                    getProcessName()
                } catch (_: Throwable) {
                    null
                }
                if (!p.isNullOrBlank()) return p.trim()
            }
            return try {
                val buf = ByteArray(512)
                val read = File("/proc/self/cmdline").inputStream().use { it.read(buf) }
                if (read <= 0) {
                    context.packageName
                } else {
                    var end = 0
                    while (end < read && buf[end] != 0.toByte()) end++
                    String(buf, 0, end, Charsets.UTF_8)
                        .filter { it.code >= 0x20 }
                        .trim()
                        .ifEmpty { context.packageName }
                }
            } catch (_: Throwable) {
                context.packageName
            }
        }
    }

    override fun onCreate() {
        val procName = currentProcessName(this)
        val isMainProcess = procName == packageName
        val isCashDriveProcess = procName == "$packageName$CASH_DRIVE_PROCESS_SUFFIX"
        val isSsManganProcess = procName == "$packageName$SS_MANGAN_PROCESS_SUFFIX"
        val isSimWorkerProcess = procName == "$packageName$SIM_WORKER_PROCESS_SUFFIX"

        runCatching {
            if (isMainProcess) {
                CrashRecorder.installUncaughtExceptionHandler(this)
            } else if (isCashDriveProcess) {
                CrashRecorder.installCashDriveUncaughtExceptionHandler(this)
            } else if (isSsManganProcess) {
                CrashRecorder.installSsManganUncaughtExceptionHandler(this)
            } else if (isSimWorkerProcess) {
                CrashRecorder.installSimWorkerUncaughtExceptionHandler(this)
            }
        }
        super.onCreate()

        // Enforce strict WebView process isolation before any library or component touches WebView.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            if (isMainProcess) {
                try {
                    WebView.disableWebView()
                    mainProcessWebViewDisabled = true
                } catch (_: Throwable) {
                    mainProcessWebViewDisabled = false
                }
            } else if (isSimWorkerProcess) {
                try {
                    WebView.disableWebView()
                    simWorkerWebViewDisabled = true
                } catch (_: Throwable) {
                    simWorkerWebViewDisabled = false
                }
            } else if (isCashDriveProcess) {
                try {
                    WebView.setDataDirectorySuffix("cash_drive")
                    cashDriveWebViewSuffixApplied = true
                } catch (_: Throwable) {
                    cashDriveWebViewSuffixApplied = false
                }
            } else if (isSsManganProcess) {
                try {
                    WebView.setDataDirectorySuffix("ss_mangan")
                    ssManganWebViewSuffixApplied = true
                } catch (_: Throwable) {
                    ssManganWebViewSuffixApplied = false
                }
            }
        }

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
        if (isMainProcess) {
            runCatching { CrashRecorder.pruneExpiredDiagnostics(this) }
            runCatching { CrashRecorder.captureHistoricalExitIfNeeded(this) }
        }
    }
}
