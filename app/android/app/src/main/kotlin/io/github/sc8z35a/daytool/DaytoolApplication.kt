package io.github.sc8z35a.daytool

import android.app.Application
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioManager
import android.os.Build
import android.os.Process
import android.webkit.WebView
import io.github.sc8z35a.daytool.diagnostics.CrashRecorder
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import java.io.File
import java.io.FileInputStream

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
        private const val MAX_CMDLINE_BYTES = 4096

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

        internal fun isIsolatedWorkerProcess(): Boolean {
            return try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    Process.isIsolated()
                } else {
                    val appUid = Process.myUid() % 100_000
                    appUid in 99_000..99_999
                }
            } catch (_: Throwable) {
                false
            }
        }

        internal fun readProcCmdlineBounded(file: File = File("/proc/self/cmdline")): String {
            return try {
                FileInputStream(file).use { fis ->
                    val buf = ByteArray(MAX_CMDLINE_BYTES)
                    var total = 0
                    while (total < buf.size) {
                        val n = fis.read(buf, total, buf.size - total)
                        if (n <= 0) break
                        total += n
                    }
                    if (total <= 0) return ""
                    var end = 0
                    while (end < total && buf[end].toInt() != 0) end++
                    String(buf, 0, end, Charsets.UTF_8).trim()
                }
            } catch (_: Throwable) {
                ""
            }
        }

        fun currentProcessName(context: Context): String {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val p = try {
                    getProcessName()
                } catch (_: Throwable) {
                    null
                }
                if (!p.isNullOrBlank()) return p.trim()
            }
            val cmdline = readProcCmdlineBounded()
            if (cmdline.isNotEmpty()) return cmdline
            val fromAm = try {
                val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager
                val pid = Process.myPid()
                am?.runningAppProcesses?.firstOrNull { it.pid == pid }?.processName?.trim().orEmpty()
            } catch (_: Throwable) {
                ""
            }
            // Fail closed: never misidentify an unknown/isolated worker process as the main process.
            return fromAm
        }
    }

    override fun onCreate() {
        val pkg = packageName.orEmpty()
        val procName = currentProcessName(this)
        val isMainProcess = pkg.isNotEmpty() && procName == pkg
        val isCashDriveProcess = pkg.isNotEmpty() && procName == "$pkg$CASH_DRIVE_PROCESS_SUFFIX"
        val isSsManganProcess = pkg.isNotEmpty() && procName == "$pkg$SS_MANGAN_PROCESS_SUFFIX"
        val isSimWorkerProcess = pkg.isNotEmpty() && procName == "$pkg$SIM_WORKER_PROCESS_SUFFIX"
        val isIsolated = isIsolatedWorkerProcess()

        if (isMainProcess) {
            CrashRecorder.installUncaughtExceptionHandler(this)
        } else if (isCashDriveProcess) {
            CrashRecorder.installCashDriveUncaughtExceptionHandler(this)
        } else if (isSsManganProcess) {
            CrashRecorder.installSsManganUncaughtExceptionHandler(this)
        } else if (isSimWorkerProcess) {
            CrashRecorder.installSimWorkerUncaughtExceptionHandler(this)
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
            } else {
                // Disable WebView in all other non-WebView worker processes (:media_worker, :radio_engine, etc.)
                try {
                    WebView.disableWebView()
                } catch (_: Throwable) {}
            }
        }

        if (!BuildConfig.DEBUG && !isIsolated && PassNativeBridge.isAvailable) {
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
            val appCtx = applicationContext ?: this
            Thread(
                {
                    try {
                        CrashRecorder.pruneExpiredDiagnostics(appCtx)
                    } catch (_: Throwable) {}
                    try {
                        CrashRecorder.captureHistoricalExitIfNeeded(appCtx)
                    } catch (_: Throwable) {}
                },
                "daytool-app-init-io",
            ).apply {
                isDaemon = true
                start()
            }
        }
    }
}
