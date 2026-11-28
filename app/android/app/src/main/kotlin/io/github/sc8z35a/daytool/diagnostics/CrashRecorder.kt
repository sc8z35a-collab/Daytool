package io.github.sc8z35a.daytool.diagnostics

import android.content.Context
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Persists native uncaught exception stack traces (`last_crash.txt`),
 * sequential export pipeline stage breadcrumbs (`export_stage.txt`),
 * and non-fatal native fallbacks (`non_fatal_log.txt`) with fsync so even
 * abrupt process deaths on physical Android devices can be diagnosed in-app.
 */
object CrashRecorder {

    private const val CRASH_FILE = "last_crash.txt"
    private const val CRASH_UNREAD_FLAG = "last_crash_unread.flag"
    private const val EXPORT_STAGE_FILE = "export_stage.txt"
    private const val NON_FATAL_FILE = "non_fatal_log.txt"

    private val installed = AtomicBoolean(false)
    private val fileLock = Any()

    fun installUncaughtExceptionHandler(context: Context) {
        if (!installed.compareAndSet(false, true)) return
        val appContext = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()

        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                writeCrashReport(appContext, thread, throwable)
            } catch (_: Throwable) {
                // Never interfere with default crash propagation
            } finally {
                previous?.uncaughtException(thread, throwable)
            }
        }
    }

    fun resetExportStageLog(context: Context, header: String) {
        synchronized(fileLock) {
            try {
                val f = File(context.applicationContext.filesDir, EXPORT_STAGE_FILE)
                val ts = timestamp()
                val content = "[$ts] start_clicked: $header\n"
                writeSync(f, content, append = false)
            } catch (_: Throwable) {}
        }
    }

    fun recordExportStage(context: Context, stage: String, detail: String = "") {
        synchronized(fileLock) {
            try {
                val f = File(context.applicationContext.filesDir, EXPORT_STAGE_FILE)
                val ts = timestamp()
                val line = if (detail.isNotBlank()) {
                    "[$ts] $stage: $detail\n"
                } else {
                    "[$ts] $stage\n"
                }
                writeSync(f, line, append = true)
            } catch (_: Throwable) {}
        }
    }

    fun recordNonFatal(context: Context, tag: String, throwable: Throwable) {
        synchronized(fileLock) {
            try {
                val f = File(context.applicationContext.filesDir, NON_FATAL_FILE)
                val ts = timestamp()
                val sb = StringBuilder()
                sb.append("[$ts] [$tag] ${throwable::class.java.name}: ${throwable.message}\n")
                sb.append(stackTraceOf(throwable)).append("\n---\n")
                // Keep log bounded to recent entries
                val existing = if (f.exists() && f.length() < 32768) f.readText(Charsets.UTF_8) else ""
                writeSync(f, existing + sb.toString(), append = false)
            } catch (_: Throwable) {}
        }
    }

    fun recordDartFatal(context: Context, source: String, errorText: String, stackText: String) {
        synchronized(fileLock) {
            try {
                val dir = context.applicationContext.filesDir
                val crashFile = File(dir, CRASH_FILE)
                val unreadFile = File(dir, CRASH_UNREAD_FLAG)
                val stageText = readSafe(File(dir, EXPORT_STAGE_FILE))
                val report = buildString {
                    appendLine("=== DAYTOOL CRASH REPORT (Dart) ===")
                    appendLine("Time: ${timestamp()}")
                    appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE} / API ${Build.VERSION.SDK_INT})")
                    appendLine("Source: $source")
                    appendLine()
                    appendLine("--- Error ---")
                    appendLine(errorText)
                    if (stackText.isNotBlank()) {
                        appendLine()
                        appendLine("--- StackTrace ---")
                        appendLine(stackText)
                    }
                    if (stageText.isNotBlank()) {
                        appendLine()
                        appendLine("--- Last Export Stages ---")
                        appendLine(stageText)
                    }
                }
                writeSync(crashFile, report, append = false)
                writeSync(unreadFile, "1", append = false)
            } catch (_: Throwable) {}
        }
    }

    fun getDiagnostics(context: Context): Map<String, Any> {
        synchronized(fileLock) {
            val dir = context.applicationContext.filesDir
            val crashFile = File(dir, CRASH_FILE)
            val unreadFile = File(dir, CRASH_UNREAD_FLAG)
            val stageFile = File(dir, EXPORT_STAGE_FILE)
            val nonFatalFile = File(dir, NON_FATAL_FILE)

            val crashText = readSafe(crashFile)
            val hasUnread = unreadFile.exists() && crashText.isNotBlank()

            return mapOf(
                "hasUnreadCrash" to hasUnread,
                "lastCrashText" to crashText,
                "exportStageLog" to readSafe(stageFile),
                "nonFatalLog" to readSafe(nonFatalFile),
            )
        }
    }

    fun markCrashRead(context: Context) {
        synchronized(fileLock) {
            try {
                File(context.applicationContext.filesDir, CRASH_UNREAD_FLAG).delete()
            } catch (_: Throwable) {}
        }
    }

    fun clearDiagnostics(context: Context) {
        synchronized(fileLock) {
            val dir = context.applicationContext.filesDir
            listOf(CRASH_FILE, CRASH_UNREAD_FLAG, EXPORT_STAGE_FILE, NON_FATAL_FILE).forEach {
                try {
                    File(dir, it).delete()
                } catch (_: Throwable) {}
            }
        }
    }

    private fun writeCrashReport(context: Context, thread: Thread, throwable: Throwable) {
        synchronized(fileLock) {
            val dir = context.filesDir
            val crashFile = File(dir, CRASH_FILE)
            val unreadFile = File(dir, CRASH_UNREAD_FLAG)
            val stageText = readSafe(File(dir, EXPORT_STAGE_FILE))
            val nonFatalText = readSafe(File(dir, NON_FATAL_FILE))

            val report = buildString {
                appendLine("=== DAYTOOL CRASH REPORT (Native/JVM) ===")
                appendLine("Time: ${timestamp()}")
                appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
                appendLine("OS: Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
                appendLine("ABIs: ${Build.SUPPORTED_ABIS.joinToString(", ")}")
                appendLine("Thread: ${thread.name} (id=${thread.id})")
                appendLine()
                appendLine("--- Exception ---")
                appendLine("${throwable::class.java.name}: ${throwable.message}")
                appendLine()
                appendLine("--- StackTrace ---")
                appendLine(stackTraceOf(throwable))
                if (stageText.isNotBlank()) {
                    appendLine()
                    appendLine("--- Last Export Stages ---")
                    appendLine(stageText)
                }
                if (nonFatalText.isNotBlank()) {
                    appendLine()
                    appendLine("--- Non-Fatal Warnings ---")
                    appendLine(nonFatalText)
                }
            }
            writeSync(crashFile, report, append = false)
            writeSync(unreadFile, "1", append = false)
        }
    }

    private fun writeSync(file: File, content: String, append: Boolean) {
        file.parentFile?.mkdirs()
        FileOutputStream(file, append).use { fos ->
            fos.write(content.toByteArray(Charsets.UTF_8))
            fos.flush()
            try {
                fos.fd.sync()
            } catch (_: Throwable) {}
        }
    }

    private fun readSafe(file: File): String {
        return try {
            if (file.exists()) file.readText(Charsets.UTF_8) else ""
        } catch (_: Throwable) {
            ""
        }
    }

    private fun stackTraceOf(t: Throwable): String {
        val sw = StringWriter()
        t.printStackTrace(PrintWriter(sw))
        return sw.toString()
    }

    private fun timestamp(): String {
        return SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date())
    }
}
