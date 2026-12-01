package io.github.sc8z35a.daytool.diagnostics

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Persists native uncaught exception stack traces (`last_crash.txt`),
 * Android 11+ OS process exit diagnostics (`ApplicationExitInfo` for native
 * `SIGSEGV`/`SIGABRT`, LMK/OOM, and ANR terminations), sequential export
 * pipeline stage breadcrumbs (`export_stage.txt`), and non-fatal native
 * fallbacks (`non_fatal_log.txt`) with fsync so abrupt process deaths on
 * physical Android devices can be diagnosed in-app.
 */
object CrashRecorder {

    private const val CRASH_FILE = "last_crash.txt"
    private const val CRASH_UNREAD_FLAG = "last_crash_unread.flag"
    private const val EXPORT_STAGE_FILE = "export_stage.txt"
    private const val NON_FATAL_FILE = "non_fatal_log.txt"
    private const val LAST_EXIT_TS_FILE = "last_exit_info_ts.txt"
    private const val MAX_EXIT_TRACE_BYTES = 8192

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

    /**
     * Checks Android 11+ `ActivityManager.getHistoricalProcessExitReasons` for recent
     * abnormal process terminations (native SIGSEGV/SIGABRT, LMK/OOM, ANR, signaled)
     * that bypass JVM/Dart exception handlers, and persists any unseen exit to
     * `last_crash.txt` + `last_crash_unread.flag`.
     */
    fun captureHistoricalExitIfNeeded(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        synchronized(fileLock) {
            try {
                val appContext = context.applicationContext
                val am = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                    ?: return
                val reasons = am.getHistoricalProcessExitReasons(appContext.packageName, 0, 5)
                if (reasons.isEmpty()) return

                val dir = appContext.filesDir
                val tsFile = File(dir, LAST_EXIT_TS_FILE)
                val lastRecordedTs = readSafe(tsFile).trim().toLongOrNull() ?: 0L
                val maxTs = reasons.maxOf { it.timestamp }

                val newestAbnormal = reasons
                    .filter { it.timestamp > lastRecordedTs && isAbnormalExit(it) }
                    .maxByOrNull { it.timestamp }

                if (maxTs > lastRecordedTs) {
                    writeSync(tsFile, maxTs.toString(), append = false)
                }

                if (newestAbnormal == null) return

                val crashFile = File(dir, CRASH_FILE)
                val unreadFile = File(dir, CRASH_UNREAD_FLAG)

                // Preserve richer JVM/Dart stack trace if UncaughtExceptionHandler already recorded this JVM crash
                if (newestAbnormal.reason == ApplicationExitInfo.REASON_CRASH &&
                    unreadFile.exists() &&
                    crashFile.exists() &&
                    crashFile.length() > 0L
                ) {
                    return
                }

                val stageText = readSafe(File(dir, EXPORT_STAGE_FILE))
                val nonFatalText = readSafe(File(dir, NON_FATAL_FILE))
                val traceSnippet = try {
                    newestAbnormal.traceInputStream?.use { readTraceSnippetSafe(it) } ?: ""
                } catch (_: Throwable) {
                    ""
                }

                val report = buildString {
                    appendLine("=== DAYTOOL PROCESS EXIT REPORT (ApplicationExitInfo) ===")
                    appendLine("ExitTime: ${formatTimestamp(newestAbnormal.timestamp)}")
                    appendLine("DetectedAt: ${timestamp()}")
                    appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
                    appendLine("OS: Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
                    appendLine("ABIs: ${Build.SUPPORTED_ABIS.joinToString(", ")}")
                    appendLine("Reason: ${exitReasonName(newestAbnormal.reason)} (${newestAbnormal.reason})")
                    appendLine("Status/Signal: ${formatExitStatus(newestAbnormal.reason, newestAbnormal.status)}")
                    appendLine("Importance: ${newestAbnormal.importance}")
                    appendLine("Memory: PSS=${newestAbnormal.pss} KB, RSS=${newestAbnormal.rss} KB")
                    appendLine("Description: ${newestAbnormal.description ?: "(none)"}")
                    if (traceSnippet.isNotBlank()) {
                        appendLine()
                        appendLine("--- Trace Snippet ---")
                        appendLine(traceSnippet)
                    }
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
            } catch (_: Throwable) {
                // Never break app startup if OEM ActivityManager throws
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
            captureHistoricalExitIfNeeded(context)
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
            // Intentionally preserve LAST_EXIT_TS_FILE so already-seen OS exit history is not re-imported.
            listOf(CRASH_FILE, CRASH_UNREAD_FLAG, EXPORT_STAGE_FILE, NON_FATAL_FILE).forEach {
                try {
                    File(dir, it).delete()
                } catch (_: Throwable) {}
            }
        }
    }

    /**
     * Crashes and ANRs always count. Low-memory and signal kills count only when the
     * user was in the app or an export (foreground service) was running: Android kills
     * cached background processes all the time, and reporting that as a "forced exit"
     * at the next launch was a false alarm.
     */
    @androidx.annotation.RequiresApi(Build.VERSION_CODES.R)
    private fun isAbnormalExit(info: ApplicationExitInfo): Boolean {
        return when (info.reason) {
            ApplicationExitInfo.REASON_CRASH_NATIVE,
            ApplicationExitInfo.REASON_CRASH,
            ApplicationExitInfo.REASON_ANR,
            ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE,
            -> true
            ApplicationExitInfo.REASON_LOW_MEMORY,
            ApplicationExitInfo.REASON_SIGNALED,
            -> info.importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE
            ApplicationExitInfo.REASON_OTHER,
            -> info.description?.contains("MemoryLimiter:AnonSwap", ignoreCase = true) == true
            else -> false
        }
    }

    private fun exitReasonName(reason: Int): String {
        return when (reason) {
            ApplicationExitInfo.REASON_CRASH_NATIVE -> "REASON_CRASH_NATIVE"
            ApplicationExitInfo.REASON_CRASH -> "REASON_CRASH"
            ApplicationExitInfo.REASON_LOW_MEMORY -> "REASON_LOW_MEMORY"
            ApplicationExitInfo.REASON_ANR -> "REASON_ANR"
            ApplicationExitInfo.REASON_SIGNALED -> "REASON_SIGNALED"
            ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "REASON_EXCESSIVE_RESOURCE_USAGE"
            ApplicationExitInfo.REASON_OTHER -> "REASON_OTHER"
            else -> "REASON_$reason"
        }
    }

    private fun formatExitStatus(reason: Int, status: Int): String {
        val isSignalBased = reason == ApplicationExitInfo.REASON_CRASH_NATIVE ||
            reason == ApplicationExitInfo.REASON_SIGNALED
        if (!isSignalBased) return status.toString()
        val sigName = when (status) {
            4 -> "SIGILL"
            5 -> "SIGTRAP"
            6 -> "SIGABRT"
            7 -> "SIGBUS"
            8 -> "SIGFPE"
            9 -> "SIGKILL"
            11 -> "SIGSEGV"
            13 -> "SIGPIPE"
            15 -> "SIGTERM"
            31 -> "SIGSYS"
            else -> null
        }
        return if (sigName != null) "$sigName ($status)" else "signal $status"
    }

    private fun readTraceSnippetSafe(stream: InputStream): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        var remaining = MAX_EXIT_TRACE_BYTES
        while (remaining > 0) {
            val n = stream.read(buf, 0, minOf(buf.size, remaining))
            if (n <= 0) break
            out.write(buf, 0, n)
            remaining -= n
        }
        val bytes = out.toByteArray()
        if (bytes.isEmpty()) return ""

        // Detect binary tombstone protobuf vs plain UTF-8 trace (e.g. ANR)
        val probeLen = minOf(bytes.size, 512)
        var controlBytes = 0
        for (i in 0 until probeLen) {
            val b = bytes[i].toInt() and 0xFF
            if (b == 0 || (b < 0x20 && b != 0x09 && b != 0x0A && b != 0x0D)) {
                controlBytes++
            }
        }
        val isLikelyBinary = controlBytes > probeLen / 10
        if (!isLikelyBinary) {
            return String(bytes, Charsets.UTF_8).trim()
        }

        // Extract printable ASCII strings (e.g. library/symbol names) from binary tombstone proto
        val extracted = ArrayList<String>()
        val cur = StringBuilder()
        var totalChars = 0
        for (raw in bytes) {
            val c = raw.toInt() and 0xFF
            if (c in 0x20..0x7E) {
                cur.append(c.toChar())
            } else {
                if (cur.length >= 6) {
                    val token = cur.toString().trim()
                    if (token.length >= 6) {
                        extracted.add(token)
                        totalChars += token.length
                        if (totalChars >= 3500) break
                    }
                }
                cur.setLength(0)
            }
        }
        if (cur.length >= 6 && totalChars < 3500) {
            extracted.add(cur.toString().trim())
        }
        if (extracted.isEmpty()) {
            return "(Binary native tombstone: ${bytes.size} bytes read)"
        }
        return buildString {
            appendLine("(Binary native tombstone preview, ${bytes.size} bytes read)")
            append(extracted.distinct().joinToString("\n"))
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

    /**
     * Removes diagnostic files older than 14 days so sensitive stack/device context is not
     * retained indefinitely on disk (Secua Z2 L22).
     */
    fun pruneExpiredDiagnostics(context: Context, maxAgeMs: Long = 14L * 24L * 60L * 60L * 1000L) {
        synchronized(fileLock) {
            val dir = context.applicationContext.filesDir
            val cutoff = System.currentTimeMillis() - maxAgeMs
            listOf(CRASH_FILE, EXPORT_STAGE_FILE, NON_FATAL_FILE).forEach { name ->
                try {
                    val f = File(dir, name)
                    if (f.exists() && f.lastModified() in 1 until cutoff) {
                        f.delete()
                        if (name == CRASH_FILE) {
                            File(dir, CRASH_UNREAD_FLAG).delete()
                        }
                    }
                } catch (_: Throwable) {}
            }
        }
    }

    private fun writeSync(file: File, content: String, append: Boolean) {
        file.parentFile?.mkdirs()
        val sanitized = CrashRedactor.redact(content)
        FileOutputStream(file, append).use { fos ->
            fos.write(sanitized.toByteArray(Charsets.UTF_8))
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

    private fun timestamp(): String = formatTimestamp(System.currentTimeMillis())

    private fun formatTimestamp(epochMs: Long): String {
        return SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date(epochMs))
    }
}
