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
    private const val CASH_DRIVE_CRASH_DIR = "cash_drive/runtime_crash"
    private const val SIM_WORKER_CRASH_DIR = "simbench/runtime_crash"
    private const val CASH_DRIVE_PENDING_EXITS_FILE = "pending_exits.jsonl"
    private const val MAX_EXIT_TRACE_BYTES = 8192
    private const val MAX_EXPORT_STAGE_BYTES = 64 * 1024
    private const val MAX_NON_FATAL_ENTRY_CHARS = 16 * 1024
    private const val MAX_STACK_TRACE_CHARS = 64 * 1024
    private const val MAX_DART_ERROR_CHARS = 32 * 1024
    private const val MAX_STAGE_DETAIL_CHARS = 2048
    private const val MAX_READ_SAFE_BYTES = 256 * 1024
    private const val MAX_PENDING_EXIT_LINES = 256
    private const val MAX_CRASH_FILES_PER_SUBDIR = 32
    private const val STALE_TMP_MS = 5L * 60L * 1000L

    /** Android 17 QPR2 (API 37.2) ApplicationExitInfo.REASON_MEMORY_LIMITER numeric code when compiled on SDK 36. */
    const val REASON_MEMORY_LIMITER_API37 = 16

    enum class ProcessExitBucket { MAIN_APP, CASH_DRIVE_RUNNER, SS_MANGAN_RUNNER, SIM_WORKER, IGNORE }

    data class ClassifiedExit(
        val bucket: ProcessExitBucket,
        val abnormal: Boolean,
        val reasonLabel: String,
        val isMemoryLimiter: Boolean,
    )

    private fun appCtx(context: Context): Context = context.applicationContext ?: context

    /** Surrogate-pair safe truncation so UTF-16 emojis/supplementary chars are never split. */
    internal fun safeTakeChars(text: String, maxChars: Int): String {
        if (maxChars <= 0 || text.isEmpty()) return ""
        if (text.length <= maxChars) return text
        var cut = maxChars
        if (cut > 0 && Character.isHighSurrogate(text[cut - 1])) cut--
        return text.substring(0, cut)
    }

    /** Returns the largest valid UTF-8 prefix length <= bytes.size, trimming any split trailing sequence. */
    internal fun trimTrailingIncompleteUtf8(bytes: ByteArray): Int {
        if (bytes.isEmpty()) return 0
        var i = bytes.size - 1
        var contCount = 0
        while (i >= 0 && contCount < 3 && (bytes[i].toInt() and 0xC0) == 0x80) {
            contCount++
            i--
        }
        if (i < 0) return 0
        val lead = bytes[i].toInt() and 0xFF
        val expectedLen = when {
            (lead and 0x80) == 0 -> 1
            (lead and 0xE0) == 0xC0 -> 2
            (lead and 0xF0) == 0xE0 -> 3
            (lead and 0xF8) == 0xF0 -> 4
            else -> return i // Invalid/stray continuation or non-UTF8 byte at tail
        }
        val actualLen = bytes.size - i
        return if (actualLen < expectedLen) i else bytes.size
    }

    /**
     * Pure JVM-testable classifier separating main DAYTOOL process exits from `:cash_drive`,
     * `:ss_mangan`, and `:sim_worker` exits, recognizing Android 17 `REASON_MEMORY_LIMITER` / `"MemoryLimiter:AnonSwap"`.
     */
    fun classifyProcessExit(
        processName: String,
        mainPackage: String,
        reason: Int,
        importance: Int,
        description: String?,
    ): ClassifiedExit {
        val desc = description.orEmpty()
        val isMemLimiter = reason == REASON_MEMORY_LIMITER_API37 ||
            desc.contains("MemoryLimiter:AnonSwap", ignoreCase = true) ||
            desc.contains("MemoryLimiter", ignoreCase = true)

        val bucket = when {
            processName == "$mainPackage:cash_drive" -> ProcessExitBucket.CASH_DRIVE_RUNNER
            processName == "$mainPackage:ss_mangan" -> ProcessExitBucket.SS_MANGAN_RUNNER
            processName == "$mainPackage:sim_worker" -> ProcessExitBucket.SIM_WORKER
            processName == mainPackage || processName == "$mainPackage:media_worker" -> ProcessExitBucket.MAIN_APP
            else -> ProcessExitBucket.IGNORE
        }

        val abnormal = when {
            isMemLimiter -> true
            reason == ApplicationExitInfo.REASON_CRASH_NATIVE ||
                reason == ApplicationExitInfo.REASON_CRASH ||
                reason == ApplicationExitInfo.REASON_ANR ||
                reason == ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> true
            reason == ApplicationExitInfo.REASON_LOW_MEMORY ||
                reason == ApplicationExitInfo.REASON_SIGNALED ->
                importance in 1..ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE
            else -> false
        }

        val label = when {
            isMemLimiter -> "REASON_MEMORY_LIMITER"
            else -> exitReasonName(reason)
        }
        return ClassifiedExit(
            bucket = bucket,
            abnormal = abnormal,
            reasonLabel = label,
            isMemoryLimiter = isMemLimiter,
        )
    }

    private val installed = AtomicBoolean(false)
    private val cashDriveInstalled = AtomicBoolean(false)
    private val ssManganInstalled = AtomicBoolean(false)
    private val simWorkerInstalled = AtomicBoolean(false)
    private val inUncaughtHandler = ThreadLocal.withInitial { false }
    private val fileLock = Any()

    fun installUncaughtExceptionHandler(context: Context) {
        if (!installed.compareAndSet(false, true)) return
        val appContext = appCtx(context)
        val previous = Thread.getDefaultUncaughtExceptionHandler()

        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            if (inUncaughtHandler.get() == true) {
                previous?.uncaughtException(thread, throwable)
                return@setDefaultUncaughtExceptionHandler
            }
            inUncaughtHandler.set(true)
            try {
                writeCrashReport(appContext, thread, throwable)
            } catch (_: Throwable) {
                // Never interfere with default crash propagation
            } finally {
                inUncaughtHandler.set(false)
                previous?.uncaughtException(thread, throwable)
            }
        }
    }

    /**
     * Scoped uncaught exception handler for `:cash_drive` so runner crashes write only to
     * `files/cash_drive/runtime_crash/` and never race on or pollute main `last_crash.txt`.
     */
    fun installCashDriveUncaughtExceptionHandler(context: Context) {
        if (!cashDriveInstalled.compareAndSet(false, true)) return
        val appContext = appCtx(context)
        val previous = Thread.getDefaultUncaughtExceptionHandler()

        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            if (inUncaughtHandler.get() == true) {
                previous?.uncaughtException(thread, throwable)
                return@setDefaultUncaughtExceptionHandler
            }
            inUncaughtHandler.set(true)
            try {
                synchronized(fileLock) {
                    val crashDir = File(appContext.filesDir, CASH_DRIVE_CRASH_DIR).apply { mkdirs() }
                    val outFile = File(crashDir, "uncaught_${System.currentTimeMillis()}_${System.nanoTime()}.txt")
                    val report = buildString {
                        appendLine("=== CASH DRIVE RUNNER CRASH (:cash_drive) ===")
                        appendLine("Time: ${timestamp()}")
                        appendLine("Thread: ${thread.name} (id=${thread.id})")
                        appendLine("Exception: ${throwable::class.java.name}: ${throwable.message}")
                        appendLine(stackTraceOf(throwable))
                    }
                    writeSync(outFile, report, append = false)
                    pruneCrashDirFileCap(crashDir, MAX_CRASH_FILES_PER_SUBDIR)
                }
            } catch (_: Throwable) {
                // Never interfere with default crash propagation
            } finally {
                inUncaughtHandler.set(false)
                previous?.uncaughtException(thread, throwable)
            }
        }
    }

    /**
     * Zero-persistence, zero-PII uncaught exception handler for `:ss_mangan` (Q5:A, Q16:A).
     * Never writes stack traces, URLs, queries, or crash artifacts to disk, and never
     * pollutes main `last_crash.txt`.
     */
    fun installSsManganUncaughtExceptionHandler(@Suppress("UNUSED_PARAMETER") context: Context) {
        if (!ssManganInstalled.compareAndSet(false, true)) return
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            // Intentionally zero disk writes in `:ss_mangan` to guarantee zero forensic residue.
            previous?.uncaughtException(thread, throwable)
        }
    }

    /**
     * Scoped zero-PII uncaught exception handler for `:sim_worker` (SimBench v1.0).
     * Isolates worker crashes from main DAYTOOL `last_crash.txt`.
     */
    fun installSimWorkerUncaughtExceptionHandler(context: Context) {
        if (!simWorkerInstalled.compareAndSet(false, true)) return
        val appContext = appCtx(context)
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            if (inUncaughtHandler.get() == true) {
                previous?.uncaughtException(thread, throwable)
                return@setDefaultUncaughtExceptionHandler
            }
            inUncaughtHandler.set(true)
            try {
                synchronized(fileLock) {
                    val dir = File(appContext.filesDir, SIM_WORKER_CRASH_DIR).apply { mkdirs() }
                    val outFile = File(dir, "worker_crash_${System.currentTimeMillis()}_${System.nanoTime()}.txt")
                    val report = "SIM_WORKER_CRASH|${timestamp()}|${throwable::class.java.simpleName}\n"
                    writeSync(outFile, report, append = false)
                    pruneCrashDirFileCap(dir, MAX_CRASH_FILES_PER_SUBDIR)
                }
            } catch (_: Throwable) {
                // Never interfere with default crash propagation
            } finally {
                inUncaughtHandler.set(false)
                previous?.uncaughtException(thread, throwable)
            }
        }
    }

    private fun pruneCrashDirFileCap(dir: File, maxFiles: Int) {
        try {
            val files = dir.listFiles()
                ?.filter { it.isFile && it.name != CASH_DRIVE_PENDING_EXITS_FILE && !it.name.endsWith(".tmp") }
                ?: return
            if (files.size <= maxFiles) return
            files.sortedBy { it.lastModified() }
                .take(files.size - maxFiles)
                .forEach { runCatching { it.delete() } }
        } catch (_: Throwable) {}
    }

    /**
     * Checks Android 11+ `ActivityManager.getHistoricalProcessExitReasons` for recent
     * abnormal process terminations (native SIGSEGV/SIGABRT, LMK/OOM, ANR, signaled,
     * Android 17 MemoryLimiter) and routes main-process exits to `last_crash.txt` while
     * isolating `:cash_drive` exits to Cash Drive's own quarantine/epitaph intake queue.
     */
    fun captureHistoricalExitIfNeeded(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        synchronized(fileLock) {
            try {
                val appContext = appCtx(context)
                val am = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                    ?: return
                val reasons = am.getHistoricalProcessExitReasons(appContext.packageName, 0, 12)
                if (reasons.isEmpty()) return

                val dir = appContext.filesDir
                val tsFile = File(dir, LAST_EXIT_TS_FILE)
                val lastRecordedTs = readSafe(tsFile).trim().toLongOrNull() ?: 0L
                val maxTs = reasons.maxOf { it.timestamp }

                val unseen = reasons.filter { it.timestamp > lastRecordedTs }
                if (unseen.isEmpty()) return

                // Route `:cash_drive` exits to Cash Drive's isolated intake file (zero main-app false alarms).
                val cashDriveExits = unseen.mapNotNull { info ->
                    val cls = classifyProcessExit(
                        processName = info.processName.orEmpty(),
                        mainPackage = appContext.packageName,
                        reason = info.reason,
                        importance = info.importance,
                        description = info.description,
                    )
                    if (cls.bucket == ProcessExitBucket.CASH_DRIVE_RUNNER && cls.abnormal) {
                        info to cls
                    } else {
                        null
                    }
                }
                if (cashDriveExits.isNotEmpty()) {
                    val cdDir = File(dir, CASH_DRIVE_CRASH_DIR).apply { mkdirs() }
                    val queueFile = File(cdDir, CASH_DRIVE_PENDING_EXITS_FILE)
                    val newLines = ArrayList<String>(cashDriveExits.size)
                    for ((info, cls) in cashDriveExits) {
                        val entryTag = try {
                            info.processStateSummary?.toString(Charsets.UTF_8)?.trim().orEmpty()
                        } catch (_: Throwable) {
                            ""
                        }
                        val json = org.json.JSONObject()
                            .put("timestampMs", info.timestamp)
                            .put("entryId", CrashRedactor.redact(entryTag))
                            .put("reason", cls.reasonLabel)
                            .put("reasonCode", info.reason)
                            .put("isMemoryLimiter", cls.isMemoryLimiter)
                            .put("status", formatExitStatus(info.reason, info.status))
                            .put("pssKb", info.pss)
                            .put("rssKb", info.rss)
                            .put("importance", info.importance)
                            .put("description", safeTakeChars(CrashRedactor.redact(info.description.orEmpty()), 200))
                        newLines.add(json.toString())
                    }
                    // Retain the newest MAX_PENDING_EXIT_LINES entries so repeated crashes never
                    // grow the queue unboundedly or drop recent exits during drain.
                    val existingLines = if (queueFile.exists() && queueFile.isFile) {
                        readSafe(queueFile, MAX_READ_SAFE_BYTES)
                            .lineSequence()
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .toList()
                    } else {
                        emptyList()
                    }
                    val combined = (existingLines + newLines).takeLast(MAX_PENDING_EXIT_LINES)
                    writeSync(queueFile, combined.joinToString("\n", postfix = "\n"), append = false, redact = false)
                }

                val newestAbnormal = unseen
                    .mapNotNull { info ->
                        val cls = classifyProcessExit(
                            processName = info.processName.orEmpty(),
                            mainPackage = appContext.packageName,
                            reason = info.reason,
                            importance = info.importance,
                            description = info.description,
                        )
                        if (cls.bucket == ProcessExitBucket.MAIN_APP && cls.abnormal) info to cls else null
                    }
                    .maxByOrNull { it.first.timestamp }

                if (newestAbnormal != null) {
                    val abnormalInfo = newestAbnormal.first
                    val abnormalCls = newestAbnormal.second

                    val crashFile = File(dir, CRASH_FILE)
                    val unreadFile = File(dir, CRASH_UNREAD_FLAG)

                    // Preserve richer JVM/Dart stack trace if UncaughtExceptionHandler already recorded this JVM crash
                    val keepExistingJvmCrash = abnormalInfo.reason == ApplicationExitInfo.REASON_CRASH &&
                        unreadFile.exists() &&
                        crashFile.exists() &&
                        crashFile.length() > 0L

                    if (!keepExistingJvmCrash) {
                        val stageText = readSafe(File(dir, EXPORT_STAGE_FILE))
                        val nonFatalText = readSafe(File(dir, NON_FATAL_FILE))
                        val traceSnippet = try {
                            abnormalInfo.traceInputStream?.use { readTraceSnippetSafe(it) } ?: ""
                        } catch (_: Throwable) {
                            ""
                        }

                        val procLabel = abnormalInfo.processName.orEmpty().ifEmpty { appContext.packageName }
                        val abisLabel = Build.SUPPORTED_ABIS?.joinToString(", ").orEmpty()
                        val report = buildString {
                            appendLine("=== DAYTOOL PROCESS EXIT REPORT (ApplicationExitInfo) ===")
                            appendLine("ExitTime: ${formatTimestamp(abnormalInfo.timestamp)}")
                            appendLine("DetectedAt: ${timestamp()}")
                            appendLine("Process: $procLabel")
                            appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
                            appendLine("OS: Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
                            appendLine("ABIs: $abisLabel")
                            appendLine("Reason: ${abnormalCls.reasonLabel} (${abnormalInfo.reason})")
                            appendLine("Status/Signal: ${formatExitStatus(abnormalInfo.reason, abnormalInfo.status)}")
                            appendLine("Importance: ${abnormalInfo.importance}")
                            appendLine("Memory: PSS=${abnormalInfo.pss} KB, RSS=${abnormalInfo.rss} KB")
                            appendLine("Description: ${abnormalInfo.description ?: "(none)"}")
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
                    }
                }

                // Only advance the high-water mark after all exit reports are durably written.
                if (maxTs > lastRecordedTs) {
                    writeSync(tsFile, maxTs.toString(), append = false)
                }
            } catch (_: Throwable) {
                // Never break app startup if OEM ActivityManager throws
            }
        }
    }

    /** Drains queued `:cash_drive` abnormal exits for Cash Drive's auto-quarantine & Auto-Epitaph. */
    fun drainCashDrivePendingExits(context: Context): List<org.json.JSONObject> {
        synchronized(fileLock) {
            val f = File(File(appCtx(context).filesDir, CASH_DRIVE_CRASH_DIR), CASH_DRIVE_PENDING_EXITS_FILE)
            return drainPendingExitsFromFile(f)
        }
    }

    internal fun drainPendingExitsFromFile(f: File): List<org.json.JSONObject> {
        if (!f.exists()) return emptyList()
        val out = mutableListOf<org.json.JSONObject>()
        try {
            if (!f.isFile || isSymbolicLinkSafe(f)) return emptyList()
            val bounded = readSafe(f, MAX_READ_SAFE_BYTES)
            var linesRead = 0
            for (rawLine in bounded.lineSequence()) {
                if (linesRead >= MAX_PENDING_EXIT_LINES) break
                linesRead++
                val trimmed = rawLine.trim()
                if (trimmed.isNotEmpty()) {
                    runCatching { org.json.JSONObject(trimmed) }.getOrNull()?.let(out::add)
                }
            }
        } catch (_: Throwable) {
            // Fall through to remove corrupt/oversized queue file so it cannot stall future drains.
        } finally {
            runCatching { f.delete() }
        }
        return out
    }

    fun resetExportStageLog(context: Context, header: String) {
        synchronized(fileLock) {
            try {
                val f = File(appCtx(context).filesDir, EXPORT_STAGE_FILE)
                val ts = timestamp()
                val safeHeader = safeTakeChars(header, MAX_STAGE_DETAIL_CHARS)
                val content = "[$ts] start_clicked: $safeHeader\n"
                writeSync(f, content, append = false)
            } catch (_: Throwable) {}
        }
    }

    fun recordExportStage(context: Context, stage: String, detail: String = "") {
        synchronized(fileLock) {
            try {
                val f = File(appCtx(context).filesDir, EXPORT_STAGE_FILE)
                val ts = timestamp()
                val safeStage = safeTakeChars(stage, 128)
                val safeDetail = safeTakeChars(detail, MAX_STAGE_DETAIL_CHARS)
                val line = if (safeDetail.isNotBlank()) {
                    "[$ts] $safeStage: $safeDetail\n"
                } else {
                    "[$ts] $safeStage\n"
                }
                if (f.exists() && f.length() >= MAX_EXPORT_STAGE_BYTES) {
                    val tail = readSafe(f, MAX_EXPORT_STAGE_BYTES / 2)
                    writeSync(f, tail + line, append = false)
                } else {
                    writeSync(f, line, append = true)
                }
            } catch (_: Throwable) {}
        }
    }

    fun recordNonFatal(context: Context, tag: String, throwable: Throwable) {
        synchronized(fileLock) {
            try {
                val dir = appCtx(context).filesDir
                val f = File(dir, NON_FATAL_FILE)
                val lockFile = File(dir, "$NON_FATAL_FILE.lock")
                val ts = timestamp()
                val safeTag = safeTakeChars(tag, 128)
                val entry = safeTakeChars(
                    buildString {
                        append("[$ts] [$safeTag] ${throwable::class.java.name}: ${throwable.message}\n")
                        append(stackTraceOf(throwable)).append("\n---\n")
                    },
                    MAX_NON_FATAL_ENTRY_CHARS,
                )
                val doUpdate = {
                    // Retain the recent tail when rotating at 32 KiB instead of wiping all history.
                    val existing = if (f.exists()) {
                        readSafe(f, if (f.length() < 32768) 32768 else 16384)
                    } else {
                        ""
                    }
                    writeSync(f, existing + entry, append = false)
                }
                if (isSymbolicLinkSafe(lockFile)) {
                    throw SecurityException("Refusing to open diagnostic lock symlink")
                }
                var raf: java.io.RandomAccessFile? = null
                var lock: java.nio.channels.FileLock? = null
                val lockAcquired = try {
                    val opened = java.io.RandomAccessFile(lockFile, "rw")
                    raf = opened
                    lock = opened.channel.lock()
                    true
                } catch (_: Throwable) {
                    runCatching { lock?.close() }
                    runCatching { raf?.close() }
                    raf = null
                    lock = null
                    false
                }
                if (lockAcquired) {
                    try {
                        doUpdate()
                    } finally {
                        runCatching { lock?.close() }
                        runCatching { raf?.close() }
                    }
                } else {
                    doUpdate()
                }
            } catch (_: Throwable) {}
        }
    }

    fun recordDartFatal(context: Context, source: String, errorText: String, stackText: String) {
        synchronized(fileLock) {
            try {
                val dir = appCtx(context).filesDir
                val crashFile = File(dir, CRASH_FILE)
                val unreadFile = File(dir, CRASH_UNREAD_FLAG)
                val stageText = readSafe(File(dir, EXPORT_STAGE_FILE))
                val safeSource = safeTakeChars(source, 128)
                val safeError = safeTakeChars(errorText, MAX_DART_ERROR_CHARS)
                val safeStack = safeTakeChars(stackText, MAX_STACK_TRACE_CHARS)
                val report = buildString {
                    appendLine("=== DAYTOOL CRASH REPORT (Dart) ===")
                    appendLine("Time: ${timestamp()}")
                    appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE} / API ${Build.VERSION.SDK_INT})")
                    appendLine("Source: $safeSource")
                    appendLine()
                    appendLine("--- Error ---")
                    appendLine(safeError)
                    if (safeStack.isNotBlank()) {
                        appendLine()
                        appendLine("--- StackTrace ---")
                        appendLine(safeStack)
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
            val dir = appCtx(context).filesDir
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
                File(appCtx(context).filesDir, CRASH_UNREAD_FLAG).delete()
            } catch (_: Throwable) {}
        }
    }

    fun clearDiagnostics(context: Context) {
        synchronized(fileLock) {
            val dir = appCtx(context).filesDir
            // Intentionally preserve LAST_EXIT_TS_FILE so already-seen OS exit history is not re-imported.
            listOf(CRASH_FILE, CRASH_UNREAD_FLAG, EXPORT_STAGE_FILE, NON_FATAL_FILE).forEach {
                try {
                    File(dir, it).delete()
                } catch (_: Throwable) {}
            }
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
            val validLen = trimTrailingIncompleteUtf8(bytes)
            return String(bytes, 0, validLen, Charsets.UTF_8).trim()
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
            val token = cur.toString().trim()
            if (token.length >= 6) {
                extracted.add(token)
            }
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
            val dir = appCtx(context).filesDir
            val crashFile = File(dir, CRASH_FILE)
            val unreadFile = File(dir, CRASH_UNREAD_FLAG)
            val stageText = readSafe(File(dir, EXPORT_STAGE_FILE))
            val nonFatalText = readSafe(File(dir, NON_FATAL_FILE))
            val abisLabel = Build.SUPPORTED_ABIS?.joinToString(", ").orEmpty()

            val report = buildString {
                appendLine("=== DAYTOOL CRASH REPORT (Native/JVM) ===")
                appendLine("Time: ${timestamp()}")
                appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
                appendLine("OS: Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
                appendLine("ABIs: $abisLabel")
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
            val dir = appCtx(context).filesDir
            val now = System.currentTimeMillis()
            val safeAge = maxAgeMs.coerceAtLeast(0L)
            val cutoff = (now - safeAge).coerceAtLeast(0L)
            val tmpCutoff = (now - STALE_TMP_MS).coerceAtLeast(0L)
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
            // Remove orphaned unread flag if last_crash.txt is missing or empty.
            try {
                val crashFile = File(dir, CRASH_FILE)
                val unreadFile = File(dir, CRASH_UNREAD_FLAG)
                if (unreadFile.exists() && (!crashFile.exists() || crashFile.length() == 0L)) {
                    unreadFile.delete()
                }
            } catch (_: Throwable) {}
            // Clean up stale atomic-write .tmp leftovers owned by CrashRecorder only so we never
            // delete in-flight temp files belonging to SecurityEngine, vaults, or Flutter plugins.
            try {
                dir.listFiles()?.forEach { f ->
                    if (f.isFile && isOwnedRootTempFile(f.name) && f.lastModified() in 1 until tmpCutoff) {
                        f.delete()
                    }
                }
            } catch (_: Throwable) {}
            listOf(CASH_DRIVE_CRASH_DIR, SIM_WORKER_CRASH_DIR).forEach { sub ->
                try {
                    val subDir = File(dir, sub)
                    if (subDir.isDirectory) {
                        subDir.listFiles()?.forEach { f ->
                            if (!f.isFile) return@forEach
                            val lm = f.lastModified()
                            val threshold = if (f.name.endsWith(".tmp")) tmpCutoff else cutoff
                            if (lm in 1 until threshold) {
                                f.delete()
                            }
                        }
                        pruneCrashDirFileCap(subDir, MAX_CRASH_FILES_PER_SUBDIR)
                    }
                } catch (_: Throwable) {}
            }
        }
    }

    private val OWNED_ROOT_TMP_PREFIXES = listOf(
        "$CRASH_FILE.",
        "$CRASH_UNREAD_FLAG.",
        "$EXPORT_STAGE_FILE.",
        "$NON_FATAL_FILE.",
        "$LAST_EXIT_TS_FILE.",
    )

    internal fun isOwnedRootTempFile(name: String): Boolean =
        name.endsWith(".tmp") && OWNED_ROOT_TMP_PREFIXES.any { name.startsWith(it) }

    internal fun isSymbolicLinkSafe(file: File): Boolean = try {
        java.nio.file.Files.isSymbolicLink(file.toPath())
    } catch (_: LinkageError) {
        // Android API 24-25 lack java.nio.file.Files; use POSIX Os.lstat and fail closed on error.
        try {
            val st = android.system.Os.lstat(file.path)
            android.system.OsConstants.S_ISLNK(st.st_mode)
        } catch (e: android.system.ErrnoException) {
            e.errno != android.system.OsConstants.ENOENT
        } catch (_: Throwable) {
            true
        }
    } catch (_: Throwable) {
        true
    }

    private fun writeSync(file: File, content: String, append: Boolean, redact: Boolean = true) {
        file.parentFile?.mkdirs()
        if (isSymbolicLinkSafe(file)) {
            throw SecurityException("Refusing to write diagnostic log through symlink")
        }
        val sanitized = if (redact) CrashRedactor.redact(content) else content
        val payload = sanitized.toByteArray(Charsets.UTF_8)
        if (append) {
            FileOutputStream(file, true).use { fos ->
                fos.write(payload)
                fos.flush()
                try {
                    fos.fd.sync()
                } catch (_: Throwable) {}
            }
            return
        }
        val pid = try {
            android.os.Process.myPid()
        } catch (_: Throwable) {
            0
        }
        val tmp = File(file.parentFile, "${file.name}.$pid.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp, false).use { fos ->
                fos.write(payload)
                fos.flush()
                try {
                    fos.fd.sync()
                } catch (_: Throwable) {}
            }
            if (!tmp.renameTo(file)) {
                if (isSymbolicLinkSafe(file)) {
                    throw SecurityException("Refusing to overwrite diagnostic symlink")
                }
                FileOutputStream(file, false).use { fos ->
                    fos.write(payload)
                    fos.flush()
                    try {
                        fos.fd.sync()
                    } catch (_: Throwable) {}
                }
                tmp.delete()
            }
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        }
    }

    private fun readSafe(file: File, maxBytes: Int = MAX_READ_SAFE_BYTES): String {
        return try {
            if (!file.exists() || !file.isFile || isSymbolicLinkSafe(file)) return ""
            java.io.RandomAccessFile(file, "r").use { raf ->
                val actualLen = raf.length()
                if (actualLen <= 0L) return ""
                val startPos = (actualLen - maxBytes.toLong()).coerceAtLeast(0L)
                val toRead = (actualLen - startPos).toInt().coerceIn(0, maxBytes)
                if (toRead <= 0) return ""
                raf.seek(startPos)
                val buf = ByteArray(toRead)
                var offset = 0
                while (offset < toRead) {
                    val n = raf.read(buf, offset, toRead - offset)
                    if (n <= 0) break
                    offset += n
                }
                var start = 0
                if (startPos > 0L) {
                    // Advance past any partial multi-byte UTF-8 continuation bytes (10xxxxxx).
                    while (start < offset && (buf[start].toInt() and 0xC0) == 0x80) {
                        start++
                    }
                }
                val slice = if (start == 0 && offset == buf.size) {
                    buf
                } else if (start < offset) {
                    buf.copyOfRange(start, offset)
                } else {
                    return ""
                }
                val validLen = trimTrailingIncompleteUtf8(slice)
                String(slice, 0, validLen, Charsets.UTF_8)
            }
        } catch (_: Throwable) {
            ""
        }
    }

    internal fun stackTraceOf(t: Throwable): String {
        val sb = StringBuilder(minOf(4096, MAX_STACK_TRACE_CHARS))
        val limit = MAX_STACK_TRACE_CHARS
        val boundedWriter = object : java.io.Writer() {
            override fun write(cbuf: CharArray, off: Int, len: Int) {
                if (len <= 0 || sb.length >= limit) return
                val take = minOf(len, limit - sb.length)
                sb.append(cbuf, off, take)
            }

            override fun flush() {}
            override fun close() {}
        }
        val pw = PrintWriter(boundedWriter)
        t.printStackTrace(pw)
        pw.flush()
        return safeTakeChars(sb.toString(), MAX_STACK_TRACE_CHARS)
    }

    private fun timestamp(): String = formatTimestamp(System.currentTimeMillis())

    private fun formatTimestamp(epochMs: Long): String {
        return SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date(epochMs))
    }
}
