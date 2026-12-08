package io.github.sc8z35a.daytool.pass.internal

import android.content.Context
import android.os.StatFs
import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import io.github.sc8z35a.daytool.pass.jni.PassNativeException
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Media imports (strip → double-AEAD), interruption checkpoints sealed with the hardware
 * HMAC (`resume/<item>.ckp`), resume / discard / 7-day TTL cleanup, decrypted export.
 */
class PassMediaService(
    private val context: Context,
    private val vault: PassVaultService,
    private val browser: PassFileBrowser,
    private val emit: (Map<String, Any?>) -> Unit,
) {
    companion object {
        /** Free space kept on top of the remaining bytes before starting / resuming. */
        const val SPACE_MARGIN = 512L * 1024 * 1024
        private val SAFE_ITEM_ID = Regex("^[A-Za-z0-9_-]{1,128}$")

        internal fun safeRequiredBytes(payloadBytes: Long): Long {
            val safePayload = payloadBytes.coerceAtLeast(0L)
            return if (safePayload > Long.MAX_VALUE - SPACE_MARGIN) Long.MAX_VALUE else safePayload + SPACE_MARGIN
        }
    }

    private val resumeDir = File(vault.dir, "resume")
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "pass-import").apply { priority = Thread.NORM_PRIORITY - 1 } }
    private val poller = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "pass-import-poll") }
    private val batchCancelled = AtomicBoolean(false)
    private val runningFlag = AtomicBoolean(false)
    @Volatile
    private var currentJob: String? = null
    @Volatile
    private var currentItemId: String? = null
    val running: Boolean
        get() = runningFlag.get()

    private fun requireNativeAvailable() {
        if (!PassNativeBridge.isAvailable) {
            throw PassNativeException("native_unavailable", PassNativeBridge.loadError ?: "libpass_core.so missing")
        }
    }

    internal fun checkpointFile(itemId: String): File {
        if (!SAFE_ITEM_ID.matches(itemId)) {
            throw SecurityException("無効なチェックポイントIDです")
        }
        val base = resumeDir.canonicalFile
        val candidate = File(base, "$itemId.ckp").canonicalFile
        val basePrefix = if (base.path.endsWith(File.separator)) base.path else base.path + File.separator
        if (!candidate.path.startsWith(basePrefix)) {
            throw SecurityException("チェックポイントのパスが不正です")
        }
        return candidate
    }

    fun freeBytes(): Long = try {
        StatFs(vault.dir.apply { mkdirs() }.path).availableBytes
    } catch (_: Throwable) {
        0L
    }

    fun estimate(paths: List<String>): Map<String, Any> {
        val files = paths.map { browser.resolve(it) }
        val est = PassNative.json("estimateImport", JSONObject().put("paths", JSONArray(files.map { it.path })))
        val total = est.getLong("totalBytes").coerceAtLeast(0L)
        val free = freeBytes()
        val required = safeRequiredBytes(total)
        return mapOf(
            "totalBytes" to total,
            "etaMs" to est.getLong("etaMs"),
            "mibPerSec" to est.getDouble("mibPerSec"),
            "freeBytes" to free,
            "requiredBytes" to required,
            "enoughSpace" to (free >= required),
        )
    }

    /** Imports the files one after the other on the worker thread; progress is emitted. */
    fun startBatch(paths: List<String>, strip: Boolean?, onDone: () -> Unit) {
        if (!runningFlag.compareAndSet(false, true)) {
            emit(mapOf("type" to "jobFailed", "name" to "", "code" to "busy", "message" to "別の取り込み処理が進行中です"))
            return
        }
        batchCancelled.set(false)
        try {
            worker.execute {
                try {
                    for ((i, p) in paths.withIndex()) {
                        if (batchCancelled.get() || !vault.unlocked) break
                        importOne(p, strip, i, paths.size)
                    }
                } finally {
                    runningFlag.set(false)
                    currentJob = null
                    currentItemId = null
                    emit(mapOf("type" to "batchFinished"))
                    onDone()
                }
            }
        } catch (_: Throwable) {
            runningFlag.set(false)
            currentJob = null
            currentItemId = null
            onDone()
        }
    }

    private fun importOne(path: String, strip: Boolean?, index: Int, count: Int) {
        var displayName = File(path).name
        var thumbBytes: ByteArray? = null
        try {
            val file = try {
                browser.resolve(path)
            } catch (e: Throwable) {
                emit(mapOf("type" to "jobFailed", "name" to displayName, "code" to "invalid_input", "message" to e.message))
                return
            }
            displayName = file.name
            val check = browser.verify(file.path)
            if (check["ok"] != true) {
                emit(mapOf("type" to "jobFailed", "name" to displayName, "code" to "unsupported", "message" to check["reason"]))
                return
            }
            val kind = check["kind"] as? String ?: run {
                emit(mapOf("type" to "jobFailed", "name" to displayName, "code" to "unsupported", "message" to "対応していない形式です"))
                return
            }
            if (freeBytes() < safeRequiredBytes(file.length())) {
                emit(mapOf("type" to "jobFailed", "name" to displayName, "code" to "no_space", "message" to "空き容量が不足しています"))
                return
            }
            if (batchCancelled.get() || !vault.unlocked) return
            val probe = PassThumbnailer.probe(file, kind)
            thumbBytes = probe.thumbnail
            if (batchCancelled.get() || !vault.unlocked) return
            val args = JSONObject()
                .put("path", file.path)
                .put("name", displayName)
                .put("width", probe.width)
                .put("height", probe.height)
                .put("durationMs", probe.durationMs)
            if (strip != null) args.put("strip", strip)
            val prep = PassNative.json("importPrepare", args, thumbBytes)
            run(prep.getString("jobId"), prep.getString("itemId"), displayName, prep.getLong("totalBytes"), index, count)
        } catch (e: PassNativeException) {
            emit(mapOf("type" to "jobFailed", "name" to displayName, "code" to e.code, "message" to e.message))
        } catch (t: Throwable) {
            emit(mapOf("type" to "jobFailed", "name" to displayName, "code" to "failed", "message" to (t.message ?: t.javaClass.simpleName)))
        } finally {
            thumbBytes?.fill(0)
        }
    }

    private fun discardPartialBlobSafely(itemId: String) {
        if (PassNativeBridge.isAvailable && SAFE_ITEM_ID.matches(itemId)) {
            try {
                PassNative.unwrap(PassNativeBridge.nativeDiscardResumeCheckpoint(itemId)).fill(0)
            } catch (_: Throwable) {}
        }
    }

    private fun run(jobId: String, itemId: String, name: String, total: Long, index: Int, count: Int) {
        val ckpFile = try {
            checkpointFile(itemId)
        } catch (e: Throwable) {
            try {
                PassNative.call("jobCancel", JSONObject().put("jobId", jobId)).fill(0)
            } catch (_: Throwable) {}
            emit(mapOf("type" to "jobFailed", "itemId" to itemId, "name" to name, "code" to "invalid_input", "message" to e.message))
            return
        }
        currentJob = jobId
        currentItemId = itemId
        if (batchCancelled.get() || !vault.unlocked) {
            try {
                PassNative.call("jobCancel", JSONObject().put("jobId", jobId)).fill(0)
            } catch (_: Throwable) {}
            try {
                if (PassNativeBridge.isAvailable) {
                    PassNativeBridge.nativeEncryptMediaStream(jobId)?.fill(0)
                }
            } catch (_: Throwable) {}
            currentJob = null
            currentItemId = null
            emit(mapOf("type" to "jobInterrupted", "itemId" to itemId, "name" to name))
            return
        }
        emit(mapOf("type" to "jobStarted", "jobId" to jobId, "itemId" to itemId, "name" to name, "totalBytes" to total, "index" to index, "count" to count))
        var knownSeq = 0L
        val ckpLock = Any()
        var jobFinalized = false
        val poll: ScheduledFuture<*>? = try {
            poller.scheduleWithFixedDelay({
                try {
                    val res = PassNative.json("jobPoll", JSONObject().put("jobId", jobId).put("knownSeq", knownSeq))
                    val prog = res.optJSONObject("progress") ?: return@scheduleWithFixedDelay
                    val ckpHex = res.optString("checkpointHex", "")
                    if (ckpHex.isNotEmpty() && ckpHex != "null") {
                        val ckpBytes = PassNative.hexToBytes(ckpHex)
                        try {
                            synchronized(ckpLock) {
                                if (!jobFinalized) {
                                    PassSealedFile.write(ckpFile, ckpBytes, vault.keys)
                                    knownSeq = prog.optLong("checkpointSeq", knownSeq)
                                }
                            }
                        } finally {
                            ckpBytes.fill(0)
                        }
                    }
                    emit(
                        mapOf(
                            "type" to "progress",
                            "jobId" to jobId,
                            "name" to name,
                            "doneBytes" to prog.optLong("doneBytes"),
                            "totalBytes" to prog.optLong("totalBytes"),
                            "etaMs" to prog.optLong("etaMs"),
                            "index" to index,
                            "count" to count,
                        ),
                    )
                } catch (_: Throwable) {}
            }, 250, 250, TimeUnit.MILLISECONDS)
        } catch (_: Throwable) {
            null
        }
        try {
            requireNativeAvailable()
            val outBytes = PassNative.unwrap(PassNativeBridge.nativeEncryptMediaStream(jobId))
            val out = try {
                JSONObject(String(outBytes, Charsets.UTF_8))
            } finally {
                outBytes.fill(0)
            }
            poll?.cancel(false)
            when (out.getString("status")) {
                "done" -> {
                    synchronized(ckpLock) {
                        jobFinalized = true
                        ckpFile.delete()
                    }
                    val removed = out.optJSONObject("report")?.optJSONArray("removed")
                    emit(
                        mapOf(
                            "type" to "jobFinished",
                            "itemId" to itemId,
                            "name" to name,
                            "removed" to (removed?.let { a -> (0 until a.length()).map { a.getJSONObject(it).optString("kind") } } ?: emptyList<String>()),
                        ),
                    )
                }
                else -> {
                    val ckp = out.optString("checkpointHex", "")
                    synchronized(ckpLock) {
                        jobFinalized = true
                        if (ckp.isNotEmpty() && ckp != "null") {
                            val ckpBytes = PassNative.hexToBytes(ckp)
                            try {
                                // Preserve previously sealed checkpoint if Keystore is transiently locked (e.g. screen off).
                                try {
                                    PassSealedFile.write(ckpFile, ckpBytes, vault.keys)
                                } catch (_: Throwable) {}
                            } finally {
                                ckpBytes.fill(0)
                            }
                        }
                    }
                    emit(mapOf("type" to "jobInterrupted", "itemId" to itemId, "name" to name))
                }
            }
        } catch (e: PassNativeException) {
            poll?.cancel(false)
            val interruptedByLockOrCancel = e.code == "cancelled" || e.code == "locked" || batchCancelled.get() || !vault.unlocked
            synchronized(ckpLock) {
                jobFinalized = true
                if (!interruptedByLockOrCancel) {
                    discardPartialBlobSafely(itemId)
                    ckpFile.delete()
                }
            }
            if (interruptedByLockOrCancel) {
                emit(mapOf("type" to "jobInterrupted", "itemId" to itemId, "name" to name))
            } else {
                emit(mapOf("type" to "jobFailed", "itemId" to itemId, "name" to name, "code" to e.code, "message" to e.message))
            }
        } catch (t: Throwable) {
            poll?.cancel(false)
            synchronized(ckpLock) {
                jobFinalized = true
                discardPartialBlobSafely(itemId)
                ckpFile.delete()
            }
            emit(mapOf("type" to "jobFailed", "itemId" to itemId, "name" to name, "code" to "failed", "message" to (t.message ?: t.javaClass.simpleName)))
        } finally {
            synchronized(ckpLock) { jobFinalized = true }
            poll?.cancel(false)
            currentJob = null
            currentItemId = null
        }
    }

    fun cancelBatch() {
        batchCancelled.set(true)
        currentJob?.let {
            try {
                PassNative.call("jobCancel", JSONObject().put("jobId", it)).fill(0)
            } catch (_: Throwable) {}
        }
    }

    /** Called by the instant lock: the native lock already raised the cancel flags. */
    fun onLocked() {
        batchCancelled.set(true)
    }

    // --- unfinished jobs (PQ6-B) -------------------------------------------------------

    private fun sealedCheckpoints(): List<Pair<File, ByteArray>> {
        val files = resumeDir.listFiles { f -> f.isFile && f.name.endsWith(".ckp") } ?: return emptyList()
        return files.mapNotNull { f ->
            val res = PassSealedFile.readDetailed(f, vault.keys)
            when (res.status) {
                PassSealedFile.SealReadStatus.OK -> res.body?.let { f to it }
                PassSealedFile.SealReadStatus.KEYSTORE_UNAVAILABLE,
                PassSealedFile.SealReadStatus.MISSING,
                -> null // Never delete valid checkpoints during transient Keystore unavailability.
                PassSealedFile.SealReadStatus.INVALID -> {
                    // Seal broken: never trust it; the partial ciphertext goes with it.
                    val id = f.name.removeSuffix(".ckp")
                    discardPartialBlobSafely(id)
                    f.delete()
                    null
                }
            }
        }
    }

    /** Lists unfinished jobs after removing the expired ones (TTL from the vault settings). */
    fun listResumable(): Map<String, Any> {
        requireNativeAvailable()
        val ckps = sealedCheckpoints()
        if (ckps.isEmpty()) return mapOf("jobs" to emptyList<Any>(), "pruned" to emptyList<Any>())
        val copies: Array<ByteArray?> = Array(ckps.size) { ckps[it].second.copyOf() }
        try {
            val outBytes = PassNative.unwrap(PassNativeBridge.nativePruneExpiredResumes(copies))
            val out = try {
                JSONArray(String(outBytes, Charsets.UTF_8))
            } finally {
                outBytes.fill(0)
            }
            val jobs = mutableListOf<Map<String, Any>>()
            val pruned = mutableListOf<Map<String, Any>>()
            for (i in 0 until out.length()) {
                val o = out.getJSONObject(i)
                val file = ckps.getOrNull(i)?.first
                if (o.has("error")) {
                    val errCode = o.optString("error", "")
                    // Never delete valid checkpoints on transient lock/busy errors.
                    if (errCode in setOf("tampered", "format", "invalid_input", "corrupt")) {
                        file?.name?.removeSuffix(".ckp")?.let { discardPartialBlobSafely(it) }
                        file?.delete()
                    }
                    continue
                }
                val entry = mapOf(
                    "itemId" to o.getString("itemId"),
                    "name" to o.optString("displayName"),
                    "sourcePath" to o.optString("sourcePath"),
                    "kind" to o.optString("kind"),
                    "sourceSize" to o.optLong("sourceSize"),
                    "doneBytes" to o.optLong("doneBytes"),
                    "partialBytes" to o.optLong("partialFileBytes"),
                    "createdAtMs" to o.optLong("createdAtMs"),
                    "expiresAtMs" to (if (o.isNull("expiresAtMs")) -1L else o.optLong("expiresAtMs")),
                )
                if (o.optBoolean("expired")) {
                    if (o.optBoolean("discarded", false)) {
                        file?.delete()
                        pruned += entry
                    }
                } else {
                    jobs += entry
                }
            }
            if (pruned.isNotEmpty()) emit(mapOf("type" to "resumePruned", "count" to pruned.size, "bytes" to pruned.sumOf { it["partialBytes"] as Long }))
            return mapOf("jobs" to jobs, "pruned" to pruned)
        } finally {
            ckps.forEach { it.second.fill(0) }
            copies.forEach { it?.fill(0) }
        }
    }

    fun resume(itemId: String, onDone: () -> Unit) {
        requireNativeAvailable()
        if (!runningFlag.compareAndSet(false, true)) {
            throw PassNativeException("busy", "別の取り込み処理が進行中です")
        }
        // Reset batchCancelled BEFORE probing/preparing so any cancelBatch()/onLocked() fired
        // during resume preparation is observed rather than silently cleared.
        batchCancelled.set(false)
        currentItemId = itemId
        var submittedToWorker = false
        var body: ByteArray? = null
        var bodyCopy: ByteArray? = null
        var thumbBytes: ByteArray? = null
        try {
            val f = checkpointFile(itemId)
            val readRes = PassSealedFile.readDetailed(f, vault.keys)
            body = when (readRes.status) {
                PassSealedFile.SealReadStatus.OK -> readRes.body ?: throw PassNativeException("tampered", "checkpoint seal")
                PassSealedFile.SealReadStatus.KEYSTORE_UNAVAILABLE ->
                    throw PassNativeException("keystore_unavailable", "Keystore が一時的に利用できません")
                else -> throw PassNativeException("tampered", "checkpoint seal")
            }
            bodyCopy = body.copyOf()
            val info = PassNative.json("resumeInspect", JSONObject(), bodyCopy)
            val remaining = (info.optLong("sourceSize") - info.optLong("doneBytes")).coerceAtLeast(0L)
            if (freeBytes() < safeRequiredBytes(remaining)) throw PassNativeException("no_space", "空き容量が不足しています")
            val src = browser.resolve(info.optString("sourcePath"))
            val probe = PassThumbnailer.probe(src, info.optString("kind"))
            thumbBytes = probe.thumbnail
            if (batchCancelled.get() || !vault.unlocked) {
                throw PassNativeException("cancelled", "取り込み再開がキャンセルされました")
            }
            val prepBytes = try {
                PassNative.unwrap(PassNativeBridge.nativeResumeEncryptMediaStream(body, thumbBytes))
            } catch (e: PassNativeException) {
                if (e.code == "tampered" || e.code == "not_found") f.delete() // refused and cleaned (PQ6-B)
                throw e
            }
            val prep = try {
                JSONObject(String(prepBytes, Charsets.UTF_8))
            } finally {
                prepBytes.fill(0)
            }
            val jobId = prep.getString("jobId")
            val totalBytes = prep.getLong("totalBytes")
            val displayName = info.optString("displayName")
            if (batchCancelled.get() || !vault.unlocked) {
                try {
                    PassNative.call("jobCancel", JSONObject().put("jobId", jobId)).fill(0)
                    PassNativeBridge.nativeEncryptMediaStream(jobId)?.fill(0)
                } catch (_: Throwable) {}
                throw PassNativeException("cancelled", "取り込み再開がキャンセルされました")
            }
            try {
                worker.execute {
                    try {
                        run(jobId, itemId, displayName, totalBytes, 0, 1)
                    } finally {
                        runningFlag.set(false)
                        currentJob = null
                        currentItemId = null
                        emit(mapOf("type" to "batchFinished"))
                        onDone()
                    }
                }
                submittedToWorker = true
            } catch (t: Throwable) {
                try {
                    PassNative.call("jobCancel", JSONObject().put("jobId", jobId)).fill(0)
                    PassNativeBridge.nativeEncryptMediaStream(jobId)?.fill(0)
                } catch (_: Throwable) {}
                throw t
            }
        } finally {
            if (!submittedToWorker) {
                runningFlag.set(false)
                currentItemId = null
            }
            body?.fill(0)
            bodyCopy?.fill(0)
            thumbBytes?.fill(0)
        }
    }

    fun discard(itemId: String): Long {
        requireNativeAvailable()
        if (runningFlag.get() && currentItemId == itemId) {
            throw PassNativeException("busy", "進行中の取り込みジョブは破棄できません")
        }
        val ckp = checkpointFile(itemId)
        val outBytes = PassNative.unwrap(PassNativeBridge.nativeDiscardResumeCheckpoint(itemId))
        val out = try {
            JSONObject(String(outBytes, Charsets.UTF_8))
        } finally {
            outBytes.fill(0)
        }
        ckp.delete()
        return out.optLong("freedBytes")
    }

    fun export(id: String, destDir: String): String {
        val dir = browser.exportDir(destDir)
        return PassNative.json("mediaExport", JSONObject().put("id", id).put("destDir", dir.path)).getString("path")
    }

    fun shutdown() {
        worker.shutdownNow()
        poller.shutdownNow()
    }
}
