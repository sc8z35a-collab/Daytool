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
    }

    private val resumeDir = File(vault.dir, "resume")
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "pass-import").apply { priority = Thread.NORM_PRIORITY - 1 } }
    private val poller = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "pass-import-poll") }
    private val batchCancelled = AtomicBoolean(false)
    @Volatile
    private var currentJob: String? = null
    @Volatile
    var running = false
        private set

    private fun checkpointFile(itemId: String) = File(resumeDir, "$itemId.ckp")

    fun freeBytes(): Long = try {
        StatFs(vault.dir.apply { mkdirs() }.path).availableBytes
    } catch (_: Throwable) {
        0L
    }

    fun estimate(paths: List<String>): Map<String, Any> {
        val files = paths.map { browser.resolve(it) }
        val est = PassNative.json("estimateImport", JSONObject().put("paths", JSONArray(files.map { it.path })))
        val total = est.getLong("totalBytes")
        val free = freeBytes()
        val required = total + SPACE_MARGIN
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
        batchCancelled.set(false)
        running = true
        worker.execute {
            try {
                for ((i, p) in paths.withIndex()) {
                    if (batchCancelled.get() || !vault.unlocked) break
                    importOne(p, strip, i, paths.size)
                }
            } finally {
                running = false
                currentJob = null
                emit(mapOf("type" to "batchFinished"))
                onDone()
            }
        }
    }

    private fun importOne(path: String, strip: Boolean?, index: Int, count: Int) {
        val file = try {
            browser.resolve(path)
        } catch (e: Throwable) {
            emit(mapOf("type" to "jobFailed", "name" to File(path).name, "code" to "invalid_input", "message" to e.message))
            return
        }
        val check = browser.verify(file.path)
        if (check["ok"] != true) {
            emit(mapOf("type" to "jobFailed", "name" to file.name, "code" to "unsupported", "message" to check["reason"]))
            return
        }
        val kind = check["kind"] as String
        if (freeBytes() < file.length() + SPACE_MARGIN) {
            emit(mapOf("type" to "jobFailed", "name" to file.name, "code" to "no_space", "message" to "空き容量が不足しています"))
            return
        }
        val probe = PassThumbnailer.probe(file, kind)
        val args = JSONObject()
            .put("path", file.path)
            .put("name", file.name)
            .put("width", probe.width)
            .put("height", probe.height)
            .put("durationMs", probe.durationMs)
        if (strip != null) args.put("strip", strip)
        val prep = try {
            PassNative.json("importPrepare", args, probe.thumbnail)
        } catch (e: PassNativeException) {
            emit(mapOf("type" to "jobFailed", "name" to file.name, "code" to e.code, "message" to e.message))
            return
        }
        run(prep.getString("jobId"), prep.getString("itemId"), file.name, prep.getLong("totalBytes"), index, count)
    }

    private fun run(jobId: String, itemId: String, name: String, total: Long, index: Int, count: Int) {
        currentJob = jobId
        emit(mapOf("type" to "jobStarted", "jobId" to jobId, "itemId" to itemId, "name" to name, "totalBytes" to total, "index" to index, "count" to count))
        var knownSeq = 0L
        val poll: ScheduledFuture<*> = poller.scheduleWithFixedDelay({
            try {
                val res = PassNative.json("jobPoll", JSONObject().put("jobId", jobId).put("knownSeq", knownSeq))
                val prog = res.optJSONObject("progress") ?: return@scheduleWithFixedDelay
                val ckpHex = res.optString("checkpointHex", "")
                if (ckpHex.isNotEmpty() && ckpHex != "null") {
                    knownSeq = prog.optLong("checkpointSeq", knownSeq)
                    PassSealedFile.write(checkpointFile(itemId), PassNative.hexToBytes(ckpHex), vault.keys)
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
        try {
            val out = JSONObject(String(PassNative.unwrap(PassNativeBridge.nativeEncryptMediaStream(jobId)), Charsets.UTF_8))
            when (out.getString("status")) {
                "done" -> {
                    checkpointFile(itemId).delete()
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
                    if (ckp.isNotEmpty() && ckp != "null") {
                        PassSealedFile.write(checkpointFile(itemId), PassNative.hexToBytes(ckp), vault.keys)
                    }
                    emit(mapOf("type" to "jobInterrupted", "itemId" to itemId, "name" to name))
                }
            }
        } catch (e: PassNativeException) {
            checkpointFile(itemId).delete()
            emit(mapOf("type" to "jobFailed", "itemId" to itemId, "name" to name, "code" to e.code, "message" to e.message))
        } finally {
            poll.cancel(false)
            currentJob = null
        }
    }

    fun cancelBatch() {
        batchCancelled.set(true)
        currentJob?.let {
            try {
                PassNative.call("jobCancel", JSONObject().put("jobId", it))
            } catch (_: Throwable) {}
        }
    }

    /** Called by the instant lock: the native lock already raised the cancel flags. */
    fun onLocked() {
        batchCancelled.set(true)
    }

    // --- unfinished jobs (PQ6-B) -------------------------------------------------------

    private fun sealedCheckpoints(): List<Pair<File, ByteArray>> {
        val files = resumeDir.listFiles { f -> f.name.endsWith(".ckp") } ?: return emptyList()
        return files.mapNotNull { f ->
            val body = PassSealedFile.read(f, vault.keys)
            if (body == null) {
                // Seal broken: never trust it; the partial ciphertext goes with it.
                val id = f.name.removeSuffix(".ckp")
                try {
                    PassNative.unwrap(PassNativeBridge.nativeDiscardResumeCheckpoint(id))
                } catch (_: Throwable) {}
                f.delete()
                null
            } else {
                f to body
            }
        }
    }

    /** Lists unfinished jobs after removing the expired ones (TTL from the vault settings). */
    fun listResumable(): Map<String, Any> {
        val ckps = sealedCheckpoints()
        if (ckps.isEmpty()) return mapOf("jobs" to emptyList<Any>(), "pruned" to emptyList<Any>())
        val out = JSONArray(String(PassNative.unwrap(PassNativeBridge.nativePruneExpiredResumes(ckps.map { it.second.copyOf() }.toTypedArray())), Charsets.UTF_8))
        val jobs = mutableListOf<Map<String, Any>>()
        val pruned = mutableListOf<Map<String, Any>>()
        for (i in 0 until out.length()) {
            val o = out.getJSONObject(i)
            val file = ckps.getOrNull(i)?.first
            if (o.has("error")) {
                file?.delete()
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
                file?.delete()
                pruned += entry
            } else {
                jobs += entry
            }
        }
        if (pruned.isNotEmpty()) emit(mapOf("type" to "resumePruned", "count" to pruned.size, "bytes" to pruned.sumOf { it["partialBytes"] as Long }))
        return mapOf("jobs" to jobs, "pruned" to pruned)
    }

    fun resume(itemId: String, onDone: () -> Unit) {
        val f = checkpointFile(itemId)
        val body = PassSealedFile.read(f, vault.keys) ?: throw PassNativeException("tampered", "checkpoint seal")
        val info = PassNative.json("resumeInspect", JSONObject(), body.copyOf())
        val remaining = info.optLong("sourceSize") - info.optLong("doneBytes")
        if (freeBytes() < remaining + SPACE_MARGIN) throw PassNativeException("no_space", "空き容量が不足しています")
        val src = File(info.optString("sourcePath"))
        val probe = PassThumbnailer.probe(src, info.optString("kind"))
        val prep = try {
            JSONObject(String(PassNative.unwrap(PassNativeBridge.nativeResumeEncryptMediaStream(body, probe.thumbnail)), Charsets.UTF_8))
        } catch (e: PassNativeException) {
            if (e.code == "tampered" || e.code == "not_found") f.delete() // refused and cleaned (PQ6-B)
            throw e
        }
        batchCancelled.set(false)
        running = true
        worker.execute {
            try {
                run(prep.getString("jobId"), itemId, info.optString("displayName"), prep.getLong("totalBytes"), 0, 1)
            } finally {
                running = false
                emit(mapOf("type" to "batchFinished"))
                onDone()
            }
        }
    }

    fun discard(itemId: String): Long {
        val out = JSONObject(String(PassNative.unwrap(PassNativeBridge.nativeDiscardResumeCheckpoint(itemId)), Charsets.UTF_8))
        checkpointFile(itemId).delete()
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
