package com.example.forge.security

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.Locale

/**
 * Local, hash-chained security event queue. Each line: {ts, type, detail, prev, hash} where
 * hash = SHA-256(prev + "\n" + ts + "|" + type + "|" + detail). Edits or deletions inside the file
 * break the chain and are detected by verify(). Events are PII-masked before they are written and
 * uploaded in batches (drain) to the server's audit log.
 */
class TamperEvidentAuditQueue(context: Context, maxEvents: Int = 500) {
    private val maxEvents = maxEvents.coerceAtLeast(1)
    private val dir = File(context.applicationContext.filesDir, "forge_secure").apply { mkdirs() }
    private val file = File(dir, "audit_queue.jsonl")
    private val anchorFile = File(dir, "audit_queue.anchor")

    @Synchronized
    fun enqueue(type: String, detail: Map<String, String> = emptyMap()) {
        val lines = readLines().toMutableList()
        val prev = lines.lastOrNull()?.let { runCatching { JSONObject(it).getString("hash") }.getOrNull() } ?: anchor()
        val ts = System.currentTimeMillis()
        val maskedMap = detail.mapValues { (k, v) -> if (SENSITIVE_KEYS_RE.matches(k)) "[redacted]" else mask(v) }
        val masked = JSONObject(maskedMap).toString()
        val hash = sha256Hex("$prev\n$ts|$type|$masked")
        lines += JSONObject().put("ts", ts).put("type", type).put("detail", masked).put("prev", prev).put("hash", hash).toString()
        // Bounded size: drop the oldest entries and move the anchor so verification still works.
        var newAnchor: String? = null
        while (lines.size > maxEvents) {
            val droppedHash = runCatching { JSONObject(lines.removeAt(0)).getString("hash") }.getOrNull()
            if (droppedHash != null) newAnchor = droppedHash
        }
        newAnchor?.let { writeTextAtomic(anchorFile, it) }
        writeTextAtomic(file, lines.joinToString("\n", postfix = "\n"))
    }

    /** Returns up to [max] events for upload; call [acknowledge] after the server stored them. */
    @Synchronized
    fun peek(max: Int = 100): List<JSONObject> {
        if (max <= 0) return emptyList()
        return readLines().take(max).mapNotNull { runCatching { JSONObject(it) }.getOrNull() }
    }

    @Synchronized
    fun acknowledge(count: Int) {
        val lines = readLines()
        if (count <= 0 || lines.isEmpty()) return
        val removed = lines.take(count)
        val newAnchor = runCatching { JSONObject(removed.last()).getString("hash") }.getOrNull()
        if (newAnchor != null) writeTextAtomic(anchorFile, newAnchor)
        val remaining = lines.drop(count)
        writeTextAtomic(file, remaining.joinToString("\n", postfix = if (remaining.isNotEmpty()) "\n" else ""))
    }

    @Synchronized
    fun verify(): Boolean = runCatching {
        var prev = anchor()
        for (line in readLines()) {
            val e = JSONObject(line)
            if (e.getString("prev") != prev) return@runCatching false
            val expected = sha256Hex("$prev\n${e.getLong("ts")}|${e.getString("type")}|${e.getString("detail")}")
            if (expected != e.getString("hash")) return@runCatching false
            prev = e.getString("hash")
        }
        true
    }.getOrDefault(false)

    private fun readLines(): List<String> =
        if (file.isFile) runCatching { file.readLines(Charsets.UTF_8).filter { it.isNotBlank() } }.getOrDefault(emptyList()) else emptyList()

    private fun anchor(): String =
        if (anchorFile.isFile) runCatching { anchorFile.readText(Charsets.UTF_8).trim().ifEmpty { "GENESIS" } }.getOrDefault("GENESIS") else "GENESIS"

    private fun writeTextAtomic(target: File, content: String) {
        dir.mkdirs()
        val tmp = File(dir, "${target.name}.tmp")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(content.toByteArray(Charsets.UTF_8))
                out.flush()
                out.fd.sync()
            }
            if (!tmp.renameTo(target)) {
                target.delete()
                check(tmp.renameTo(target)) { "Failed to atomically replace ${target.name}" }
            }
        } catch (err: Exception) {
            tmp.delete()
            throw err
        }
    }

    private fun mask(value: String): String = value
        .replace(Regex("([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9])[A-Za-z0-9.-]*(\\.[A-Za-z]{2,})"), "$1***@$2***$3")
        .replace(Regex("\\b(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\\.\\d{1,3}\\b"), "$1.x")
        .replace(Regex("\\b[A-Za-z0-9_-]{40,}\\b"), "[redacted-token]")

    private fun sha256Hex(input: String): String =
        MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(Locale.ROOT, it) }

    companion object {
        private val SENSITIVE_KEYS_RE = Regex(
            "^(password|passphrase|secret|token|refresh_?token|access_?token|id_?token|authorization|credential|private_?key|api_?key|cookie|jwt|session_?id|otp|pin|dpop|dpop_?proof)$",
            RegexOption.IGNORE_CASE,
        )
    }
}
