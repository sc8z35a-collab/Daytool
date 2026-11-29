package com.example.forge.security

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/**
 * Local, hash-chained security event queue. Each line: {ts, type, detail, prev, hash} where
 * hash = SHA-256(prev + "\n" + ts + "|" + type + "|" + detail). Edits or deletions inside the file
 * break the chain and are detected by verify(). Events are PII-masked before they are written and
 * uploaded in batches (drain) to the server's audit log.
 */
class TamperEvidentAuditQueue(context: Context, private val maxEvents: Int = 500) {
    private val file = File(File(context.filesDir, "forge_secure").apply { mkdirs() }, "audit_queue.jsonl")
    private val anchorFile = File(file.parentFile, "audit_queue.anchor")

    @Synchronized
    fun enqueue(type: String, detail: Map<String, String> = emptyMap()) {
        val lines = readLines().toMutableList()
        val prev = lines.lastOrNull()?.let { JSONObject(it).getString("hash") } ?: anchor()
        val ts = System.currentTimeMillis()
        val masked = JSONObject(detail.mapValues { (_, v) -> mask(v) }).toString()
        val hash = sha256Hex("$prev\n$ts|$type|$masked")
        lines += JSONObject().put("ts", ts).put("type", type).put("detail", masked).put("prev", prev).put("hash", hash).toString()
        // Bounded size: drop the oldest entries and move the anchor so verification still works.
        while (lines.size > maxEvents) {
            val dropped = JSONObject(lines.removeAt(0))
            anchorFile.writeText(dropped.getString("hash"))
        }
        file.writeText(lines.joinToString("\n", postfix = "\n"))
    }

    /** Returns up to [max] events for upload; call [acknowledge] after the server stored them. */
    @Synchronized
    fun peek(max: Int = 100): List<JSONObject> = readLines().take(max).map { JSONObject(it) }

    @Synchronized
    fun acknowledge(count: Int) {
        val lines = readLines()
        if (count <= 0 || lines.isEmpty()) return
        val removed = lines.take(count)
        anchorFile.writeText(JSONObject(removed.last()).getString("hash"))
        file.writeText(lines.drop(count).joinToString("\n", postfix = if (lines.size > count) "\n" else ""))
    }

    @Synchronized
    fun verify(): Boolean {
        var prev = anchor()
        for (line in readLines()) {
            val e = JSONObject(line)
            if (e.getString("prev") != prev) return false
            val expected = sha256Hex("$prev\n${e.getLong("ts")}|${e.getString("type")}|${e.getString("detail")}")
            if (expected != e.getString("hash")) return false
            prev = e.getString("hash")
        }
        return true
    }

    private fun readLines(): List<String> = if (file.isFile) file.readLines().filter { it.isNotBlank() } else emptyList()

    private fun anchor(): String = if (anchorFile.isFile) anchorFile.readText().trim() else "GENESIS"

    private fun mask(value: String): String = value
        .replace(Regex("([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9])[A-Za-z0-9.-]*(\\.[A-Za-z]{2,})"), "$1***@$2***$3")
        .replace(Regex("\\b(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\\.\\d{1,3}\\b"), "$1.x")
        .replace(Regex("\\b[A-Za-z0-9_-]{40,}\\b"), "[redacted-token]")

    private fun sha256Hex(input: String): String =
        MessageDigest.getInstance("SHA-256").digest(input.toByteArray()).joinToString("") { "%02x".format(it) }
}
