package io.github.sc8z35a.daytool.cashdrive

/**
 * Novel Idea #1 (Q25:A): Deterministic Failure-Capture & Replay Capsule.
 *
 * Privacy & quota invariants:
 * - Strictly opt-in (`failureCapsuleEnabled == true` declared in `entry.yaml`).
 * - Records ONLY normalized pointer coordinates (`0.0..1.0`), relative ms timestamps,
 *   frame duration ms, deterministic seed, and exit reason. Never stores IME text,
 *   key characters, or screen pixels (Secua Z2 L22 zero-PII).
 * - Hard caps: <= 64 KiB per capsule JSON, <= 5 capsules LRU per entry.
 */
object CashDriveFailureCapsulePolicy {

    const val MAX_CAPSULE_BYTES = 64 * 1024 // 64 KiB (Q25:A)
    const val MAX_CAPSULES_PER_ENTRY = 5 // Latest 5 LRU (Q25:A)
    const val RING_BUFFER_WINDOW_MS = 30_000L // Last 30 seconds
    const val MAX_RING_EVENTS = 600

    data class PointerTickSample(
        val relMs: Long,
        val action: String, // "down" | "move" | "up" | "frame"
        val nx: Double,     // clamped 0.0..1.0
        val ny: Double,     // clamped 0.0..1.0
        val frameMs: Double,
    )

    data class CapsuleRecord(
        val capsuleId: String,
        val entryId: String,
        val createdAtMs: Long,
        val seedHex: String,
        val exitReason: String,
        val effectiveFps: Int,
        val events: List<PointerTickSample>,
    )

    private val ALLOWED_ACTIONS = setOf("down", "move", "up", "frame")

    /** Sanitizes a sample, guaranteeing zero PII/text and bounded numeric domains. */
    fun sanitizeSample(raw: PointerTickSample): PointerTickSample? {
        if (raw.action !in ALLOWED_ACTIONS) return null
        if (!raw.nx.isFinite() || !raw.ny.isFinite() || !raw.frameMs.isFinite()) return null
        return PointerTickSample(
            relMs = raw.relMs.coerceIn(0L, RING_BUFFER_WINDOW_MS * 10L),
            action = raw.action,
            nx = raw.nx.coerceIn(0.0, 1.0),
            ny = raw.ny.coerceIn(0.0, 1.0),
            frameMs = raw.frameMs.coerceIn(0.0, 10_000.0),
        )
    }

    /**
     * Serializes a capsule record while strictly enforcing opt-in and the 64 KiB cap.
     * Drops oldest events if necessary so the serialized UTF-8 payload never exceeds 64 KiB.
     */
    fun serializeCappedJson(
        record: CapsuleRecord,
        failureCapsuleEnabled: Boolean,
    ): ByteArray? {
        if (!failureCapsuleEnabled) return null
        if (!CashDriveGatePolicy.isValidEntryId(record.entryId)) return null

        val sanitized = record.events
            .mapNotNull(::sanitizeSample)
            .takeLast(MAX_RING_EVENTS)

        val safeCapsuleId = CashDriveJson.escapeString(
            record.capsuleId.filter { it.code >= 0x20 && it.code != 0x7F }.take(48),
        )
        val safeEntryId = CashDriveJson.escapeString(record.entryId)
        val safeSeed = CashDriveJson.escapeString(
            record.seedHex.lowercase(java.util.Locale.ROOT).filter { it in '0'..'9' || it in 'a'..'f' }.take(32),
        )
        val safeReason = CashDriveJson.escapeString(
            record.exitReason.filter { it.code >= 0x20 && it.code != 0x7F }.take(64),
        )
        val safeCreatedAtMs = record.createdAtMs.coerceAtLeast(0L)
        val safeFps = record.effectiveFps.coerceIn(0, 240)

        var sliceStart = 0
        while (sliceStart <= sanitized.size) {
            val count = sanitized.size - sliceStart
            val sb = StringBuilder(256 + count * 48)
            sb.append("{\"schema\":1")
            sb.append(",\"capsuleId\":").append(safeCapsuleId)
            sb.append(",\"entryId\":").append(safeEntryId)
            sb.append(",\"createdAtMs\":").append(safeCreatedAtMs)
            sb.append(",\"seedHex\":").append(safeSeed)
            sb.append(",\"exitReason\":").append(safeReason)
            sb.append(",\"effectiveFps\":").append(safeFps)
            sb.append(",\"eventCount\":").append(count)
            sb.append(",\"events\":[")
            for (i in sliceStart until sanitized.size) {
                if (i > sliceStart) sb.append(',')
                val e = sanitized[i]
                val rx = (e.nx * 10000.0).toInt() / 10000.0
                val ry = (e.ny * 10000.0).toInt() / 10000.0
                val rf = (e.frameMs * 100.0).toInt() / 100.0
                sb.append("{\"t\":").append(e.relMs)
                    .append(",\"a\":").append(CashDriveJson.escapeString(e.action))
                    .append(",\"x\":").append(rx)
                    .append(",\"y\":").append(ry)
                    .append(",\"f\":").append(rf)
                    .append('}')
            }
            sb.append("]}")
            val bytes = sb.toString().toByteArray(Charsets.UTF_8)
            if (bytes.size <= MAX_CAPSULE_BYTES) {
                return bytes
            }
            // Trim oldest 20% until strictly within 64 KiB
            val remaining = sanitized.size - sliceStart
            if (remaining <= 0) return null
            sliceStart += maxOf(1, remaining / 5)
        }
        return null
    }

    /** Returns IDs to evict to enforce the latest-5 LRU quota per entry. */
    fun selectEvictions(existingIdsOldestFirst: List<String>, maxCount: Int = MAX_CAPSULES_PER_ENTRY): List<String> {
        val safeMax = maxCount.coerceAtLeast(0)
        val overflow = existingIdsOldestFirst.size - safeMax
        return if (overflow > 0) existingIdsOldestFirst.take(overflow) else emptyList()
    }
}
