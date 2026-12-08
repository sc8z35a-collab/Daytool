package io.github.sc8z35a.daytool.cashdrive

import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/**
 * Portable `.cdsave` (`CDSV1`) snapshot validator & codec (Q21:A, Q26:A, Q28:A).
 *
 * - Header pre-validation runs inside zero-privilege `CashDriveQuarantineService`
 *   (`isolatedProcess="true"`) BEFORE the main process touches the ciphertext.
 * - Cryptographic seal/open delegates to the stateless Rust Argon2id + Dual-AEAD
 *   entrypoints (`PassNativeBridge.nativeCashDriveSealSnapshot` / `OpenSnapshot`),
 *   completely independent of Bucket PASS keys and state.
 * - Enforces strict decompression ratio (<= 10x), max payload (<= 64 MiB), and
 *   per-file SHA-256 verification to block ZIP/GZIP bombs and tampered bundles.
 */
object CashDriveSnapshotCodec {

    private val MAGIC = "CDSV1".toByteArray(Charsets.US_ASCII)
    const val FORMAT_VERSION = 1
    const val HEADER_FIXED_LEN = 52
    const val DUAL_TAG_OVERHEAD = 32
    const val MAX_CONTAINER_BYTES = 64 * 1024 * 1024 // 64 MiB
    const val MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024 // 64 MiB
    const val MAX_COMPRESSION_RATIO = 10
    const val MAX_SNAPSHOT_KEYS = 256
    const val MAX_OPEN_M_KIB = 512 * 1024 // 512 MiB cap against Argon2 DoS headers
    const val MIN_PASSPHRASE_CHARS = 8

    data class HeaderInspection(
        val valid: Boolean,
        val version: Int = 0,
        val mKib: Int = 0,
        val tCost: Int = 0,
        val pLanes: Int = 0,
        val entryId: String = "",
        val ciphertextBytes: Int = 0,
        val error: String = "",
    )

    /**
     * Pure JVM-testable header pre-quarantine validator operating on just the leading
     * header prefix (<= 116 bytes) and total container byte size, enabling O(1)-RAM streaming
     * inspection inside `CashDriveQuarantineService` (`isolatedProcess="true"`).
     */
    fun inspectContainerHeaderPrefix(headerPrefix: ByteArray, totalSize: Int): HeaderInspection {
        if (totalSize < HEADER_FIXED_LEN + DUAL_TAG_OVERHEAD || headerPrefix.size < HEADER_FIXED_LEN) {
            return HeaderInspection(false, error = "CONTAINER_TOO_SHORT")
        }
        if (totalSize > MAX_CONTAINER_BYTES) {
            return HeaderInspection(false, error = "CONTAINER_EXCEEDS_64MIB")
        }
        for (i in MAGIC.indices) {
            if (headerPrefix[i] != MAGIC[i]) {
                return HeaderInspection(false, error = "MAGIC_MISMATCH")
            }
        }
        val version = headerPrefix[5].toInt() and 0xFF
        if (version != FORMAT_VERSION) {
            return HeaderInspection(false, error = "UNSUPPORTED_VERSION")
        }
        val bb = ByteBuffer.wrap(headerPrefix).order(ByteOrder.BIG_ENDIAN)
        val mKib = bb.getInt(6)
        val tCost = bb.getInt(10)
        val pLanes = bb.getInt(14)
        if (mKib <= 0 || mKib > MAX_OPEN_M_KIB || tCost <= 0 || tCost > 32 || pLanes <= 0 || pLanes > 16) {
            return HeaderInspection(false, error = "KDF_PARAMS_OUT_OF_BOUNDS")
        }
        val entryIdLen = bb.getShort(50).toInt() and 0xFFFF
        if (entryIdLen <= 0 || entryIdLen > 64) {
            return HeaderInspection(false, error = "INVALID_ENTRY_ID_LEN")
        }
        val headerLen = HEADER_FIXED_LEN + entryIdLen
        if (headerPrefix.size < headerLen || totalSize < headerLen + DUAL_TAG_OVERHEAD) {
            return HeaderInspection(false, error = "TRUNCATED_BODY")
        }
        val entryId = String(headerPrefix, HEADER_FIXED_LEN, entryIdLen, Charsets.UTF_8)
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) {
            return HeaderInspection(false, error = "INVALID_ENTRY_ID")
        }
        return HeaderInspection(
            valid = true,
            version = version,
            mKib = mKib,
            tCost = tCost,
            pLanes = pLanes,
            entryId = entryId,
            ciphertextBytes = totalSize - headerLen,
        )
    }

    /**
     * Pure JVM-testable header pre-quarantine validator (also executed inside
     * `CashDriveQuarantineService` with zero storage/network privileges).
     */
    fun inspectContainerHeader(container: ByteArray): HeaderInspection =
        inspectContainerHeaderPrefix(container, container.size)

    private val KV_KEY_REGEX = Regex("^[A-Za-z0-9_.:-]{1,64}$")

    /** Packs a snapshot KV map into GZIP-compressed canonical JSON with embedded SHA-256 digest. */
    fun packPayload(entryId: String, kv: Map<String, String>): ByteArray {
        require(CashDriveGatePolicy.isValidEntryId(entryId)) { "Invalid entryId" }
        require(kv.size <= MAX_SNAPSHOT_KEYS) { "Too many KV entries" }
        for (k in kv.keys) {
            require(KV_KEY_REGEX.matches(k)) { "Invalid KV key" }
        }
        val sorted = kv.toSortedMap()
        val sha = computeCanonicalKvSha256(sorted)
        val sb = StringBuilder(128 + sorted.size * 32)
        sb.append("{\"schema\":1")
        sb.append(",\"entryId\":").append(CashDriveJson.escapeString(entryId))
        sb.append(",\"kvSha256\":").append(CashDriveJson.escapeString(sha))
        sb.append(",\"kv\":{")
        var first = true
        for ((k, v) in sorted) {
            if (!first) sb.append(',')
            first = false
            sb.append(CashDriveJson.escapeString(k))
                .append(':')
                .append(CashDriveJson.escapeString(v))
        }
        sb.append("}}")
        val envelope = sb.toString().toByteArray(Charsets.UTF_8)
        return try {
            if (envelope.size.toLong() > MAX_DECOMPRESSED_BYTES.toLong()) {
                throw SecurityException("SNAPSHOT_PAYLOAD_TOO_LARGE")
            }
            val bos = ByteArrayOutputStream()
            GZIPOutputStream(bos).use { it.write(envelope) }
            bos.toByteArray()
        } finally {
            envelope.fill(0)
        }
    }

    /**
     * Unpacks a GZIP snapshot payload while strictly bounding decompression ratio (<= 10x)
     * and absolute size (<= 64 MiB) to neutralize GZIP bombs before JSON parsing.
     */
    @Throws(SecurityException::class)
    fun unpackPayloadBounded(
        compressed: ByteArray,
        expectedEntryId: String,
    ): Map<String, String> {
        if (compressed.isEmpty() || compressed.size > MAX_CONTAINER_BYTES) {
            throw SecurityException("SNAPSHOT_COMPRESSED_SIZE_INVALID")
        }
        val maxAllowedOut = minOf(
            MAX_DECOMPRESSED_BYTES.toLong(),
            maxOf(65536L, compressed.size.toLong() * MAX_COMPRESSION_RATIO.toLong()),
        )
        val out = object : ByteArrayOutputStream() {
            fun wipe() {
                buf.fill(0)
                count = 0
            }
        }
        val buf = ByteArray(8192)
        var total = 0L
        val root = try {
            try {
                GZIPInputStream(ByteArrayInputStream(compressed)).use { gis ->
                    while (true) {
                        val n = gis.read(buf)
                        if (n < 0) break
                        if (n == 0) continue
                        total += n
                        if (total > maxAllowedOut) {
                            throw SecurityException("SNAPSHOT_COMPRESSION_RATIO_EXCEEDED")
                        }
                        out.write(buf, 0, n)
                    }
                }
            } catch (se: SecurityException) {
                throw se
            } catch (_: Exception) {
                throw SecurityException("SNAPSHOT_DECOMPRESS_FAILED")
            } finally {
                buf.fill(0)
            }
            try {
                CashDriveJson.parseObject(out.toString(Charsets.UTF_8.name()))
            } catch (_: Exception) {
                throw SecurityException("SNAPSHOT_JSON_MALFORMED")
            }
        } finally {
            out.wipe()
        }
        val schema = (root["schema"] as? Number)?.toInt() ?: -1
        if (schema != 1) {
            throw SecurityException("SNAPSHOT_SCHEMA_UNSUPPORTED")
        }
        val embeddedId = (root["entryId"] as? String).orEmpty()
        if (embeddedId != expectedEntryId || !CashDriveGatePolicy.isValidEntryId(embeddedId)) {
            throw SecurityException("SNAPSHOT_ENTRY_ID_MISMATCH")
        }
        @Suppress("UNCHECKED_CAST")
        val kvObj = root["kv"] as? Map<String, Any?> ?: throw SecurityException("SNAPSHOT_KV_MISSING")
        if (kvObj.size > MAX_SNAPSHOT_KEYS) {
            throw SecurityException("SNAPSHOT_KEY_COUNT_EXCEEDED")
        }
        val result = linkedMapOf<String, String>()
        var totalKvBytes = 0L
        for ((k, rawVal) in kvObj) {
            if (k.length > 64 || !KV_KEY_REGEX.matches(k)) {
                throw SecurityException("SNAPSHOT_KEY_INVALID")
            }
            val strVal = rawVal as? String ?: throw SecurityException("SNAPSHOT_VALUE_NOT_STRING")
            val valBytes = strVal.toByteArray(Charsets.UTF_8).size
            if (valBytes > CashDriveGatePolicy.MAX_RPC_PAYLOAD_BYTES) {
                throw SecurityException("SNAPSHOT_VALUE_TOO_LARGE")
            }
            totalKvBytes += k.length.toLong() + valBytes.toLong()
            if (totalKvBytes > CashDriveGatePolicy.MAX_ENTRY_KV_BYTES) {
                throw SecurityException("SNAPSHOT_KV_QUOTA_EXCEEDED")
            }
            result[k] = strVal
        }
        val expectedSha = (root["kvSha256"] as? String).orEmpty().lowercase(java.util.Locale.ROOT)
        val actualSha = computeCanonicalKvSha256(result.toSortedMap())
        if (expectedSha.length != 64 || !MessageDigest.isEqual(
                expectedSha.toByteArray(Charsets.US_ASCII),
                actualSha.toByteArray(Charsets.US_ASCII),
            )
        ) {
            throw SecurityException("SNAPSHOT_KV_DIGEST_MISMATCH")
        }
        return result
    }

    private fun computeCanonicalKvSha256(sortedKv: Map<String, String>): String {
        val md = MessageDigest.getInstance("SHA-256")
        for ((k, v) in sortedKv) {
            val kb = k.toByteArray(Charsets.UTF_8)
            val vb = v.toByteArray(Charsets.UTF_8)
            md.update(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(kb.size).array())
            md.update(kb)
            md.update(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(vb.size).array())
            md.update(vb)
        }
        return md.digest().joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
    }

    private fun utf8CodePointCount(bytes: ByteArray): Int {
        var count = 0
        for (b in bytes) {
            if ((b.toInt() and 0xC0) != 0x80) {
                count++
            }
        }
        return count
    }

    /** Seals `.cdsave` using the stateless Rust Argon2id + Dual-AEAD JNI entrypoint. */
    fun sealWithNativeCore(entryId: String, passphrase: ByteArray, kv: Map<String, String>): ByteArray {
        require(passphrase.size >= MIN_PASSPHRASE_CHARS && utf8CodePointCount(passphrase) >= MIN_PASSPHRASE_CHARS) {
            "パスフレーズは 8 文字以上必要です"
        }
        check(PassNativeBridge.isAvailable) {
            "ネイティブ暗号コア (libpass_core.so) が利用できないため .cdsave 封印を中止しました (Fail-Close)"
        }
        val payload = packPayload(entryId, kv)
        return try {
            val framed = PassNativeBridge.nativeCashDriveSealSnapshot(entryId, passphrase, payload)
            PassNative.unwrap(framed)
        } finally {
            payload.fill(0)
        }
    }

    /** Opens `.cdsave` via Rust Argon2id + Dual-AEAD after header quarantine has passed. */
    fun openWithNativeCore(expectedEntryId: String, passphrase: ByteArray, container: ByteArray): Map<String, String> {
        if (!CashDriveGatePolicy.isValidEntryId(expectedEntryId)) {
            throw SecurityException("SNAPSHOT_EXPECTED_ENTRY_ID_INVALID")
        }
        val inspect = inspectContainerHeader(container)
        if (!inspect.valid) {
            throw SecurityException("SNAPSHOT_HEADER_REJECTED:${inspect.error}")
        }
        if (inspect.entryId != expectedEntryId) {
            throw SecurityException("SNAPSHOT_ENTRY_ID_MISMATCH")
        }
        check(PassNativeBridge.isAvailable) {
            "ネイティブ暗号コア (libpass_core.so) が利用できないため .cdsave 復号を中止しました (Fail-Close)"
        }
        val framed = PassNativeBridge.nativeCashDriveOpenSnapshot(expectedEntryId, passphrase, container)
        val compressed = PassNative.unwrap(framed)
        return try {
            unpackPayloadBounded(compressed, inspect.entryId)
        } finally {
            compressed.fill(0)
        }
    }
}
