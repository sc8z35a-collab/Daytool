package io.github.sc8z35a.daytool.itizu

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import io.github.sc8z35a.daytool.pass.internal.ClockReading
import io.github.sc8z35a.daytool.security.TeppekiCrypto
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import android.util.Base64
import java.security.spec.ECGenParameterSpec
import java.util.Locale
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Idea #2: Cryptographic Commit-and-Reveal "一途 (Itizu)" Season Permutation & Merkle Proof Engine.
 * At Season start, generates a CSPRNG Fisher-Yates permutation of all rural Aichi spots with
 * per-index 32-byte salts and commits the whole season schedule into a single SHA-256 Merkle root.
 */
object ItizuCommitRevealEngine {
    data class SeasonCommitmentItem(
        val index: Int,
        val spotId: String,
        val saltHex: String,
    )

    data class MerkleProofStep(
        val siblingHashHex: String,
        val isRightSibling: Boolean,
    )

    data class SeasonScheduleCommitment(
        val season: Int,
        val merkleRootHex: String,
        val items: List<SeasonCommitmentItem>,
    )

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(Locale.ROOT, it) }

    fun leafHashHex(season: Int, index: Int, spotId: String, saltHex: String): String {
        require(!spotId.contains('|') && !saltHex.contains('|')) { "Delimiter '|' not allowed in commitment fields" }
        val domain = "ITIZU-COMMIT-LEAF-V1|$season|$index|$spotId|$saltHex"
        return sha256(domain.toByteArray(Charsets.UTF_8)).toHex()
    }

    private fun nodeHashHex(leftHex: String, rightHex: String): String {
        require(!leftHex.contains('|') && !rightHex.contains('|')) { "Delimiter '|' not allowed in Merkle node hash" }
        val domain = "ITIZU-COMMIT-NODE-V1|$leftHex|$rightHex"
        return sha256(domain.toByteArray(Charsets.UTF_8)).toHex()
    }

    fun generateSeasonCommitment(
        season: Int,
        spotIds: List<String>,
        rng: SecureRandom = SecureRandom(),
    ): SeasonScheduleCommitment {
        require(spotIds.isNotEmpty()) { "spotIds must not be empty" }
        require(spotIds.none { it.contains('|') }) { "spotIds must not contain '|'" }
        val shuffled = spotIds.toMutableList()
        // Cryptographic Fisher-Yates shuffle
        for (i in shuffled.size - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = shuffled[i]
            shuffled[i] = shuffled[j]
            shuffled[j] = tmp
        }
        val items = shuffled.mapIndexed { idx, sid ->
            val salt = ByteArray(32)
            try {
                rng.nextBytes(salt)
                SeasonCommitmentItem(index = idx, spotId = sid, saltHex = salt.toHex())
            } finally {
                salt.fill(0)
            }
        }
        val root = computeRoot(season, items)
        return SeasonScheduleCommitment(season = season, merkleRootHex = root, items = items)
    }

    fun computeRoot(season: Int, items: List<SeasonCommitmentItem>): String {
        require(items.isNotEmpty())
        var level = items.map { leafHashHex(season, it.index, it.spotId, it.saltHex) }
        while (level.size > 1) {
            val next = ArrayList<String>((level.size + 1) / 2)
            var i = 0
            while (i < level.size) {
                val left = level[i]
                val right = if (i + 1 < level.size) level[i + 1] else left
                next.add(nodeHashHex(left, right))
                i += 2
            }
            level = next
        }
        return level[0]
    }

    fun generateMerkleProof(
        season: Int,
        items: List<SeasonCommitmentItem>,
        targetIndex: Int,
    ): List<MerkleProofStep> {
        require(targetIndex in items.indices)
        for (i in items.indices) {
            require(items[i].index == i) { "Commitment items must have sequential index matching position $i" }
        }
        val proof = mutableListOf<MerkleProofStep>()
        var level = items.map { leafHashHex(season, it.index, it.spotId, it.saltHex) }
        var idx = targetIndex
        while (level.size > 1) {
            val isRight = (idx % 2 == 1)
            val siblingIdx = if (isRight) idx - 1 else (if (idx + 1 < level.size) idx + 1 else idx)
            proof.add(
                MerkleProofStep(
                    siblingHashHex = level[siblingIdx],
                    isRightSibling = !isRight,
                ),
            )
            val next = ArrayList<String>((level.size + 1) / 2)
            var i = 0
            while (i < level.size) {
                val left = level[i]
                val right = if (i + 1 < level.size) level[i + 1] else left
                next.add(nodeHashHex(left, right))
                i += 2
            }
            level = next
            idx /= 2
        }
        return proof
    }

    fun verifyMerkleProof(
        season: Int,
        index: Int,
        spotId: String,
        saltHex: String,
        proof: List<MerkleProofStep>,
        expectedRootHex: String,
    ): Boolean {
        if (index < 0 || proof.size > 31) return false
        if (spotId.contains('|') || saltHex.contains('|')) return false
        var current = leafHashHex(season, index, spotId, saltHex)
        var remIdx = index
        for (step in proof) {
            if (step.siblingHashHex.contains('|')) return false
            val expectedIsRightSibling = (remIdx and 1) == 0
            if (step.isRightSibling != expectedIsRightSibling) return false
            current = if (step.isRightSibling) {
                nodeHashHex(current, step.siblingHashHex)
            } else {
                nodeHashHex(step.siblingHashHex, current)
            }
            remIdx = remIdx ushr 1
        }
        if (remIdx != 0) return false
        return MessageDigest.isEqual(
            current.lowercase(Locale.ROOT).toByteArray(Charsets.UTF_8),
            expectedRootHex.lowercase(Locale.ROOT).toByteArray(Charsets.UTF_8),
        )
    }
}

/**
 * Q3:A + Idea #4: SHA-512 tamper-evident arrival log chain + Zero-Coordinate Arrival Proof builder.
 */
object ItizuHashChainAndProof {
    const val GENESIS_HASH_SHA512 =
        "0000000000000000000000000000000000000000000000000000000000000000" +
            "0000000000000000000000000000000000000000000000000000000000000000"

    fun computeEntrySha512(prevSha512: String, canonicalPayloadJson: String): String {
        require(!prevSha512.contains('|')) { "prevSha512 must not contain delimiter '|'" }
        val md = MessageDigest.getInstance("SHA-512")
        md.update("ITIZU-ARRIVAL-CHAIN-V1|".toByteArray(Charsets.UTF_8))
        md.update(prevSha512.lowercase(Locale.ROOT).toByteArray(Charsets.UTF_8))
        md.update("|".toByteArray(Charsets.UTF_8))
        md.update(canonicalPayloadJson.toByteArray(Charsets.UTF_8))
        return md.digest().joinToString("") { "%02x".format(Locale.ROOT, it) }
    }

    /**
     * Idea #4: Builds a coordinate-free, home-privacy-preserving Arrival Proof JSON containing
     * zero latitude/longitude, zero start coords, zero GPX points, and only year-month granularity.
     */
    fun buildZeroCoordinateProofJson(
        spotId: String,
        spotName: String,
        municipality: String,
        areaGroup: String,
        season: Int,
        completionNumber: Int,
        arrivedYearMonth: String,
        offlineGnssMode: Boolean,
        l5Verified: Boolean,
        qzssVerified: Boolean,
        seasonCommitRoot: String,
        merkleProofJson: String,
        prevChainSha512: String,
        entrySha512: String,
        ecdsaSignatureBase64: String,
        publicKeySpkiBase64: String,
    ): String {
        val obj = JSONObject().apply {
            put("schema", "country_itizu_zero_coord_proof_v1")
            put("prefecture", "Aichi")
            put("spotId", spotId)
            put("spotName", spotName)
            put("municipality", municipality)
            put("areaGroup", areaGroup)
            put("season", season)
            put("completionNumber", completionNumber)
            put("arrivedYearMonth", arrivedYearMonth)
            put("offlineGnssUnlock", offlineGnssMode)
            put("dualFrequencyL5Verified", l5Verified)
            put("qzssVerified", qzssVerified)
            put("seasonCommitRoot", seasonCommitRoot)
            put("merkleProof", runCatching { JSONArray(merkleProofJson) }.getOrElse { JSONArray() })
            put("prevEntrySha512", prevChainSha512)
            put("entrySha512", entrySha512)
            put("signatureAlgorithm", "ECDSA-P256-SHA256")
            put("signatureBase64", ecdsaSignatureBase64)
            put("publicKeySpkiBase64", publicKeySpkiBase64)
        }
        return obj.toString(2)
    }
}

/**
 * Pure-Kotlin Dual-Redundant Anti-Reset State Reconciliation Policy (Q1:A + Q3:A + Q17:A).
 */
data class ItizuAnchorSnapshot(
    val stateSeq: Long = 0L,
    val isLocked: Boolean = false,
    val tamperHalted: Boolean = false,
    val tamperReason: String = "",
    val missionId: String = "",
    val season: Int = 1,
    val seasonCommitRoot: String = "",
    val spotIndex: Int = 0,
    val spotId: String = "",
    val spotName: String = "",
    val municipality: String = "",
    val areaGroup: String = "",
    val targetLat: Double = 0.0,
    val targetLon: Double = 0.0,
    val drawnAtUtcMs: Long = 0L,
    val drawnElapsedMs: Long = 0L,
    val drawnBootCount: Int = -1,
    val chainHeadSeq: Long = 0L,
    val chainHeadSha512: String = ItizuHashChainAndProof.GENESIS_HASH_SHA512,
    val lastElapsedMs: Long = 0L,
    val lastBootCount: Int = -1,
)

enum class ItizuAnchorReadStatus { OK, MISSING, INVALID }

enum class ItizuReconcileAction {
    FRESH_INITIAL,
    CONSISTENT,
    HEAL_DB_FROM_SEAL,
    HEAL_SEAL_FROM_DB,
    TAMPER_HALT,
}

data class ItizuReconcileResult(
    val action: ItizuReconcileAction,
    val authoritative: ItizuAnchorSnapshot,
    val auditCode: String?,
    val detail: String,
)

object ItizuDualAnchorPolicy {
    fun clockRolledBack(state: ItizuAnchorSnapshot, now: ClockReading): Boolean {
        val nowBoot = now.bootCount ?: return false
        if (state.lastBootCount < 0) return false
        if (nowBoot < state.lastBootCount) return true
        return nowBoot == state.lastBootCount && now.elapsedMs + 1_000L < state.lastElapsedMs
    }

    private fun preservedBootCount(state: ItizuAnchorSnapshot, now: ClockReading): Int =
        now.bootCount ?: state.lastBootCount

    private fun coreStateDiverged(db: ItizuAnchorSnapshot, seal: ItizuAnchorSnapshot): Boolean =
        db.isLocked != seal.isLocked ||
            db.missionId != seal.missionId ||
            db.spotId != seal.spotId ||
            db.season != seal.season ||
            db.seasonCommitRoot != seal.seasonCommitRoot ||
            db.spotIndex != seal.spotIndex ||
            db.chainHeadSeq != seal.chainHeadSeq ||
            db.chainHeadSha512 != seal.chainHeadSha512 ||
            db.targetLat.toBits() != seal.targetLat.toBits() ||
            db.targetLon.toBits() != seal.targetLon.toBits()

    fun reconcile(
        dbStatus: ItizuAnchorReadStatus,
        dbState: ItizuAnchorSnapshot?,
        sealStatus: ItizuAnchorReadStatus,
        sealState: ItizuAnchorSnapshot?,
        now: ClockReading,
    ): ItizuReconcileResult {
        val effectiveDbStatus = if (dbStatus == ItizuAnchorReadStatus.OK && dbState == null) {
            ItizuAnchorReadStatus.INVALID
        } else {
            dbStatus
        }
        val effectiveSealStatus = if (sealStatus == ItizuAnchorReadStatus.OK && sealState == null) {
            ItizuAnchorReadStatus.INVALID
        } else {
            sealStatus
        }

        // Both missing -> clean first-time launch before any mission has ever been committed.
        if (effectiveDbStatus == ItizuAnchorReadStatus.MISSING && effectiveSealStatus == ItizuAnchorReadStatus.MISSING) {
            return ItizuReconcileResult(
                action = ItizuReconcileAction.FRESH_INITIAL,
                authoritative = ItizuAnchorSnapshot(
                    lastElapsedMs = now.elapsedMs,
                    lastBootCount = now.bootCount ?: -1,
                ),
                auditCode = null,
                detail = "fresh_start",
            )
        }

        // Both invalid -> strict Fail-Close halt.
        if (effectiveDbStatus != ItizuAnchorReadStatus.OK && effectiveSealStatus != ItizuAnchorReadStatus.OK) {
            return ItizuReconcileResult(
                action = ItizuReconcileAction.TAMPER_HALT,
                authoritative = ItizuAnchorSnapshot(
                    tamperHalted = true,
                    tamperReason = "dual_anchor_invalid",
                    lastElapsedMs = now.elapsedMs,
                    lastBootCount = now.bootCount ?: -1,
                ),
                auditCode = "ITIZU_TAMPER_HALT",
                detail = "both_db_and_seal_invalid_or_missing_after_init",
            )
        }

        // Single-side survival: recover DB from the verified intact hardware seal (never reset an active lock!)
        if (effectiveSealStatus == ItizuAnchorReadStatus.OK && sealState != null && effectiveDbStatus != ItizuAnchorReadStatus.OK) {
            if (sealState.tamperHalted || clockRolledBack(sealState, now)) {
                return halt(sealState, now, "seal_clock_rollback_or_halted")
            }
            return ItizuReconcileResult(
                action = ItizuReconcileAction.HEAL_DB_FROM_SEAL,
                authoritative = sealState.copy(
                    lastElapsedMs = now.elapsedMs,
                    lastBootCount = preservedBootCount(sealState, now),
                ),
                auditCode = "ITIZU_ROLLBACK_BLOCKED",
                detail = "db_missing_or_invalid_restored_from_hardware_seal",
            )
        }

        // Hardware seal HMAC/format failure is active tampering -> fail-closed TAMPER_HALT.
        // Only a genuinely MISSING seal may be rebuilt from DB.
        if (effectiveDbStatus == ItizuAnchorReadStatus.OK && dbState != null && effectiveSealStatus != ItizuAnchorReadStatus.OK) {
            if (effectiveSealStatus == ItizuAnchorReadStatus.INVALID) {
                return halt(dbState, now, "hardware_seal_invalid_tamper")
            }
            if (dbState.tamperHalted || clockRolledBack(dbState, now)) {
                return halt(dbState, now, "db_clock_rollback_or_halted")
            }
            return ItizuReconcileResult(
                action = ItizuReconcileAction.HEAL_SEAL_FROM_DB,
                authoritative = dbState.copy(
                    lastElapsedMs = now.elapsedMs,
                    lastBootCount = preservedBootCount(dbState, now),
                ),
                auditCode = "ITIZU_ANCHOR_HEALED",
                detail = "seal_missing_rebuilt_from_verified_db",
            )
        }

        // Both OK: compare monotonic stateSeq and verify clock integrity
        val db = dbState!!
        val seal = sealState!!
        if (db.tamperHalted || seal.tamperHalted) {
            return halt(if (seal.stateSeq >= db.stateSeq) seal else db, now, "persisted_tamper_halt")
        }
        if (clockRolledBack(db, now) || clockRolledBack(seal, now)) {
            return halt(if (seal.stateSeq >= db.stateSeq) seal else db, now, "monotonic_clock_rollback")
        }

        return when {
            seal.stateSeq > db.stateSeq -> ItizuReconcileResult(
                action = ItizuReconcileAction.HEAL_DB_FROM_SEAL,
                authoritative = seal.copy(
                    lastElapsedMs = now.elapsedMs,
                    lastBootCount = preservedBootCount(seal, now),
                ),
                auditCode = "ITIZU_ROLLBACK_BLOCKED",
                detail = "stale_db_seq_${db.stateSeq}_behind_seal_${seal.stateSeq}",
            )
            db.stateSeq > seal.stateSeq -> ItizuReconcileResult(
                action = ItizuReconcileAction.HEAL_SEAL_FROM_DB,
                authoritative = db.copy(
                    lastElapsedMs = now.elapsedMs,
                    lastBootCount = preservedBootCount(db, now),
                ),
                auditCode = "ITIZU_ANCHOR_HEALED",
                detail = "stale_seal_seq_${seal.stateSeq}_behind_db_${db.stateSeq}",
            )
            // Equal stateSeq MUST agree on lock state, missionId, spotId, season/root, coords, and chain head!
            coreStateDiverged(db, seal) -> {
                halt(seal, now, "equal_seq_state_divergence")
            }
            else -> ItizuReconcileResult(
                action = ItizuReconcileAction.CONSISTENT,
                authoritative = seal.copy(
                    lastElapsedMs = now.elapsedMs,
                    lastBootCount = preservedBootCount(seal, now),
                ),
                auditCode = null,
                detail = "dual_anchor_verified",
            )
        }
    }

    private fun halt(base: ItizuAnchorSnapshot, now: ClockReading, reason: String): ItizuReconcileResult =
        ItizuReconcileResult(
            action = ItizuReconcileAction.TAMPER_HALT,
            authoritative = base.copy(
                tamperHalted = true,
                tamperReason = reason,
                lastElapsedMs = now.elapsedMs,
                lastBootCount = preservedBootCount(base, now),
            ),
            auditCode = "ITIZU_TAMPER_HALT",
            detail = reason,
        )
}

/**
 * Hardware-backed Android Keystore manager for Country Itizu (StrongBox first, TEE fallback).
 * Intentionally sets `unlockedDeviceRequired = false` so background cycling FGS can seal an
 * arrival immediately while the phone screen is locked in a pocket.
 */
class ItizuKeystoreManager {
    companion object {
        const val STATE_SEAL_ALIAS = "itizu_state_seal_v1"
        const val LOG_SIGN_ALIAS = "itizu_log_sign_v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private val keystoreLock = Any()
        private val SEAL_DOMAIN = "ITIZU-STATE-SEAL-V1".toByteArray(Charsets.UTF_8)
    }

    private fun ks(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun ensureKeys(): String = synchronized(keystoreLock) {
        val store = ks()
        if (!store.containsAlias(STATE_SEAL_ALIAS)) generateHmac(STATE_SEAL_ALIAS)
        if (!store.containsAlias(LOG_SIGN_ALIAS)) generateEc(LOG_SIGN_ALIAS)
        protectionLabel()
    }

    private fun <T> withStrongBoxFallback(build: (Boolean) -> T): T {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return build(true)
            } catch (_: Exception) {}
        }
        return build(false)
    }

    private fun generateHmac(alias: String) {
        withStrongBoxFallback { strongBox ->
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
            val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && strongBox) {
                b.setIsStrongBoxBacked(true)
            }
            gen.init(b.build())
            gen.generateKey()
        }
    }

    private fun generateEc(alias: String) {
        withStrongBoxFallback { strongBox ->
            val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && strongBox) {
                b.setIsStrongBoxBacked(true)
            }
            gen.initialize(b.build())
            gen.generateKeyPair()
        }
    }

    fun seal(data: ByteArray): ByteArray = synchronized(keystoreLock) {
        val key = ks().getKey(STATE_SEAL_ALIAS, null) as? SecretKey ?: error("missing $STATE_SEAL_ALIAS")
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        mac.update(SEAL_DOMAIN)
        mac.update(data)
        mac.doFinal()
    }

    fun verifySeal(data: ByteArray, expectedMac: ByteArray): Boolean {
        var computed: ByteArray? = null
        return try {
            computed = seal(data)
            MessageDigest.isEqual(computed, expectedMac)
        } catch (_: Exception) {
            false
        } finally {
            computed?.fill(0)
        }
    }

    fun signEcdsaP256Base64(message: ByteArray): String = synchronized(keystoreLock) {
        val key = ks().getKey(LOG_SIGN_ALIAS, null) as? PrivateKey ?: error("missing $LOG_SIGN_ALIAS")
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(message)
            sign()
        }
        val raw64 = TeppekiCrypto.derSignatureToP1363(der)
        Base64.encodeToString(raw64, Base64.NO_WRAP)
    }

    fun publicKeySpkiBase64(): String = synchronized(keystoreLock) {
        val spki = ks().getCertificate(LOG_SIGN_ALIAS)?.publicKey?.encoded ?: ByteArray(0)
        Base64.encodeToString(spki, Base64.NO_WRAP)
    }

    fun protectionLabel(): String = synchronized(keystoreLock) {
        try {
            val key = ks().getKey(STATE_SEAL_ALIAS, null) as? SecretKey ?: return "未作成"
            val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox HSM"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "TEE ハードウェア保護"
                    else -> "ソフトウェア保護"
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "TEE ハードウェア保護" else "ソフトウェア保護"
            }
        } catch (_: Exception) {
            "AndroidKeyStore"
        }
    }
}

/**
 * Independent hardware-sealed anchor file (`filesDir/itizu_vault/itizu_state.seal`)
 * surviving DB deletion/rollback, abrupt task kill, force-stop, and device reboot.
 */
class ItizuAnchorFileStore(
    private val dir: File,
    private val keys: ItizuKeystoreManager,
) {
    companion object {
        private const val MAX_ANCHOR_BYTES = 1024 * 1024 // 1 MiB
        private val storeLock = Any()

        private fun readBounded(file: File, maxBytes: Int): ByteArray? {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && Files.isSymbolicLink(file.toPath())) {
                return null
            }
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            FileInputStream(file).use { fis ->
                while (true) {
                    val n = fis.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                    if (total > maxBytes) {
                        buf.fill(0)
                        return null
                    }
                    out.write(buf, 0, n)
                }
            }
            buf.fill(0)
            return out.toByteArray()
        }

        private fun fsyncDirectoryBestEffort(directory: File) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            runCatching {
                FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { ch ->
                    ch.force(true)
                }
            }
        }
    }

    private val sealFile get() = File(dir, "itizu_state.seal")

    fun read(): Pair<ItizuAnchorReadStatus, ItizuAnchorSnapshot?> = synchronized(storeLock) {
        val f = sealFile
        if (!f.exists()) return ItizuAnchorReadStatus.MISSING to null
        var raw: ByteArray? = null
        var body: ByteArray? = null
        var mac: ByteArray? = null
        return try {
            val fileLen = f.length()
            if (fileLen < 38L || fileLen > MAX_ANCHOR_BYTES) return ItizuAnchorReadStatus.INVALID to null
            raw = readBounded(f, MAX_ANCHOR_BYTES) ?: return ItizuAnchorReadStatus.INVALID to null
            if (raw.size < 4 + 2 + 32 || raw.size > MAX_ANCHOR_BYTES) return ItizuAnchorReadStatus.INVALID to null
            val len = ByteBuffer.wrap(raw, 0, 4).int
            if (len !in 2..(raw.size - 36)) return ItizuAnchorReadStatus.INVALID to null
            body = raw.copyOfRange(4, 4 + len)
            mac = raw.copyOfRange(4 + len, raw.size)
            if (mac.size != 32 || !keys.verifySeal(body, mac)) {
                ItizuAnchorReadStatus.INVALID to null
            } else {
                ItizuAnchorReadStatus.OK to decode(JSONObject(String(body, Charsets.UTF_8)))
            }
        } catch (_: Exception) {
            ItizuAnchorReadStatus.INVALID to null
        } finally {
            raw?.fill(0)
            body?.fill(0)
            mac?.fill(0)
        }
    }

    fun write(snapshot: ItizuAnchorSnapshot): Pair<String, String> = synchronized(storeLock) {
        if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
            throw IOException("Failed to create anchor directory")
        }
        val target = sealFile
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && Files.isSymbolicLink(target.toPath())) {
            throw IOException("Refusing to write through symbolic link anchor")
        }
        var body: ByteArray? = null
        var mac: ByteArray? = null
        val tmp = File(dir, "itizu_state.seal.${System.nanoTime()}.tmp")
        try {
            body = encode(snapshot).toString().toByteArray(Charsets.UTF_8)
            mac = keys.seal(body)
            val ecdsaSig = keys.signEcdsaP256Base64(body)
            FileOutputStream(tmp).use { out ->
                out.write(ByteBuffer.allocate(4).putInt(body.size).array())
                out.write(body)
                out.write(mac)
                out.fd.sync()
            }
            var moved = false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                moved = runCatching {
                    Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE,
                    )
                    true
                }.getOrDefault(false)
            }
            if (!moved && !tmp.renameTo(target)) {
                val backup = File(dir, "itizu_state.seal.${System.nanoTime()}.bak")
                val movedOld = target.exists() && target.renameTo(backup)
                if (tmp.renameTo(target)) {
                    if (movedOld) backup.delete()
                } else {
                    if (movedOld) backup.renameTo(target)
                    throw IOException("Failed to atomically persist itizu_state.seal")
                }
            }
            fsyncDirectoryBestEffort(dir)
            val macHex = mac.joinToString("") { "%02x".format(Locale.ROOT, it) }
            return macHex to ecdsaSig
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        } finally {
            body?.fill(0)
            mac?.fill(0)
        }
    }

    private fun encode(s: ItizuAnchorSnapshot): JSONObject = JSONObject().apply {
        put("v", 1)
        put("stateSeq", s.stateSeq)
        put("isLocked", s.isLocked)
        put("tamperHalted", s.tamperHalted)
        put("tamperReason", s.tamperReason)
        put("missionId", s.missionId)
        put("season", s.season)
        put("seasonCommitRoot", s.seasonCommitRoot)
        put("spotIndex", s.spotIndex)
        put("spotId", s.spotId)
        put("spotName", s.spotName)
        put("municipality", s.municipality)
        put("areaGroup", s.areaGroup)
        put("targetLat", if (s.targetLat.isFinite()) s.targetLat else 0.0)
        put("targetLon", if (s.targetLon.isFinite()) s.targetLon else 0.0)
        put("drawnAtUtcMs", s.drawnAtUtcMs)
        put("drawnElapsedMs", s.drawnElapsedMs)
        put("drawnBootCount", s.drawnBootCount)
        put("chainHeadSeq", s.chainHeadSeq)
        put("chainHeadSha512", s.chainHeadSha512)
        put("lastElapsedMs", s.lastElapsedMs)
        put("lastBootCount", s.lastBootCount)
    }

    private fun decode(o: JSONObject): ItizuAnchorSnapshot = ItizuAnchorSnapshot(
        stateSeq = o.optLong("stateSeq"),
        isLocked = o.optBoolean("isLocked"),
        tamperHalted = o.optBoolean("tamperHalted"),
        tamperReason = o.optString("tamperReason"),
        missionId = o.optString("missionId"),
        season = o.optInt("season", 1),
        seasonCommitRoot = o.optString("seasonCommitRoot"),
        spotIndex = o.optInt("spotIndex"),
        spotId = o.optString("spotId"),
        spotName = o.optString("spotName"),
        municipality = o.optString("municipality"),
        areaGroup = o.optString("areaGroup"),
        targetLat = o.optDouble("targetLat", 0.0).takeIf { it.isFinite() } ?: 0.0,
        targetLon = o.optDouble("targetLon", 0.0).takeIf { it.isFinite() } ?: 0.0,
        drawnAtUtcMs = o.optLong("drawnAtUtcMs"),
        drawnElapsedMs = o.optLong("drawnElapsedMs"),
        drawnBootCount = o.optInt("drawnBootCount", -1),
        chainHeadSeq = o.optLong("chainHeadSeq"),
        chainHeadSha512 = o.optString("chainHeadSha512", ItizuHashChainAndProof.GENESIS_HASH_SHA512),
        lastElapsedMs = o.optLong("lastElapsedMs"),
        lastBootCount = o.optInt("lastBootCount", -1),
    )
}
