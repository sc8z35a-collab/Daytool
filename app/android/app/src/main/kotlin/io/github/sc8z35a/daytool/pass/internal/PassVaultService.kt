package io.github.sc8z35a.daytool.pass.internal

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import io.github.sc8z35a.daytool.BuildConfig
import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import io.github.sc8z35a.daytool.pass.jni.PassNativeException
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom

/**
 * Orchestrates the vault on the Kotlin side: hardware keys, sealed state, monotonic
 * lockout, strict gate, engraved log and the native core. All methods are blocking: the
 * channel handler calls them on its serial worker thread.
 */
class PassVaultService(private val context: Context, private val securityEngine: SecurityEngine) {

    companion object {
        const val VAULT_PASSWORD = "パスワード格納"
        const val VAULT_MEDIA = "メディア格納"
        private const val RECOVERY_KDF_MIB = 64
    }

    val dir = File(context.filesDir, "pass_vault")
    val keys = PassKeystoreManager()
    private val stateStore = PassStateStore(dir, keys)
    private val clock = PassMonotonicClock(context)
    private val headerFile = File(dir, "vault_header.bin")

    @Volatile
    var unlocked = false
        private set

    @Volatile
    var viaRecovery = false
        private set

    /** Set by the channel handler: instant lock after repeated failed re-authentication. */
    var onReauthLockout: () -> Unit = {}

    private var initialized = false

    private val revocations: Set<String> by lazy {
        try {
            context.assets.open("pass/attestation_revoked_serials.txt").use {
                PassStrictGate.parseRevocationSnapshot(it.readBytes().toString(Charsets.UTF_8))
            }
        } catch (_: Throwable) {
            emptySet()
        }
    }

    fun nativeAvailable(): Boolean = PassNativeBridge.isAvailable

    @Synchronized
    private fun ensureInit() {
        if (initialized || !nativeAvailable()) return
        dir.mkdirs()
        PassNative.json("init", JSONObject().put("vaultDir", dir.path))
        initialized = true
    }

    fun vaultExists(): Boolean = headerFile.exists()

    private fun wipe(vararg arrays: ByteArray?) {
        for (a in arrays) a?.fill(0)
    }

    private fun randomBytes(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }

    private fun versionCode(): Long = try {
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else @Suppress("DEPRECATION") info.versionCode.toLong()
    } catch (_: Throwable) {
        0L
    }

    // ---------------------------------------------------------------------------------
    // state
    // ---------------------------------------------------------------------------------

    /** Reads the sealed state; a missing / broken seal of an existing vault is tampering. */
    private fun loadState(): PassState {
        val (status, st) = stateStore.read()
        if (!vaultExists()) return st
        return when (status) {
            PassStateStore.ReadStatus.OK -> st
            PassStateStore.ReadStatus.MISSING -> haltState(st, "状態封印ファイルが削除されています")
            PassStateStore.ReadStatus.INVALID -> haltState(st, "状態封印ファイルの改ざん（ハードウェア HMAC 不一致）")
        }
    }

    private fun haltState(st: PassState, reason: String): PassState {
        // Keep a conservative lockout floor: whoever removed the state also removed it.
        val halted = st.copy(tamperHalted = true, tamperReason = reason)
        try {
            stateStore.write(halted)
        } catch (_: Throwable) {}
        engrave("AUDIT_TAMPER_DETECTED", "PASS", reason)
        return halted
    }

    private fun saveState(st: PassState) = stateStore.write(st)

    // ---------------------------------------------------------------------------------
    // gate & status (Secua Z2 / TEPPEKI L21 native enforcement)
    // ---------------------------------------------------------------------------------

    @Volatile
    private var lastGateAllowed = false

    @Volatile
    private var lastGateElapsedMs = 0L

    @Volatile
    private var lastGateReasons: List<String> = emptyList()

    private val gateTtlMs = 120_000L

    /**
     * Native control-plane gate enforcement: even if the Dart UI is bypassed or hooked,
     * [createVault] and [unlock] refuse to execute unless [runGate] succeeded recently.
     */
    private fun requireGatePassed() {
        val nowElapsed = android.os.SystemClock.elapsedRealtime()
        if (!lastGateAllowed || nowElapsed - lastGateElapsedMs > gateTtlMs) {
            runGate()
        }
        if (!lastGateAllowed) {
            val detail = lastGateReasons.firstOrNull() ?: "PASS 厳格ゲートを通過していません"
            throw PassNativeException("gate_blocked", detail)
        }
    }

    fun runGate(): Map<String, Any> {
        val nativeErrors = mutableListOf<String>()
        val snap = try {
            securityEngine.inspectDetailedSnapshot()
        } catch (t: Throwable) {
            nativeErrors += "security_snapshot_failed:${t.javaClass.simpleName}"
            null
        }
        val native = if (nativeAvailable()) {
            try {
                val raw = PassNativeBridge.nativeRunAntiTamper(context.applicationInfo.sourceDir ?: "", !BuildConfig.DEBUG)
                if (raw.isBlank()) {
                    nativeErrors += "native_empty_response"
                    JSONObject()
                } else {
                    JSONObject(raw)
                }
            } catch (t: Throwable) {
                nativeErrors += "native_exception:${t.javaClass.simpleName}"
                JSONObject()
            }
        } else {
            JSONObject()
        }
        fun list(key: String): List<String> = native.optJSONArray(key)?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()
        nativeErrors += list("errors").filter { it.isNotBlank() }

        var fingerprintChanged = false
        val fp = native.optString("apkFingerprint", "")
        if (snap != null && fp.isNotEmpty() && vaultExists() && stateStore.exists()) {
            val st = loadState()
            val vc = versionCode()
            when {
                st.apkFingerprint.isEmpty() ->
                    runCatching { saveState(st.copy(apkFingerprint = fp, apkVersionCode = vc)) }
                // Only accept a new APK fingerprint on a strictly monotonic version upgrade
                // that also passed L2/L3 signing-pin & APK integrity checks (prevents TOFU bypass).
                vc > st.apkVersionCode && !snap.apkTampered ->
                    runCatching { saveState(st.copy(apkFingerprint = fp, apkVersionCode = vc)) }
                st.apkFingerprint != fp || vc < st.apkVersionCode ->
                    fingerprintChanged = true
            }
        }
        val facts = GateFacts(
            isDebugBuild = BuildConfig.DEBUG,
            apkTampered = snap?.apkTampered ?: true,
            apkTamperDetail = snap?.apkTamperDetail ?: "security_snapshot_unavailable",
            apkFingerprintChanged = fingerprintChanged,
            debuggerAttached = snap?.debuggerAttached ?: false,
            tracerPid = maxOf((snap?.tracerPid ?: 0).toLong(), native.optLong("tracerPid", 0)),
            usbDebugging = snap?.usbDebugging ?: false,
            wirelessDebugging = snap?.wirelessDebugging ?: false,
            hookDetected = snap?.hookDetected ?: false,
            hookDetail = snap?.hookDetail ?: "",
            nativeHookHits = list("hookHits"),
            nativeSuspiciousThreads = list("suspiciousThreads"),
            rootDetected = snap?.rootDetected ?: false,
            rootDetail = snap?.rootDetail ?: "",
            nativeRootHits = list("rootHits"),
            selinuxPermissive = snap?.selinuxPermissive ?: false,
            emulator = snap?.emulator ?: false,
            bootloaderUnlocked = snap?.bootloaderUnlocked ?: false,
            attestationAvailable = snap?.attestationAvailable ?: false,
            attestedBootState = snap?.attestedBootState ?: "UNKNOWN",
            attestationRevoked = (snap?.attestationRevoked ?: false) || PassStrictGate.isRevoked(snap?.attestationSerials ?: emptyList(), revocations),
            attestationTrustFailed = snap?.attestationTrustFailed ?: true,
            attestationTrustDetail = snap?.attestationTrustDetail ?: "security_snapshot_unavailable",
            deviceSecure = snap?.deviceSecure ?: false,
            nativeAvailable = nativeAvailable(),
            nativeAntiTamperErrors = nativeErrors,
        )
        val res = PassStrictGate.evaluate(facts)
        lastGateAllowed = res.allowed
        lastGateElapsedMs = if (res.allowed) android.os.SystemClock.elapsedRealtime() else 0L
        lastGateReasons = res.reasons
        return mapOf(
            "allowed" to res.allowed,
            "reasons" to res.reasons,
            "warnings" to res.warnings,
            "directSyscalls" to native.optBoolean("directSyscalls", false),
            "dumpableDisabled" to native.optBoolean("dumpableDisabled", false),
            "revocationEntries" to revocations.size,
        )
    }

    fun status(): Map<String, Any?> {
        val available = nativeAvailable()
        if (available) ensureInit()
        val exists = vaultExists()
        val level = keys.protectionLevel()
        if (!exists || !available) {
            return mapOf(
                "nativeAvailable" to available,
                "nativeError" to PassNativeBridge.loadError,
                "nativeVersion" to if (available) PassNativeBridge.nativeVersion() else "",
                "vaultExists" to exists,
                "unlocked" to false,
                "lockoutRemainingMs" to 0L,
                "failCount" to 0,
                "tamperHalted" to false,
                "tamperReason" to "",
                "protectionLevel" to level.label,
                "strongBox" to level.strongBox,
                "backPracticeDone" to false,
            )
        }
        var st = loadState()
        val now = clock.now()
        if (!st.tamperHalted && LockoutPolicy.clockRolledBack(st.lockout, now)) {
            st = haltState(st, "単調時計の巻き戻しを検知しました")
        }
        val (settled, started) = LockoutPolicy.settleStaleAttempt(st.lockout, now)
        if (started > 0) engrave("AUTH_DENIED_3X", "PASS", "DENIED: 中断された試行を失敗として計上")
        val (remaining, anchored) = LockoutPolicy.remaining(settled, now)
        st = st.copy(lockout = anchored)
        saveState(st)
        if (!st.tamperHalted) st = checkLogIntegrity(st)
        return mapOf(
            "nativeAvailable" to true,
            "nativeError" to null,
            "nativeVersion" to PassNativeBridge.nativeVersion(),
            "vaultExists" to true,
            "unlocked" to unlocked,
            "viaRecovery" to viaRecovery,
            "lockoutRemainingMs" to remaining,
            "failCount" to st.lockout.failCount,
            "lockouts" to st.lockout.lockouts,
            "tamperHalted" to st.tamperHalted,
            "tamperReason" to st.tamperReason,
            "protectionLevel" to level.label,
            "strongBox" to level.strongBox,
            "backPracticeDone" to st.backPracticeDone,
        )
    }

    fun markBackPracticeDone() {
        if (!vaultExists()) return
        saveState(loadState().copy(backPracticeDone = true))
    }

    // ---------------------------------------------------------------------------------
    // engraved log
    // ---------------------------------------------------------------------------------

    /** Appends a signed entry (ECDSA by the Keystore + ML-DSA-65 in Rust). Never throws. */
    fun engrave(eventType: String, vaultName: String, result: String): Boolean {
        if (!nativeAvailable()) return false
        var seed: ByteArray? = null
        var seedCopy1: ByteArray? = null
        var seedCopy2: ByteArray? = null
        return try {
            ensureInit()
            keys.ensureKeys()
            seed = keys.mldsaSeed()
            val now = clock.now()
            val args = JSONObject()
                .put("eventType", eventType)
                .put("result", result)
                .put("vaultName", vaultName)
                .put("wallTimeMs", now.wallMs)
                .put("monotonicMs", now.elapsedMs)
                .put("bootCount", (now.bootCount ?: -1).toLong())
            seedCopy1 = seed.copyOf()
            val prep = PassNative.json("logPrepare", args, seedCopy1, keys.logPublicKeySpki())
            val sigEntry = keys.signLog(PassNative.hexToBytes(prep.getString("entryHashHex")))
            val ckp = prep.optString("checkpointHashHex", "").takeIf { it.isNotEmpty() && it != "null" }
            val sigCkp = ckp?.let { keys.signLog(PassNative.hexToBytes(it)) }
            seedCopy2 = seed.copyOf()
            val head = PassNative.json("logCommit", JSONObject().put("pendingId", prep.getLong("pendingId")), seedCopy2, sigEntry, sigCkp)
            if (stateStore.exists()) {
                val (status, st) = stateStore.read()
                if (status == PassStateStore.ReadStatus.OK) {
                    saveState(st.copy(logSeq = head.getLong("seqNo"), logHash = head.getString("lastHashHex")))
                }
            }
            true
        } catch (_: Throwable) {
            false
        } finally {
            wipe(seed, seedCopy1, seedCopy2)
        }
    }

    /** Head seal + quick chain check (checkpoints + latest segment). Halts on tampering. */
    private fun checkLogIntegrity(st: PassState): PassState {
        return try {
            val head = PassNative.json("logHead")
            val seq = head.getLong("seqNo")
            val hash = head.getString("lastHashHex")
            if (seq < st.logSeq || (seq == st.logSeq && st.logSeq > 0 && hash != st.logHash)) {
                return haltState(st, "刻印ログの巻き戻し・切り詰めを検知しました（記録 ${st.logSeq} 件 → 現在 $seq 件）")
            }
            if (seq > 0) {
                val v = PassNative.json("logVerify", JSONObject().put("full", false))
                if (!v.optBoolean("ok", false)) {
                    val first = v.optJSONArray("breaks")?.optJSONObject(0)
                    val reason = "刻印ログの改ざんを検知しました（#${first?.optLong("seqNo")}: ${first?.optString("reason")}）"
                    return haltState(st, reason)
                }
            }
            if (seq > st.logSeq) {
                val updated = st.copy(logSeq = seq, logHash = hash)
                saveState(updated)
                updated
            } else {
                st
            }
        } catch (e: Throwable) {
            haltState(st, "刻印ログを読み取れません（${e.message}）")
        }
    }

    // ---------------------------------------------------------------------------------
    // vault lifecycle
    // ---------------------------------------------------------------------------------

    fun calibrate(): Map<String, Any> {
        ensureInit()
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
        val mem = android.app.ActivityManager.MemoryInfo().also { am.getMemoryInfo(it) }
        // Never ask Argon2id for more than a quarter of the RAM that is free now.
        val maxKib = minOf(256L * 1024, (mem.availMem / 1024 / 4)).coerceAtLeast(64L * 1024)
        val cal = PassNative.json(
            "calibrate",
            JSONObject().put("minMs", 2000).put("maxMs", 3500).put("maxMKib", maxKib).put("lanes", 4),
        )
        val p = cal.getJSONObject("params")
        return mapOf(
            "mKib" to p.getInt("m_kib"),
            "tCost" to p.getInt("t_cost"),
            "pLanes" to p.getInt("p_lanes"),
            "estimatedMs" to cal.getLong("estimated_ms"),
            "slowDevice" to cal.getBoolean("slow_device"),
        )
    }

    fun createVault(password: ByteArray, kdf: Map<*, *>?): Map<String, Any> {
        var pepper: ByteArray? = null
        var pepperCopy: ByteArray? = null
        var seed: ByteArray? = null
        var seedCopy: ByteArray? = null
        var hwSalt: ByteArray? = null
        var genesis: ByteArray? = null
        var signed: ByteArray? = null
        try {
            ensureInit()
            if (vaultExists()) {
                throw IllegalStateException("vault already exists")
            }
            requireGatePassed()
            val level = keys.ensureKeys()
            hwSalt = randomBytes(32)
            pepper = keys.pepper(hwSalt)
            seed = keys.mldsaSeed()
            genesis = securityEngine.inspectDetailedSnapshot().rootOfTrustHash
            val args = JSONObject().put("strongBox", level.strongBox)
            if (kdf != null) {
                val mKib = (kdf["mKib"] as? Number)?.toInt()
                    ?: throw PassNativeException("invalid_input", "kdf.mKib missing")
                val tCost = (kdf["tCost"] as? Number)?.toInt()
                    ?: throw PassNativeException("invalid_input", "kdf.tCost missing")
                val pLanes = (kdf["pLanes"] as? Number)?.toInt()
                    ?: throw PassNativeException("invalid_input", "kdf.pLanes missing")
                args.put(
                    "kdf",
                    JSONObject()
                        .put("m_kib", mKib)
                        .put("t_cost", tCost)
                        .put("p_lanes", pLanes),
                )
            }
            args.put("recoveryKdf", JSONObject().put("m_kib", RECOVERY_KDF_MIB * 1024).put("t_cost", 3).put("p_lanes", 4))
            pepperCopy = pepper.copyOf()
            seedCopy = seed.copyOf()
            val out = PassNative.json("vaultCreate", args, password, pepperCopy, hwSalt, seedCopy, genesis)
            signed = PassNative.hexToBytes(out.getString("signedHeaderHex"))
            PassSealedFile.write(headerFile, signed, keys)
            stateStore.write(PassState(apkVersionCode = versionCode()))
            unlocked = true
            viaRecovery = false
            reauthFailures = 0
            return mapOf("recoveryCode" to out.getString("recoveryCode"), "protectionLevel" to level.label, "strongBox" to level.strongBox)
        } finally {
            wipe(password, pepper, pepperCopy, seed, seedCopy, hwSalt, genesis, signed)
        }
    }

    private fun header(): ByteArray {
        return PassSealedFile.read(headerFile, keys) ?: run {
            haltState(loadState(), "金庫ヘッダの改ざん（ハードウェア HMAC 不一致）")
            throw PassNativeException("tampered", "vault header seal mismatch")
        }
    }

    private fun hwSalt(header: ByteArray): ByteArray {
        val headerCopy = header.copyOf()
        return try {
            PassNative.hexToBytes(PassNative.json("headerInfo", JSONObject(), headerCopy).getString("hwSaltHex"))
        } finally {
            wipe(headerCopy)
        }
    }

    /** Password (or recovery code) sign-in with native gate enforcement and monotonic lockout. */
    fun unlock(secret: ByteArray, recovery: Boolean): Map<String, Any?> {
        var header: ByteArray? = null
        var salt: ByteArray? = null
        var pepper: ByteArray? = null
        var pepperCopy: ByteArray? = null
        var seed: ByteArray? = null
        var seedCopy: ByteArray? = null
        var genesis: ByteArray? = null
        try {
            ensureInit()
            try {
                requireGatePassed()
            } catch (e: PassNativeException) {
                return mapOf("ok" to false, "error" to e.code, "message" to e.message)
            }
            var st = loadState()
            val now = clock.now()
            val (remaining, anchored) = LockoutPolicy.remaining(st.lockout, now)
            if (remaining > 0) {
                saveState(st.copy(lockout = anchored))
                return mapOf("ok" to false, "error" to "lockout", "remainingMs" to remaining)
            }
            if (st.tamperHalted && !recovery) {
                return mapOf("ok" to false, "error" to "tamper_halted", "reason" to st.tamperReason)
            }
            header = try {
                header()
            } catch (e: PassNativeException) {
                return mapOf("ok" to false, "error" to "tampered")
            }
            // Count the attempt before the slow derivation: killing the app mid-attempt
            // cannot be used to get free guesses.
            st = st.copy(lockout = LockoutPolicy.beginAttempt(anchored, now))
            saveState(st)
            salt = hwSalt(header)
            pepper = keys.pepper(salt)
            seed = keys.mldsaSeed()
            genesis = securityEngine.inspectDetailedSnapshot().rootOfTrustHash
            pepperCopy = pepper.copyOf()
            seedCopy = seed.copyOf()
            val bins: Array<ByteArray?> = if (recovery) {
                arrayOf(header, secret, pepperCopy, seedCopy)
            } else {
                arrayOf(header, secret, pepperCopy, seedCopy, genesis)
            }
            val framed = PassNativeBridge.nativeUnlockVault(bins, recovery)
            try {
                PassNative.unwrap(framed).fill(0)
            } catch (e: PassNativeException) {
                val cur = loadState()
                return when (e.code) {
                    "wrong_password", "wrong_recovery_code" -> {
                        val (next, lockMs) = LockoutPolicy.registerFailure(cur.lockout, clock.now())
                        saveState(cur.copy(lockout = next))
                        if (lockMs > 0) {
                            engrave("AUTH_DENIED_3X", "PASS", "DENIED: ${if (recovery) "リカバリーコード" else "マスターパスワード"} 3回誤り → ${lockMs / 60000}分ロックアウト")
                        }
                        mapOf("ok" to false, "error" to e.code, "failCount" to next.failCount, "lockoutMs" to lockMs)
                    }
                    "attestation_mismatch", "attestation_unavailable", "cancelled" -> {
                        saveState(cur.copy(lockout = cur.lockout.copy(attemptInFlight = false)))
                        mapOf("ok" to false, "error" to e.code)
                    }
                    else -> {
                        val cleared = cur.copy(lockout = cur.lockout.copy(attemptInFlight = false))
                        saveState(cleared)
                        if (e.code == "tampered") haltState(cleared, "金庫ヘッダ・鍵スロットの改ざん（${e.message}）")
                        mapOf("ok" to false, "error" to e.code, "message" to e.message)
                    }
                }
            }
            // Success
            st = loadState()
            st = st.copy(lockout = LockoutPolicy.registerSuccess(st.lockout, clock.now()))
            saveState(st)
            unlocked = true
            viaRecovery = recovery
            reauthFailures = 0
            var newCode: String? = null
            if (recovery) {
                if (st.tamperHalted) clearTamperAfterRecovery(st)
                newCode = rotateRecovery(pepper, seed, genesis)
            }
            return mapOf("ok" to true, "viaRecovery" to recovery, "newRecoveryCode" to newCode)
        } finally {
            wipe(secret, header, salt, pepper, pepperCopy, seed, seedCopy, genesis)
        }
    }

    private fun clearTamperAfterRecovery(st: PassState) {
        val reason = st.tamperReason
        try {
            val v = PassNative.json("logVerify", JSONObject().put("full", false))
            if (!v.optBoolean("ok", true)) {
                // Keep the broken chain as permanent evidence and start a new one.
                PassNative.json("logQuarantine")
            }
        } catch (_: Throwable) {
            try {
                PassNative.json("logQuarantine")
            } catch (_: Throwable) {}
        }
        val fresh = loadState().copy(tamperHalted = false, tamperReason = "", logSeq = 0, logHash = "")
        saveState(fresh)
        engrave("AUDIT_TAMPER_UNLOCKED", "PASS", "リカバリーコードで解除: $reason")
    }

    /** Single-use recovery code: a new one replaces it after every use. */
    /**
     * [genesis] empty = keep the attestation baseline. [current] is the current master
     * password: the core requires it unless the session came from a recovery sign-in.
     */
    private fun rotateRecovery(pepper: ByteArray, seed: ByteArray, genesis: ByteArray, current: ByteArray? = null): String {
        val bins = mutableListOf(pepper.copyOf(), seed.copyOf(), genesis.copyOf())
        if (current != null) bins += current.copyOf()
        var signed: ByteArray? = null
        return try {
            val out = PassNative.json(
                "vaultRotateRecovery",
                JSONObject().put("recoveryKdf", JSONObject().put("m_kib", RECOVERY_KDF_MIB * 1024).put("t_cost", 3).put("p_lanes", 4)),
                *bins.toTypedArray(),
            )
            signed = PassNative.hexToBytes(out.getString("signedHeaderHex"))
            PassSealedFile.write(headerFile, signed, keys)
            out.getString("recoveryCode")
        } finally {
            bins.forEach { it.fill(0) }
            wipe(signed)
        }
    }

    /** Settings: issue a new single-use recovery code (the old one stops working). */
    fun rotateRecoveryCode(current: ByteArray?): Map<String, Any> {
        var hdr: ByteArray? = null
        var salt: ByteArray? = null
        var pepper: ByteArray? = null
        var seed: ByteArray? = null
        try {
            hdr = header()
            salt = hwSalt(hdr)
            pepper = keys.pepper(salt)
            seed = keys.mldsaSeed()
            val code = reauthenticated { rotateRecovery(pepper, seed, ByteArray(0), current) }
            return mapOf("recoveryCode" to code)
        } finally {
            wipe(current, hdr, salt, pepper, seed)
        }
    }

    fun changePassword(newPassword: ByteArray, current: ByteArray?): Map<String, Any> {
        var hdr: ByteArray? = null
        var salt: ByteArray? = null
        var pepper: ByteArray? = null
        var seed: ByteArray? = null
        var signed: ByteArray? = null
        val bins = mutableListOf<ByteArray>()
        try {
            hdr = header()
            salt = hwSalt(hdr)
            pepper = keys.pepper(salt)
            seed = keys.mldsaSeed()
            bins += newPassword.copyOf()
            bins += pepper.copyOf()
            bins += seed.copyOf()
            if (current != null) bins += current.copyOf()
            val out = reauthenticated { PassNative.json("vaultChangePassword", JSONObject(), *bins.toTypedArray()) }
            signed = PassNative.hexToBytes(out.getString("signedHeaderHex"))
            PassSealedFile.write(headerFile, signed, keys)
            viaRecovery = false
            return mapOf("ok" to true)
        } finally {
            bins.forEach { it.fill(0) }
            wipe(newPassword, current, hdr, salt, pepper, seed, signed)
        }
    }

    /** Three wrong current passwords in settings lock the vault (no free guessing while unlocked). */
    @Volatile
    private var reauthFailures = 0

    private inline fun <T> reauthenticated(block: () -> T): T {
        try {
            return block().also { reauthFailures = 0 }
        } catch (e: PassNativeException) {
            if (e.code == "wrong_password" && ++reauthFailures >= 3) {
                reauthFailures = 0
                engrave("AUTH_DENIED_3X", "PASS", "DENIED: 設定での本人確認に3回失敗 → ロック")
                onReauthLockout()
            }
            throw e
        }
    }

    /** Header + pepper for the backup master-password check (wiped by the caller). */
    fun headerAndPepper(): Pair<ByteArray, ByteArray> {
        val h = header()
        val salt = try {
            hwSalt(h)
        } catch (t: Throwable) {
            wipe(h)
            throw t
        }
        return try {
            h to keys.pepper(salt)
        } catch (t: Throwable) {
            wipe(h)
            throw t
        } finally {
            wipe(salt)
        }
    }

    fun lock(): String {
        unlocked = false
        viaRecovery = false
        reauthFailures = 0
        lastGateAllowed = false
        lastGateElapsedMs = 0L
        return if (nativeAvailable()) PassNativeBridge.nativeLockAndZeroize() else "{}"
    }
}
