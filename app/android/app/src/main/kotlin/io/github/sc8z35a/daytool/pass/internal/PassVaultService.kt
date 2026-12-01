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
        val snap = securityEngine.inspectDetailedSnapshot()
        val nativeErrors = mutableListOf<String>()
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
        if (fp.isNotEmpty() && vaultExists() && stateStore.exists()) {
            val st = loadState()
            val vc = versionCode()
            when {
                st.apkFingerprint.isEmpty() ->
                    saveState(st.copy(apkFingerprint = fp, apkVersionCode = vc))
                // Only accept a new APK fingerprint on a strictly monotonic version upgrade
                // that also passed L2/L3 signing-pin & APK integrity checks (prevents TOFU bypass).
                vc > st.apkVersionCode && !snap.apkTampered ->
                    saveState(st.copy(apkFingerprint = fp, apkVersionCode = vc))
                st.apkFingerprint != fp || vc < st.apkVersionCode ->
                    fingerprintChanged = true
            }
        }
        val facts = GateFacts(
            isDebugBuild = BuildConfig.DEBUG,
            apkTampered = snap.apkTampered,
            apkTamperDetail = snap.apkTamperDetail,
            apkFingerprintChanged = fingerprintChanged,
            debuggerAttached = snap.debuggerAttached,
            tracerPid = maxOf(snap.tracerPid.toLong(), native.optLong("tracerPid", 0)),
            usbDebugging = snap.usbDebugging,
            wirelessDebugging = snap.wirelessDebugging,
            hookDetected = snap.hookDetected,
            hookDetail = snap.hookDetail,
            nativeHookHits = list("hookHits"),
            nativeSuspiciousThreads = list("suspiciousThreads"),
            rootDetected = snap.rootDetected,
            rootDetail = snap.rootDetail,
            nativeRootHits = list("rootHits"),
            selinuxPermissive = snap.selinuxPermissive,
            emulator = snap.emulator,
            bootloaderUnlocked = snap.bootloaderUnlocked,
            attestationAvailable = snap.attestationAvailable,
            attestedBootState = snap.attestedBootState,
            attestationRevoked = snap.attestationRevoked || PassStrictGate.isRevoked(snap.attestationSerials, revocations),
            attestationTrustFailed = snap.attestationTrustFailed,
            attestationTrustDetail = snap.attestationTrustDetail,
            deviceSecure = snap.deviceSecure,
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
            val prep = PassNative.json("logPrepare", args, seed.copyOf(), keys.logPublicKeySpki())
            val sigEntry = keys.signLog(PassNative.hexToBytes(prep.getString("entryHashHex")))
            val ckp = prep.optString("checkpointHashHex", "").takeIf { it.isNotEmpty() && it != "null" }
            val sigCkp = ckp?.let { keys.signLog(PassNative.hexToBytes(it)) }
            val head = PassNative.json("logCommit", JSONObject().put("pendingId", prep.getLong("pendingId")), seed.copyOf(), sigEntry, sigCkp)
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
            wipe(seed)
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
        ensureInit()
        if (vaultExists()) {
            wipe(password)
            throw IllegalStateException("vault already exists")
        }
        try {
            requireGatePassed()
        } catch (t: Throwable) {
            wipe(password)
            throw t
        }
        val level = keys.ensureKeys()
        val hwSalt = randomBytes(32)
        var pepper: ByteArray? = null
        var seed: ByteArray? = null
        try {
            pepper = keys.pepper(hwSalt)
            seed = keys.mldsaSeed()
            val genesis = securityEngine.inspectDetailedSnapshot().rootOfTrustHash
            val args = JSONObject().put("strongBox", level.strongBox)
            if (kdf != null) {
                args.put(
                    "kdf",
                    JSONObject()
                        .put("m_kib", (kdf["mKib"] as Number).toInt())
                        .put("t_cost", (kdf["tCost"] as Number).toInt())
                        .put("p_lanes", (kdf["pLanes"] as Number).toInt()),
                )
            }
            args.put("recoveryKdf", JSONObject().put("m_kib", RECOVERY_KDF_MIB * 1024).put("t_cost", 3).put("p_lanes", 4))
            val out = PassNative.json("vaultCreate", args, password, pepper.copyOf(), hwSalt, seed.copyOf(), genesis)
            val signed = PassNative.hexToBytes(out.getString("signedHeaderHex"))
            PassSealedFile.write(headerFile, signed, keys)
            stateStore.write(PassState(apkVersionCode = versionCode()))
            unlocked = true
            viaRecovery = false
            return mapOf("recoveryCode" to out.getString("recoveryCode"), "protectionLevel" to level.label, "strongBox" to level.strongBox)
        } finally {
            wipe(password, pepper, seed)
        }
    }

    private fun header(): ByteArray {
        return PassSealedFile.read(headerFile, keys) ?: run {
            haltState(loadState(), "金庫ヘッダの改ざん（ハードウェア HMAC 不一致）")
            throw PassNativeException("tampered", "vault header seal mismatch")
        }
    }

    private fun hwSalt(header: ByteArray): ByteArray =
        PassNative.hexToBytes(PassNative.json("headerInfo", JSONObject(), header.copyOf()).getString("hwSaltHex"))

    /** Password (or recovery code) sign-in with native gate enforcement and monotonic lockout. */
    fun unlock(secret: ByteArray, recovery: Boolean): Map<String, Any?> {
        ensureInit()
        try {
            requireGatePassed()
        } catch (e: PassNativeException) {
            wipe(secret)
            return mapOf("ok" to false, "error" to e.code, "message" to e.message)
        }
        var st = loadState()
        val now = clock.now()
        val (remaining, anchored) = LockoutPolicy.remaining(st.lockout, now)
        if (remaining > 0) {
            wipe(secret)
            saveState(st.copy(lockout = anchored))
            return mapOf("ok" to false, "error" to "lockout", "remainingMs" to remaining)
        }
        if (st.tamperHalted && !recovery) {
            wipe(secret)
            return mapOf("ok" to false, "error" to "tamper_halted", "reason" to st.tamperReason)
        }
        val header = try {
            header()
        } catch (e: PassNativeException) {
            wipe(secret)
            return mapOf("ok" to false, "error" to "tampered")
        }
        // Count the attempt before the slow derivation: killing the app mid-attempt
        // cannot be used to get free guesses.
        st = st.copy(lockout = LockoutPolicy.beginAttempt(anchored, now))
        saveState(st)
        var pepper: ByteArray? = null
        var seed: ByteArray? = null
        try {
            pepper = keys.pepper(hwSalt(header))
            seed = keys.mldsaSeed()
            val genesis = securityEngine.inspectDetailedSnapshot().rootOfTrustHash
            val bins: Array<ByteArray?> = if (recovery) {
                arrayOf(header, secret, pepper.copyOf(), seed.copyOf())
            } else {
                arrayOf(header, secret, pepper.copyOf(), seed.copyOf(), genesis)
            }
            val framed = PassNativeBridge.nativeUnlockVault(bins, recovery)
            try {
                PassNative.unwrap(framed)
            } catch (e: PassNativeException) {
                return when (e.code) {
                    "wrong_password", "wrong_recovery_code" -> {
                        val (next, lockMs) = LockoutPolicy.registerFailure(loadState().lockout, clock.now())
                        saveState(loadState().copy(lockout = next))
                        if (lockMs > 0) {
                            engrave("AUTH_DENIED_3X", "PASS", "DENIED: ${if (recovery) "リカバリーコード" else "マスターパスワード"} 3回誤り → ${lockMs / 60000}分ロックアウト")
                        }
                        mapOf("ok" to false, "error" to e.code, "failCount" to next.failCount, "lockoutMs" to lockMs)
                    }
                    "attestation_mismatch", "attestation_unavailable", "cancelled" -> {
                        saveState(loadState().let { it.copy(lockout = it.lockout.copy(attemptInFlight = false)) })
                        mapOf("ok" to false, "error" to e.code)
                    }
                    else -> {
                        saveState(loadState().let { it.copy(lockout = it.lockout.copy(attemptInFlight = false)) })
                        if (e.code == "tampered") haltState(loadState(), "金庫ヘッダ・鍵スロットの改ざん（${e.message}）")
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
            var newCode: String? = null
            if (recovery) {
                if (st.tamperHalted) clearTamperAfterRecovery(st)
                newCode = rotateRecovery(pepper, seed, genesis)
            }
            return mapOf("ok" to true, "viaRecovery" to recovery, "newRecoveryCode" to newCode)
        } finally {
            wipe(secret, pepper, seed)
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
        val bins = mutableListOf(pepper.copyOf(), seed.copyOf(), genesis)
        if (current != null) bins += current.copyOf()
        val out = PassNative.json(
            "vaultRotateRecovery",
            JSONObject().put("recoveryKdf", JSONObject().put("m_kib", RECOVERY_KDF_MIB * 1024).put("t_cost", 3).put("p_lanes", 4)),
            *bins.toTypedArray(),
        )
        PassSealedFile.write(headerFile, PassNative.hexToBytes(out.getString("signedHeaderHex")), keys)
        return out.getString("recoveryCode")
    }

    /** Settings: issue a new single-use recovery code (the old one stops working). */
    fun rotateRecoveryCode(current: ByteArray?): Map<String, Any> {
        var pepper: ByteArray? = null
        var seed: ByteArray? = null
        try {
            pepper = keys.pepper(hwSalt(header()))
            seed = keys.mldsaSeed()
            val code = reauthenticated { rotateRecovery(pepper, seed, ByteArray(0), current) }
            return mapOf("recoveryCode" to code)
        } finally {
            wipe(current, pepper, seed)
        }
    }

    fun changePassword(newPassword: ByteArray, current: ByteArray?): Map<String, Any> {
        var pepper: ByteArray? = null
        var seed: ByteArray? = null
        try {
            pepper = keys.pepper(hwSalt(header()))
            seed = keys.mldsaSeed()
            val bins = mutableListOf(newPassword.copyOf(), pepper.copyOf(), seed.copyOf())
            if (current != null) bins += current.copyOf()
            val out = reauthenticated { PassNative.json("vaultChangePassword", JSONObject(), *bins.toTypedArray()) }
            PassSealedFile.write(headerFile, PassNative.hexToBytes(out.getString("signedHeaderHex")), keys)
            viaRecovery = false
            return mapOf("ok" to true)
        } finally {
            wipe(newPassword, current, pepper, seed)
        }
    }

    /** Three wrong current passwords in settings lock the vault (no free guessing while unlocked). */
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
        return h to keys.pepper(hwSalt(h))
    }

    fun lock(): String {
        unlocked = false
        viaRecovery = false
        lastGateAllowed = false
        lastGateElapsedMs = 0L
        return if (nativeAvailable()) PassNativeBridge.nativeLockAndZeroize() else "{}"
    }
}
