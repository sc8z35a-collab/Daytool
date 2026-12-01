package io.github.sc8z35a.daytool.pass.internal

/**
 * Facts the PASS strict gate decides on, collected from Secua Z1 / TEPPEKI
 * (`SecurityEngine.inspectDetailedSnapshot()`), the Rust anti-tamper core and the IME guard.
 * Plain data so the decision is unit-testable on the JVM.
 */
data class GateFacts(
    val isDebugBuild: Boolean,
    // L1-L3
    val apkTampered: Boolean = false,
    val apkTamperDetail: String = "",
    /** Native dex + APK Signing Block fingerprint differs from the one recorded at first
     * use while the version code is the same (the APK was modified, not updated). */
    val apkFingerprintChanged: Boolean = false,
    // L4
    val debuggerAttached: Boolean = false,
    val tracerPid: Long = 0,
    val usbDebugging: Boolean = false,
    val wirelessDebugging: Boolean = false,
    // L5
    val hookDetected: Boolean = false,
    val hookDetail: String = "",
    val nativeHookHits: List<String> = emptyList(),
    val nativeSuspiciousThreads: List<String> = emptyList(),
    // L6
    val rootDetected: Boolean = false,
    val rootDetail: String = "",
    val nativeRootHits: List<String> = emptyList(),
    // L7 / L14
    val selinuxPermissive: Boolean = false,
    val emulator: Boolean = false,
    val bootloaderUnlocked: Boolean = false,
    val attestationAvailable: Boolean = false,
    /** RootOfTrust verifiedBootState as attested ("VERIFIED", "SELF_SIGNED", ... "UNKNOWN"). */
    val attestedBootState: String = "UNKNOWN",
    val attestationRevoked: Boolean = false,
    /** L8: attestation certificate chain, challenge, or Tag 709 app ID failed verification. */
    val attestationTrustFailed: Boolean = false,
    val attestationTrustDetail: String = "",
    // L8 / L12
    val deviceSecure: Boolean = true,
    /** Native core missing (libpass_core.so not packaged / not loadable). */
    val nativeAvailable: Boolean = true,
    /** Non-empty when native direct-syscall anti-tamper probe errored (Fail-Close). */
    val nativeAntiTamperErrors: List<String> = emptyList(),
)

data class GateResult(
    val allowed: Boolean,
    /** Why PASS is refused (Japanese, shown as-is). Nothing is ever wiped. */
    val reasons: List<String>,
    /** Informational notes that do not block. */
    val warnings: List<String>,
)

/**
 * Bucket PASS 2026 strict entrance gate (second shell over TEPPEKI): several findings
 * that only restrict cloud sync in DAYTOOL block PASS. The gate never deletes data: it
 * refuses to open PASS and lists the reasons.
 */
object PassStrictGate {

    fun evaluate(f: GateFacts): GateResult {
        val reasons = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        val release = !f.isDebugBuild

        if (!f.nativeAvailable) {
            reasons += "PASS の暗号コア（libpass_core.so）を読み込めません"
        }
        if (release && f.nativeAntiTamperErrors.isNotEmpty()) {
            reasons += "ネイティブ改ざん検査に失敗しました（Fail-Close: ${f.nativeAntiTamperErrors.joinToString(" / ")}）"
        }
        // L1-L3: tampering with the app itself
        if (f.apkTampered) {
            reasons += "アプリの署名・パッケージ・APK 構造の改ざんを検知しました" +
                (f.apkTamperDetail.takeIf { it.isNotBlank() }?.let { "（$it）" } ?: "")
        }
        if (f.apkFingerprintChanged && release) {
            reasons += "アプリ本体（DEX・署名ブロック）が初回利用時から変更されています"
        }
        // L4 / L5: debugging (release builds only, so development stays possible)
        if (release && (f.debuggerAttached || f.tracerPid != 0L)) {
            reasons += "デバッガ・ptrace による監視を検知しました"
        }
        if (release && f.usbDebugging) {
            reasons += "USB デバッグが ON です（開発者向けオプションで OFF にしてください）"
        }
        if (release && f.wirelessDebugging) {
            reasons += "ワイヤレスデバッグが ON です（開発者向けオプションで OFF にしてください）"
        }
        // L5 / L6: hooking / injection (Kotlin probes and the native direct-syscall scan)
        if (f.hookDetected || f.nativeHookHits.isNotEmpty() || f.nativeSuspiciousThreads.isNotEmpty()) {
            val detail = (listOf(f.hookDetail) + f.nativeHookHits + f.nativeSuspiciousThreads)
                .filter { it.isNotBlank() }
                .distinct()
                .joinToString(" / ")
            reasons += "フック・コード注入（Frida / Xposed / LD_PRELOAD 等）を検知しました" +
                (detail.takeIf { it.isNotBlank() }?.let { "（$it）" } ?: "")
        }
        // L6 / L7: root
        if (f.rootDetected || f.nativeRootHits.isNotEmpty()) {
            reasons += "Root 化（Magisk / Zygisk / su 等）を検知しました"
        }
        // L7 / L8: OS integrity & hardware attestation
        if (f.selinuxPermissive) {
            reasons += "SELinux が Permissive に緩和されています"
        }
        if (release && f.emulator) {
            reasons += "エミュレータ上では PASS を利用できません"
        }
        if (f.bootloaderUnlocked) {
            reasons += "ブートローダーのロック解除を検知しました"
        }
        if (f.attestationTrustFailed) {
            reasons += "ハードウェア証明の検証に失敗しました" +
                (f.attestationTrustDetail.takeIf { it.isNotBlank() }?.let { "（$it）" } ?: "")
        }
        if (f.attestationAvailable && f.attestedBootState != "VERIFIED" && f.attestedBootState != "UNKNOWN") {
            reasons += "ハードウェアが検証済みでない OS 起動を報告しています（${f.attestedBootState}）"
        }
        if (f.attestationRevoked) {
            reasons += "端末の証明書が Google により失効済みです（漏えい鍵の可能性）"
        }
        if (!f.attestationAvailable && !f.attestationTrustFailed) {
            warnings += "この端末ではハードウェア証明（L8）を取得できません"
        }
        // L12: the vault is only as safe as the phone's own lock screen
        if (!f.deviceSecure) {
            reasons += "端末の画面ロック（PIN・パターン・パスワード）を設定してください"
        }
        return GateResult(allowed = reasons.isEmpty(), reasons = reasons, warnings = warnings)
    }

    /** Membership test against the bundled revocation snapshot (lowercase hex, no leading zeros). */
    fun isRevoked(serials: List<String>, revoked: Set<String>): Boolean =
        io.github.sc8z35a.daytool.security.TeppekiCrypto.isCertificateRevoked(serials, revoked)

    /** Parses the bundled snapshot text (comments start with '#'). */
    fun parseRevocationSnapshot(text: String): Set<String> =
        io.github.sc8z35a.daytool.security.TeppekiCrypto.parseRevocationSnapshot(text)
}
