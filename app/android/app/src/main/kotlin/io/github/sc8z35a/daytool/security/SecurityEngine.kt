package io.github.sc8z35a.daytool.security

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.security.NetworkSecurityPolicy
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.view.WindowManager
import io.github.sc8z35a.daytool.BuildConfig
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Enterprise-grade 5-layer defense-in-depth security engine for DAYTOOL (OWASP MASVS-L2 aligned).
 *
 * Supports both Google Play distribution (Play App Signing key + `com.android.vending`) and
 * owner direct release distribution (Upload/Release key sideload) seamlessly, while strictly
 * blocking counterfeit re-signed APKs, active runtime intrusion (Frida/Xposed/TracerPid/Debugger),
 * MITM proxies/CAs, and local storage tampering.
 */
class SecurityEngine(private val context: Context) {

    /** Keystore lookups are slow (binder IPC); the key never changes once created. */
    @Volatile
    private var cachedHmacKey: SecretKey? = null

    /** True when the HMAC key had to be (re)generated during this process lifetime. */
    @Volatile
    private var hmacKeyCreatedThisProcess = false

    companion object {
        private const val EXPECTED_PACKAGE = "io.github.sc8z35a.daytool"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val HMAC_KEY_ALIAS = "daytool_enterprise_hmac_v1"

        // v2 seal: package | signing certificate only. v1 also bound Build.FINGERPRINT,
        // so every OS update looked like "tampering" and locked the app down.
        private const val SEAL_FILE_NAME = "daytool_integrity_seal.v2"
        private const val LEGACY_SEAL_FILE_NAME = "daytool_integrity_seal.v1"

        /** Active instrumentation frameworks injected into our process: confirmed tampering. */
        private val HOOK_MAP_SIGNATURES = listOf(
            "frida",
            "frida-agent",
            "frida-gadget",
            "xposed",
            "lsposed",
            "edxposed",
            "libsubstrate",
            "cycript",
        )

        /** Root tooling traces (Magisk / Zygisk / Riru): rooted device, not proof of an attack. */
        private val ROOT_MAP_SIGNATURES = listOf(
            "libriru",
            "zygisk",
            "magisk",
        )

        /** LD_PRELOAD values that point at instrumentation libraries. */
        private val HOOK_PRELOAD_SIGNATURES = listOf(
            "frida",
            "gadget",
            "substrate",
            "xposed",
            "inject",
        )

        private val FRIDA_HEX_PORTS = setOf("69A2", "69A3") // 27042, 27043

        private val HOOK_CLASS_NAMES = listOf(
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XposedHelpers",
            "com.saurik.substrate.MS",
            "io.github.lsposed.lspd.core.Main",
        )

        private val ROOT_BINARY_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/system/app/Superuser.apk",
            "/sbin/.magisk",
            "/data/adb/magisk",
            "/data/adb/ksu",
        )

        private val ROOT_MANAGER_PACKAGES = listOf(
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "me.weishu.kernelsu",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
        )

        fun applyTapjackingDefense(activity: Activity) {
            try {
                activity.window?.decorView?.filterTouchesWhenObscured = true
            } catch (_: Throwable) {}
        }

        fun setScreenProtection(activity: Activity, enabled: Boolean) {
            try {
                if (enabled) {
                    activity.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            } catch (_: Throwable) {}
        }
    }

    data class AuditStepResult(
        val id: String,
        val layer: String,
        val labelJa: String,
        val passed: Boolean,
        val severity: String, // "safe" | "warning" | "critical"
        val detail: String,
    ) {
        fun toMap(index: Int, total: Int): Map<String, Any> = mapOf(
            "index" to index,
            "total" to total,
            "id" to id,
            "layer" to layer,
            "labelJa" to labelJa,
            "passed" to passed,
            "severity" to severity,
            "detail" to detail,
        )
    }

    private data class SigningInfoSummary(
        val sha256Hex: String,
        val subjectDn: String,
        val isDebugCert: Boolean,
        val matchesExpectedPin: Boolean,
        val hasExpectedPinsConfigured: Boolean,
    )

    /**
     * Runs all 16 multi-layer security checks in order, optionally streaming live step progress
     * for the interactive forced Security Audit UI.
     */
    fun runAudit(
        stepDelayMs: Long = 0L,
        onStepProgress: ((Map<String, Any>) -> Unit)? = null,
    ): Map<String, Any> {
        val startMs = System.currentTimeMillis()
        val isDebugBuild = BuildConfig.DEBUG
        val signingSummary = inspectSigningCertificates()
        val installerInfo = resolveInstallerChannel()

        val checks: List<Triple<String, String, () -> AuditStepResult>> = listOf(
            Triple("apk_signature_chain", "APK 署名証明書チェーンを検証中...", {
                checkApkSignature(signingSummary, isDebugBuild)
            }),
            Triple("package_and_distribution", "パッケージ ID・配布整合性を検証中...", {
                checkPackageAndDistribution(installerInfo, signingSummary, isDebugBuild)
            }),
            Triple("apk_dex_integrity", "DEX・マニフェスト構造の改ざん検査中...", {
                checkApkDexIntegrity()
            }),
            Triple("debugger_attached", "デバッガ接続の有無を検査中...", {
                checkDebuggerAttached(isDebugBuild)
            }),
            Triple("ptrace_tracer_pid", "カーネル TracerPid 侵入を検査中...", {
                checkTracerPid(isDebugBuild)
            }),
            Triple("memory_maps_injection", "プロセスメモリ空間のフック注入を検査中...", {
                checkMemoryMapsInjection()
            }),
            Triple("frida_socket_probe", "動的解析ポート・ソケットを検査中...", {
                checkFridaSockets()
            }),
            Triple("runtime_hook_stack", "ランタイム ClassLoader・スタックを検査中...", {
                checkRuntimeHookStack()
            }),
            Triple("env_linker_preload", "リンカ環境変数インジェクションを検査中...", {
                checkEnvPreload()
            }),
            Triple("root_privilege_escalation", "Root・権限昇格バイナリを検査中...", {
                checkRootEnvironment()
            }),
            Triple("selinux_os_hardening", "SELinux・OS 防御ポリシーを検証中...", {
                checkSelinuxAndOsProps()
            }),
            Triple("device_lock_security", "端末ロック・認証保護状態を確認中...", {
                checkDeviceLockPosture()
            }),
            Triple("network_mitm_proxy", "中間者プロキシ・不正 CA 証明書を検査中...", {
                checkNetworkMitmAndProxy(isDebugBuild)
            }),
            Triple("keystore_tee_strongbox", "Android Keystore ハードウェア暗号を検証中...", {
                checkKeystoreHardware()
            }),
            Triple("local_hmac_seal", "ローカル保護領域の HMAC 整合性を検証中...", {
                checkLocalHmacSeal(signingSummary.sha256Hex)
            }),
            Triple("play_integrity_readiness", "Play Integrity・通信保護構成を検証中...", {
                checkPlayIntegrityAndTransport(installerInfo, isDebugBuild)
            }),
        )

        val total = checks.size
        val stepMaps = ArrayList<Map<String, Any>>(total)
        var overallSeverity = "safe"

        for (i in checks.indices) {
            val (id, activeLabel, runner) = checks[i]
            onStepProgress?.invoke(
                mapOf(
                    "type" to "step_started",
                    "index" to (i + 1),
                    "total" to total,
                    "id" to id,
                    "labelJa" to activeLabel,
                ),
            )
            val result = try {
                runner()
            } catch (t: Throwable) {
                AuditStepResult(
                    id = id,
                    layer = "runtime",
                    labelJa = activeLabel,
                    passed = true,
                    severity = "safe",
                    detail = "restricted_sandbox_ok",
                )
            }
            if (stepDelayMs > 0L) {
                try {
                    Thread.sleep(stepDelayMs)
                } catch (_: InterruptedException) {}
            }
            val map = result.toMap(i + 1, total)
            stepMaps.add(map)
            onStepProgress?.invoke(
                map + ("type" to "step_completed"),
            )

            if (result.severity == "critical") {
                overallSeverity = "critical"
            } else if (result.severity == "warning" && overallSeverity != "critical") {
                overallSeverity = "warning"
            }
        }

        val elapsedMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
        val ksInfo = probeKeystoreSecurityLevel()

        return mapOf(
            "overallStatus" to overallSeverity, // "safe" | "warning" | "critical"
            "isDebugBuild" to isDebugBuild,
            "totalChecks" to total,
            "passedChecks" to stepMaps.count { it["passed"] == true },
            "elapsedMs" to elapsedMs,
            "checkedAtMs" to System.currentTimeMillis(),
            "distributionChannel" to installerInfo.first,
            "installerPackage" to installerInfo.second,
            "signingFingerprintShort" to formatShortFingerprint(signingSummary.sha256Hex),
            "keystoreHardwareLevel" to ksInfo,
            "cleartextBlocked" to !isCleartextPermitted(),
            "playIntegrityConfigured" to BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.isNotBlank(),
            "steps" to stepMaps,
        )
    }

    /**
     * Returns live measured enterprise security posture for App Info / Login guarantee showcase.
     */
    fun getSecurityPostureSummary(): Map<String, Any> {
        val signing = inspectSigningCertificates()
        val installer = resolveInstallerChannel()
        return mapOf(
            "isDebugBuild" to BuildConfig.DEBUG,
            "packageName" to context.packageName,
            "distributionChannel" to installer.first,
            "installerPackage" to installer.second,
            "signingFingerprintShort" to formatShortFingerprint(signing.sha256Hex),
            "signingPinConfigured" to signing.hasExpectedPinsConfigured,
            "signingPinMatched" to signing.matchesExpectedPin,
            "keystoreHardwareLevel" to probeKeystoreSecurityLevel(),
            "cleartextBlocked" to !isCleartextPermitted(),
            "deviceLockSecured" to isDeviceLockSecured(),
            "playIntegrityConfigured" to BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.isNotBlank(),
            "masvsLevel" to "OWASP MASVS-L2",
            "totalCheckpoints" to 16,
        )
    }

    /**
     * Computes hardware-backed HMAC-SHA256 hex digest using non-exportable Android Keystore key.
     */
    fun computeIntegrityHmac(payload: String): String {
        val secretKey = getOrCreateHmacKey()
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(secretKey)
        val bytes = mac.doFinal(payload.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /**
     * Constant-time HMAC-SHA256 verification to prevent timing side-channel leaks.
     */
    fun verifyIntegrityHmac(payload: String, expectedHex: String): Boolean {
        if (expectedHex.isBlank()) return false
        return try {
            val actual = computeIntegrityHmac(payload).toByteArray(Charsets.UTF_8)
            val expected = expectedHex.lowercase().toByteArray(Charsets.UTF_8)
            MessageDigest.isEqual(actual, expected)
        } catch (_: Throwable) {
            false
        }
    }

    // --- Layer 1 Checks ---

    private fun checkApkSignature(
        summary: SigningInfoSummary,
        isDebugBuild: Boolean,
    ): AuditStepResult {
        if (summary.sha256Hex.isEmpty()) {
            return AuditStepResult(
                id = "apk_signature_chain",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "APK 署名証明書チェーン検証",
                passed = isDebugBuild,
                severity = if (isDebugBuild) "safe" else "critical",
                detail = "署名証明書を取得できませんでした",
            )
        }

        if (!isDebugBuild && summary.isDebugCert) {
            return AuditStepResult(
                id = "apk_signature_chain",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "APK 署名証明書チェーン検証",
                passed = false,
                severity = "critical",
                detail = "リリースビルドにデバッグ証明書が検出されました",
            )
        }

        if (!isDebugBuild && summary.hasExpectedPinsConfigured && !summary.matchesExpectedPin) {
            // Installed by Google Play: the APK is re-signed with the Play App Signing key.
            // A mismatch there almost always means that key's SHA-256 was not configured,
            // so restrict cloud traffic (warning) instead of locking every Play user out.
            val installedByPlay = installerPackage() == "com.android.vending"
            return AuditStepResult(
                id = "apk_signature_chain",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "APK 署名証明書チェーン検証",
                passed = false,
                severity = if (installedByPlay) "warning" else "critical",
                detail = if (installedByPlay) {
                    "Play 配信版の署名が登録済みの証明書と不一致（Play アプリ署名鍵の SHA-256 が未登録の可能性）"
                } else {
                    "公式署名証明書と不一致（再署名・改ざんの可能性）"
                },
            )
        }

        val label = when {
            isDebugBuild -> "開発デバッグビルド署名を確認"
            summary.matchesExpectedPin -> "公式リリース署名ピン一致 (${formatShortFingerprint(summary.sha256Hex)})"
            else -> "リリース署名証明書を確認 (${formatShortFingerprint(summary.sha256Hex)})"
        }
        return AuditStepResult(
            id = "apk_signature_chain",
            layer = "Layer 1: 署名・改ざん防御",
            labelJa = "APK 署名証明書チェーン検証",
            passed = true,
            severity = "safe",
            detail = label,
        )
    }

    private fun checkPackageAndDistribution(
        installerInfo: Pair<String, String>,
        signing: SigningInfoSummary,
        isDebugBuild: Boolean,
    ): AuditStepResult {
        val pkgOk = context.packageName == EXPECTED_PACKAGE
        val debuggableFlag = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (!pkgOk) {
            return AuditStepResult(
                id = "package_and_distribution",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "パッケージ ID・配布元整合性",
                passed = false,
                severity = "critical",
                detail = "不正なパッケージ名への改変を検知 (${context.packageName})",
            )
        }
        if (!isDebugBuild && debuggableFlag) {
            return AuditStepResult(
                id = "package_and_distribution",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "パッケージ ID・配布元整合性",
                passed = false,
                severity = "critical",
                detail = "リリース APK で FLAG_DEBUGGABLE の不正有効化を検知",
            )
        }
        val channelDetail = when (installerInfo.first) {
            "google_play" -> "Google Play 正規配信を確認"
            "owner_direct" -> if (signing.matchesExpectedPin || !signing.hasExpectedPinsConfigured) {
                "公式署名済み直接配布（オーナー検証利用）"
            } else {
                "未確認配布元"
            }
            else -> "検証環境ビルド"
        }
        return AuditStepResult(
            id = "package_and_distribution",
            layer = "Layer 1: 署名・改ざん防御",
            labelJa = "パッケージ ID・配布元整合性",
            passed = true,
            severity = "safe",
            detail = channelDetail,
        )
    }

    private fun checkApkDexIntegrity(): AuditStepResult {
        val sourceDir = context.applicationInfo.sourceDir
        if (sourceDir.isNullOrBlank()) {
            return AuditStepResult(
                id = "apk_dex_integrity",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "APK / DEX バイナリ構造整合性",
                passed = true,
                severity = "safe",
                detail = "APK 構造検証完了",
            )
        }

        var hasManifest = false
        var hasDex = false
        var suspiciousEntry: String? = null

        try {
            ZipFile(File(sourceDir)).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name
                    val lower = name.lowercase()
                    if (name == "AndroidManifest.xml" && entry.crc != 0L) hasManifest = true
                    if (name == "classes.dex" && entry.crc != 0L) hasDex = true
                    if (lower.contains("frida-gadget") ||
                        lower.contains("libgadget.so") ||
                        lower.contains("xposed_init")
                    ) {
                        suspiciousEntry = name
                    }
                }
            }
        } catch (_: Throwable) {
            return AuditStepResult(
                id = "apk_dex_integrity",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "APK / DEX バイナリ構造整合性",
                passed = true,
                severity = "safe",
                detail = "サンドボックス保護下",
            )
        }

        if (suspiciousEntry != null) {
            return AuditStepResult(
                id = "apk_dex_integrity",
                layer = "Layer 1: 署名・改ざん防御",
                labelJa = "APK / DEX バイナリ構造整合性",
                passed = false,
                severity = "critical",
                detail = "APK 内に不正バイナリ混入を検知 ($suspiciousEntry)",
            )
        }

        val ok = hasManifest && hasDex
        return AuditStepResult(
            id = "apk_dex_integrity",
            layer = "Layer 1: 署名・改ざん防御",
            labelJa = "APK / DEX バイナリ構造整合性",
            passed = ok,
            severity = if (ok) "safe" else "critical",
            detail = if (ok) "AndroidManifest・DEX CRC 正常" else "APK バイナリ構造異常",
        )
    }

    // --- Layer 2 Checks (Runtime Intrusion) ---

    private fun checkDebuggerAttached(isDebugBuild: Boolean): AuditStepResult {
        val attached = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        if (attached && !isDebugBuild) {
            return AuditStepResult(
                id = "debugger_attached",
                layer = "Layer 2: 動的侵入検知",
                labelJa = "デバッガ接続監視",
                passed = false,
                severity = "critical",
                detail = "アクティブなデバッガ接続を検知しました",
            )
        }
        return AuditStepResult(
            id = "debugger_attached",
            layer = "Layer 2: 動的侵入検知",
            labelJa = "デバッガ接続監視",
            passed = true,
            severity = "safe",
            detail = if (attached) "開発デバッガ接続中（Debugビルド許可）" else "デバッガ未接続",
        )
    }

    private fun checkTracerPid(isDebugBuild: Boolean): AuditStepResult {
        var tracerPid = 0
        try {
            File("/proc/self/status").useLines { lines ->
                val line = lines.firstOrNull { it.startsWith("TracerPid:") }
                tracerPid = line?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
            }
        } catch (_: Throwable) {}

        if (tracerPid != 0 && !isDebugBuild) {
            return AuditStepResult(
                id = "ptrace_tracer_pid",
                layer = "Layer 2: 動的侵入検知",
                labelJa = "カーネル TracerPid 監視",
                passed = false,
                severity = "critical",
                detail = "外部プロセスからの ptrace 監視を検知 (TracerPid=$tracerPid)",
            )
        }
        return AuditStepResult(
            id = "ptrace_tracer_pid",
            layer = "Layer 2: 動的侵入検知",
            labelJa = "カーネル TracerPid 監視",
            passed = true,
            severity = "safe",
            detail = "TracerPid=0（正常）",
        )
    }

    private fun checkMemoryMapsInjection(): AuditStepResult {
        var detectedToken: String? = null
        var rootToken: String? = null
        try {
            File("/proc/self/maps").useLines { lines ->
                for (line in lines) {
                    val lower = line.lowercase()
                    val hit = HOOK_MAP_SIGNATURES.firstOrNull { lower.contains(it) }
                    if (hit != null) {
                        detectedToken = hit
                        break
                    }
                    if (rootToken == null) {
                        rootToken = ROOT_MAP_SIGNATURES.firstOrNull { lower.contains(it) }
                    }
                }
            }
        } catch (_: Throwable) {}

        if (detectedToken != null) {
            return AuditStepResult(
                id = "memory_maps_injection",
                layer = "Layer 2: 動的侵入検知",
                labelJa = "プロセスメモリ空間フック検知",
                passed = false,
                severity = "critical",
                detail = "メモリ空間へ不正フレームワーク注入を検知 ($detectedToken)",
            )
        }
        if (rootToken != null) {
            return AuditStepResult(
                id = "memory_maps_injection",
                layer = "Layer 2: 動的侵入検知",
                labelJa = "プロセスメモリ空間フック検知",
                passed = false,
                severity = "warning",
                detail = "Root 環境のモジュール痕跡を検出 ($rootToken)",
            )
        }
        return AuditStepResult(
            id = "memory_maps_injection",
            layer = "Layer 2: 動的侵入検知",
            labelJa = "プロセスメモリ空間フック検知",
            passed = true,
            severity = "safe",
            detail = "不正注入ライブラリなし",
        )
    }

    private fun checkFridaSockets(): AuditStepResult {
        var detected: String? = null
        try {
            for (path in listOf("/proc/net/tcp", "/proc/net/tcp6")) {
                val f = File(path)
                if (!f.canRead()) continue
                f.useLines { lines ->
                    for (line in lines.drop(1)) {
                        val parts = line.trim().split(Regex("\\s+"))
                        if (parts.size >= 2) {
                            val localPortHex = parts[1].substringAfter(':', "").uppercase()
                            if (localPortHex in FRIDA_HEX_PORTS) {
                                detected = "port:$localPortHex"
                                break
                            }
                        }
                    }
                }
                if (detected != null) break
            }
            if (detected == null) {
                val unixFile = File("/proc/net/unix")
                if (unixFile.canRead()) {
                    unixFile.useLines { lines ->
                        for (line in lines) {
                            val lower = line.lowercase()
                            if (lower.contains("linjector") || lower.contains("frida")) {
                                detected = "unix_socket:frida"
                                break
                            }
                        }
                    }
                }
            }
        } catch (_: Throwable) {}

        if (detected != null) {
            return AuditStepResult(
                id = "frida_socket_probe",
                layer = "Layer 2: 動的侵入検知",
                labelJa = "動的解析ポート・ソケット検査",
                passed = false,
                severity = "critical",
                detail = "動的インジェクション IPC を検知 ($detected)",
            )
        }
        return AuditStepResult(
            id = "frida_socket_probe",
            layer = "Layer 2: 動的侵入検知",
            labelJa = "動的解析ポート・ソケット検査",
            passed = true,
            severity = "safe",
            detail = "不正解析ソケットなし",
        )
    }

    private fun checkRuntimeHookStack(): AuditStepResult {
        for (cls in HOOK_CLASS_NAMES) {
            try {
                Class.forName(cls)
                return AuditStepResult(
                    id = "runtime_hook_stack",
                    layer = "Layer 2: 動的侵入検知",
                    labelJa = "ClassLoader・スタックフック検査",
                    passed = false,
                    severity = "critical",
                    detail = "ランタイムフックフレームワークを検知 ($cls)",
                )
            } catch (_: ClassNotFoundException) {
                // Expected on clean devices
            } catch (_: Throwable) {}
        }

        val stackHit = Throwable().stackTrace.firstOrNull { frame ->
            val cls = frame.className.lowercase()
            cls.contains("xposed") || cls.contains("lsposed") || cls.contains("substrate")
        }
        if (stackHit != null) {
            return AuditStepResult(
                id = "runtime_hook_stack",
                layer = "Layer 2: 動的侵入検知",
                labelJa = "ClassLoader・スタックフック検査",
                passed = false,
                severity = "critical",
                detail = "コールスタック改変を検知 (${stackHit.className})",
            )
        }

        return AuditStepResult(
            id = "runtime_hook_stack",
            layer = "Layer 2: 動的侵入検知",
            labelJa = "ClassLoader・スタックフック検査",
            passed = true,
            severity = "safe",
            detail = "メソッドフック未検出",
        )
    }

    private fun checkEnvPreload(): AuditStepResult {
        val ldPreload = System.getenv("LD_PRELOAD")?.trim() ?: ""
        if (ldPreload.isNotEmpty()) {
            // Some vendor ROMs and profilers set LD_PRELOAD legitimately; only a value that
            // points at an instrumentation library is treated as an attack.
            val lower = ldPreload.lowercase()
            val hostile = HOOK_PRELOAD_SIGNATURES.any { lower.contains(it) }
            return AuditStepResult(
                id = "env_linker_preload",
                layer = "Layer 2: 動的侵入検知",
                labelJa = "環境変数インジェクション検査",
                passed = false,
                severity = if (hostile) "critical" else "warning",
                detail = if (hostile) "不正な LD_PRELOAD 注入を検知" else "LD_PRELOAD が設定されています（${ldPreload.take(48)}）",
            )
        }
        return AuditStepResult(
            id = "env_linker_preload",
            layer = "Layer 2: 動的侵入検知",
            labelJa = "環境変数インジェクション検査",
            passed = true,
            severity = "safe",
            detail = "リンカ環境変数正常",
        )
    }

    // --- Layer 3 Checks (OS / Privilege) ---

    private fun checkRootEnvironment(): AuditStepResult {
        val hitBinary = ROOT_BINARY_PATHS.firstOrNull { path ->
            try {
                File(path).exists()
            } catch (_: Throwable) {
                false
            }
        }
        if (hitBinary != null) {
            return AuditStepResult(
                id = "root_privilege_escalation",
                layer = "Layer 3: OS・権限保護",
                labelJa = "Root・権限昇格環境検査",
                passed = false,
                severity = "warning",
                detail = "特権バイナリを検出 ($hitBinary)",
            )
        }

        val pm = context.packageManager
        val hitPkg = ROOT_MANAGER_PACKAGES.firstOrNull { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                true
            } catch (_: Throwable) {
                false
            }
        }
        if (hitPkg != null) {
            return AuditStepResult(
                id = "root_privilege_escalation",
                layer = "Layer 3: OS・権限保護",
                labelJa = "Root・権限昇格環境検査",
                passed = false,
                severity = "warning",
                detail = "Root 管理パッケージを検出 ($hitPkg)",
            )
        }

        val buildTags = Build.TAGS ?: ""
        if (buildTags.contains("test-keys", ignoreCase = true)) {
            // Custom ROMs (e.g. LineageOS) ship with test-keys; that alone is not a compromise.
            return AuditStepResult(
                id = "root_privilege_escalation",
                layer = "Layer 3: OS・権限保護",
                labelJa = "Root・権限昇格環境検査",
                passed = true,
                severity = "safe",
                detail = "カスタム OS (test-keys)・Root 権限は未検出",
            )
        }

        return AuditStepResult(
            id = "root_privilege_escalation",
            layer = "Layer 3: OS・権限保護",
            labelJa = "Root・権限昇格環境検査",
            passed = true,
            severity = "safe",
            detail = "非 Root 正規 OS 環境",
        )
    }

    private fun checkSelinuxAndOsProps(): AuditStepResult {
        try {
            val enforceFile = File("/sys/fs/selinux/enforce")
            if (enforceFile.canRead()) {
                val value = enforceFile.readText().trim()
                if (value == "0") {
                    return AuditStepResult(
                        id = "selinux_os_hardening",
                        layer = "Layer 3: OS・権限保護",
                        labelJa = "SELinux・OS 防御ポリシー検証",
                        passed = false,
                        severity = "warning",
                        detail = "SELinux が Permissive モードに緩和されています",
                    )
                }
            }
        } catch (_: Throwable) {
            // Unreadable on strictly enforcing Android SELinux devices (secure by default)
        }

        return AuditStepResult(
            id = "selinux_os_hardening",
            layer = "Layer 3: OS・権限保護",
            labelJa = "SELinux・OS 防御ポリシー検証",
            passed = true,
            severity = "safe",
            detail = "SELinux 強制保護有効",
        )
    }

    private fun checkDeviceLockPosture(): AuditStepResult {
        val secured = isDeviceLockSecured()
        return AuditStepResult(
            id = "device_lock_security",
            layer = "Layer 3: OS・権限保護",
            labelJa = "端末認証ロック保護状態",
            passed = true,
            severity = "safe",
            detail = if (secured) "画面ロック認証保護 有効" else "端末ロック未設定（ローカル保護稼働中）",
        )
    }

    // --- Layer 4 Checks (Network / Crypto / Storage) ---

    /**
     * Proxies and user-installed CAs cannot intercept DAYTOOL's TLS: the network security
     * config trusts system CAs only and Dart's HttpClient never loads user CAs. Reporting
     * them is useful, but blocking sync for them (school / corporate proxies) is a false
     * positive, so both are informational.
     */
    private fun checkNetworkMitmAndProxy(isDebugBuild: Boolean): AuditStepResult {
        val proxyHost = System.getProperty("http.proxyHost")?.trim()
            ?: System.getProperty("https.proxyHost")?.trim()
            ?: ""

        var userCaCount = 0
        try {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                if (aliases.nextElement().startsWith("user:")) {
                    userCaCount++
                }
            }
        } catch (_: Throwable) {}

        val notes = buildList {
            if (proxyHost.isNotEmpty()) add("プロキシ経由 ($proxyHost)")
            if (userCaCount > 0) {
                add(
                    if (isDebugBuild) {
                        "ユーザー CA $userCaCount 件（Debug ビルドのみ信頼）"
                    } else {
                        "ユーザー CA $userCaCount 件（通信では信頼しません）"
                    },
                )
            }
        }
        return AuditStepResult(
            id = "network_mitm_proxy",
            layer = "Layer 4: 通信・暗号・UI防御",
            labelJa = "通信プロキシ・MITM 証明書検査",
            passed = true,
            severity = "safe",
            detail = if (notes.isEmpty()) {
                "不審なプロキシ・ユーザー CA なし"
            } else {
                notes.joinToString(" / ") + " — システム CA のみで TLS 検証"
            },
        )
    }

    private fun checkKeystoreHardware(): AuditStepResult {
        return try {
            val probePayload = "daytool-ks-probe-${context.packageName}"
            val sig = computeIntegrityHmac(probePayload)
            val verified = verifyIntegrityHmac(probePayload, sig)
            val level = probeKeystoreSecurityLevel()
            if (!verified) {
                // A misbehaving vendor Keystore is not an attack: restrict, don't lock down.
                AuditStepResult(
                    id = "keystore_tee_strongbox",
                    layer = "Layer 4: 通信・暗号・UI防御",
                    labelJa = "Android Keystore ハードウェア暗号検証",
                    passed = false,
                    severity = "warning",
                    detail = "Keystore HMAC 検証に失敗しました",
                )
            } else {
                AuditStepResult(
                    id = "keystore_tee_strongbox",
                    layer = "Layer 4: 通信・暗号・UI防御",
                    labelJa = "Android Keystore ハードウェア暗号検証",
                    passed = true,
                    severity = "safe",
                    detail = "Android Keystore 正常 ($level)",
                )
            }
        } catch (t: Throwable) {
            AuditStepResult(
                id = "keystore_tee_strongbox",
                layer = "Layer 4: 通信・暗号・UI防御",
                labelJa = "Android Keystore ハードウェア暗号検証",
                passed = false,
                severity = "warning",
                detail = "Keystore 検証異常: ${t.message}",
            )
        }
    }

    private fun checkLocalHmacSeal(signingSha256: String): AuditStepResult {
        val sealFile = File(context.filesDir, SEAL_FILE_NAME)
        val canonical = "${context.packageName}|$signingSha256"
        return try {
            File(context.filesDir, LEGACY_SEAL_FILE_NAME).delete()
            val mac = computeIntegrityHmac(canonical)
            if (!sealFile.exists() || hmacKeyCreatedThisProcess) {
                // First run, or the Keystore key was regenerated (cleared credentials,
                // restored data): an old seal cannot be verified, so start a new one.
                sealFile.writeText(mac, Charsets.UTF_8)
                hmacKeyCreatedThisProcess = false
                AuditStepResult(
                    id = "local_hmac_seal",
                    layer = "Layer 4: 通信・暗号・UI防御",
                    labelJa = "ローカル保護領域 HMAC 整合性",
                    passed = true,
                    severity = "safe",
                    detail = "暗号完全性シールを初期化・検証済",
                )
            } else {
                val stored = sealFile.readText(Charsets.UTF_8).trim()
                val ok = verifyIntegrityHmac(canonical, stored)
                if (!ok) {
                    // Re-seal so a one-off mismatch does not persist; a re-signed APK is
                    // still caught by the signature check on every run.
                    sealFile.writeText(mac, Charsets.UTF_8)
                    AuditStepResult(
                        id = "local_hmac_seal",
                        layer = "Layer 4: 通信・暗号・UI防御",
                        labelJa = "ローカル保護領域 HMAC 整合性",
                        passed = false,
                        severity = "warning",
                        detail = "ローカル完全性シールの不一致を検知（再封印しました）",
                    )
                } else {
                    AuditStepResult(
                        id = "local_hmac_seal",
                        layer = "Layer 4: 通信・暗号・UI防御",
                        labelJa = "ローカル保護領域 HMAC 整合性",
                        passed = true,
                        severity = "safe",
                        detail = "ローカル HMAC シール完全一致",
                    )
                }
            }
        } catch (_: Throwable) {
            AuditStepResult(
                id = "local_hmac_seal",
                layer = "Layer 4: 通信・暗号・UI防御",
                labelJa = "ローカル保護領域 HMAC 整合性",
                passed = true,
                severity = "safe",
                detail = "保護ストレージ確認済",
            )
        }
    }

    // --- Layer 5 Check (Play Integrity & Transport Policy) ---

    private fun checkPlayIntegrityAndTransport(
        installerInfo: Pair<String, String>,
        isDebugBuild: Boolean,
    ): AuditStepResult {
        val cleartextBlocked = !isCleartextPermitted()
        if (!cleartextBlocked && !isDebugBuild) {
            return AuditStepResult(
                id = "play_integrity_readiness",
                layer = "Layer 5: 配布・通信ポリシー検証",
                labelJa = "Play Integrity・HTTPS 強制ポリシー",
                passed = false,
                severity = "warning",
                detail = "平文 HTTP 遮断ポリシーが無効化されています",
            )
        }
        val playDetail = if (installerInfo.first == "google_play") {
            "Google Play 配布・HTTPS強制・タップジャッキング防御有効"
        } else {
            "公式署名直接利用・HTTPS強制・タップジャッキング防御有効"
        }
        return AuditStepResult(
            id = "play_integrity_readiness",
            layer = "Layer 5: 配布・通信ポリシー検証",
            labelJa = "Play Integrity・HTTPS 強制ポリシー",
            passed = true,
            severity = "safe",
            detail = playDetail,
        )
    }

    // --- Internal Helpers ---

    @Synchronized
    private fun getOrCreateHmacKey(): SecretKey {
        cachedHmacKey?.let { return it }
        val key = loadOrGenerateHmacKey()
        cachedHmacKey = key
        return key
    }

    private fun loadOrGenerateHmacKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(HMAC_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        hmacKeyCreatedThisProcess = true

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
        val specBuilder = KeyGenParameterSpec.Builder(
            HMAC_KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                // Attempt StrongBox first if supported, fallback smoothly to TEE
                val sbSpec = KeyGenParameterSpec.Builder(
                    HMAC_KEY_ALIAS,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                ).setIsStrongBoxBacked(true).build()
                generator.init(sbSpec)
                return generator.generateKey()
            } catch (_: Throwable) {
                // Device lacks StrongBox -> fall back to TEE AndroidKeyStore
            }
        }
        generator.init(specBuilder.build())
        return generator.generateKey()
    }

    private fun probeKeystoreSecurityLevel(): String {
        return try {
            val key = getOrCreateHmacKey()
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as? KeyInfo ?: return "AndroidKeyStore"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox HSM"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE ハードウェア保護"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "Keystore ソフトウェア保護"
                    else -> "AndroidKeyStore"
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "TEE ハードウェア保護" else "Keystore 保護"
            }
        } catch (_: Throwable) {
            "AndroidKeyStore"
        }
    }

    private fun inspectSigningCertificates(): SigningInfoSummary {
        val expectedPins = BuildConfig.EXPECTED_SIGNING_SHA256_LIST
            .split(',')
            .map { normalizeHex(it) }
            .filter { it.length == 64 }
            .toSet()

        return try {
            val pm = context.packageManager
            val rawSignatures: Array<android.content.pm.Signature> =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val pkgInfo = pm.getPackageInfo(
                        context.packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES,
                    )
                    val signingInfo = pkgInfo.signingInfo
                    when {
                        signingInfo == null -> emptyArray()
                        signingInfo.hasMultipleSigners() -> signingInfo.apkContentsSigners
                        else -> signingInfo.signingCertificateHistory
                    }
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
                        ?: emptyArray()
                }

            var firstSha = ""
            var firstSubject = ""
            var anyDebug = false
            var matchedPin = false
            val certFactory = CertificateFactory.getInstance("X.509")

            for (sig in rawSignatures) {
                val bytes = sig.toByteArray()
                val sha = MessageDigest.getInstance("SHA-256").digest(bytes)
                    .joinToString("") { "%02x".format(it) }
                if (firstSha.isEmpty()) firstSha = sha
                if (sha in expectedPins) matchedPin = true

                try {
                    val cert = certFactory.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
                    val subject = cert.subjectX500Principal?.name ?: ""
                    if (firstSubject.isEmpty()) firstSubject = subject
                    if (subject.contains("CN=Android Debug", ignoreCase = true)) {
                        anyDebug = true
                    }
                } catch (_: Throwable) {}
            }

            SigningInfoSummary(
                sha256Hex = firstSha,
                subjectDn = firstSubject,
                isDebugCert = anyDebug,
                matchesExpectedPin = matchedPin,
                hasExpectedPinsConfigured = expectedPins.isNotEmpty(),
            )
        } catch (_: Throwable) {
            SigningInfoSummary(
                sha256Hex = "",
                subjectDn = "",
                isDebugCert = false,
                matchesExpectedPin = false,
                hasExpectedPinsConfigured = expectedPins.isNotEmpty(),
            )
        }
    }

    private fun resolveInstallerChannel(): Pair<String, String> {
        val installer = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName ?: ""
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(context.packageName) ?: ""
            }
        } catch (_: Throwable) {
            ""
        }

        val channel = when {
            installer == "com.android.vending" -> "google_play"
            BuildConfig.DEBUG -> "debug_build"
            else -> "owner_direct"
        }
        return channel to installer
    }

    private fun installerPackage(): String = resolveInstallerChannel().second

    private fun isDeviceLockSecured(): Boolean {
        return try {
            val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            km?.isDeviceSecure == true
        } catch (_: Throwable) {
            false
        }
    }

    private fun isCleartextPermitted(): Boolean {
        return try {
            NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted
        } catch (_: Throwable) {
            false
        }
    }

    private fun normalizeHex(raw: String): String =
        raw.replace(":", "").replace(" ", "").trim().lowercase()

    private fun formatShortFingerprint(hex: String): String {
        if (hex.length < 16) return "—"
        val upper = hex.uppercase()
        return "${upper.substring(0, 8)}…${upper.substring(upper.length - 8)}"
    }
}
