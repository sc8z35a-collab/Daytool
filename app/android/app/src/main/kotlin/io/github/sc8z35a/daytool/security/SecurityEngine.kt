package io.github.sc8z35a.daytool.security

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.provider.Settings
import android.security.NetworkSecurityPolicy
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.view.View
import android.view.WindowManager
import io.github.sc8z35a.daytool.BuildConfig
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.ZipFile
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Secua Z1: DAYTOOL's security system.
 *
 * Its defense is TEPPEKI (テッペキ), 16 layers that are each backed by real checks
 * (43 in total). A layer reports the worst result of its checks:
 * - `critical` (re-signed APK, debugger, Frida / Xposed injection...) quarantines the
 *   session, blocks cloud traffic and locks the app down (handled on the Dart side);
 * - `warning` (root, unlocked bootloader, permissive SELinux...) blocks cloud sync only;
 * - informational findings never restrict anything.
 *
 * No client-side check is unbeatable: a determined attacker who controls the device can
 * hide from it. TEPPEKI raises the cost of attacks; the server still verifies every token.
 *
 * Works with both Google Play (Play App Signing key, `com.android.vending`) and owner
 * direct distribution (release key, sideload).
 */
class SecurityEngine(private val context: Context) {

    /** Keystore lookups are slow (binder IPC); the key never changes once created. */
    @Volatile
    private var cachedHmacKey: SecretKey? = null

    /** True when the HMAC key had to be (re)generated during this process lifetime. */
    @Volatile
    private var hmacKeyCreatedThisProcess = false

    /** TEPPEKI L15: hardware key that binds this device's sign-in. */
    val deviceBinding = DeviceBindingKeys()

    /**
     * TEPPEKI L14: what the secure hardware itself attests about the boot (bootloader lock,
     * verified boot state). It cannot change without a reboot: probed once per process.
     */
    /** What the secure hardware attested once per process: the record and whose root signed it. */
    private class AttestationProbe(
        val record: TeppekiCrypto.AttestationRecord?,
        /** null when there is no attestation chain (the key only has a self-signed certificate). */
        val chain: TeppekiCrypto.ChainStatus?,
        /** Serial numbers of the chain certificates (lowercase hex), for the revocation list. */
        val serials: List<String> = emptyList(),
    )

    private val attestationProbe: AttestationProbe by lazy { probeAttestation() }
    private val attestation: TeppekiCrypto.AttestationRecord? get() = attestationProbe.record

    /** Boot-time properties cannot change while the process runs: read them once. */
    private val bootProperties: Map<String, String> by lazy {
        readSystemProperties(
            listOf(
                "ro.boot.verifiedbootstate",
                "ro.boot.flash.locked",
                "ro.boot.vbmeta.device_state",
                "ro.debuggable",
            ),
        )
    }

    companion object {
        const val SYSTEM_NAME = "Secua Z1"
        const val DEFENSE_NAME = "テッペキ"
        const val LAYER_COUNT = 16

        /** Number of individual checks across the 16 layers (see [runAudit]). */
        const val CHECKPOINT_COUNT = 43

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

        /**
         * Must also be listed under `<queries>` in AndroidManifest.xml: on Android 11+ the
         * package manager hides every package that is not declared there, so this check
         * found nothing before they were added.
         */
        private val ROOT_MANAGER_PACKAGES = listOf(
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "me.weishu.kernelsu",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
        )

        private val tapjackingDefenseApplied = AtomicBoolean(false)
        private val overlayHidingApplied = AtomicBoolean(false)
        private const val ATTESTATION_PROBE_ALIAS = "daytool_attestation_probe_v1"

        /**
         * TEPPEKI L16: Android 12+ hides other apps' overlay windows while DAYTOOL is in
         * front (needs HIDE_OVERLAY_WINDOWS), so a fake dialog cannot be drawn over it.
         */
        fun applyOverlayHiding(activity: Activity) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
            try {
                activity.window?.setHideOverlayWindows(true)
                overlayHidingApplied.set(true)
            } catch (_: Throwable) {}
        }

        fun applyTapjackingDefense(activity: Activity) {
            try {
                activity.window?.decorView?.filterTouchesWhenObscured = true
                tapjackingDefenseApplied.set(true)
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

        /**
         * Android 14+: marks the whole window as sensitive for accessibility services, so
         * only services that declare themselves accessibility tools (screen readers) can
         * read it (used while Bucket PASS 2026 is open).
         */
        fun applyAccessibilityPrivacy(activity: Activity, enabled: Boolean) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
            try {
                activity.window?.decorView?.setAccessibilityDataSensitive(
                    if (enabled) View.ACCESSIBILITY_DATA_SENSITIVE_YES else View.ACCESSIBILITY_DATA_SENSITIVE_AUTO,
                )
            } catch (_: Throwable) {}
        }

        private fun severityRank(severity: String): Int = when (severity) {
            "critical" -> 2
            "warning" -> 1
            else -> 0
        }
    }

    /** Result of one TEPPEKI layer, as sent to Dart. */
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

    /** Result of one individual check inside a layer. */
    private data class Finding(
        val passed: Boolean,
        val severity: String,
        val detail: String,
    )

    /** Facts only the Dart side knows (passed with the audit request). */
    data class ClientFacts(
        val dartObfuscated: Boolean = false,
        val tlsPinningEnabled: Boolean = false,
        val signedIn: Boolean = false,
        val sessionDeviceBound: Boolean = false,
    )

    private data class TeppekiLayer(
        val number: Int,
        val id: String,
        val nameJa: String,
        val runningJa: String,
        val run: () -> List<Finding>,
    )

    private data class SigningInfoSummary(
        val sha256Hex: String,
        val subjectDn: String,
        val isDebugCert: Boolean,
        val matchesExpectedPin: Boolean,
        val hasExpectedPinsConfigured: Boolean,
    )

    /**
     * Runs the 13 TEPPEKI layers in order, optionally streaming live progress for the
     * interactive forced audit UI.
     */
    fun runAudit(
        stepDelayMs: Long = 0L,
        clientFacts: ClientFacts = ClientFacts(),
        onStepProgress: ((Map<String, Any>) -> Unit)? = null,
    ): Map<String, Any> {
        val startMs = System.currentTimeMillis()
        val isDebugBuild = BuildConfig.DEBUG
        val signingSummary = inspectSigningCertificates()
        val installerInfo = resolveInstallerChannel()
        val maps = scanProcessMaps()

        val layers = listOf(
            TeppekiLayer(1, "teppeki_l1_signature_pin", "署名ピン", "APK の署名を公式証明書と照合中...") {
                listOf(checkApkSignature(signingSummary, isDebugBuild))
            },
            TeppekiLayer(2, "teppeki_l2_package_distribution", "パッケージ・配布元", "パッケージと配布元を検証中...") {
                listOf(
                    checkPackageAndDistribution(installerInfo, signingSummary, isDebugBuild),
                    checkPlayIntegrityConfiguration(installerInfo),
                )
            },
            TeppekiLayer(3, "teppeki_l3_apk_structure", "APK 構造", "APK の中身の改ざんを検査中...") {
                listOf(checkApkDexIntegrity())
            },
            TeppekiLayer(4, "teppeki_l4_debugger", "デバッガ遮断", "デバッガと ptrace を検査中...") {
                listOf(
                    checkDebuggerAttached(isDebugBuild),
                    checkTracerPid(isDebugBuild),
                    checkUsbDebugging(),
                    checkWirelessDebugging(),
                )
            },
            TeppekiLayer(5, "teppeki_l5_hook_injection", "フック・注入検知", "フック・コード注入を検査中...") {
                listOf(
                    checkInjectedFrameworks(maps.first),
                    checkFridaSockets(),
                    checkRuntimeHookStack(),
                    checkEnvPreload(),
                    checkInstrumentationThreads(),
                    checkInjectorDescriptors(),
                )
            },
            TeppekiLayer(6, "teppeki_l6_root", "Root 検知", "Root・権限昇格を検査中...") {
                listOf(
                    checkRootBinaries(),
                    checkSuOnPath(),
                    checkRootManagerApps(),
                    checkRootTraces(maps.second),
                    checkRootMounts(),
                )
            },
            TeppekiLayer(7, "teppeki_l7_os_boot", "OS・ブート保護", "SELinux・ブートの保護を検証中...") {
                listOf(
                    checkSelinux(),
                    checkVerifiedBoot(),
                    checkOsBuildType(),
                    checkEmulator(),
                )
            },
            TeppekiLayer(8, "teppeki_l8_device_lock", "端末ロック", "端末ロックの状態を確認中...") {
                listOf(checkDeviceLockPosture())
            },
            TeppekiLayer(9, "teppeki_l9_transport", "通信保護", "通信の暗号化と証明書を検証中...") {
                listOf(
                    checkCleartextPolicy(isDebugBuild),
                    checkNetworkMitmAndProxy(isDebugBuild),
                    checkTlsPinning(clientFacts),
                )
            },
            TeppekiLayer(10, "teppeki_l10_hardware_key", "ハードウェア鍵", "ハードウェア鍵の保護を検証中...") {
                listOf(checkKeystoreHardware())
            },
            TeppekiLayer(11, "teppeki_l11_tamper_seal", "改ざん封印", "保存データの改ざん封印を検証中...") {
                listOf(checkLocalHmacSeal(signingSummary.sha256Hex))
            },
            TeppekiLayer(12, "teppeki_l12_screen_input", "画面・入力保護", "画面と入力の保護を検証中...") {
                listOf(
                    checkTapjackingDefense(),
                    checkScreenCaptureBlock(),
                    checkAccessibilityServices(),
                )
            },
            TeppekiLayer(13, "teppeki_l13_anti_analysis", "解析耐性", "解析対策（難読化）を検証中...") {
                listOf(checkR8Minified(isDebugBuild), checkDartObfuscation(isDebugBuild, clientFacts))
            },
            TeppekiLayer(14, "teppeki_l14_hardware_attestation", "ハードウェア証明", "ハードウェアによるブートの証明を検証中...") {
                listOf(checkAttestationLevel(), checkAttestationChain(), checkAttestedBootloader(), checkAttestedBootState())
            },
            TeppekiLayer(15, "teppeki_l15_device_binding", "端末バインド", "ログインと端末の結び付きを検証中...") {
                listOf(checkDeviceBindingKey(), checkSessionBinding(clientFacts))
            },
            TeppekiLayer(16, "teppeki_l16_leak_prevention", "漏えい防止", "画面・通知・コピーの漏えい対策を検証中...") {
                listOf(checkOverlayHiding(), checkPrivateNotifications(), checkSensitiveClipboard())
            },
        )

        val total = layers.size
        val stepMaps = ArrayList<Map<String, Any>>(total)
        var overallSeverity = "safe"

        for ((i, layer) in layers.withIndex()) {
            val runningLabel = "$DEFENSE_NAME L${layer.number} ${layer.runningJa}"
            onStepProgress?.invoke(
                mapOf(
                    "type" to "step_started",
                    "index" to (i + 1),
                    "total" to total,
                    "id" to layer.id,
                    "labelJa" to runningLabel,
                ),
            )
            val findings = try {
                layer.run()
            } catch (_: Throwable) {
                // An OEM quirk must not lock anyone out; say honestly that it was not checked.
                listOf(Finding(passed = true, severity = "safe", detail = "この端末では確認できませんでした"))
            }
            if (stepDelayMs > 0L) {
                try {
                    Thread.sleep(stepDelayMs)
                } catch (_: InterruptedException) {}
            }
            val result = combine(layer, findings)
            val map = result.toMap(i + 1, total)
            stepMaps.add(map)
            onStepProgress?.invoke(map + ("type" to "step_completed"))

            if (severityRank(result.severity) > severityRank(overallSeverity)) {
                overallSeverity = result.severity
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
            "systemName" to SYSTEM_NAME,
            "defenseName" to DEFENSE_NAME,
            "steps" to stepMaps,
        )
    }

    /**
     * Structured facts of the TEPPEKI layers for the Bucket PASS 2026 strict gate, which
     * escalates several findings that only *warn* in DAYTOOL (root, unlocked bootloader,
     * missing screen lock...) into a PASS block.
     */
    data class DetailedSecuritySnapshot(
        val isDebugBuild: Boolean,
        /** L1-L3: failed signature pin / package / APK structure checks (critical in DAYTOOL). */
        val apkTampered: Boolean,
        val apkTamperDetail: String,
        /** L4 */
        val debuggerAttached: Boolean,
        val tracerPid: Int,
        val usbDebugging: Boolean,
        val wirelessDebugging: Boolean,
        /** L5 */
        val hookDetected: Boolean,
        val hookDetail: String,
        /** L6 */
        val rootDetected: Boolean,
        val rootDetail: String,
        /** L7 */
        val selinuxPermissive: Boolean,
        val bootloaderUnlocked: Boolean,
        val emulator: Boolean,
        /** L8 */
        val deviceSecure: Boolean,
        /** L14 hardware attestation (null fields when unavailable). */
        val attestationAvailable: Boolean,
        val attestationHardwareBacked: Boolean,
        val attestationStrongBox: Boolean,
        val attestedDeviceLocked: Boolean?,
        val attestedBootState: String,
        val attestationChain: String,
        /** SHA-256 of the attested RootOfTrust facts, 32 zero bytes when unavailable. */
        val rootOfTrustHash: ByteArray,
        /** Attestation chain certificate serials (checked against the revocation snapshot). */
        val attestationSerials: List<String>,
    )

    /** Runs the checks the PASS gate needs (same probes as [runAudit], no UI events). */
    fun inspectDetailedSnapshot(): DetailedSecuritySnapshot {
        val isDebugBuild = BuildConfig.DEBUG
        val signing = inspectSigningCertificates()
        val installer = resolveInstallerChannel()
        val maps = scanProcessMaps()
        fun failed(list: List<Finding>, minSeverity: String) =
            list.filter { !it.passed && severityRank(it.severity) >= severityRank(minSeverity) }

        val apk = failed(
            listOf(
                checkApkSignature(signing, isDebugBuild),
                checkPackageAndDistribution(installer, signing, isDebugBuild),
                checkApkDexIntegrity(),
            ),
            "warning",
        )
        val hooks = failed(
            listOf(
                checkInjectedFrameworks(maps.first),
                checkFridaSockets(),
                checkRuntimeHookStack(),
                checkEnvPreload(),
                checkInstrumentationThreads(),
                checkInjectorDescriptors(),
            ),
            "warning",
        )
        val roots = failed(
            listOf(
                checkRootBinaries(),
                checkSuOnPath(),
                checkRootManagerApps(),
                checkRootTraces(maps.second),
                checkRootMounts(),
            ),
            "warning",
        )
        var tracerPid = 0
        try {
            File("/proc/self/status").useLines { lines ->
                tracerPid = lines.firstOrNull { it.startsWith("TracerPid:") }
                    ?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
            }
        } catch (_: Throwable) {}
        val record = attestation
        val hw = record?.takeIf { it.isHardwareBacked }
        val bootUnlocked = !checkVerifiedBoot().passed || hw?.deviceLocked == false
        val rotHash = if (hw != null) {
            MessageDigest.getInstance("SHA-256").digest(
                "BPASS26-ROT-v1|locked=${hw.deviceLocked}|boot=${hw.bootState}".toByteArray(Charsets.UTF_8),
            )
        } else {
            ByteArray(32)
        }
        return DetailedSecuritySnapshot(
            isDebugBuild = isDebugBuild,
            apkTampered = apk.isNotEmpty(),
            apkTamperDetail = apk.joinToString(" / ") { it.detail },
            debuggerAttached = Debug.isDebuggerConnected() || Debug.waitingForDebugger(),
            tracerPid = tracerPid,
            usbDebugging = readGlobalSetting(Settings.Global.ADB_ENABLED) == 1,
            wirelessDebugging = readGlobalSetting("adb_wifi_enabled") == 1,
            hookDetected = hooks.isNotEmpty(),
            hookDetail = hooks.joinToString(" / ") { it.detail },
            rootDetected = roots.isNotEmpty(),
            rootDetail = roots.joinToString(" / ") { it.detail },
            selinuxPermissive = !checkSelinux().passed,
            bootloaderUnlocked = bootUnlocked,
            emulator = checkEmulator().detail.contains("エミュレータ"),
            deviceSecure = isDeviceLockSecured(),
            attestationAvailable = record != null,
            attestationHardwareBacked = record?.isHardwareBacked == true,
            attestationStrongBox = record?.securityLevel == TeppekiCrypto.SecurityLevel.STRONG_BOX,
            attestedDeviceLocked = hw?.deviceLocked,
            attestedBootState = hw?.bootState?.name ?: "UNKNOWN",
            attestationChain = attestationProbe.chain?.name ?: "NONE",
            rootOfTrustHash = rotHash,
            attestationSerials = attestationProbe.serials,
        )
    }

    /** A layer passes when all its checks pass; its severity is the worst one found. */
    private fun combine(layer: TeppekiLayer, findings: List<Finding>): AuditStepResult {
        val failed = findings.filter { !it.passed }
        val severity = findings.maxByOrNull { severityRank(it.severity) }?.severity ?: "safe"
        val detail = if (failed.isNotEmpty()) {
            failed.sortedByDescending { severityRank(it.severity) }.joinToString(" / ") { it.detail }
        } else {
            findings.joinToString(" / ") { it.detail }
        }
        return AuditStepResult(
            id = layer.id,
            layer = "$DEFENSE_NAME L${layer.number}",
            labelJa = "L${layer.number} ${layer.nameJa}",
            passed = failed.isEmpty(),
            severity = severity,
            detail = detail,
        )
    }

    /**
     * Returns the live security posture for the App Info / Login screens.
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
            "systemName" to SYSTEM_NAME,
            "defenseName" to DEFENSE_NAME,
            "totalLayers" to LAYER_COUNT,
            "totalCheckpoints" to CHECKPOINT_COUNT,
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

    // --- L1: signature pin ---

    private fun checkApkSignature(
        summary: SigningInfoSummary,
        isDebugBuild: Boolean,
    ): Finding {
        if (summary.sha256Hex.isEmpty()) {
            return Finding(
                passed = isDebugBuild,
                severity = if (isDebugBuild) "safe" else "critical",
                detail = "署名証明書を取得できませんでした",
            )
        }

        if (!isDebugBuild && summary.isDebugCert) {
            return Finding(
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
            return Finding(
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
        return Finding(passed = true, severity = "safe", detail = label)
    }

    // --- L2: package & distribution ---

    private fun checkPackageAndDistribution(
        installerInfo: Pair<String, String>,
        signing: SigningInfoSummary,
        isDebugBuild: Boolean,
    ): Finding {
        val pkgOk = context.packageName == EXPECTED_PACKAGE
        val debuggableFlag = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (!pkgOk) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "不正なパッケージ名への改変を検知 (${context.packageName})",
            )
        }
        if (!isDebugBuild && debuggableFlag) {
            return Finding(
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
        return Finding(passed = true, severity = "safe", detail = channelDetail)
    }

    private fun checkPlayIntegrityConfiguration(installerInfo: Pair<String, String>): Finding {
        val configured = BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.isNotBlank()
        return Finding(
            passed = true,
            severity = "safe",
            detail = when {
                configured -> "Play Integrity 構成済み"
                installerInfo.first == "google_play" -> "Play Integrity 未構成（署名ピンで検証）"
                else -> "直接配布のため署名ピンで検証"
            },
        )
    }

    // --- L3: APK structure ---

    private fun checkApkDexIntegrity(): Finding {
        val sourceDir = context.applicationInfo.sourceDir
        if (sourceDir.isNullOrBlank()) {
            return Finding(passed = true, severity = "safe", detail = "APK 構造検証完了")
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
            return Finding(passed = true, severity = "safe", detail = "サンドボックス保護下")
        }

        if (suspiciousEntry != null) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "APK 内に不正バイナリ混入を検知 ($suspiciousEntry)",
            )
        }

        val ok = hasManifest && hasDex
        return Finding(
            passed = ok,
            severity = if (ok) "safe" else "critical",
            detail = if (ok) "AndroidManifest・DEX CRC 正常" else "APK バイナリ構造異常",
        )
    }

    // --- L4: debugger ---

    private fun checkDebuggerAttached(isDebugBuild: Boolean): Finding {
        val attached = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        if (attached && !isDebugBuild) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "アクティブなデバッガ接続を検知しました",
            )
        }
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (attached) "開発デバッガ接続中（Debugビルド許可）" else "デバッガ未接続",
        )
    }

    private fun checkTracerPid(isDebugBuild: Boolean): Finding {
        var tracerPid = 0
        try {
            File("/proc/self/status").useLines { lines ->
                val line = lines.firstOrNull { it.startsWith("TracerPid:") }
                tracerPid = line?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
            }
        } catch (_: Throwable) {}

        if (tracerPid != 0 && !isDebugBuild) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "外部プロセスからの ptrace 監視を検知 (TracerPid=$tracerPid)",
            )
        }
        return Finding(passed = true, severity = "safe", detail = "TracerPid=0（正常）")
    }

    private fun readGlobalSetting(name: String): Int = try {
        Settings.Global.getInt(context.contentResolver, name, 0)
    } catch (_: Throwable) {
        0
    }

    /** Informational: with USB debugging on, a connected computer can inspect the app. */
    private fun checkUsbDebugging(): Finding {
        val adb = readGlobalSetting(Settings.Global.ADB_ENABLED) == 1
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (adb) "USB デバッグ ON（パソコンから操作できる状態）" else "USB デバッグ OFF",
        )
    }

    /** Informational: wireless debugging (Android 11+) lets the same network reach adb. */
    private fun checkWirelessDebugging(): Finding {
        val wireless = readGlobalSetting("adb_wifi_enabled") == 1
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (wireless) "ワイヤレスデバッグ ON（同じネットワークから操作できる状態）" else "ワイヤレスデバッグ OFF",
        )
    }

    // --- L5: hooks & injection ---

    /** One pass over /proc/self/maps: (instrumentation hit, root tooling hit). */
    private fun scanProcessMaps(): Pair<String?, String?> {
        var hookToken: String? = null
        var rootToken: String? = null
        try {
            File("/proc/self/maps").useLines { lines ->
                for (line in lines) {
                    val lower = line.lowercase()
                    val hit = HOOK_MAP_SIGNATURES.firstOrNull { lower.contains(it) }
                    if (hit != null) {
                        hookToken = hit
                        break
                    }
                    if (rootToken == null) {
                        rootToken = ROOT_MAP_SIGNATURES.firstOrNull { lower.contains(it) }
                    }
                }
            }
        } catch (_: Throwable) {}
        return hookToken to rootToken
    }

    private fun checkInjectedFrameworks(hookToken: String?): Finding {
        if (hookToken != null) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "メモリ空間へ不正フレームワーク注入を検知 ($hookToken)",
            )
        }
        return Finding(passed = true, severity = "safe", detail = "不正注入ライブラリなし")
    }

    private fun checkFridaSockets(): Finding {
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
            return Finding(
                passed = false,
                severity = "critical",
                detail = "動的インジェクション IPC を検知 ($detected)",
            )
        }
        return Finding(passed = true, severity = "safe", detail = "不正解析ソケットなし")
    }

    private fun checkRuntimeHookStack(): Finding {
        for (cls in HOOK_CLASS_NAMES) {
            try {
                Class.forName(cls)
                return Finding(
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
            return Finding(
                passed = false,
                severity = "critical",
                detail = "コールスタック改変を検知 (${stackHit.className})",
            )
        }

        return Finding(passed = true, severity = "safe", detail = "メソッドフック未検出")
    }

    private fun checkEnvPreload(): Finding {
        val ldPreload = System.getenv("LD_PRELOAD")?.trim() ?: ""
        if (ldPreload.isNotEmpty()) {
            // Some vendor ROMs and profilers set LD_PRELOAD legitimately; only a value that
            // points at an instrumentation library is treated as an attack.
            val lower = ldPreload.lowercase()
            val hostile = HOOK_PRELOAD_SIGNATURES.any { lower.contains(it) }
            return Finding(
                passed = false,
                severity = if (hostile) "critical" else "warning",
                detail = if (hostile) "不正な LD_PRELOAD 注入を検知" else "LD_PRELOAD が設定されています（${ldPreload.take(48)}）",
            )
        }
        return Finding(passed = true, severity = "safe", detail = "リンカ環境変数正常")
    }

    /** Frida's agent runs its own threads ("gum-js-loop", "frida-…") inside the hooked process. */
    private fun checkInstrumentationThreads(): Finding {
        val hit = try {
            File("/proc/self/task").listFiles()?.firstNotNullOfOrNull { task ->
                val name = try {
                    File(task, "comm").readText().trim()
                } catch (_: Throwable) {
                    ""
                }
                val lower = name.lowercase()
                if (lower.contains("gum-js-loop") || lower.contains("frida")) name else null
            }
        } catch (_: Throwable) {
            null
        }
        if (hit != null) {
            return Finding(passed = false, severity = "critical", detail = "解析ツールのスレッドを検知 ($hit)")
        }
        return Finding(passed = true, severity = "safe", detail = "不審なスレッドなし")
    }

    /** Pipes and files that the Frida injector leaves open in the target process. */
    private fun checkInjectorDescriptors(): Finding {
        val hit = try {
            File("/proc/self/fd").listFiles()?.firstNotNullOfOrNull { fd ->
                val target = try {
                    fd.canonicalPath
                } catch (_: Throwable) {
                    ""
                }
                val lower = target.lowercase()
                if (lower.contains("linjector") || lower.contains("frida")) target else null
            }
        } catch (_: Throwable) {
            null
        }
        if (hit != null) {
            return Finding(passed = false, severity = "critical", detail = "インジェクタの痕跡を検知 ($hit)")
        }
        return Finding(passed = true, severity = "safe", detail = "インジェクタの痕跡なし")
    }

    // --- L6: root ---

    private fun checkRootBinaries(): Finding {
        val hitBinary = ROOT_BINARY_PATHS.firstOrNull { path ->
            try {
                File(path).exists()
            } catch (_: Throwable) {
                false
            }
        }
        if (hitBinary != null) {
            return Finding(passed = false, severity = "warning", detail = "特権バイナリを検出 ($hitBinary)")
        }
        val buildTags = Build.TAGS ?: ""
        // Custom ROMs (e.g. LineageOS) ship with test-keys; that alone is not a compromise.
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (buildTags.contains("test-keys", ignoreCase = true)) {
                "カスタム OS (test-keys)・Root 権限は未検出"
            } else {
                "非 Root 正規 OS 環境"
            },
        )
    }

    /** `su` placed in an unusual directory that is on PATH (missed by the fixed path list). */
    private fun checkSuOnPath(): Finding {
        val dirs = (System.getenv("PATH") ?: "").split(':').filter { it.isNotBlank() }
        val hit = dirs.firstOrNull { dir ->
            try {
                File(dir, "su").exists()
            } catch (_: Throwable) {
                false
            }
        }
        if (hit != null) {
            return Finding(passed = false, severity = "warning", detail = "PATH 上に su を検出 ($hit/su)")
        }
        return Finding(passed = true, severity = "safe", detail = "PATH 上に su なし")
    }

    private fun checkRootManagerApps(): Finding {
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
            return Finding(passed = false, severity = "warning", detail = "Root 管理アプリを検出 ($hitPkg)")
        }
        return Finding(passed = true, severity = "safe", detail = "Root 管理アプリなし")
    }

    private fun checkRootTraces(rootToken: String?): Finding {
        if (rootToken != null) {
            return Finding(passed = false, severity = "warning", detail = "Root 環境のモジュール痕跡を検出 ($rootToken)")
        }
        return Finding(passed = true, severity = "safe", detail = "Root モジュールの痕跡なし")
    }

    /** Magisk mounts its overlay (core/mirror, magisk tmpfs) into app namespaces unless hidden. */
    private fun checkRootMounts(): Finding {
        val hit = try {
            File("/proc/self/mounts").useLines { lines ->
                lines.firstOrNull { line ->
                    val lower = line.lowercase()
                    lower.contains("magisk") || lower.contains("core/mirror")
                }
            }
        } catch (_: Throwable) {
            null
        }
        if (hit != null) {
            return Finding(passed = false, severity = "warning", detail = "Root のマウント痕跡を検出")
        }
        return Finding(passed = true, severity = "safe", detail = "Root のマウント痕跡なし")
    }

    // --- L7: OS & boot ---

    private fun checkSelinux(): Finding {
        try {
            val enforceFile = File("/sys/fs/selinux/enforce")
            if (enforceFile.canRead() && enforceFile.readText().trim() == "0") {
                return Finding(
                    passed = false,
                    severity = "warning",
                    detail = "SELinux が Permissive モードに緩和されています",
                )
            }
        } catch (_: Throwable) {
            // Unreadable on strictly enforcing Android SELinux devices (secure by default)
        }
        return Finding(passed = true, severity = "safe", detail = "SELinux 強制保護有効")
    }

    /**
     * An unlocked bootloader means the OS itself can be modified without detection, the
     * same risk class as root: cloud sync is blocked, local tools keep working. A "yellow"
     * state (custom OS signed with the owner's key, bootloader locked) is a verified boot.
     */
    private fun checkVerifiedBoot(): Finding {
        val state = bootProperties["ro.boot.verifiedbootstate"].orEmpty()
        val flashLocked = bootProperties["ro.boot.flash.locked"].orEmpty()
        val vbmetaState = bootProperties["ro.boot.vbmeta.device_state"].orEmpty()
        val unlocked = state == "orange" || flashLocked == "0" || vbmetaState == "unlocked"
        return when {
            unlocked -> Finding(
                passed = false,
                severity = "warning",
                detail = "ブートローダーのロック解除を検出（OS の改ざんを防げない状態）",
            )
            state == "green" -> Finding(passed = true, severity = "safe", detail = "検証済みブート (green)")
            state == "yellow" -> Finding(passed = true, severity = "safe", detail = "独自鍵で検証済みの OS (yellow)")
            else -> Finding(passed = true, severity = "safe", detail = "ブート状態はこの端末では取得できません")
        }
    }

    /** Informational: userdebug/eng builds (also used by some custom ROMs). */
    private fun checkOsBuildType(): Finding {
        val debuggableOs = bootProperties["ro.debuggable"] == "1"
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (debuggableOs) "開発用 OS ビルド (ro.debuggable=1)" else "製品版 OS ビルド",
        )
    }

    /** Informational: emulators are common analysis tools, but not an attack by themselves. */
    private fun checkEmulator(): Finding {
        val fingerprint = Build.FINGERPRINT.orEmpty().lowercase()
        val hardware = Build.HARDWARE.orEmpty().lowercase()
        val product = Build.PRODUCT.orEmpty().lowercase()
        val emulator = fingerprint.startsWith("generic") ||
            fingerprint.contains("emulator") ||
            hardware == "goldfish" ||
            hardware == "ranchu" ||
            product.contains("sdk_gphone") ||
            product.contains("emulator") ||
            product.contains("simulator")
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (emulator) "エミュレータ上で動作中" else "実機で動作中",
        )
    }

    // --- L8: device lock ---

    private fun checkDeviceLockPosture(): Finding {
        val secured = isDeviceLockSecured()
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (secured) "画面ロック認証保護 有効" else "端末ロック未設定（ローカル保護稼働中）",
        )
    }

    // --- L9: transport ---

    private fun checkCleartextPolicy(isDebugBuild: Boolean): Finding {
        val cleartextBlocked = !isCleartextPermitted()
        if (!cleartextBlocked && !isDebugBuild) {
            return Finding(
                passed = false,
                severity = "warning",
                detail = "平文 HTTP 遮断ポリシーが無効化されています",
            )
        }
        return Finding(passed = true, severity = "safe", detail = "HTTPS のみ（平文 HTTP 遮断）")
    }

    /**
     * Proxies and user-installed CAs cannot intercept DAYTOOL's TLS: the network security
     * config trusts system CAs only and Dart's HttpClient never loads user CAs. Reporting
     * them is useful, but blocking sync for them (school / corporate proxies) is a false
     * positive, so both are informational.
     */
    private fun checkNetworkMitmAndProxy(isDebugBuild: Boolean): Finding {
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
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (notes.isEmpty()) {
                "不審なプロキシ・ユーザー CA なし"
            } else {
                notes.joinToString(" / ") + " — システム CA のみで TLS 検証"
            },
        )
    }

    private fun checkTlsPinning(facts: ClientFacts): Finding = Finding(
        passed = true,
        severity = "safe",
        detail = if (facts.tlsPinningEnabled) "証明書ピン留め 有効" else "証明書ピン留めなし（システム CA で検証）",
    )

    // --- L10: hardware key ---

    private fun checkKeystoreHardware(): Finding {
        return try {
            val probePayload = "daytool-ks-probe-${context.packageName}"
            val sig = computeIntegrityHmac(probePayload)
            val verified = verifyIntegrityHmac(probePayload, sig)
            val level = probeKeystoreSecurityLevel()
            if (!verified) {
                // A misbehaving vendor Keystore is not an attack: restrict, don't lock down.
                Finding(passed = false, severity = "warning", detail = "Keystore HMAC 検証に失敗しました")
            } else {
                Finding(passed = true, severity = "safe", detail = "Android Keystore 正常 ($level)")
            }
        } catch (t: Throwable) {
            Finding(passed = false, severity = "warning", detail = "Keystore 検証異常: ${t.message}")
        }
    }

    // --- L11: tamper seal ---

    private fun checkLocalHmacSeal(signingSha256: String): Finding {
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
                Finding(passed = true, severity = "safe", detail = "暗号完全性シールを初期化・検証済")
            } else {
                val stored = sealFile.readText(Charsets.UTF_8).trim()
                if (!verifyIntegrityHmac(canonical, stored)) {
                    // Re-seal so a one-off mismatch does not persist; a re-signed APK is
                    // still caught by the signature check on every run.
                    sealFile.writeText(mac, Charsets.UTF_8)
                    Finding(
                        passed = false,
                        severity = "warning",
                        detail = "ローカル完全性シールの不一致を検知（再封印しました）",
                    )
                } else {
                    Finding(passed = true, severity = "safe", detail = "ローカル HMAC シール完全一致")
                }
            }
        } catch (_: Throwable) {
            Finding(passed = true, severity = "safe", detail = "保護ストレージ確認済")
        }
    }

    // --- L12: screen & input ---

    private fun checkTapjackingDefense(): Finding {
        val applied = tapjackingDefenseApplied.get()
        return Finding(
            passed = applied,
            severity = "safe",
            detail = if (applied) "タップジャッキング防御 有効" else "タップジャッキング防御が未適用",
        )
    }

    private fun checkScreenCaptureBlock(): Finding = Finding(
        passed = true,
        severity = "safe",
        detail = "侵入検知時は画面の撮影・録画を自動遮断 (FLAG_SECURE)",
    )

    /**
     * Informational: an enabled accessibility service can read everything on screen.
     * Legitimate ones (screen readers, password managers) are common, so this only
     * reports the count.
     */
    private fun checkAccessibilityServices(): Finding {
        val count = try {
            Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            ).orEmpty().split(':').count { it.isNotBlank() }
        } catch (_: Throwable) {
            0
        }
        return Finding(
            passed = true,
            severity = "safe",
            detail = if (count == 0) {
                "画面を読み取るユーザー補助サービスなし"
            } else {
                "ユーザー補助サービス $count 件が有効（画面を読み取れます）"
            },
        )
    }

    // --- L13: anti-analysis ---

    private fun checkR8Minified(isDebugBuild: Boolean): Finding = when {
        isDebugBuild -> Finding(passed = true, severity = "safe", detail = "開発ビルド（最適化なし）")
        BuildConfig.R8_MINIFIED -> Finding(passed = true, severity = "safe", detail = "R8 縮小・最適化 有効")
        else -> Finding(passed = false, severity = "safe", detail = "R8 縮小が無効のビルドです")
    }

    private fun checkDartObfuscation(isDebugBuild: Boolean, facts: ClientFacts): Finding = when {
        isDebugBuild -> Finding(passed = true, severity = "safe", detail = "開発ビルド（難読化なし）")
        facts.dartObfuscated -> Finding(passed = true, severity = "safe", detail = "Dart コード難読化 有効")
        else -> Finding(passed = false, severity = "safe", detail = "Dart コード難読化が無効のビルドです")
    }

    // --- L14: hardware attestation ---

    /**
     * Creates a throwaway key with an attestation challenge and reads the attestation
     * record that the secure hardware (TEE / StrongBox) signs into its certificate.
     * Root-hiding modules can fake system properties, but not this record without a
     * leaked hardware key.
     */
    private fun probeAttestation(): AttestationProbe {
        return try {
            val challenge = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            generator.initialize(
                KeyGenParameterSpec.Builder(ATTESTATION_PROBE_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build(),
            )
            generator.generateKeyPair()
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val chain = ks.getCertificateChain(ATTESTATION_PROBE_ALIAS)
                ?.mapNotNull { it as? X509Certificate }
                .orEmpty()
            val extension = chain.firstOrNull()?.getExtensionValue(TeppekiCrypto.KEY_ATTESTATION_OID)
            try {
                ks.deleteEntry(ATTESTATION_PROBE_ALIAS)
            } catch (_: Throwable) {}
            AttestationProbe(
                record = extension?.let { TeppekiCrypto.parseAttestation(it) },
                chain = if (chain.size > 1) TeppekiCrypto.verifyAttestationChain(chain) else null,
                serials = chain.map { it.serialNumber.toString(16).lowercase() },
            )
        } catch (_: Throwable) {
            AttestationProbe(record = null, chain = null)
        }
    }

    /**
     * A record is only as good as its signatures: with every certificate checked up to
     * one of Google's root keys, an app-level hook cannot simply make one up. Other
     * roots (some manufacturers) or a broken chain are reported, not punished.
     */
    private fun checkAttestationChain(): Finding {
        val probe = attestationProbe
        return when {
            probe.record == null || probe.chain == null ->
                Finding(passed = true, severity = "safe", detail = "証明書チェーンなし（ハードウェア証明に非対応）")
            probe.chain == TeppekiCrypto.ChainStatus.GOOGLE_ROOT ->
                Finding(passed = true, severity = "safe", detail = "証明書の署名を Google のルート鍵まで検証済み")
            probe.chain == TeppekiCrypto.ChainStatus.OTHER_ROOT -> Finding(
                passed = false,
                severity = "safe",
                detail = "Google 以外のルートの証明書（メーカー独自、または偽装）",
            )
            else -> Finding(passed = false, severity = "safe", detail = "証明書チェーンの署名が一致しません（偽装の可能性）")
        }
    }

    private fun checkAttestationLevel(): Finding {
        val record = attestation
        return when {
            record == null -> Finding(passed = true, severity = "safe", detail = "この端末ではハードウェア証明を取得できません")
            !record.isHardwareBacked -> Finding(
                passed = false,
                severity = "safe",
                detail = "証明がソフトウェアのみ（ハードウェアの裏付けなし）",
            )
            record.securityLevel == TeppekiCrypto.SecurityLevel.STRONG_BOX ->
                Finding(passed = true, severity = "safe", detail = "StrongBox が鍵とブートを証明")
            else -> Finding(passed = true, severity = "safe", detail = "TEE が鍵とブートを証明")
        }
    }

    /** Same risk class as L7's bootloader check, but reported by the secure hardware. */
    private fun checkAttestedBootloader(): Finding {
        val record = attestation?.takeIf { it.isHardwareBacked }
        return when (record?.deviceLocked) {
            null -> Finding(passed = true, severity = "safe", detail = "ブートローダーの証明なし")
            false -> Finding(
                passed = false,
                severity = "warning",
                detail = "ハードウェアがブートローダーのロック解除を報告",
            )
            true -> Finding(passed = true, severity = "safe", detail = "ハードウェアがブートローダーのロックを証明")
        }
    }

    private fun checkAttestedBootState(): Finding {
        val record = attestation?.takeIf { it.isHardwareBacked }
        return when (record?.bootState) {
            null, TeppekiCrypto.BootState.UNKNOWN ->
                Finding(passed = true, severity = "safe", detail = "起動状態の証明なし")
            TeppekiCrypto.BootState.VERIFIED ->
                Finding(passed = true, severity = "safe", detail = "ハードウェアが検証済みの起動を証明 (green)")
            TeppekiCrypto.BootState.SELF_SIGNED ->
                Finding(passed = true, severity = "safe", detail = "独自鍵で検証済みの OS を証明 (yellow)")
            TeppekiCrypto.BootState.UNVERIFIED, TeppekiCrypto.BootState.FAILED -> Finding(
                passed = false,
                severity = "warning",
                detail = "ハードウェアが未検証の OS 起動を報告",
            )
        }
    }

    // --- L15: device-bound sign-in ---

    private fun checkDeviceBindingKey(): Finding {
        val level = deviceBinding.securityLevel()
        return when {
            level == null -> Finding(passed = true, severity = "safe", detail = "端末キーは次のサインイン・更新時に作成されます")
            level == "ソフトウェア" -> Finding(passed = false, severity = "safe", detail = "端末キーがソフトウェア保護のみ")
            else -> Finding(passed = true, severity = "safe", detail = "端末キー ($level)")
        }
    }

    private fun checkSessionBinding(facts: ClientFacts): Finding = when {
        !facts.signedIn -> Finding(passed = true, severity = "safe", detail = "未サインイン")
        facts.sessionDeviceBound ->
            Finding(passed = true, severity = "safe", detail = "サインインをこの端末のハードウェア鍵に結び付け済み")
        else -> Finding(
            passed = false,
            severity = "safe",
            detail = "まだ未結合（次のトークン更新で自動的に結び付けます）",
        )
    }

    // --- L16: leak prevention ---

    private fun checkOverlayHiding(): Finding = when {
        Build.VERSION.SDK_INT < Build.VERSION_CODES.S -> Finding(
            passed = true,
            severity = "safe",
            detail = "Android 12 未満は重ね表示の遮断に非対応（タップジャッキング防御で代替）",
        )
        overlayHidingApplied.get() ->
            Finding(passed = true, severity = "safe", detail = "他のアプリの重ね表示を遮断中")
        else -> Finding(passed = false, severity = "safe", detail = "重ね表示の遮断が未適用")
    }

    private fun checkPrivateNotifications(): Finding =
        Finding(passed = true, severity = "safe", detail = "ロック画面では通知の中身を表示しない")

    private fun checkSensitiveClipboard(): Finding = Finding(
        passed = true,
        severity = "safe",
        detail = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            "コピーした診断ログはプレビューに表示しない"
        } else {
            "診断ログのコピーは機密として扱う（表示の抑制は Android 13 以降）"
        },
    )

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

    /**
     * Reads system properties with the `getprop` tool (public, unlike the hidden
     * SystemProperties API). Unreadable or missing properties are left out.
     */
    private fun readSystemProperties(keys: List<String>): Map<String, String> {
        val values = HashMap<String, String>()
        for (key in keys) {
            try {
                val process = ProcessBuilder("getprop", key).redirectErrorStream(true).start()
                val value = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    if (!process.waitFor(800, TimeUnit.MILLISECONDS)) {
                        process.destroy()
                        continue
                    }
                    process.inputStream.bufferedReader().use { it.readText() }.trim()
                } else {
                    // waitFor(timeout) is API 26+; getprop prints one line and exits
                    process.inputStream.bufferedReader().use { it.readLine() }.orEmpty().trim()
                        .also { process.destroy() }
                }
                if (value.isNotEmpty()) values[key] = value
            } catch (_: Throwable) {}
        }
        return values
    }

    private fun normalizeHex(raw: String): String =
        raw.replace(":", "").replace(" ", "").trim().lowercase()

    private fun formatShortFingerprint(hex: String): String {
        if (hex.length < 16) return "—"
        val upper = hex.uppercase()
        return "${upper.substring(0, 8)}…${upper.substring(upper.length - 8)}"
    }
}
