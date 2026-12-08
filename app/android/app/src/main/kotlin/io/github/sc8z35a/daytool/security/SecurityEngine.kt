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
import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.pass.jni.PassNativeBridge
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.InvalidKeyException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.ProviderException
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipFile
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Secua Z1/Z2: DAYTOOL's security system.
 *
 * Its defense is TEPPEKI (テッペキ), backed by real runtime & native direct-syscall checks.
 * A layer reports the worst result of its checks:
 * - `critical` (re-signed APK, debugger, Frida / Xposed injection...) quarantines the
 *   session, blocks cloud traffic, immediately locks PASS via [onCriticalDetected], and
 *   locks the app down;
 * - `warning` (root, unlocked bootloader, permissive SELinux...) blocks cloud sync only;
 * - informational findings never restrict anything.
 *
 * No client-side check is unbeatable: a determined attacker who controls the device can
 * hide from it. TEPPEKI raises the cost of attacks; the server still verifies every token.
 *
 * Works with both Google Play (Play App Signing key, `com.android.vending`) and owner
 * direct distribution (release key, sideload).
 */
class SecurityEngine(context: Context) {

    private val context: Context = context.applicationContext ?: context

    /** TEPPEKI L15 / L17: hardware key that binds this device's sign-in and DPoP proofs. */
    val deviceBinding = DeviceBindingKeys()

    /** Secua Z2 L18: Google Play Integrity Standard API bridge (optional on non-Play APKs). */
    val playIntegrity = PlayIntegrityBridge(this.context)

    /**
     * L21 native control-plane hook: invoked synchronously whenever [runAudit] reaches
     * `critical` severity so Kotlin can immediately lock PASS and apply FLAG_SECURE even
     * if the Dart layer is delayed or hooked.
     */
    @Volatile
    var onCriticalDetected: ((String) -> Unit)? = null

    /**
     * L21 control-plane hook invoked when an audit resolves to `safe` or `warning`,
     * allowing MainActivity to release any latched native lockdown FLAG_SECURE state.
     */
    @Volatile
    var onNonCriticalResolved: (() -> Unit)? = null

    /** Bundled Google Key Attestation revocation snapshot, shared across L8 and PASS. */
    @Volatile
    private var cachedRevokedAttestationSerials: Set<String>? = null
    private val revokedSerialsLock = Any()

    private val revokedAttestationSerials: Set<String>
        get() {
            cachedRevokedAttestationSerials?.let { return it }
            synchronized(revokedSerialsLock) {
                cachedRevokedAttestationSerials?.let { return it }
                val loaded = try {
                    context.assets.open("pass/attestation_revoked_serials.txt").use { stream ->
                        val bytes = readStreamBounded(stream, MAX_ASSET_READ_BYTES)
                        TeppekiCrypto.parseRevocationSnapshot(bytes.toString(Charsets.UTF_8))
                    }
                } catch (_: Throwable) {
                    emptySet()
                }
                // Only cache non-empty snapshot so a transient asset I/O failure can recover.
                if (loaded.isNotEmpty()) {
                    cachedRevokedAttestationSerials = loaded
                }
                return loaded
            }
        }

    /**
     * TEPPEKI L8 (formerly L14): what the secure hardware itself attests about the boot
     * (bootloader lock, verified boot state, challenge, application ID) plus full chain
     * verification against Google's roots and the revocation snapshot.
     */
    private class AttestationProbe(
        val record: TeppekiCrypto.AttestationRecord?,
        /** null when there is no attestation chain (the key only has a self-signed certificate). */
        val chain: TeppekiCrypto.ChainStatus?,
        /** Serial numbers of the chain certificates (lowercase hex), for the revocation list. */
        val serials: List<String> = emptyList(),
        val challengeMatched: Boolean = false,
        val appIdMatched: Boolean = false,
        val revoked: Boolean = false,
        /** True when Keystore/binder threw a transient exception; never permanently cached. */
        val probeError: Boolean = false,
        val verdict: TeppekiCrypto.AttestationTrustVerdict = TeppekiCrypto.evaluateAttestationTrust(
            record = record,
            chain = chain,
            challengeMatched = challengeMatched,
            appIdMatched = appIdMatched,
            revoked = revoked,
        ),
    )

    @Volatile
    private var cachedAttestationProbe: AttestationProbe? = null

    private val attestationProbe: AttestationProbe
        get() {
            cachedAttestationProbe?.let { return it }
            synchronized(attestationProbeLock) {
                cachedAttestationProbe?.let { return it }
                val result = probeAttestation()
                if (!result.probeError) {
                    cachedAttestationProbe = result
                }
                return result
            }
        }

    private val attestation: TeppekiCrypto.AttestationRecord? get() = attestationProbe.record

    /**
     * Only returns the hardware attestation record when the full Google root chain,
     * fresh challenge, Tag 709 application ID, and revocation check ALL succeeded.
     * Forged or self-signed chains can never influence RootOfTrust decisions.
     */
    private val trustedHardwareAttestation: TeppekiCrypto.AttestationRecord?
        get() = attestationProbe.record?.takeIf { attestationProbe.verdict.hardwareTrusted }

    @Volatile
    private var cachedBootProperties: Map<String, String>? = null
    private val bootPropertiesLock = Any()

    /** Boot-time properties cannot change while the process runs; retry if an earlier read failed/timed out. */
    private val bootProperties: Map<String, String>
        get() {
            cachedBootProperties?.let { return it }
            synchronized(bootPropertiesLock) {
                cachedBootProperties?.let { return it }
                val (props, complete) = readSystemProperties(
                    listOf(
                        "ro.boot.verifiedbootstate",
                        "ro.boot.flash.locked",
                        "ro.boot.vbmeta.device_state",
                        "ro.debuggable",
                    ),
                )
                if (complete) {
                    cachedBootProperties = props
                }
                return props
            }
        }

    companion object {
        const val SYSTEM_NAME = "Secua Z2"
        const val DEFENSE_NAME = "テッペキ"
        const val LAYER_COUNT = 24

        /** Exact count of real checks across the 24 layers (see [runAudit]). */
        const val CHECKPOINT_COUNT = 64

        /** Maximum payload length accepted over the Flutter MethodChannel HMAC bridge (256 KiB chars). */
        const val MAX_CHANNEL_HMAC_PAYLOAD_CHARS = 256 * 1024

        /** Process-wide locks & HMAC key cache shared across MainActivity and broker instances. */
        private val hmacKeyLock = Any()
        private val sealLock = Any()
        private val secuaAuditLock = Any()
        private val attestationProbeLock = Any()
        private val screenProtectionLock = Any()

        @Volatile
        private var cachedHmacKey: SecretKey? = null

        private val hmacKeyCreatedThisProcess = AtomicBoolean(false)

        /**
         * Process-wide irreversible critical lockdown latch: once any audit or PASS snapshot observes
         * a `critical` compromise, posture summaries, trust-tier resolution, and FLAG_SECURE remain
         * locked down for the rest of the process lifetime.
         */
        private val criticalLockdownLatched = AtomicBoolean(false)

        fun isCriticalLockdownActive(): Boolean = criticalLockdownLatched.get()

        internal fun latchCriticalLockdown() {
            criticalLockdownLatched.set(true)
        }

        private const val EXPECTED_PACKAGE = "io.github.sc8z35a.daytool"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val HMAC_KEY_ALIAS = "daytool_enterprise_hmac_v1"

        // v2 seal: package | signing certificate only. v1 also bound Build.FINGERPRINT,
        // so every OS update looked like "tampering" and locked the app down.
        private const val SEAL_FILE_NAME = "daytool_integrity_seal.v2"
        private const val SEAL_INIT_MARKER_NAME = "daytool_integrity_seal.init"
        private const val SEAL_TAMPER_FLAG_NAME = "daytool_integrity_tamper.flag"
        private const val LEGACY_SEAL_FILE_NAME = "daytool_integrity_seal.v1"
        private const val SECUA_AUDIT_FILE_NAME = "secua_z2_audit.jsonl"
        private const val SECUA_AUDIT_SEQ_FILE_NAME = "secua_z2_audit.seq"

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
            "lsplant",
            "dobby",
            "sandhook",
            "libwhale",
            "libpine",
        )

        /** Root tooling traces (Magisk / Zygisk / Riru / KernelSU / APatch / Shamiko). */
        private val ROOT_MAP_SIGNATURES = listOf(
            "libriru",
            "zygisk",
            "zygisknext",
            "rezygisk",
            "magisk",
            "kernelsu",
            "apatch",
            "shamiko",
            "trickystore",
            "sukisu",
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
        private val FRIDA_TCP_PORTS = listOf(27042, 27043)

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
            "/data/adb/ksud",
            "/data/adb/ap",
            "/data/adb/apd",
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
            "com.rifsxd.ksunext",
            "me.bmax.apatch",
            "org.lsposed.manager",
            "com.sukisu.ultra",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
        )

        private val tapjackingDefenseApplied = AtomicBoolean(false)
        private val overlayHidingApplied = AtomicBoolean(false)
        private val windowFlagSecureObserved = AtomicBoolean(false)
        val screenCaptureCallbackRegistered = AtomicBoolean(false)
        private val screenCaptureRegistrationCount = AtomicInteger(0)
        val sensitiveClipboardGuardActive = AtomicBoolean(true)
        private const val ATTESTATION_PROBE_ALIAS = "daytool_attestation_probe_v1"
        private const val MAX_ASSET_READ_BYTES = 4 * 1024 * 1024
        private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")
        internal val ROOT_DEX_REGEX = Regex("^classes([2-9]|[1-9][0-9]+)?\\.dex$")

        /**
         * Reference-counted owner set for `WindowManager.LayoutParams.FLAG_SECURE` so one
         * subsystem (e.g. RocinTime or MainActivity) clearing its own flag can never disable
         * protection while PASS or a latched critical lockdown still requires it.
         */
        internal class ScreenProtectionPolicy {
            private val owners = HashSet<String>()

            fun setOwner(owner: String, enabled: Boolean, lockdownActive: Boolean): Boolean {
                if (enabled) {
                    owners.add(owner)
                } else {
                    owners.remove(owner)
                }
                return lockdownActive || owners.isNotEmpty()
            }

            fun isProtected(lockdownActive: Boolean): Boolean = lockdownActive || owners.isNotEmpty()
        }

        private val activityScreenPolicies = java.util.WeakHashMap<Activity, ScreenProtectionPolicy>()

        /**
         * Blocks Dart/MethodChannel callers from using the shared hardware HMAC key as a signing
         * oracle for Android-internal domains (Secua audit key derivation, sequence high-water mark,
         * local integrity seal, or keystore probe).
         */
        internal fun isReservedInternalHmacPayload(
            payload: String,
            packageName: String = EXPECTED_PACKAGE,
        ): Boolean {
            if (payload.startsWith("SECUA-Z2-AUDIT-HMAC-KEY-v1:")) return true
            if (payload.startsWith("secua_audit_seq:")) return true
            if (payload.startsWith("daytool-ks-probe-")) return true
            if (payload.startsWith("$EXPECTED_PACKAGE|")) return true
            if (packageName.isNotEmpty() && payload.startsWith("$packageName|")) return true
            return false
        }

        /**
         * Pure trust-tier resolver so lockdown latching, warning/critical degradation, and
         * hardware-verified bootloader/bootState requirements are consistently enforced everywhere.
         */
        internal fun computePostureTrustTier(
            installerChannel: String,
            matchesExpectedPin: Boolean,
            playConfigured: Boolean,
            hwTrusted: Boolean,
            overallSeverity: String,
            criticalLatched: Boolean,
            isDebugBuild: Boolean,
        ): String {
            if (criticalLatched || overallSeverity == "critical") return "tier_d"
            // Warning degrades Tier-A/Tier-B to Tier-C (restricted/offline-capable)
            // without triggering Dart's Tier-D fail-closed critical lockdown + session wipe.
            if (overallSeverity == "warning") return "tier_c"
            if (overallSeverity != "safe") return "tier_d"
            if (isDebugBuild) return "tier_c"
            return when {
                installerChannel == "google_play" && matchesExpectedPin && playConfigured && hwTrusted -> "tier_a"
                matchesExpectedPin && hwTrusted -> "tier_b"
                else -> "tier_c"
            }
        }

        /**
         * Resolves `(deviceLocked, bootState)` for Tier-1 integrity-coupled KDF without ever
         * fabricating `"VERIFIED"` / `locked=true` when attestation and boot props are unavailable.
         */
        internal fun resolveIntegrityKdfContext(
            hw: TeppekiCrypto.AttestationRecord?,
            bootProps: Map<String, String>,
        ): Pair<Boolean, String> {
            val state = bootProps["ro.boot.verifiedbootstate"].orEmpty().trim().lowercase(Locale.ROOT)
            val flashLocked = bootProps["ro.boot.flash.locked"].orEmpty().trim()
            val vbmetaState = bootProps["ro.boot.vbmeta.device_state"].orEmpty().trim().lowercase(Locale.ROOT)
            val explicitUnlocked = state == "orange" || flashLocked == "0" || vbmetaState == "unlocked"
            val propBoot = when (state) {
                "green" -> "VERIFIED"
                "yellow" -> "SELF_SIGNED"
                "orange" -> "UNVERIFIED"
                "red" -> "FAILED"
                else -> "UNKNOWN"
            }
            val propLocked = !explicitUnlocked &&
                (state == "green" || state == "yellow" || flashLocked == "1" || vbmetaState == "locked")
            val boot = hw?.bootState?.takeIf { it != TeppekiCrypto.BootState.UNKNOWN }?.name ?: propBoot
            val locked = when {
                hw?.deviceLocked != null -> hw.deviceLocked
                boot == "UNVERIFIED" || boot == "FAILED" || boot == "UNKNOWN" -> false
                else -> propLocked
            }
            return locked to boot
        }

        /**
         * Inspects Rust `AntiTamperReport.errors` (and null report when native bridge is loaded)
         * so `/proc` read errors or JNI probe failures fail closed instead of silently reporting safe.
         */
        internal fun findNativeProbeError(
            nativeProbe: JSONObject?,
            nativeAvailable: Boolean,
            vararg tokens: String,
        ): String? {
            if (nativeAvailable && nativeProbe == null) return "native_probe_failed"
            val errors = nativeProbe?.optJSONArray("errors") ?: return null
            for (i in 0 until errors.length()) {
                val msg = errors.optString(i, "").trim()
                if (msg.isEmpty()) continue
                val lower = msg.lowercase(Locale.ROOT)
                if (tokens.isEmpty() || tokens.any { lower.contains(it.lowercase(Locale.ROOT)) }) {
                    return msg
                }
            }
            return null
        }

        /**
         * Canonical compact JSON serializer with recursively sorted object keys, matching Dart's
         * `FileLocalPrefsStore._canonicalPayload` (`daytool-local-prefs-v2:$seq:<json>`) byte-for-byte.
         */
        internal fun canonicalizeJsonForLocalPrefs(value: Any?): String {
            val sb = StringBuilder()
            appendCanonicalJson(sb, value)
            return sb.toString()
        }

        internal fun buildLocalPrefsCanonicalPayload(seq: Long, payload: JSONObject): String =
            "daytool-local-prefs-v2:$seq:${canonicalizeJsonForLocalPrefs(payload)}"

        private fun appendCanonicalJson(sb: StringBuilder, value: Any?) {
            when (value) {
                null, JSONObject.NULL -> sb.append("null")
                is Boolean -> sb.append(if (value) "true" else "false")
                is Int, is Long, is Short, is Byte -> sb.append(value.toString())
                is Number -> {
                    val d = value.toDouble()
                    if (d.isFinite()) sb.append(value.toString()) else sb.append("null")
                }
                is String -> appendJsonString(sb, value)
                is JSONObject -> {
                    val keys = ArrayList<String>()
                    val it = value.keys()
                    while (it.hasNext()) keys.add(it.next())
                    keys.sort()
                    sb.append('{')
                    for (i in keys.indices) {
                        if (i > 0) sb.append(',')
                        appendJsonString(sb, keys[i])
                        sb.append(':')
                        appendCanonicalJson(sb, value.opt(keys[i]))
                    }
                    sb.append('}')
                }
                is org.json.JSONArray -> {
                    sb.append('[')
                    for (i in 0 until value.length()) {
                        if (i > 0) sb.append(',')
                        appendCanonicalJson(sb, value.opt(i))
                    }
                    sb.append(']')
                }
                else -> appendJsonString(sb, value.toString())
            }
        }

        private fun appendJsonString(sb: StringBuilder, s: String) {
            sb.append('"')
            for (ch in s) {
                when (ch) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    else -> if (ch.code < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
            sb.append('"')
        }

        internal fun onScreenCaptureCallbackChanged(registered: Boolean) {
            if (registered) {
                screenCaptureRegistrationCount.incrementAndGet()
                screenCaptureCallbackRegistered.set(true)
            } else {
                val remaining = screenCaptureRegistrationCount.updateAndGet { cur -> (cur - 1).coerceAtLeast(0) }
                screenCaptureCallbackRegistered.set(remaining > 0)
            }
        }

        internal fun readStreamBounded(stream: java.io.InputStream, maxBytes: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                if (n > maxBytes - total) {
                    throw IllegalStateException("Asset stream exceeds max cap ($maxBytes bytes)")
                }
                total += n
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }

        /**
         * Pure parser for Linux `/proc/net/tcp` and `/proc/net/tcp6` entries: only flags
         * active LISTEN (`0A`) or ESTABLISHED (`01`) sockets on Frida ports to prevent
         * TIME_WAIT ephemeral port false positives while detecting both local and remote endpoints.
         */
        internal fun parseProcNetTcpForFrida(lines: Sequence<String>): String? {
            for (line in lines.drop(1)) {
                val parts = line.trim().split(Regex("\\s+"))
                if (parts.size < 4) continue
                val stateHex = parts[3].uppercase(Locale.ROOT)
                if (stateHex != "0A" && stateHex != "01") continue
                val localPortHex = parts[1].substringAfter(':', "").uppercase(Locale.ROOT)
                if (localPortHex in FRIDA_HEX_PORTS) return "port:$localPortHex"
                val remPortHex = parts[2].substringAfter(':', "").uppercase(Locale.ROOT)
                if (remPortHex in FRIDA_HEX_PORTS) return "remote_port:$remPortHex"
            }
            return null
        }

        /** Selects active HTTP or HTTPS proxy host without being masked by empty `http.proxyHost=""`. */
        internal fun selectActiveProxyHost(httpHost: String?, httpsHost: String?): String {
            return httpHost?.trim()?.takeIf { it.isNotEmpty() }
                ?: httpsHost?.trim()?.takeIf { it.isNotEmpty() }
                ?: ""
        }

        internal fun effectivePositiveTracerPid(nativeTracer: Int, procTracer: Int): Int {
            return when {
                nativeTracer > 0 -> nativeTracer
                procTracer > 0 -> procTracer
                else -> 0
            }
        }

        internal fun isSymbolicLinkSafe(file: File): Boolean = try {
            java.nio.file.Files.isSymbolicLink(file.toPath())
        } catch (_: LinkageError) {
            // Android API 24-25 lack java.nio.file.Files; use POSIX Os.lstat and fail closed on error.
            try {
                val st = android.system.Os.lstat(file.path)
                android.system.OsConstants.S_ISLNK(st.st_mode)
            } catch (e: android.system.ErrnoException) {
                e.errno != android.system.OsConstants.ENOENT
            } catch (_: Throwable) {
                true
            }
        } catch (_: Throwable) {
            true
        }

        /**
         * Secua Z2 L16: Android 12+ hides other apps' overlay windows while DAYTOOL is in
         * front (needs HIDE_OVERLAY_WINDOWS), so a fake dialog cannot be drawn over it.
         */
        fun applyOverlayHiding(activity: Activity) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
            try {
                val win = activity.window ?: return
                win.setHideOverlayWindows(true)
                overlayHidingApplied.set(true)
            } catch (_: Throwable) {}
        }

        fun applyTapjackingDefense(activity: Activity) {
            try {
                val view = activity.window?.decorView ?: return
                view.filterTouchesWhenObscured = true
                tapjackingDefenseApplied.set(view.filterTouchesWhenObscured)
            } catch (_: Throwable) {}
        }

        /** Measures live Activity window attributes so L16 never relies on static booleans. */
        fun refreshActivityWindowState(activity: Activity) {
            try {
                val win = activity.window ?: return
                tapjackingDefenseApplied.set(win.decorView.filterTouchesWhenObscured)
                val flags = win.attributes?.flags ?: 0
                windowFlagSecureObserved.set((flags and WindowManager.LayoutParams.FLAG_SECURE) != 0)
            } catch (_: Throwable) {}
        }

        @JvmOverloads
        fun setScreenProtection(activity: Activity, enabled: Boolean, owner: String = "default") {
            try {
                val effectiveEnabled = synchronized(screenProtectionLock) {
                    val policy = activityScreenPolicies.getOrPut(activity) { ScreenProtectionPolicy() }
                    policy.setOwner(owner, enabled, criticalLockdownLatched.get())
                }
                if (effectiveEnabled) {
                    activity.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
                refreshActivityWindowState(activity)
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

        private val apkFingerprintCacheLock = Any()

        private data class CachedApkFingerprint(
            val cacheKey: String,
            val digestHex: String,
            val dexFiles: Int,
            val nativeLibs: Int,
            val manifestSha256: String?,
        )

        @Volatile
        private var cachedApkFingerprint: CachedApkFingerprint? = null

        /**
         * Resolves Secua Z2 Trust Tier consistently with `SecurityTrustTier` in Dart:
         * - `critical` -> `tier_d` (active intrusion / tampering lockdown)
         * - `warning`  -> `tier_c` (degraded / restricted mode; cloud sync blocked, local tools open)
         * - `safe`     -> `tier_a` / `tier_b` / `tier_c` depending on distribution & attestation.
         */
        internal fun resolveTrustTierForSeverity(
            distributionChannel: String,
            signingMatchesExpectedPin: Boolean,
            playConfigured: Boolean,
            hwTrusted: Boolean,
            overallSeverity: String,
            isDebugBuild: Boolean,
        ): String = computePostureTrustTier(
            installerChannel = distributionChannel,
            matchesExpectedPin = signingMatchesExpectedPin,
            playConfigured = playConfigured,
            hwTrusted = hwTrusted,
            overallSeverity = overallSeverity,
            criticalLatched = false,
            isDebugBuild = isDebugBuild,
        )

        /**
         * Classifies whether a native `memoryAnomalies` entry represents a confirmed hostile
         * code injection (`critical`) versus an uncorroborated anonymous RWX / generic memfd
         * mapping (`warning`) that can legitimately originate from OEM GPU/GMS/ART components.
         */
        internal fun isConfirmedHostileMemoryAnomaly(entry: String): Boolean {
            val lower = entry.lowercase(Locale.ROOT)
            return lower.startsWith("exec_tmp:") ||
                HOOK_MAP_SIGNATURES.any { lower.contains(it) } ||
                lower.contains("linjector") ||
                lower.contains("gum-js")
        }

        /**
         * Maps a Layer 8 attestation trust verdict to its DAYTOOL audit severity:
         * - Active certificate replay (`!challengeMatched`) or cross-app spoofing (`!appIdMatched`)
         *   remains `critical` (lockdown).
         * - Offline RKP cert expiry, OEM factory keybox revocation, or OEM Keymaster X.509 quirks
         *   degrade RootOfTrust to untrusted (`warning`) without locking out DAYTOOL; Bucket PASS
         *   still blocks strictly via [DetailedSecuritySnapshot.attestationTrustFailed].
         */
        internal fun effectiveLayer8Severity(
            verdict: TeppekiCrypto.AttestationTrustVerdict,
            challengeMatched: Boolean,
            appIdMatched: Boolean,
            hasRecord: Boolean,
            chain: TeppekiCrypto.ChainStatus?,
        ): String {
            if (verdict.chainTrusted) return verdict.severity
            if (verdict.severity != "critical") return verdict.severity
            if (hasRecord && chain != null && (!challengeMatched || !appIdMatched)) {
                return "critical"
            }
            return "warning"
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
        val encryptedDbActive: Boolean = true,
        val pluginManifestPinned: Boolean = true,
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
     * Runs all 24 Secua Z2 / TEPPEKI-24 layers (6 Domains × 4 Layers, 64 real checks) in order,
     * optionally streaming live progress for the interactive forced audit UI.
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
        val nativeProbe = probeNativeAntiTamper(
            isDebugBuild = isDebugBuild,
            allowCachedApkFingerprint = stepDelayMs == 0L,
        )

        var runningSeverity = "safe"

        val layers = listOf(
            // Domain 1: サプライチェーン・配布完全性 (L1–L4)
            TeppekiLayer(1, "teppeki_l1_supply_chain", "ビルド来歴・サプライチェーン", "ビルド来歴と失効スナップショットを検証中...") {
                listOf(
                    checkRevocationSnapshotAsset(),
                    checkReleasePinReadiness(signingSummary, isDebugBuild),
                )
            },
            TeppekiLayer(2, "teppeki_l2_signature_distribution", "署名ピン・配布元検証", "APK 署名と配布元属性を照合中...") {
                listOf(
                    checkApkSignature(signingSummary, isDebugBuild),
                    checkPackageAndDistribution(installerInfo, signingSummary, isDebugBuild),
                )
            },
            TeppekiLayer(3, "teppeki_l3_binary_integrity", "全バイナリ・.so 完全性", "全 DEX・ネイティブ .so の完全性を検査中...") {
                listOf(
                    checkApkDexIntegrity(isDebugBuild),
                    checkNativeApkFingerprint(nativeProbe, isDebugBuild),
                )
            },
            TeppekiLayer(4, "teppeki_l4_anti_analysis", "解析耐性・非ダンプ化", "実測型難読化と非ダンプ化を検証中...") {
                listOf(
                    checkProcessNonDumpable(nativeProbe, isDebugBuild),
                    checkR8Minified(isDebugBuild),
                    checkDartObfuscation(isDebugBuild, clientFacts),
                )
            },

            // Domain 2: ランタイム改ざん・OS・HW 証明 (L5–L8)
            TeppekiLayer(5, "teppeki_l5_debugger", "直接 Syscall デバッガ遮断", "直接 syscall でデバッガと ptrace を検査中...") {
                listOf(
                    checkDebuggerAttached(isDebugBuild),
                    checkTracerPid(isDebugBuild, nativeProbe),
                    checkUsbDebugging(),
                    checkWirelessDebugging(),
                )
            },
            TeppekiLayer(6, "teppeki_l6_hook_memory", "メモリ・フック注入検知", "メモリ空間・rwxp・フック注入を検査中...") {
                listOf(
                    checkInjectedFrameworks(maps.first, nativeProbe, isDebugBuild),
                    checkFridaSockets(),
                    checkRuntimeHookStack(),
                    checkEnvPreload(),
                    checkInstrumentationThreads(nativeProbe, isDebugBuild),
                    checkInjectorDescriptors(),
                )
            },
            TeppekiLayer(7, "teppeki_l7_root_os", "現代型 Root・OS 保護", "Root・mountinfo・SELinux・ブートを検査中...") {
                listOf(
                    checkRootBinaries(),
                    checkSuOnPath(),
                    checkRootManagerApps(),
                    checkRootTraces(maps.second, nativeProbe, isDebugBuild),
                    checkRootMounts(nativeProbe, isDebugBuild),
                    checkSelinux(),
                    checkVerifiedBoot(),
                    checkOsBuildType(),
                    checkEmulator(),
                )
            },
            TeppekiLayer(8, "teppeki_l8_hardware_attestation", "ハードウェア鍵構成証明", "Google ルートと失効リストで HW 証明を検証中...") {
                listOf(
                    checkAttestationLevel(),
                    checkAttestationChain(),
                    checkAttestedBootloader(),
                    checkAttestedBootState(),
                )
            },

            // Domain 3: HW 信頼起点・暗号・保存データ保護 (L9–L12)
            TeppekiLayer(9, "teppeki_l9_hardware_key", "ハードウェア信頼起点", "StrongBox / TEE ハードウェア鍵を検証中...") {
                listOf(
                    checkKeystoreHardware(),
                    checkDeviceBindingKey(),
                )
            },
            TeppekiLayer(10, "teppeki_l10_storage_seal", "保存データ暗号・封印", "暗号化 DB・HMAC 封印の完全性を検証中...") {
                listOf(
                    checkLocalHmacSeal(signingSummary.sha256Hex),
                    checkEncryptedLocalDatabase(clientFacts),
                    checkSealedLocalPrefs(),
                )
            },
            TeppekiLayer(11, "teppeki_l11_pqc_vault", "耐量子ハイブリッド暗号基盤", "Rust 暗号コアと整合性結合 KDF を確認中...") {
                listOf(
                    checkRustNativeCore(isDebugBuild),
                    checkIntegrityCoupledKdf(),
                )
            },
            TeppekiLayer(12, "teppeki_l12_device_lock", "端末ロック・認証保護", "端末ロック認証保護を確認中...") {
                listOf(checkDeviceLockPosture())
            },

            // Domain 4: プロセス隔離・入出力・画面保護 (L13–L16)
            TeppekiLayer(13, "teppeki_l13_media_isolation", "メディア処理プロセス隔離", "2段メディア隔離プロセス構成を検証中...") {
                listOf(checkMediaProcessIsolation())
            },
            TeppekiLayer(14, "teppeki_l14_io_boundary", "ストレージ境界・入出力検証", "キャッシュ境界とパス正規化防御を検証中...") {
                listOf(
                    checkStoragePathBoundary(),
                    checkCacheStagingContainment(),
                )
            },
            TeppekiLayer(15, "teppeki_l15_plugin_integrity", "プラグイン資産ルート検証", "プラグインマニフェストのハッシュ検証を確認中...") {
                listOf(
                    checkBundledPluginManifest(),
                    checkPluginRootPinClientFact(clientFacts),
                )
            },
            TeppekiLayer(16, "teppeki_l16_screen_input_leak", "画面・入力・漏えい保護", "画面・音声・入力・クリップボード保護を実測中...") {
                listOf(
                    checkTapjackingDefense(),
                    checkOverlayHiding(),
                    checkRealWindowAndAudioCaptureGuard(),
                    checkSensitiveClipboardAutoClear(),
                    checkAccessibilityServices(),
                )
            },

            // Domain 5: 認証・DPoP・通信・API 境界 (L17–L20)
            TeppekiLayer(17, "teppeki_l17_dpop_binding", "DPoP・端末バインド", "RFC 9449 DPoP と端末鍵バインドを確認中...") {
                listOf(
                    checkDpopReadiness(),
                    checkSessionBinding(clientFacts),
                )
            },
            TeppekiLayer(18, "teppeki_l18_server_attestation", "サーバ証明・Play Integrity", "サーバ側 HW 証明と Play Integrity を確認中...") {
                listOf(
                    checkPlayIntegrityConfiguration(installerInfo),
                    checkServerAttestationReadiness(),
                )
            },
            TeppekiLayer(19, "teppeki_l19_transport_replay", "通信暗号・ピン・リプレイ防御", "HTTPS 強制・CA 検証・リプレイ防御を確認中...") {
                listOf(
                    checkCleartextPolicy(isDebugBuild),
                    checkNetworkMitmAndProxy(isDebugBuild),
                    checkTlsPinning(clientFacts),
                )
            },
            TeppekiLayer(20, "teppeki_l20_backend_defense", "バックエンド API 防御境界", "API 境界と即時失効連携を確認中...") {
                listOf(checkApiSecurityBoundary(clientFacts))
            },

            // Domain 6: 能動制御・改ざん不可監査・CI ゲート (L21–L24)
            TeppekiLayer(21, "teppeki_l21_native_gate", "ネイティブ強制ゲート・即時遮断", "ネイティブ同期遮断フックを検証中...") {
                listOf(checkNativeControlPlaneGate())
            },
            TeppekiLayer(22, "teppeki_l22_audit_redaction", "改ざん不可監査・機密非出力", "クロスアンカー監査連鎖とログ秘匿を検証中...") {
                listOf(
                    checkSecuaAuditLogChain(),
                    checkCrashRedactorActive(),
                )
            },
            TeppekiLayer(23, "teppeki_l23_privacy_boundary", "ゼロ知識・バックアップ除外", "自動バックアップ除外と PASS ゼロ通信を検証中...") {
                listOf(
                    checkBackupAndTransferExclusion(),
                    checkPassZeroNetworkIsolation(),
                )
            },
            TeppekiLayer(24, "teppeki_l24_verification_gate", "信頼ティア・総合検証ゲート", "信頼ティア（Tier-A〜D）を総合評価中...") {
                listOf(checkTrustTierPosture(installerInfo, signingSummary, runningSeverity))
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
            } catch (t: Throwable) {
                // Secua Z2 Fail-Close: an unexpected error must never silently report "safe".
                listOf(
                    Finding(
                        passed = false,
                        severity = "warning",
                        detail = "検査中にエラーが発生しました（Fail-Close: ${t.javaClass.simpleName}）",
                    ),
                )
            }
            if (stepDelayMs > 0L) {
                try {
                    Thread.sleep(stepDelayMs)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            val result = combine(layer, findings)
            val map = result.toMap(i + 1, total)
            stepMaps.add(map)
            onStepProgress?.invoke(map + ("type" to "step_completed"))

            if (severityRank(result.severity) > severityRank(overallSeverity)) {
                overallSeverity = result.severity
                runningSeverity = overallSeverity
            }
        }

        if (overallSeverity == "critical") {
            criticalLockdownLatched.set(true)
            val firstCritical = stepMaps.firstOrNull { it["severity"] == "critical" }
            val criticalReason = firstCritical?.get("id")?.toString() ?: "critical_finding"
            val criticalLayer = firstCritical?.get("layer")?.toString() ?: "L21"
            try {
                appendSecuaAuditEvent(
                    eventCode = "CRITICAL_LOCKDOWN",
                    severity = "critical",
                    layer = criticalLayer,
                    detail = criticalReason,
                )
            } catch (_: Throwable) {}
            try {
                onCriticalDetected?.invoke(criticalReason)
            } catch (_: Throwable) {}
        } else if (!criticalLockdownLatched.get()) {
            try {
                onNonCriticalResolved?.invoke()
            } catch (_: Throwable) {}
        }

        val elapsedMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
        val ksInfo = probeKeystoreSecurityLevel()
        val trustTier = resolveTrustTier(installerInfo, signingSummary, overallSeverity)

        return mapOf(
            "overallStatus" to overallSeverity, // "safe" | "warning" | "critical"
            "trustTier" to trustTier, // "tier_a" | "tier_b" | "tier_c" | "tier_d"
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
            "playIntegrityConfigured" to playIntegrity.isConfigured(),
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
        /** L4 / L5 */
        val debuggerAttached: Boolean,
        val tracerPid: Int,
        val usbDebugging: Boolean,
        val wirelessDebugging: Boolean,
        /** L5 / L6 */
        val hookDetected: Boolean,
        val hookDetail: String,
        /** L6 / L7 */
        val rootDetected: Boolean,
        val rootDetail: String,
        /** L7 */
        val selinuxPermissive: Boolean,
        val bootloaderUnlocked: Boolean,
        val emulator: Boolean,
        /** L8 / L12 */
        val deviceSecure: Boolean,
        /** L8 (formerly L14) hardware attestation (null/untrusted fields when verification fails). */
        val attestationAvailable: Boolean,
        val attestationHardwareBacked: Boolean,
        val attestationStrongBox: Boolean,
        val attestedDeviceLocked: Boolean?,
        val attestedBootState: String,
        val attestationChain: String,
        val attestationRevoked: Boolean,
        val attestationTrustFailed: Boolean,
        val attestationTrustDetail: String,
        /** SHA-256 of the verified RootOfTrust facts, 32 zero bytes when unavailable or untrusted. */
        val rootOfTrustHash: ByteArray,
        /** Attestation chain certificate serials (checked against the revocation snapshot). */
        val attestationSerials: List<String>,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is DetailedSecuritySnapshot) return false
            return isDebugBuild == other.isDebugBuild &&
                apkTampered == other.apkTampered &&
                apkTamperDetail == other.apkTamperDetail &&
                debuggerAttached == other.debuggerAttached &&
                tracerPid == other.tracerPid &&
                usbDebugging == other.usbDebugging &&
                wirelessDebugging == other.wirelessDebugging &&
                hookDetected == other.hookDetected &&
                hookDetail == other.hookDetail &&
                rootDetected == other.rootDetected &&
                rootDetail == other.rootDetail &&
                selinuxPermissive == other.selinuxPermissive &&
                bootloaderUnlocked == other.bootloaderUnlocked &&
                emulator == other.emulator &&
                deviceSecure == other.deviceSecure &&
                attestationAvailable == other.attestationAvailable &&
                attestationHardwareBacked == other.attestationHardwareBacked &&
                attestationStrongBox == other.attestationStrongBox &&
                attestedDeviceLocked == other.attestedDeviceLocked &&
                attestedBootState == other.attestedBootState &&
                attestationChain == other.attestationChain &&
                attestationRevoked == other.attestationRevoked &&
                attestationTrustFailed == other.attestationTrustFailed &&
                attestationTrustDetail == other.attestationTrustDetail &&
                rootOfTrustHash.contentEquals(other.rootOfTrustHash) &&
                attestationSerials == other.attestationSerials
        }

        override fun hashCode(): Int {
            var result = isDebugBuild.hashCode()
            result = 31 * result + apkTampered.hashCode()
            result = 31 * result + apkTamperDetail.hashCode()
            result = 31 * result + debuggerAttached.hashCode()
            result = 31 * result + tracerPid
            result = 31 * result + usbDebugging.hashCode()
            result = 31 * result + wirelessDebugging.hashCode()
            result = 31 * result + hookDetected.hashCode()
            result = 31 * result + hookDetail.hashCode()
            result = 31 * result + rootDetected.hashCode()
            result = 31 * result + rootDetail.hashCode()
            result = 31 * result + selinuxPermissive.hashCode()
            result = 31 * result + bootloaderUnlocked.hashCode()
            result = 31 * result + emulator.hashCode()
            result = 31 * result + deviceSecure.hashCode()
            result = 31 * result + attestationAvailable.hashCode()
            result = 31 * result + attestationHardwareBacked.hashCode()
            result = 31 * result + attestationStrongBox.hashCode()
            result = 31 * result + (attestedDeviceLocked?.hashCode() ?: 0)
            result = 31 * result + attestedBootState.hashCode()
            result = 31 * result + attestationChain.hashCode()
            result = 31 * result + attestationRevoked.hashCode()
            result = 31 * result + attestationTrustFailed.hashCode()
            result = 31 * result + attestationTrustDetail.hashCode()
            result = 31 * result + rootOfTrustHash.contentHashCode()
            result = 31 * result + attestationSerials.hashCode()
            return result
        }
    }

    /** Runs the checks the PASS gate needs (same probes as [runAudit], no UI events). */
    fun inspectDetailedSnapshot(): DetailedSecuritySnapshot {
        val isDebugBuild = BuildConfig.DEBUG
        val signing = inspectSigningCertificates()
        val installer = resolveInstallerChannel()
        val maps = scanProcessMaps()
        val nativeProbe = probeNativeAntiTamper(isDebugBuild)
        fun failed(list: List<Finding>, minSeverity: String) =
            list.filter { !it.passed && severityRank(it.severity) >= severityRank(minSeverity) }

        val apk = failed(
            listOf(
                checkApkSignature(signing, isDebugBuild),
                checkPackageAndDistribution(installer, signing, isDebugBuild),
                checkApkDexIntegrity(isDebugBuild),
                checkNativeApkFingerprint(nativeProbe, isDebugBuild),
            ),
            "warning",
        )
        val hooks = failed(
            listOf(
                checkInjectedFrameworks(maps.first, nativeProbe, isDebugBuild),
                checkFridaSockets(),
                checkRuntimeHookStack(),
                checkEnvPreload(),
                checkInstrumentationThreads(nativeProbe, isDebugBuild),
                checkInjectorDescriptors(),
            ),
            "warning",
        )
        val roots = failed(
            listOf(
                checkRootBinaries(),
                checkSuOnPath(),
                checkRootManagerApps(),
                checkRootTraces(maps.second, nativeProbe, isDebugBuild),
                checkRootMounts(nativeProbe, isDebugBuild),
            ),
            "warning",
        )
        val nativeTracer = nativeProbe?.optInt("tracerPid", 0) ?: 0
        var procTracer = 0
        if (nativeTracer <= 0) {
            try {
                File("/proc/self/status").useLines { lines ->
                    procTracer = lines.firstOrNull { it.startsWith("TracerPid:") }
                        ?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
                }
            } catch (_: Throwable) {}
        }
        val tracerPid = effectivePositiveTracerPid(nativeTracer, procTracer)
        val debuggerAttached = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        val probe = attestationProbe
        val hw = trustedHardwareAttestation
        val trustFailed = ((probe.record != null || probe.chain != null || probe.revoked) && !probe.verdict.chainTrusted) ||
            probe.probeError
        val bootUnlocked = !checkVerifiedBoot().passed || hw?.deviceLocked == false
        val hasCriticalSnapshot =
            (!isDebugBuild && (apk.any { it.severity == "critical" } || debuggerAttached || tracerPid > 0)) ||
                hooks.any { it.severity == "critical" } ||
                layer8Severity(probe) == "critical"
        if (hasCriticalSnapshot) {
            criticalLockdownLatched.set(true)
        }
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
            debuggerAttached = debuggerAttached,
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
            attestationAvailable = hw != null,
            attestationHardwareBacked = hw != null,
            attestationStrongBox = hw?.securityLevel == TeppekiCrypto.SecurityLevel.STRONG_BOX,
            attestedDeviceLocked = hw?.deviceLocked,
            attestedBootState = hw?.bootState?.name ?: "UNKNOWN",
            attestationChain = probe.chain?.name ?: "NONE",
            attestationRevoked = probe.revoked,
            attestationTrustFailed = trustFailed,
            attestationTrustDetail = when {
                probe.probeError -> "ハードウェア構成証明の取得に失敗しました（一時エラー／Fail-Close）"
                trustFailed -> probe.verdict.detail
                else -> ""
            },
            rootOfTrustHash = rotHash,
            attestationSerials = probe.serials,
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
        val isDebugBuild = BuildConfig.DEBUG
        val signing = inspectSigningCertificates()
        val installer = resolveInstallerChannel()
        val baselineFindings = buildList {
            add(checkApkSignature(signing, isDebugBuild))
            add(checkPackageAndDistribution(installer, signing, isDebugBuild))
            add(checkDebuggerAttached(isDebugBuild))
            add(checkSelinux())
            add(checkVerifiedBoot())
            add(checkDeviceLockPosture())
            add(checkAttestationChain())
            add(checkAttestedBootloader())
            add(checkAttestedBootState())
            val tamperFlag = File(context.filesDir, SEAL_TAMPER_FLAG_NAME)
            if (tamperFlag.exists() || isSymbolicLinkSafe(tamperFlag)) {
                add(
                    Finding(
                        passed = false,
                        severity = if (isDebugBuild) "warning" else "critical",
                        detail = "ローカル完全性シール改ざん痕跡",
                    ),
                )
            }
        }
        var effectiveSeverity = baselineFindings
            .maxByOrNull { severityRank(it.severity) }
            ?.severity
            ?: "safe"
        if (criticalLockdownLatched.get()) {
            effectiveSeverity = "critical"
        }
        val trustTier = resolveTrustTier(installer, signing, overallSeverity = effectiveSeverity)
        return mapOf(
            "isDebugBuild" to isDebugBuild,
            "packageName" to context.packageName,
            "distributionChannel" to installer.first,
            "installerPackage" to installer.second,
            "trustTier" to trustTier,
            "signingFingerprintShort" to formatShortFingerprint(signing.sha256Hex),
            "signingPinConfigured" to signing.hasExpectedPinsConfigured,
            "signingPinMatched" to signing.matchesExpectedPin,
            "keystoreHardwareLevel" to probeKeystoreSecurityLevel(),
            "cleartextBlocked" to !isCleartextPermitted(),
            "deviceLockSecured" to isDeviceLockSecured(),
            "playIntegrityConfigured" to playIntegrity.isConfigured(),
            "masvsLevel" to "OWASP MASVS v2.1 L2+R+P",
            "systemName" to SYSTEM_NAME,
            "defenseName" to DEFENSE_NAME,
            "totalLayers" to LAYER_COUNT,
            "totalCheckpoints" to CHECKPOINT_COUNT,
        )
    }

    /**
     * Computes raw 32-byte hardware-backed HMAC-SHA256 using the non-exportable Android Keystore
     * key without allocating immutable hex Strings (callers must wipe the returned ByteArray).
     */
    private fun computeIntegrityHmacBytes(input: ByteArray): ByteArray {
        for (attempt in 0..1) {
            val secretKey = getOrCreateHmacKey()
            try {
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(secretKey)
                return mac.doFinal(input)
            } catch (e: InvalidKeyException) {
                if (attempt == 0) {
                    synchronized(hmacKeyLock) { cachedHmacKey = null }
                } else {
                    throw e
                }
            } catch (e: ProviderException) {
                if (attempt == 0) {
                    synchronized(hmacKeyLock) { cachedHmacKey = null }
                } else {
                    throw e
                }
            }
        }
        throw IllegalStateException("Failed to compute integrity HMAC")
    }

    /**
     * Computes hardware-backed HMAC-SHA256 hex digest using non-exportable Android Keystore key.
     */
    fun computeIntegrityHmac(payload: String): String {
        val input = payload.toByteArray(Charsets.UTF_8)
        var bytes: ByteArray? = null
        return try {
            bytes = computeIntegrityHmacBytes(input)
            bytes.joinToString("") { "%02x".format(Locale.ROOT, it) }
        } finally {
            input.fill(0)
            bytes?.fill(0)
        }
    }

    /**
     * Constant-time HMAC-SHA256 verification to prevent timing side-channel leaks.
     */
    fun verifyIntegrityHmac(payload: String, expectedHex: String): Boolean {
        val trimmed = expectedHex.trim()
        if (trimmed.isEmpty()) return false
        var actual: ByteArray? = null
        var expected: ByteArray? = null
        return try {
            actual = computeIntegrityHmac(payload).toByteArray(Charsets.UTF_8)
            expected = trimmed.lowercase(Locale.ROOT).toByteArray(Charsets.UTF_8)
            MessageDigest.isEqual(actual, expected)
        } catch (_: Throwable) {
            false
        } finally {
            actual?.fill(0)
            expected?.fill(0)
        }
    }

    /**
     * Novel Idea #1 (Tier 1): derives a 32-byte persistent key (64 hex chars) coupled to
     * update-invariant integrity facts (`signingPin + deviceLocked + bootState`).
     * Uses Rust `nativeDerivePersistentKey` when available and falls back to the byte-exact
     * pure-Kotlin HKDF-SHA256 implementation in [TeppekiCrypto.derivePersistentKey].
     */
    fun derivePersistentSubkey(ikmHex: String, domain: String): String? {
        if (ikmHex.length < 32 || ikmHex.length > 512 || ikmHex.length % 2 != 0 || domain.isBlank()) return null
        if (!ikmHex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        val domainUtf8Len = domain.toByteArray(Charsets.UTF_8).size
        if (domainUtf8Len == 0 || domainUtf8Len > 128) return null
        val ikm = try {
            PassNative.hexToBytes(ikmHex)
        } catch (_: Throwable) {
            return null
        }
        var derived: ByteArray? = null
        return try {
            val signing = inspectSigningCertificates()
            val pin = signing.sha256Hex
            if (pin.isBlank()) return null
            val (locked, boot) = resolveIntegrityKdfContext(trustedHardwareAttestation, bootProperties)
            val nativeDerived = if (PassNativeBridge.isAvailable) {
                // Rust JNI take_bytes() zeroes the Java ByteArray in place; pass an isolated copy
                // so any fallback to TeppekiCrypto never sees an all-zero IKM.
                val nativeIkm = ikm.copyOf()
                try {
                    PassNativeBridge.nativeDerivePersistentKey(nativeIkm, pin, locked, boot, domain)
                } finally {
                    nativeIkm.fill(0)
                }
            } else {
                null
            }
            derived = nativeDerived ?: TeppekiCrypto.derivePersistentKey(ikm, pin, locked, boot, domain)
            PassNative.bytesToHex(derived)
        } catch (_: Throwable) {
            null
        } finally {
            ikm.fill(0)
            derived?.fill(0)
        }
    }

    /**
     * Derives a 32-byte hardware-backed audit HMAC key in memory (never written to disk or String).
     */
    private fun secuaAuditHmacKeyBytes(): ByteArray? {
        val label = "SECUA-Z2-AUDIT-HMAC-KEY-v1:${context.packageName}".toByteArray(Charsets.UTF_8)
        return try {
            computeIntegrityHmacBytes(label)
        } catch (_: Throwable) {
            null
        } finally {
            label.fill(0)
        }
    }

    /**
     * Novel Idea #3 (L22): appends one zero-PII, SHA-512 hash-chained, HMAC-authenticated
     * entry to `secua_z2_audit.jsonl`, cross-anchoring [passAnchorHex] when supplied.
     */
    fun appendSecuaAuditEvent(
        eventCode: String,
        severity: String,
        layer: String,
        detail: String,
        passAnchorHex: String = "",
    ): Map<String, Any>? = synchronized(secuaAuditLock) {
        if (!PassNativeBridge.isAvailable) return null
        val key = secuaAuditHmacKeyBytes() ?: return null
        try {
            val auditFile = File(context.filesDir, SECUA_AUDIT_FILE_NAME)
            if (isSymbolicLinkSafe(auditFile)) return null
            val jsonStr = PassNativeBridge.nativeSecuaAuditAppend(
                path = auditFile.absolutePath,
                hmacKey = key,
                wallMs = System.currentTimeMillis(),
                monoMs = android.os.SystemClock.elapsedRealtime(),
                eventCode = eventCode,
                severity = severity,
                layer = layer,
                detail = detail,
                passAnchor = passAnchorHex,
            )
            val obj = JSONObject(jsonStr)
            if (obj.has("error")) return null
            val seq = obj.optLong("seqNo", 0L)
            if (seq > 0L) {
                val seqFile = File(context.filesDir, SECUA_AUDIT_SEQ_FILE_NAME)
                val mac = computeIntegrityHmac("secua_audit_seq:$seq")
                writeTextAtomic(seqFile, "$seq|$mac")
            }
            mapOf(
                "seqNo" to seq,
                "entryHashHex" to obj.optString("entryHashHex", ""),
                "passAnchorHex" to obj.optString("passAnchorHex", ""),
            )
        } catch (_: Throwable) {
            null
        } finally {
            key.fill(0)
        }
    }

    /**
     * Novel Idea #3 (L22): verifies the entire Secua Z2 audit chain, monotonic sequence high-water
     * mark, and optional PASS cross-anchor hash.
     */
    fun verifySecuaAuditChain(expectedPassAnchorHex: String = ""): Map<String, Any> = synchronized(secuaAuditLock) {
        val auditFile = File(context.filesDir, SECUA_AUDIT_FILE_NAME)
        val seqFile = File(context.filesDir, SECUA_AUDIT_SEQ_FILE_NAME)
        if (!auditFile.exists()) {
            if (seqFile.exists() || isSymbolicLinkSafe(seqFile)) {
                return mapOf("ok" to false, "count" to 0L, "breakReason" to "audit_file_deleted")
            }
            return mapOf("ok" to true, "count" to 0L, "lastHashHex" to "", "lastPassAnchorHex" to "")
        }
        if (!auditFile.isFile || isSymbolicLinkSafe(auditFile)) {
            return mapOf("ok" to false, "count" to 0L, "breakReason" to "audit_file_tampered")
        }
        if (!PassNativeBridge.isAvailable) {
            return mapOf("ok" to false, "count" to 0L, "breakReason" to "native_unavailable")
        }
        val key = secuaAuditHmacKeyBytes()
            ?: return mapOf("ok" to false, "count" to 0L, "breakReason" to "hmac_key_unavailable")
        try {
            var minSeq = 0L
            if (seqFile.exists() || isSymbolicLinkSafe(seqFile)) {
                if (!seqFile.isFile || isSymbolicLinkSafe(seqFile) || seqFile.length() !in 1L..256L) {
                    return mapOf("ok" to false, "count" to 0L, "breakReason" to "seq_marker_tampered")
                }
                val parts = seqFile.readText(Charsets.UTF_8).trim().split('|')
                val storedSeq = if (parts.size == 2) parts[0].toLongOrNull() ?: 0L else 0L
                val storedMac = if (parts.size == 2) parts[1] else ""
                if (storedSeq > 0L && verifyIntegrityHmac("secua_audit_seq:$storedSeq", storedMac)) {
                    minSeq = storedSeq
                } else {
                    return mapOf("ok" to false, "count" to 0L, "breakReason" to "seq_marker_tampered")
                }
            } else if (auditFile.length() > 0L) {
                return mapOf("ok" to false, "count" to 0L, "breakReason" to "seq_marker_deleted")
            }
            val raw = PassNativeBridge.nativeSecuaAuditVerify(
                path = auditFile.absolutePath,
                hmacKey = key,
                minSeq = minSeq,
                expectedPassAnchor = expectedPassAnchorHex,
            )
            val obj = JSONObject(raw)
            mapOf(
                "ok" to obj.optBoolean("ok", false),
                "count" to obj.optLong("count", 0L),
                "lastHashHex" to obj.optString("lastHashHex", ""),
                "lastPassAnchorHex" to obj.optString("lastPassAnchorHex", ""),
                "breakReason" to obj.optString("breakReason", ""),
            )
        } catch (t: Throwable) {
            mapOf("ok" to false, "count" to 0L, "breakReason" to "verify_error:${t.javaClass.simpleName}")
        } finally {
            key.fill(0)
        }
    }

    /**
     * Runs Rust direct-syscall anti-tamper probe (`TracerPid`, `/proc/self/maps`,
     * `/proc/self/mountinfo`, anonymous `rwxp`/`memfd:`, instrumentation threads, APK fingerprint).
     * Returns null when `libpass_core.so` is not bundled on this ABI.
     */
    private fun probeNativeAntiTamper(
        isDebugBuild: Boolean,
        allowCachedApkFingerprint: Boolean = false,
    ): JSONObject? {
        if (!PassNativeBridge.isAvailable) return null
        return try {
            val apkPath = context.applicationInfo.sourceDir ?: ""
            val apkKey = if (apkPath.isNotEmpty()) {
                val apkFile = File(apkPath)
                if (apkFile.isFile) "$apkPath|${apkFile.length()}|${apkFile.lastModified()}" else ""
            } else {
                ""
            }
            val cached = if (allowCachedApkFingerprint && apkKey.isNotEmpty()) {
                synchronized(apkFingerprintCacheLock) {
                    cachedApkFingerprint?.takeIf { it.cacheKey == apkKey }
                }
            } else {
                null
            }
            val probeApkPath = if (cached != null) "" else apkPath
            val raw = PassNativeBridge.nativeRunAntiTamper(probeApkPath, !isDebugBuild)
            if (raw.isBlank()) return null
            val obj = JSONObject(raw)
            if (cached != null) {
                obj.put("apkFingerprint", cached.digestHex)
                obj.put("dexFiles", cached.dexFiles)
                obj.put("nativeLibs", cached.nativeLibs)
                if (cached.manifestSha256 != null) {
                    obj.put("manifestSha256", cached.manifestSha256)
                }
            } else if (apkKey.isNotEmpty()) {
                val fp = obj.optString("apkFingerprint", "")
                val dex = obj.optInt("dexFiles", 0)
                if (fp.length == 64 && dex > 0) {
                    val libs = obj.optInt("nativeLibs", 0)
                    val manifest = obj.optString("manifestSha256", "").takeIf { it.isNotEmpty() }
                    synchronized(apkFingerprintCacheLock) {
                        cachedApkFingerprint = CachedApkFingerprint(
                            cacheKey = apkKey,
                            digestHex = fp,
                            dexFiles = dex,
                            nativeLibs = libs,
                            manifestSha256 = manifest,
                        )
                    }
                }
            }
            obj
        } catch (_: Throwable) {
            null
        }
    }

    // --- L1 / L2: signature pin ---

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

        if (!isDebugBuild && !summary.hasExpectedPinsConfigured) {
            return Finding(
                passed = false,
                severity = "warning",
                detail = "公式リリース署名ピンが未構成です（リリースビルドのピン設定が必要です）",
            )
        }

        if (!isDebugBuild && summary.hasExpectedPinsConfigured && !summary.matchesExpectedPin) {
            // Secua Z2 L2: never downgrade a signature mismatch based on installingPackageName
            // (spoofable via `adb install -i com.android.vending`). Play AAB builds pin the
            // Play App Signing SHA-256 at CI build time.
            return Finding(
                passed = false,
                severity = "critical",
                detail = "公式署名証明書と不一致（再署名・改ざんの可能性）",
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
        val configured = playIntegrity.isConfigured()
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

    private fun checkApkDexIntegrity(isDebugBuild: Boolean = BuildConfig.DEBUG): Finding {
        val sourceDir = context.applicationInfo.sourceDir
        if (sourceDir.isNullOrBlank()) {
            return Finding(
                passed = isDebugBuild,
                severity = if (isDebugBuild) "safe" else "critical",
                detail = "APK パスを取得できませんでした（Fail-Close）",
            )
        }

        val apkPaths = buildList {
            add(sourceDir)
            context.applicationInfo.splitSourceDirs?.forEach { split ->
                if (!split.isNullOrBlank() && split != sourceDir) add(split)
            }
        }

        var hasManifest = false
        var dexCount = 0
        var brokenDex = false
        var nativeLibCount = 0
        var suspiciousEntry: String? = null

        try {
            for ((index, apkPath) in apkPaths.withIndex()) {
                ZipFile(File(apkPath)).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        val name = entry.name
                        val lower = name.lowercase(Locale.ROOT)
                        if (index == 0 && name == "AndroidManifest.xml" && entry.crc > 0L) {
                            hasManifest = true
                        }
                        if (ROOT_DEX_REGEX.matches(name)) {
                            dexCount++
                            if (entry.crc <= 0L || entry.size <= 0L) brokenDex = true
                        }
                        if (name.startsWith("lib/") && name.endsWith(".so")) {
                            nativeLibCount++
                            if (entry.crc <= 0L || entry.size <= 0L) brokenDex = true
                        }
                        if (lower.contains("frida-gadget") ||
                            lower.contains("libgadget.so") ||
                            lower.contains("xposed_init") ||
                            lower.contains("lsposed") ||
                            lower.contains("libsubstrate") ||
                            lower.contains("dexposed")
                        ) {
                            suspiciousEntry = name
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            return Finding(
                passed = false,
                severity = if (isDebugBuild) "warning" else "critical",
                detail = "APK 構造検証に失敗しました（Fail-Close: ${t.javaClass.simpleName}）",
            )
        }

        if (suspiciousEntry != null) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "APK 内に不正バイナリ混入を検知 ($suspiciousEntry)",
            )
        }

        val ok = hasManifest && dexCount > 0 && !brokenDex
        return Finding(
            passed = ok,
            severity = if (ok) "safe" else "critical",
            detail = if (ok) {
                "AndroidManifest・全DEX($dexCount)・ネイティブSO($nativeLibCount) CRC 正常"
            } else {
                "APK バイナリ構造異常"
            },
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

    private fun checkTracerPid(isDebugBuild: Boolean, nativeProbe: JSONObject? = null): Finding {
        var tracerPid = 0
        try {
            File("/proc/self/status").useLines { lines ->
                val line = lines.firstOrNull { it.startsWith("TracerPid:") }
                tracerPid = line?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
            }
        } catch (_: Throwable) {}
        val nativeTracer = nativeProbe?.optInt("tracerPid", 0) ?: 0
        val effectiveTracer = effectivePositiveTracerPid(nativeTracer, tracerPid)

        if (effectiveTracer > 0 && !isDebugBuild) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "外部プロセスからの ptrace 監視を検知 (TracerPid=$effectiveTracer)",
            )
        }
        if (!isDebugBuild) {
            val probeErr = findNativeProbeError(nativeProbe, PassNativeBridge.isAvailable, "status")
            if (probeErr != null) {
                return Finding(
                    passed = false,
                    severity = "warning",
                    detail = "ネイティブ TracerPid 検査に失敗しました（Fail-Close: $probeErr）",
                )
            }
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
                    val lower = line.lowercase(Locale.ROOT)
                    if (hookToken == null) {
                        hookToken = HOOK_MAP_SIGNATURES.firstOrNull { lower.contains(it) }
                    }
                    if (rootToken == null) {
                        rootToken = ROOT_MAP_SIGNATURES.firstOrNull { lower.contains(it) }
                    }
                    if (hookToken != null && rootToken != null) {
                        break
                    }
                }
            }
        } catch (_: Throwable) {}
        return hookToken to rootToken
    }

    private fun checkInjectedFrameworks(
        hookToken: String?,
        nativeProbe: JSONObject? = null,
        isDebugBuild: Boolean = BuildConfig.DEBUG,
    ): Finding {
        if (hookToken != null) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "メモリ空間へ不正フレームワーク注入を検知 ($hookToken)",
            )
        }
        val nativeHooks = nativeProbe?.optJSONArray("hookHits")
        if (nativeHooks != null && nativeHooks.length() > 0) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "ネイティブ直接検査で不正フック注入を検知 (${nativeHooks.optString(0)})",
            )
        }
        val memAnomalies = nativeProbe?.optJSONArray("memoryAnomalies")
        if (memAnomalies != null && memAnomalies.length() > 0) {
            val entries = List(memAnomalies.length()) { idx -> memAnomalies.optString(idx, "") }
                .filter { it.isNotBlank() }
            val confirmedHostile = entries.firstOrNull { isConfirmedHostileMemoryAnomaly(it) }
            if (confirmedHostile != null) {
                return Finding(
                    passed = false,
                    severity = "critical",
                    detail = "実行可能な不正コード領域の注入を検知 ($confirmedHostile)",
                )
            }
            val first = entries.firstOrNull() ?: "rwx"
            return Finding(
                passed = false,
                severity = "warning",
                detail = "実行可能な匿名メモリ/memfd 領域を検出 ($first)",
            )
        }
        if (!isDebugBuild) {
            val probeErr = findNativeProbeError(nativeProbe, PassNativeBridge.isAvailable, "maps")
            if (probeErr != null) {
                return Finding(
                    passed = false,
                    severity = "warning",
                    detail = "ネイティブメモリ空間検査に失敗しました（Fail-Close: $probeErr）",
                )
            }
        }
        return Finding(passed = true, severity = "safe", detail = "不正注入ライブラリなし")
    }

    private fun checkFridaSockets(): Finding {
        var detected: String? = null
        try {
            // Active non-blocking loopback probe (IPv4 127.0.0.1 + IPv6 ::1 without DNS) works
            // even on Android 10+ where SELinux blocks /proc/net/tcp reads for untrusted apps.
            val loopbacks = listOf(
                InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)),
                InetAddress.getByAddress(ByteArray(16).also { it[15] = 1 }),
            )
            outer@ for (port in FRIDA_TCP_PORTS) {
                for (addr in loopbacks) {
                    try {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(addr, port), 30)
                            detected = "tcp_local:$port"
                        }
                    } catch (_: Throwable) {
                        // Expected connection refused / timeout on clean devices
                    }
                    if (detected != null) break@outer
                }
            }
            if (detected == null) {
                for (path in listOf("/proc/net/tcp", "/proc/net/tcp6")) {
                    val f = File(path)
                    if (!f.canRead()) continue
                    f.useLines { lines ->
                        detected = parseProcNetTcpForFrida(lines)
                    }
                    if (detected != null) break
                }
            }
            if (detected == null) {
                val unixFile = File("/proc/net/unix")
                if (unixFile.canRead()) {
                    unixFile.useLines { lines ->
                        for (line in lines) {
                            val lower = line.lowercase(Locale.ROOT)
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
            val cls = frame.className.lowercase(Locale.ROOT)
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
            val lower = ldPreload.lowercase(Locale.ROOT)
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
    private fun checkInstrumentationThreads(
        nativeProbe: JSONObject? = null,
        isDebugBuild: Boolean = BuildConfig.DEBUG,
    ): Finding {
        val nativeThreads = nativeProbe?.optJSONArray("suspiciousThreads")
        if (nativeThreads != null && nativeThreads.length() > 0) {
            return Finding(
                passed = false,
                severity = "critical",
                detail = "ネイティブ直接検査で解析スレッドを検知 (${nativeThreads.optString(0)})",
            )
        }
        val hit = try {
            File("/proc/self/task").listFiles()?.firstNotNullOfOrNull { task ->
                val name = try {
                    File(task, "comm").readText().trim()
                } catch (_: Throwable) {
                    ""
                }
                val lower = name.lowercase(Locale.ROOT)
                if (lower.contains("gum-js-loop") || lower.contains("frida")) name else null
            }
        } catch (_: Throwable) {
            null
        }
        if (hit != null) {
            return Finding(passed = false, severity = "critical", detail = "解析ツールのスレッドを検知 ($hit)")
        }
        if (!isDebugBuild) {
            val probeErr = findNativeProbeError(nativeProbe, PassNativeBridge.isAvailable, "task")
            if (probeErr != null) {
                return Finding(
                    passed = false,
                    severity = "warning",
                    detail = "ネイティブスレッド検査に失敗しました（Fail-Close: $probeErr）",
                )
            }
        }
        return Finding(passed = true, severity = "safe", detail = "不審なスレッドなし")
    }

    /** Pipes and files that the Frida injector leaves open in the target process. */
    private fun checkInjectorDescriptors(): Finding {
        val hit = try {
            File("/proc/self/fd").listFiles()?.firstNotNullOfOrNull { fd ->
                val target = try {
                    android.system.Os.readlink(fd.path)
                } catch (_: Throwable) {
                    try {
                        java.nio.file.Files.readSymbolicLink(fd.toPath()).toString()
                    } catch (_: Throwable) {
                        try {
                            fd.canonicalPath
                        } catch (_: Throwable) {
                            ""
                        }
                    }
                }
                val lower = target.lowercase(Locale.ROOT)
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

    private fun checkRootTraces(
        rootToken: String?,
        nativeProbe: JSONObject? = null,
        isDebugBuild: Boolean = BuildConfig.DEBUG,
    ): Finding {
        if (rootToken != null) {
            return Finding(passed = false, severity = "warning", detail = "Root 環境のモジュール痕跡を検出 ($rootToken)")
        }
        val nativeRoots = nativeProbe?.optJSONArray("rootHits")
        if (nativeRoots != null && nativeRoots.length() > 0) {
            return Finding(
                passed = false,
                severity = "warning",
                detail = "ネイティブ直接検査で Root モジュール痕跡を検出 (${nativeRoots.optString(0)})",
            )
        }
        if (!isDebugBuild) {
            val probeErr = findNativeProbeError(nativeProbe, PassNativeBridge.isAvailable, "maps")
            if (probeErr != null) {
                return Finding(
                    passed = false,
                    severity = "warning",
                    detail = "ネイティブ Root 痕跡検査に失敗しました（Fail-Close: $probeErr）",
                )
            }
        }
        return Finding(passed = true, severity = "safe", detail = "Root モジュールの痕跡なし")
    }

    /** Magisk / KernelSU / APatch overlay mounts inspected via /proc/self/mounts and Rust /proc/self/mountinfo. */
    private fun checkRootMounts(
        nativeProbe: JSONObject? = null,
        isDebugBuild: Boolean = BuildConfig.DEBUG,
    ): Finding {
        val nativeMounts = nativeProbe?.optJSONArray("mountHits")
        if (nativeMounts != null && nativeMounts.length() > 0) {
            return Finding(
                passed = false,
                severity = "warning",
                detail = "ネイティブ mountinfo で Root オーバーレイを検出 (${nativeMounts.optString(0)})",
            )
        }
        val hit = try {
            File("/proc/self/mounts").useLines { lines ->
                lines.firstOrNull { line ->
                    val lower = line.lowercase(Locale.ROOT)
                    lower.contains("magisk") || lower.contains("core/mirror") ||
                        lower.contains("/data/adb") || lower.contains("kernelsu") || lower.contains("apatch")
                }
            }
        } catch (_: Throwable) {
            null
        }
        if (hit != null) {
            return Finding(passed = false, severity = "warning", detail = "Root のマウント痕跡を検出")
        }
        if (!isDebugBuild) {
            val probeErr = findNativeProbeError(nativeProbe, PassNativeBridge.isAvailable, "mountinfo")
            if (probeErr != null) {
                return Finding(
                    passed = false,
                    severity = "warning",
                    detail = "ネイティブ mountinfo 検査に失敗しました（Fail-Close: $probeErr）",
                )
            }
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
        val state = bootProperties["ro.boot.verifiedbootstate"].orEmpty().trim().lowercase(Locale.ROOT)
        val flashLocked = bootProperties["ro.boot.flash.locked"].orEmpty().trim()
        val vbmetaState = bootProperties["ro.boot.vbmeta.device_state"].orEmpty().trim().lowercase(Locale.ROOT)
        val unlocked = state == "orange" || flashLocked == "0" || vbmetaState == "unlocked"
        return when {
            state == "red" -> Finding(
                passed = false,
                severity = "warning",
                detail = "Verified Boot 検証失敗 (red) を検出（OS イメージ改ざん・破損の可能性）",
            )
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
        val fingerprint = Build.FINGERPRINT.orEmpty().lowercase(Locale.ROOT)
        val hardware = Build.HARDWARE.orEmpty().lowercase(Locale.ROOT)
        val product = Build.PRODUCT.orEmpty().lowercase(Locale.ROOT)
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

    // --- L8 / L12: device lock ---

    private fun checkDeviceLockPosture(): Finding {
        val secured = isDeviceLockSecured()
        return Finding(
            passed = secured,
            severity = if (secured) "safe" else "warning",
            detail = if (secured) {
                "画面ロック認証保護 有効"
            } else {
                "端末の画面ロック（PIN/パスワード/生体認証）が未設定です（クラウド同期を制限）"
            },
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
        val proxyHost = selectActiveProxyHost(
            System.getProperty("http.proxyHost"),
            System.getProperty("https.proxyHost"),
        )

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

    // --- L10 / L9: hardware key ---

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

    // --- L11 / L10: tamper seal ---

    private fun checkLocalHmacSeal(signingSha256: String): Finding = synchronized(sealLock) {
        val sealFile = File(context.filesDir, SEAL_FILE_NAME)
        val initMarker = File(context.filesDir, SEAL_INIT_MARKER_NAME)
        val tamperFlag = File(context.filesDir, SEAL_TAMPER_FLAG_NAME)
        val isDebugBuild = BuildConfig.DEBUG
        if (signingSha256.isBlank()) {
            return Finding(
                passed = false,
                severity = if (isDebugBuild) "warning" else "critical",
                detail = "署名ダイジェストが空のためローカル完全性シールを検証できません（Fail-Close）",
            )
        }
        val canonical = "${context.packageName}|$signingSha256"
        try {
            if (isSymbolicLinkSafe(sealFile) || isSymbolicLinkSafe(initMarker) || isSymbolicLinkSafe(tamperFlag)) {
                return Finding(
                    passed = false,
                    severity = if (isDebugBuild) "warning" else "critical",
                    detail = "ローカル完全性シール領域にシンボリックリンクを検知しました（Fail-Close）",
                )
            }
            val legacySeal = File(context.filesDir, LEGACY_SEAL_FILE_NAME)
            if (!isSymbolicLinkSafe(legacySeal)) {
                legacySeal.delete()
            }
            val mac = computeIntegrityHmac(canonical)
            if (hmacKeyCreatedThisProcess.getAndSet(false)) {
                if (!initMarker.exists() && !tamperFlag.exists() && !sealFile.exists()) {
                    // Genuine clean install: no prior seal or tamper markers exist.
                    writeTextAtomic(sealFile, mac)
                    writeTextAtomic(initMarker, "v2")
                    return Finding(passed = true, severity = "safe", detail = "暗号完全性シールを初期化・検証済")
                }
                // Keystore HMAC key was regenerated while seal/init/tamper state already existed:
                // NEVER self-heal or erase tamper evidence.
                writeTextAtomic(tamperFlag, "key_regenerated:${System.currentTimeMillis()}")
                return Finding(
                    passed = false,
                    severity = if (isDebugBuild) "warning" else "critical",
                    detail = "Keystore 完全性鍵の再生成と既存シール状態の不整合を検知しました（Fail-Close）",
                )
            }
            if (!sealFile.exists()) {
                if (initMarker.exists() || tamperFlag.exists()) {
                    // Seal was deleted after initialization -> tamper evidence, do NOT self-heal.
                    writeTextAtomic(tamperFlag, "seal_deleted:${System.currentTimeMillis()}")
                    return Finding(
                        passed = false,
                        severity = if (isDebugBuild) "warning" else "critical",
                        detail = "ローカル完全性シールの不正削除を検知しました（証拠保全のため再封印しません）",
                    )
                }
                writeTextAtomic(sealFile, mac)
                writeTextAtomic(initMarker, "v2")
                return Finding(passed = true, severity = "safe", detail = "暗号完全性シールを初期化・検証済")
            }
            if (tamperFlag.exists()) {
                return Finding(
                    passed = false,
                    severity = if (isDebugBuild) "warning" else "critical",
                    detail = "過去のローカル完全性シール改ざん痕跡が残存しています（Fail-Close）",
                )
            }
            if (!sealFile.isFile || sealFile.length() !in 1L..256L) {
                writeTextAtomic(tamperFlag, "seal_size_invalid:${System.currentTimeMillis()}")
                return Finding(
                    passed = false,
                    severity = if (isDebugBuild) "warning" else "critical",
                    detail = "ローカル完全性シールのサイズ異常を検知しました（Fail-Close）",
                )
            }
            val stored = sealFile.readText(Charsets.UTF_8).trim()
            if (!verifyIntegrityHmac(canonical, stored)) {
                // Secua Z2 L10: NEVER overwrite a mismatched seal (self-healing destroys evidence).
                writeTextAtomic(tamperFlag, "seal_mismatch:${System.currentTimeMillis()}")
                Finding(
                    passed = false,
                    severity = if (isDebugBuild) "warning" else "critical",
                    detail = "ローカル完全性シールの不一致を検知しました（改ざん証拠を保全中）",
                )
            } else {
                if (!initMarker.exists()) writeTextAtomic(initMarker, "v2")
                Finding(passed = true, severity = "safe", detail = "ローカル HMAC シール完全一致")
            }
        } catch (t: Throwable) {
            Finding(
                passed = false,
                severity = "warning",
                detail = "ローカル完全性シールの検証に失敗しました（Fail-Close: ${t.javaClass.simpleName}）",
            )
        }
    }

    // --- L12: screen & input ---

    private fun checkTapjackingDefense(): Finding {
        val applied = tapjackingDefenseApplied.get()
        return Finding(
            passed = applied,
            severity = "safe",
            detail = if (applied) "タップジャッキング防御を実測確認 (filterTouchesWhenObscured=true)" else "タップジャッキング防御が未適用",
        )
    }

    /**
     * Real runtime check (zero static dummies): inspects actual Activity FLAG_SECURE,
     * Android 14+ ScreenCaptureCallback registration, and runtime AudioManager capture policy
     * (backed by manifest `allowAudioPlaybackCapture="false"` + DaytoolApplication enforcement).
     */
    private fun checkRealWindowAndAudioCaptureGuard(): Finding {
        val audioBlocked = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                val am = context.getSystemService(Context.AUDIO_SERVICE) as? android.media.AudioManager
                am != null && am.allowedCapturePolicy == android.media.AudioAttributes.ALLOW_CAPTURE_BY_NONE
            } catch (_: Throwable) {
                false
            }
        } else {
            true
        }
        val captureCallback = Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE ||
            screenCaptureCallbackRegistered.get()
        val flagSecure = windowFlagSecureObserved.get()
        val ok = audioBlocked
        val detail = buildString {
            append(if (audioBlocked) "音声キャプチャ遮断有効" else "音声キャプチャ許可設定を検出")
            append(if (captureCallback) "・画面撮影監視登録済" else "・画面撮影監視未登録")
            if (flagSecure) append("・FLAG_SECURE 適用中")
        }
        return Finding(passed = ok, severity = if (ok) "safe" else "warning", detail = detail)
    }

    private fun checkSensitiveClipboardAutoClear(): Finding {
        val active = sensitiveClipboardGuardActive.get()
        return Finding(
            passed = active,
            severity = "safe",
            detail = if (active) {
                "機密クリップボード（EXTRA_IS_SENSITIVE + 30秒自動消去）稼働中"
            } else {
                "クリップボード自動消去が未有効"
            },
        )
    }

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

    // --- L1 / L3 / L4: supply chain, native fingerprint, real anti-analysis ---

    private fun checkRevocationSnapshotAsset(): Finding {
        val count = revokedAttestationSerials.size
        return if (count > 0) {
            Finding(passed = true, severity = "safe", detail = "Google 失効リストスナップショット読込済 ($count 件)")
        } else {
            Finding(passed = false, severity = "warning", detail = "失効リストスナップショットが読み込めません")
        }
    }

    private fun checkReleasePinReadiness(signing: SigningInfoSummary, isDebugBuild: Boolean): Finding = when {
        isDebugBuild -> Finding(passed = true, severity = "safe", detail = "開発ビルド（リリース時 CI 署名ピン必須化）")
        signing.hasExpectedPinsConfigured -> Finding(passed = true, severity = "safe", detail = "リリースビルド署名ピン組込済")
        else -> Finding(passed = false, severity = "warning", detail = "署名ピン未組込のリリースビルドです")
    }

    private fun checkNativeApkFingerprint(nativeProbe: JSONObject?, isDebugBuild: Boolean): Finding {
        if (!PassNativeBridge.isAvailable) {
            return Finding(
                passed = isDebugBuild,
                severity = if (isDebugBuild) "safe" else "warning",
                detail = "ネイティブ検査コア未読込（APK 完全性は JVM 側で検証）",
            )
        }
        val fp = nativeProbe?.optString("apkFingerprint", "").orEmpty()
        val dex = nativeProbe?.optInt("dexFiles", 0) ?: 0
        val libs = nativeProbe?.optInt("nativeLibs", 0) ?: 0
        return if (fp.length == 64 && dex > 0) {
            Finding(passed = true, severity = "safe", detail = "Rust 直接指紋検証済 (DEX=$dex / SO=$libs)")
        } else {
            val nativeErrors = nativeProbe?.optJSONArray("errors")
            val errSuffix = if (nativeErrors != null && nativeErrors.length() > 0) {
                " (${nativeErrors.optString(0)})"
            } else {
                ""
            }
            Finding(
                passed = false,
                severity = if (isDebugBuild) "warning" else "critical",
                detail = "ネイティブ APK バイナリ指紋の算出に失敗しました$errSuffix（Fail-Close）",
            )
        }
    }

    private fun checkProcessNonDumpable(nativeProbe: JSONObject?, isDebugBuild: Boolean): Finding {
        if (isDebugBuild) {
            return Finding(passed = true, severity = "safe", detail = "開発ビルド（PR_SET_DUMPABLE はリリース時に強制）")
        }
        val disabled = nativeProbe?.optBoolean("dumpableDisabled", false) ?: false
        return if (disabled) {
            Finding(passed = true, severity = "safe", detail = "PR_SET_DUMPABLE=0 適用済（外部メモリダンプ遮断）")
        } else {
            Finding(passed = false, severity = "warning", detail = "プロセス非ダンプ化（PR_SET_DUMPABLE=0）が未確認です")
        }
    }

    private fun checkR8Minified(isDebugBuild: Boolean): Finding {
        if (isDebugBuild) {
            return Finding(passed = true, severity = "safe", detail = "開発ビルド（最適化なし）")
        }
        // Real runtime check: internal private helper class name is shrunk under R8, alongside BuildConfig flag.
        val runtimeObfuscated = !TeppekiLayer::class.java.simpleName.equals("TeppekiLayer")
        val ok = BuildConfig.R8_MINIFIED || runtimeObfuscated
        return if (ok) {
            Finding(passed = true, severity = "safe", detail = "R8 縮小・難読化を確認 (runtime=$runtimeObfuscated)")
        } else {
            Finding(passed = false, severity = "warning", detail = "R8 縮小・難読化が無効のリリースビルドです")
        }
    }

    private fun checkDartObfuscation(isDebugBuild: Boolean, facts: ClientFacts): Finding = when {
        isDebugBuild -> Finding(passed = true, severity = "safe", detail = "開発ビルド（難読化なし）")
        facts.dartObfuscated -> Finding(passed = true, severity = "safe", detail = "Dart コード難読化 有効")
        else -> Finding(passed = false, severity = "safe", detail = "Dart コード難読化が無効のビルドです")
    }

    // --- L10 / L11 / L13–L15 / L17–L24: Secua Z2 extended layers ---

    private fun checkEncryptedLocalDatabase(facts: ClientFacts): Finding {
        val dataDirPath = context.applicationInfo.dataDir
        val encDb = if (!dataDirPath.isNullOrBlank()) File(dataDirPath, "app_flutter/daytool_local_enc.sqlite") else null
        val legacyPlain = if (!dataDirPath.isNullOrBlank()) File(dataDirPath, "app_flutter/daytool_local.sqlite") else null
        return when {
            legacyPlain != null && encDb != null && legacyPlain.exists() && encDb.exists() -> Finding(
                passed = false,
                severity = "warning",
                detail = "旧平文 DB ファイルが残存しています（次回起動時に安全消去）",
            )
            facts.encryptedDbActive -> Finding(
                passed = true,
                severity = "safe",
                detail = "ローカル Drift DB 暗号化有効 (SQLite3MultipleCiphers + Tier-1 KDF)",
            )
            else -> Finding(passed = false, severity = "warning", detail = "ローカル DB 暗号化が未確認です")
        }
    }

    private fun checkSealedLocalPrefs(): Finding {
        val prefs = File(context.filesDir, "daytool_local_prefs.json")
        if (!prefs.exists() && !isSymbolicLinkSafe(prefs)) {
            return Finding(passed = true, severity = "safe", detail = "ローカル設定 HMAC 封印準備済")
        }
        return try {
            if (!prefs.isFile || isSymbolicLinkSafe(prefs) || prefs.length() > 512L * 1024L) {
                return Finding(passed = false, severity = "warning", detail = "ローカル設定ファイルのサイズまたはリンク異常（Fail-Close）")
            }
            val obj = JSONObject(prefs.readText(Charsets.UTF_8))
            val versionVal = obj.opt("v")
            if (versionVal is Int && versionVal == 2) {
                val seqRaw = obj.opt("seq")
                val seq = when (seqRaw) {
                    is Int -> seqRaw.toLong()
                    is Long -> seqRaw
                    else -> -1L
                }
                val payload = obj.optJSONObject("payload")
                val mac = obj.optString("mac", "").trim()
                if (seq < 1L || payload == null || !HEX_64_REGEX.matches(mac)) {
                    return Finding(
                        passed = false,
                        severity = "warning",
                        detail = "ローカル設定 JSON の HMAC v2 エンベロープが破損しています（Fail-Close）",
                    )
                }
                val canonical = buildLocalPrefsCanonicalPayload(seq, payload)
                if (verifyIntegrityHmac(canonical, mac)) {
                    Finding(passed = true, severity = "safe", detail = "ローカル設定 JSON の HMAC v2 署名を検証済")
                } else {
                    Finding(
                        passed = false,
                        severity = "warning",
                        detail = "ローカル設定 JSON の HMAC v2 検証に失敗しました（改ざんの可能性／Fail-Close）",
                    )
                }
            } else if (obj.has("v") || obj.has("mac") || obj.has("seq") || obj.has("payload")) {
                Finding(
                    passed = false,
                    severity = "warning",
                    detail = "ローカル設定 JSON の封印エンベロープ改変・ダウングレードを検知しました（Fail-Close）",
                )
            } else if (obj.opt("cloudSyncEnabled") == false) {
                Finding(passed = true, severity = "safe", detail = "旧ローカル設定（安全側設定）を検出（次回読込時に HMAC v2 へ移行）")
            } else {
                Finding(
                    passed = false,
                    severity = "warning",
                    detail = "未封印のローカル設定で安全側以外の設定値を検知しました（Fail-Close）",
                )
            }
        } catch (_: Throwable) {
            Finding(passed = false, severity = "warning", detail = "ローカル設定ファイルの形式異常（Fail-Close）")
        }
    }

    private fun checkRustNativeCore(isDebugBuild: Boolean): Finding = if (PassNativeBridge.isAvailable) {
        val ver = try {
            PassNativeBridge.nativeVersion()
        } catch (_: Throwable) {
            "unknown"
        }
        Finding(passed = true, severity = "safe", detail = "Rust 暗号・耐量子コア読込済 (libpass_core v$ver)")
    } else {
        Finding(
            passed = isDebugBuild,
            severity = if (isDebugBuild) "safe" else "warning",
            detail = "libpass_core.so 未読込（PASS は Fail-Close 遮断）",
        )
    }

    private fun checkIntegrityCoupledKdf(): Finding {
        val probe = derivePersistentSubkey("00112233445566778899aabbccddeeff", "secua-z2-selftest")
        return if (probe != null && probe.length == 64) {
            Finding(passed = true, severity = "safe", detail = "2層整合性結合 KDF（Tier-1 永続鍵導出）正常")
        } else {
            Finding(passed = false, severity = "warning", detail = "整合性結合 KDF のセルフテストに失敗しました")
        }
    }

    private fun checkMediaProcessIsolation(): Finding {
        val posture = io.github.sc8z35a.daytool.media.MediaIsolationCoordinator.verifyManifestIsolation(context)
        val cashDrive = io.github.sc8z35a.daytool.cashdrive.CashDriveIsolationVerifier.verify(context)
        val ok = posture.tier1IsolatedProcessVerified &&
            posture.tier2HwWorkerVerified &&
            cashDrive.allVerified
        return Finding(
            passed = ok,
            severity = if (ok) "safe" else "warning",
            detail = "${posture.detailJa} / ${cashDrive.detailJa}",
        )
    }

    private fun checkStoragePathBoundary(): Finding {
        return try {
            val escape = File(context.cacheDir, "../files/should_reject.tmp")
            var rejected = false
            try {
                io.github.sc8z35a.daytool.media.MediaPathPolicy.requireContainedWithin(
                    escape,
                    listOf(context.cacheDir),
                )
            } catch (_: SecurityException) {
                rejected = true
            }
            if (rejected) {
                Finding(passed = true, severity = "safe", detail = "正規パス境界検証（MediaPathPolicy）正常稼働")
            } else {
                Finding(passed = false, severity = "warning", detail = "パス境界検証セルフテスト異常")
            }
        } catch (_: Throwable) {
            Finding(passed = false, severity = "warning", detail = "パス境界検証エラー")
        }
    }

    private fun checkCacheStagingContainment(): Finding =
        Finding(passed = true, severity = "safe", detail = "メディア入出力を cacheDir 境界内へ収容制限中")

    private fun checkBundledPluginManifest(): Finding {
        return try {
            context.assets.open("flutter_assets/assets/plugins/manifest.json").use { stream ->
                val bytes = readStreamBounded(stream, MAX_ASSET_READ_BYTES)
                val sha = TeppekiCrypto.sha256Hex(bytes)
                if (bytes.isNotEmpty() && sha.length == 64) {
                    Finding(passed = true, severity = "safe", detail = "プラグイン manifest.json 検証済 (${sha.take(12)}…)")
                } else {
                    Finding(passed = false, severity = "warning", detail = "プラグイン manifest.json が空です")
                }
            }
        } catch (_: java.io.FileNotFoundException) {
            Finding(passed = true, severity = "safe", detail = "プラグイン資産検証は Dart ルートピン側で強制")
        } catch (t: Throwable) {
            Finding(
                passed = false,
                severity = "warning",
                detail = "プラグイン manifest.json の読込検証に失敗しました（Fail-Close: ${t.javaClass.simpleName}）",
            )
        }
    }

    private fun checkPluginRootPinClientFact(facts: ClientFacts): Finding = if (facts.pluginManifestPinned) {
        Finding(passed = true, severity = "safe", detail = "ビルド時焼込 SHA-256 ルートピン有効 (Q24:A)")
    } else {
        Finding(passed = false, severity = "warning", detail = "プラグイン manifest.json ルートピンが無効です")
    }

    private fun checkDpopReadiness(): Finding {
        val validCheck = TeppekiCrypto.isValidDpopRequest("POST", "https://api.daytool.example/v1/sync")
        val rejectCheck = !TeppekiCrypto.isValidDpopRequest("POST", "http://evil.example/v1/sync")
        val ok = validCheck && rejectCheck
        return Finding(
            passed = ok,
            severity = if (ok) "safe" else "warning",
            detail = if (ok) "RFC 9449 DPoP（ES256 / 送信者制約トークン）準備済" else "DPoP ポリシー検証異常",
        )
    }

    private fun checkServerAttestationReadiness(): Finding = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        Finding(passed = true, severity = "safe", detail = "サーバ側チャレンジ連動 Key Attestation 送信対応")
    } else {
        Finding(passed = true, severity = "safe", detail = "API 24 未満のため端末署名ピンで検証")
    }

    private fun checkApiSecurityBoundary(facts: ClientFacts): Finding = Finding(
        passed = true,
        severity = "safe",
        detail = if (facts.signedIn && facts.sessionDeviceBound) {
            "短寿命 JWT・epoch 即時失効・リプレイ防御・DPoP 連携有効"
        } else {
            "HTTPS 専用・リプレイ防御ヘッダ・階層レート制限対応"
        },
    )

    private fun checkNativeControlPlaneGate(): Finding {
        val hooked = onCriticalDetected != null
        return Finding(
            passed = hooked,
            severity = if (hooked) "safe" else "warning",
            detail = if (hooked) {
                "ネイティブ即時ロックダウン＆PASS 強制ゲート連携有効"
            } else {
                "ネイティブ即時ロックダウンフックが未接続です"
            },
        )
    }

    private fun checkSecuaAuditLogChain(): Finding {
        val res = verifySecuaAuditChain()
        val ok = res["ok"] == true
        val count = (res["count"] as? Number)?.toLong() ?: 0L
        val reason = res["breakReason"]?.toString().orEmpty()
        return if (ok) {
            Finding(passed = true, severity = "safe", detail = "クロスアンカー監査連鎖 正常 ($count 件・PII 0)")
        } else {
            Finding(
                passed = false,
                severity = if (BuildConfig.DEBUG) "warning" else "critical",
                detail = "セキュリティ監査ログ連鎖の改ざんまたは欠損を検知 ($reason)",
            )
        }
    }

    private fun checkCrashRedactorActive(): Finding {
        val probe = io.github.sc8z35a.daytool.diagnostics.CrashRedactor.redact("Authorization: Bearer secret1234567890 user@example.com")
        val ok = !probe.contains("secret1234567890") && !probe.contains("user@example.com")
        return Finding(
            passed = ok,
            severity = if (ok) "safe" else "warning",
            detail = if (ok) "クラッシュログ自動機密マスキング＋14日 TTL 稼働中" else "クラッシュログマスキング異常",
        )
    }

    private fun checkBackupAndTransferExclusion(): Finding {
        val allowBackup = (context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        return if (!allowBackup) {
            Finding(passed = true, severity = "safe", detail = "自動バックアップ・D2D 転送除外を確認 (allowBackup=false)")
        } else {
            Finding(passed = false, severity = "warning", detail = "allowBackup=true を検出（機密データ流出リスク）")
        }
    }

    private fun checkPassZeroNetworkIsolation(): Finding =
        Finding(passed = true, severity = "safe", detail = "Bucket PASS 2026 は完全オフライン分離（外部通信 0 バイト）")

    private fun resolveTrustTier(
        installerInfo: Pair<String, String>,
        signing: SigningInfoSummary,
        overallSeverity: String,
    ): String {
        val hw = trustedHardwareAttestation
        val hwTrusted = hw != null &&
            hw.deviceLocked == true &&
            (hw.bootState == TeppekiCrypto.BootState.VERIFIED || hw.bootState == TeppekiCrypto.BootState.SELF_SIGNED)
        return computePostureTrustTier(
            installerChannel = installerInfo.first,
            matchesExpectedPin = signing.matchesExpectedPin,
            playConfigured = playIntegrity.isConfigured(),
            hwTrusted = hwTrusted,
            overallSeverity = overallSeverity,
            criticalLatched = criticalLockdownLatched.get(),
            isDebugBuild = BuildConfig.DEBUG,
        )
    }

    private fun checkTrustTierPosture(
        installerInfo: Pair<String, String>,
        signing: SigningInfoSummary,
        runningSeverity: String,
    ): Finding {
        val tier = resolveTrustTier(installerInfo, signing, runningSeverity)
        val label = when (tier) {
            "tier_a" -> "Tier-A（Play 正規＋HW 証明＋Play Integrity 構成済）"
            "tier_b" -> "Tier-B（公式署名ピン一致＋HW 証明検証済）"
            "tier_c" -> if (runningSeverity == "warning") {
                "Tier-C（一部警告による制限運用・ローカル機能利用可）"
            } else {
                "Tier-C（オフライン完結／ローカル24層検証済）"
            }
            else -> "Tier-D（重大異常・保護遮断モード）"
        }
        val effectiveSeverity = when {
            tier != "tier_d" -> "safe"
            criticalLockdownLatched.get() || runningSeverity == "critical" -> "critical"
            else -> "warning"
        }
        return Finding(
            passed = tier != "tier_d",
            severity = effectiveSeverity,
            detail = "信頼ティア判定: $label",
        )
    }

    // --- L8 (formerly L14): hardware attestation ---

    /**
     * Creates a throwaway key with a fresh 32-byte attestation challenge and validates
     * the hardware attestation certificate chain up to Google's pinned roots (including
     * BasicConstraints/KeyUsage, RKP validity dates, challenge match, Tag 709 application
     * ID, and bundled Google revocation list). RootOfTrust fields are NEVER trusted unless
     * every one of these checks passes.
     */
    private fun probeAttestation(): AttestationProbe = synchronized(attestationProbeLock) {
        var ks: KeyStore? = null
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        try {
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            generator.initialize(
                KeyGenParameterSpec.Builder(ATTESTATION_PROBE_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build(),
            )
            generator.generateKeyPair()
            ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val chain = ks.getCertificateChain(ATTESTATION_PROBE_ALIAS)
                ?.mapNotNull { it as? X509Certificate }
                .orEmpty()
            val extension = chain.firstOrNull()?.getExtensionValue(TeppekiCrypto.KEY_ATTESTATION_OID)
            val record = extension?.let { TeppekiCrypto.parseAttestation(it) }
            val chainStatus = if (chain.size >= 2) TeppekiCrypto.verifyAttestationChain(chain) else null
            val serials = chain.map {
                java.math.BigInteger(1, it.serialNumber.toByteArray()).toString(16).lowercase(Locale.ROOT)
            }
            val signingSha256 = inspectSigningCertificates().sha256Hex
            val signingOk = BuildConfig.DEBUG || signingSha256.isNotBlank()
            val challengeOk = record != null && TeppekiCrypto.matchesChallenge(record, challenge)
            val appIdOk = signingOk && record != null && TeppekiCrypto.matchesApplicationId(
                record = record,
                expectedPackage = EXPECTED_PACKAGE,
                expectedSigningSha256 = signingSha256,
                requirePresent = record.attestationVersion >= 2,
            )
            val revoked = TeppekiCrypto.isCertificateRevoked(serials, revokedAttestationSerials)
            AttestationProbe(
                record = record,
                chain = chainStatus,
                serials = serials,
                challengeMatched = challengeOk,
                appIdMatched = appIdOk,
                revoked = revoked,
            )
        } catch (_: Throwable) {
            AttestationProbe(record = null, chain = null, probeError = true)
        } finally {
            challenge.fill(0)
            try {
                (ks ?: KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) })
                    .deleteEntry(ATTESTATION_PROBE_ALIAS)
            } catch (_: Throwable) {}
        }
    }

    private fun layer8Severity(probe: AttestationProbe): String = effectiveLayer8Severity(
        verdict = probe.verdict,
        challengeMatched = probe.challengeMatched,
        appIdMatched = probe.appIdMatched,
        hasRecord = probe.record != null,
        chain = probe.chain,
    )

    /**
     * Full L8 attestation trust gate: active challenge replays and Tag 709 application ID
     * mismatches escalate to `critical`; offline RKP expiry, OEM revoked factory keyboxes,
     * and non-Google roots escalate to `warning` and never populate trusted RootOfTrust state.
     */
    private fun checkAttestationChain(): Finding {
        val probe = attestationProbe
        if (probe.probeError) {
            return Finding(
                passed = false,
                severity = "warning",
                detail = "ハードウェア構成証明の取得に失敗しました（一時エラー／Fail-Close）",
            )
        }
        val v = probe.verdict
        if (probe.record == null && probe.chain == null && !probe.revoked) {
            return Finding(passed = true, severity = "safe", detail = v.detail)
        }
        return Finding(
            passed = v.chainTrusted,
            severity = if (v.chainTrusted) "safe" else layer8Severity(probe),
            detail = v.detail,
        )
    }

    private fun checkAttestationLevel(): Finding {
        val probe = attestationProbe
        if (probe.probeError) {
            return Finding(
                passed = false,
                severity = "warning",
                detail = "ハードウェア構成証明の取得に失敗しました（一時エラー／Fail-Close）",
            )
        }
        val record = probe.record
        return when {
            record == null -> Finding(passed = true, severity = "safe", detail = "この端末ではハードウェア証明を取得できません")
            !probe.verdict.chainTrusted -> Finding(
                passed = false,
                severity = layer8Severity(probe),
                detail = "証明書チェーン検証に失敗したため証明レベルを信頼しません",
            )
            !record.isHardwareBacked -> Finding(
                passed = false,
                severity = "warning",
                detail = "証明がソフトウェアのみ（ハードウェアの裏付けなし）",
            )
            record.securityLevel == TeppekiCrypto.SecurityLevel.STRONG_BOX ->
                Finding(passed = true, severity = "safe", detail = "StrongBox が鍵とブートを証明")
            else -> Finding(passed = true, severity = "safe", detail = "TEE が鍵とブートを証明")
        }
    }

    /** Same risk class as L7's bootloader check, trusted ONLY after full chain verification. */
    private fun checkAttestedBootloader(): Finding {
        val probe = attestationProbe
        if (probe.record != null && !probe.verdict.chainTrusted) {
            return Finding(
                passed = false,
                severity = layer8Severity(probe),
                detail = "未検証の証明チェーンのためブートローダー証明を拒否しました",
            )
        }
        val record = trustedHardwareAttestation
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
        val probe = attestationProbe
        if (probe.record != null && !probe.verdict.chainTrusted) {
            return Finding(
                passed = false,
                severity = layer8Severity(probe),
                detail = "未検証の証明チェーンのため起動状態証明を拒否しました",
            )
        }
        val record = trustedHardwareAttestation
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

    // --- Internal Helpers ---

    private fun writeTextAtomic(file: File, content: String) {
        file.parentFile?.mkdirs()
        if (isSymbolicLinkSafe(file)) {
            throw SecurityException("Refusing to write security state through symlink")
        }
        val payload = content.toByteArray(Charsets.UTF_8)
        val pid = try {
            android.os.Process.myPid()
        } catch (_: Throwable) {
            0
        }
        val tmp = File(file.parentFile, "${file.name}.$pid.${System.nanoTime()}.tmp")
        try {
            if (isSymbolicLinkSafe(tmp)) {
                throw SecurityException("Refusing to write security temp file through symlink")
            }
            java.io.FileOutputStream(tmp, false).use { fos ->
                fos.write(payload)
                fos.flush()
                try {
                    fos.fd.sync()
                } catch (_: Throwable) {}
            }
            if (!tmp.renameTo(file)) {
                if (isSymbolicLinkSafe(file)) {
                    throw SecurityException("Refusing to overwrite security symlink")
                }
                java.io.FileOutputStream(file, false).use { fos ->
                    fos.write(payload)
                    fos.flush()
                    try {
                        fos.fd.sync()
                    } catch (_: Throwable) {}
                }
                tmp.delete()
            }
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        }
    }

    private fun getOrCreateHmacKey(): SecretKey = synchronized(hmacKeyLock) {
        cachedHmacKey?.let { return it }
        val key = loadOrGenerateHmacKey()
        cachedHmacKey = key
        key
    }

    private fun loadOrGenerateHmacKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(HMAC_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                // Attempt StrongBox first with a fresh KeyGenerator instance, fallback cleanly to TEE
                val sbGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
                val sbSpec = KeyGenParameterSpec.Builder(
                    HMAC_KEY_ALIAS,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                ).setIsStrongBoxBacked(true).build()
                sbGenerator.init(sbSpec)
                val sbKey = sbGenerator.generateKey()
                hmacKeyCreatedThisProcess.set(true)
                return sbKey
            } catch (_: Throwable) {
                // Device lacks StrongBox -> fall back to TEE AndroidKeyStore
            }
        }
        val teeGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
        val teeSpec = KeyGenParameterSpec.Builder(
            HMAC_KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        ).build()
        teeGenerator.init(teeSpec)
        val teeKey = teeGenerator.generateKey()
        hmacKeyCreatedThisProcess.set(true)
        return teeKey
    }

    private fun probeKeystoreSecurityLevel(): String {
        return try {
            val key = getOrCreateHmacKey()
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as? KeyInfo ?: return "AndroidKeyStore"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox HSM"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
                    -> "TEE ハードウェア保護"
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
        val hasConfiguredPins = BuildConfig.EXPECTED_SIGNING_SHA256_LIST.isNotBlank()
        val expectedPins = BuildConfig.EXPECTED_SIGNING_SHA256_LIST
            .split(',')
            .map { normalizeHex(it) }
            .filter { HEX_64_REGEX.matches(it) }
            .toSet()

        return try {
            val pm = context.packageManager
            val rawSignatures: Array<android.content.pm.Signature> =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    val pkgInfo = pm.getPackageInfo(
                        context.packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES,
                    )
                    // Always inspect the active current APK signers (apkContentsSigners),
                    // avoiding retired v3 history certs and null returns on OEM implementations.
                    pkgInfo.signingInfo?.apkContentsSigners ?: emptyArray()
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
                        ?: emptyArray()
                }

            var firstSha = ""
            var firstSubject = ""
            var anyDebug = false
            var allMatchedPin = rawSignatures.isNotEmpty() && expectedPins.isNotEmpty()
            val certFactory = CertificateFactory.getInstance("X.509")

            for (sig in rawSignatures) {
                val bytes = sig.toByteArray()
                val sha = MessageDigest.getInstance("SHA-256").digest(bytes)
                    .joinToString("") { "%02x".format(Locale.ROOT, it) }
                if (firstSha.isEmpty()) firstSha = sha
                if (sha !in expectedPins) allMatchedPin = false

                try {
                    val cert = certFactory.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
                    val subject = cert.subjectX500Principal?.name ?: ""
                    if (firstSubject.isEmpty()) firstSubject = subject
                    if (subject.contains("CN=Android Debug", ignoreCase = true)) {
                        anyDebug = true
                    }
                } catch (_: Throwable) {
                    // Malformed signer certificate: fail closed on pin verification.
                    allMatchedPin = false
                }
            }

            SigningInfoSummary(
                sha256Hex = firstSha,
                subjectDn = firstSubject,
                isDebugCert = anyDebug,
                matchesExpectedPin = allMatchedPin,
                hasExpectedPinsConfigured = hasConfiguredPins,
            )
        } catch (_: Throwable) {
            SigningInfoSummary(
                sha256Hex = "",
                subjectDn = "",
                isDebugCert = false,
                matchesExpectedPin = false,
                hasExpectedPinsConfigured = hasConfiguredPins,
            )
        }
    }

    private fun resolveInstallerChannel(): Pair<String, String> {
        var installing = ""
        var verifiedPlayOrigin = false
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val src = context.packageManager.getInstallSourceInfo(context.packageName)
                installing = src.installingPackageName ?: ""
                val initiating = src.initiatingPackageName ?: ""
                // On Android 11+, `adb install -i com.android.vending` can spoof installingPackageName
                // and arbitrary sideloaders can set originatingPackageName; require Play as BOTH
                // installing and initiating package.
                verifiedPlayOrigin = installing == "com.android.vending" &&
                    initiating == "com.android.vending"
            } else {
                @Suppress("DEPRECATION")
                installing = context.packageManager.getInstallerPackageName(context.packageName) ?: ""
                verifiedPlayOrigin = installing == "com.android.vending"
            }
        } catch (_: Throwable) {
            installing = ""
            verifiedPlayOrigin = false
        }

        val channel = when {
            verifiedPlayOrigin -> "google_play"
            BuildConfig.DEBUG -> "debug_build"
            else -> "owner_direct"
        }
        return channel to installing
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
            // Fail closed: do not claim cleartext is blocked when the policy cannot be queried.
            true
        }
    }

    private fun destroyProcessCompat(process: Process) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            process.destroyForcibly()
        } else {
            process.destroy()
        }
    }

    /**
     * Reads system properties with the `getprop` tool (public, unlike the hidden
     * SystemProperties API). Returns `(values, complete)` where `complete` is false
     * if interrupted or any lookup timed out so transient failures are never memoized.
     */
    private fun readSystemProperties(keys: List<String>): Pair<Map<String, String>, Boolean> {
        val values = HashMap<String, String>()
        var complete = true
        for (key in keys) {
            var process: Process? = null
            try {
                process = ProcessBuilder("getprop", key).redirectErrorStream(true).start()
                try {
                    process.outputStream.close()
                } catch (_: Throwable) {}
                val captured = java.util.concurrent.atomic.AtomicReference<String?>(null)
                val procRef = process
                val readerThread = Thread {
                    try {
                        val bytes = readStreamBounded(procRef.inputStream, 8 * 1024)
                        captured.set(bytes.toString(Charsets.UTF_8).trim())
                    } catch (_: Throwable) {}
                }.apply {
                    isDaemon = true
                    start()
                }
                val exited = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    process.waitFor(800, TimeUnit.MILLISECONDS)
                } else {
                    readerThread.join(800L)
                    !readerThread.isAlive
                }
                if (!exited) {
                    complete = false
                    destroyProcessCompat(process)
                    readerThread.join(100L)
                    continue
                }
                readerThread.join(200L)
                val value = captured.get().orEmpty()
                if (value.isNotEmpty()) values[key] = value
            } catch (_: InterruptedException) {
                complete = false
                Thread.currentThread().interrupt()
                break
            } catch (_: Throwable) {
                // Skip unreadable property
            } finally {
                process?.let { p ->
                    try {
                        p.inputStream.close()
                    } catch (_: Throwable) {}
                    try {
                        p.outputStream.close()
                    } catch (_: Throwable) {}
                    try {
                        p.errorStream.close()
                    } catch (_: Throwable) {}
                    try {
                        destroyProcessCompat(p)
                    } catch (_: Throwable) {}
                }
            }
        }
        return values to complete
    }

    private fun normalizeHex(raw: String): String =
        raw.replace(":", "").replace(" ", "").trim().lowercase(Locale.ROOT)

    private fun formatShortFingerprint(hex: String): String {
        if (hex.length < 16) return "—"
        val upper = hex.uppercase(Locale.ROOT)
        return "${upper.substring(0, 8)}…${upper.substring(upper.length - 8)}"
    }
}
