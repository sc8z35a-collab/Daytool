package com.example.forge.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.provider.Settings
import java.io.File
import java.security.MessageDigest
import java.util.Locale

enum class RiskLevel { LOW, MEDIUM, HIGH }

data class RiskAssessment(val level: RiskLevel, val signals: List<String>)

/**
 * Risk-based (3-level) Runtime Application Self-Protection.
 *
 *  LOW    → developer options / ADB / emulator: log only, no restriction.
 *  MEDIUM → root or hooking-framework traces: the server refuses only purchases, rankings,
 *           rewards and sensitive APIs; local features keep working.
 *  HIGH   → tamper confirmed (signing certificate mismatch, debugger on a production build):
 *           revoke the session and crypto-shred credentials (never user-created data).
 *
 * A single weak signal never escalates to HIGH. Client-side checks are advisory; the server
 * makes the final call together with Play Integrity verdicts.
 */
class RaspSecurityGuard(
    private val context: Context,
    /** SHA-256 of the Play app-signing certificate AND the upload certificate (hex, colons optional). */
    allowedSigningCertSha256: Set<String>,
    private val isProductionBuild: Boolean,
) {
    private val allowedCerts = allowedSigningCertSha256.map { normalizeHex(it) }.filter { it.isNotEmpty() }.toSet()

    fun assess(): RiskAssessment {
        val high = mutableListOf<String>()
        val medium = mutableListOf<String>()
        val low = mutableListOf<String>()

        if (developerOptionsEnabled()) low += "developer_options"
        if (adbEnabled()) low += "adb_enabled"
        if (looksLikeEmulator()) low += "emulator"

        rootIndicators().takeIf { it.isNotEmpty() }?.let { medium += "root:" + it.joinToString("|") }
        hookIndicators().takeIf { it.isNotEmpty() }?.let { medium += "hook:" + it.joinToString("|") }

        if (isProductionBuild && isDebuggableApk()) high += "debuggable_production_build"
        if (isProductionBuild && Debug.isDebuggerConnected()) high += "debugger_attached"
        if (isProductionBuild && allowedCerts.isEmpty()) {
            // Fail closed in production so omitting allowedSigningCertSha256 never disables tamper checks.
            high += "missing_allowed_cert_config"
        } else if (allowedCerts.isNotEmpty() && !signingCertificateAllowed()) {
            high += "signing_certificate_mismatch"
        }

        val level = when {
            high.isNotEmpty() -> RiskLevel.HIGH
            medium.isNotEmpty() -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }
        return RiskAssessment(level, high + medium + low)
    }

    private fun developerOptionsEnabled(): Boolean =
        Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1

    private fun adbEnabled(): Boolean =
        Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1

    private fun looksLikeEmulator(): Boolean {
        val fp = Build.FINGERPRINT.lowercase(Locale.ROOT)
        return fp.startsWith("generic") || fp.contains("emulator") || fp.contains("sdk_gphone") ||
            Build.HARDWARE in setOf("goldfish", "ranchu") || Build.MODEL.contains("Android SDK built for")
    }

    private fun rootIndicators(): List<String> {
        val found = mutableListOf<String>()
        if (Build.TAGS?.contains("test-keys") == true) found += "test-keys"
        val suspicious = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/data/local/su",
            "/data/local/bin/su", "/data/local/xbin/su", "/system/sd/xbin/su", "/vendor/bin/su",
            "/sbin/.magisk", "/data/adb/magisk", "/data/adb/modules",
        )
        // SELinux usually hides these on modern devices, so absence proves nothing; presence is a signal.
        suspicious.filter { runCatching { File(it).exists() }.getOrDefault(false) }.forEach { found += it.substringAfterLast('/') }
        return found
    }

    private fun hookIndicators(): List<String> {
        val markers = listOf("frida", "gadget", "xposed", "lsposed", "substrate", "zygisk")
        return runCatching {
            File("/proc/self/maps").useLines { lines ->
                lines.mapNotNull { line -> markers.firstOrNull { line.contains(it, ignoreCase = true) } }.toSet().toList()
            }
        }.getOrDefault(emptyList())
    }

    private fun isDebuggableApk(): Boolean = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    private fun signingCertificateAllowed(): Boolean {
        val digests = currentSigningCertDigests()
        // Require EVERY active signer to be in the allow-list (multi-signer APKs cannot smuggle an extra signer).
        return digests.isNotEmpty() && digests.all { it in allowedCerts }
    }

    @Suppress("DEPRECATION")
    private fun currentSigningCertDigests(): List<String> = runCatching {
        val pm = context.packageManager
        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
            } else {
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            val signing = info.signingInfo ?: return@runCatching emptyList<String>()
            if (signing.hasMultipleSigners()) signing.apkContentsSigners else signing.signingCertificateHistory
        } else {
            pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
        }
        signatures.orEmpty().map { sig ->
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02X".format(it) }
        }
    }.getOrDefault(emptyList())

    private fun normalizeHex(value: String): String = value.replace(":", "").trim().uppercase(Locale.ROOT)
}
