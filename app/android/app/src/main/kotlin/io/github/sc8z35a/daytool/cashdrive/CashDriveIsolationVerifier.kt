package io.github.sc8z35a.daytool.cashdrive

import android.content.ComponentName
import android.content.Context
import android.content.pm.ServiceInfo
import io.github.sc8z35a.daytool.DaytoolApplication

/**
 * Verifies at runtime via `PackageManager` that all Cash Drive isolation components are
 * non-exported and bound to their required OS process boundaries (`:cash_drive`,
 * `isolatedProcess="true"`, and main-process `WebView.disableWebView()`).
 */
object CashDriveIsolationVerifier {

    data class Posture(
        val mainProcessWebViewDisabled: Boolean,
        val runnerProcessVerified: Boolean,
        val brokerServiceVerified: Boolean,
        val quarantineIsolatedProcessVerified: Boolean,
        val detailJa: String,
    ) {
        val allVerified: Boolean
            get() = runnerProcessVerified && brokerServiceVerified && quarantineIsolatedProcessVerified
    }

    fun verify(context: Context): Posture {
        val pm = context.packageManager
        val pkg = context.packageName

        val runnerOk = try {
            val info = pm.getActivityInfo(
                ComponentName(pkg, CashDriveRunnerActivity::class.java.name),
                0,
            )
            info.isEnabled && !info.exported && info.processName == "$pkg${DaytoolApplication.CASH_DRIVE_PROCESS_SUFFIX}"
        } catch (_: Exception) {
            false
        }

        val brokerOk = try {
            val info = pm.getServiceInfo(
                ComponentName(pkg, CashDriveBrokerService::class.java.name),
                0,
            )
            info.isEnabled && !info.exported && info.processName == pkg
        } catch (_: Exception) {
            false
        }

        val quarantineOk = try {
            val info = pm.getServiceInfo(
                ComponentName(pkg, CashDriveQuarantineService::class.java.name),
                0,
            )
            info.isEnabled && !info.exported && (info.flags and ServiceInfo.FLAG_ISOLATED_PROCESS) != 0
        } catch (_: Exception) {
            false
        }

        val mainWebViewDisabled = DaytoolApplication.mainProcessWebViewDisabled
        val detail = when {
            runnerOk && brokerOk && quarantineOk && mainWebViewDisabled ->
                "Cash Drive 隔離構成正常（:cash_drive 非公開 + isolatedProcess プレ検疫 + 本体 WebView 無効化済）"
            runnerOk && brokerOk && quarantineOk ->
                "Cash Drive 隔離コンポーネント正常（本体 WebView 無効化は API 28+ で有効）"
            else ->
                "Cash Drive 隔離構成が不完全です（runner=$runnerOk, broker=$brokerOk, quarantine=$quarantineOk）"
        }
        return Posture(
            mainProcessWebViewDisabled = mainWebViewDisabled,
            runnerProcessVerified = runnerOk,
            brokerServiceVerified = brokerOk,
            quarantineIsolatedProcessVerified = quarantineOk,
            detailJa = detail,
        )
    }
}
