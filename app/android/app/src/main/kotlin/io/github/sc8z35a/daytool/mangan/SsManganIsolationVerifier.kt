package io.github.sc8z35a.daytool.mangan

import android.content.ComponentName
import android.content.Context
import android.content.pm.ServiceInfo
import io.github.sc8z35a.daytool.DaytoolApplication

/**
 * Verifies at runtime via `PackageManager` that all SS Mangan isolation components are
 * non-exported and bound to their required OS process boundaries (`:ss_mangan`,
 * `isolatedProcess="true"`, and main-process `WebView.disableWebView()`).
 */
object SsManganIsolationVerifier {

    data class Posture(
        val mainProcessWebViewDisabled: Boolean,
        val runnerProcessVerified: Boolean,
        val brokerServiceVerified: Boolean,
        val quarantineIsolatedProcessVerified: Boolean,
        val detailJa: String,
    ) {
        val allVerified: Boolean
            get() = mainProcessWebViewDisabled &&
                runnerProcessVerified &&
                brokerServiceVerified &&
                quarantineIsolatedProcessVerified
    }

    fun verify(context: Context): Posture {
        val pm = context.packageManager
        val pkg = context.packageName

        val runnerOk = try {
            val info = pm.getActivityInfo(
                ComponentName(pkg, SsManganActivity::class.java.name),
                0,
            )
            info.isEnabled && !info.exported && info.processName == "$pkg${DaytoolApplication.SS_MANGAN_PROCESS_SUFFIX}"
        } catch (_: Exception) {
            false
        }

        val brokerOk = try {
            val info = pm.getServiceInfo(
                ComponentName(pkg, SsManganBrokerService::class.java.name),
                0,
            )
            info.isEnabled && !info.exported && info.processName == pkg
        } catch (_: Exception) {
            false
        }

        val quarantineOk = try {
            val info = pm.getServiceInfo(
                ComponentName(pkg, SsManganQuarantineService::class.java.name),
                0,
            )
            info.isEnabled && !info.exported && (info.flags and ServiceInfo.FLAG_ISOLATED_PROCESS) != 0
        } catch (_: Exception) {
            false
        }

        val mainWebViewDisabled = DaytoolApplication.mainProcessWebViewDisabled
        val detail = when {
            runnerOk && brokerOk && quarantineOk && mainWebViewDisabled ->
                "SS Mangan 隔離構成正常（:ss_mangan 非公開 + isolatedProcess プレ検疫 + 本体 WebView 無効化済）"
            else ->
                "SS Mangan 隔離構成が不完全です（mainWv=$mainWebViewDisabled, runner=$runnerOk, broker=$brokerOk, quarantine=$quarantineOk）"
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
