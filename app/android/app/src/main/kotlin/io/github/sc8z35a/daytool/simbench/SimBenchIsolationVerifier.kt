package io.github.sc8z35a.daytool.simbench

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import io.github.sc8z35a.daytool.DaytoolApplication

/**
 * Runtime posture verifier for SimBench v1.0 3-process isolation:
 * - Main process has `WebView.disableWebView()` active
 * - `SimBenchActivity` runs in `:sim_worker` with `exported="false"`
 * - `SimQuarantineService` runs with `isolatedProcess="true"` and `exported="false"`
 * - `SimBenchBrokerService` & `SimExportForegroundService` are `exported="false"`
 */
object SimBenchIsolationVerifier {

    data class IsolationPosture(
        val mainWebViewDisabled: Boolean,
        val workerProcessIsolated: Boolean,
        val workerNotExported: Boolean,
        val quarantineIsolatedProcess: Boolean,
        val brokerNotExported: Boolean,
        val exportServiceNotExported: Boolean,
        val zeroDangerousPermissionsAdded: Boolean,
    ) {
        val allGreen: Boolean
            get() = mainWebViewDisabled &&
                workerProcessIsolated &&
                workerNotExported &&
                quarantineIsolatedProcess &&
                brokerNotExported &&
                exportServiceNotExported &&
                zeroDangerousPermissionsAdded

        fun toMap(): Map<String, Any> = mapOf(
            "allGreen" to allGreen,
            "mainWebViewDisabled" to mainWebViewDisabled,
            "workerProcessIsolated" to workerProcessIsolated,
            "workerNotExported" to workerNotExported,
            "quarantineIsolatedProcess" to quarantineIsolatedProcess,
            "brokerNotExported" to brokerNotExported,
            "exportServiceNotExported" to exportServiceNotExported,
            "zeroDangerousPermissionsAdded" to zeroDangerousPermissionsAdded,
        )
    }

    fun verify(context: Context): IsolationPosture {
        val pm = context.packageManager
        val pkg = context.packageName

        val workerInfo = runCatching {
            pm.getActivityInfo(ComponentName(pkg, SimBenchActivity::class.java.name), 0)
        }.getOrNull()
        val workerIsolated = workerInfo != null &&
            workerInfo.isEnabled &&
            workerInfo.processName == "$pkg:sim_worker"
        val workerNotExported = workerInfo != null && workerInfo.isEnabled && !workerInfo.exported

        val quarantineInfo = runCatching {
            pm.getServiceInfo(ComponentName(pkg, SimQuarantineService::class.java.name), 0)
        }.getOrNull()
        val quarantineIsolated = quarantineInfo != null &&
            quarantineInfo.isEnabled &&
            !quarantineInfo.exported &&
            (quarantineInfo.flags and ServiceInfo.FLAG_ISOLATED_PROCESS) != 0

        val brokerInfo = runCatching {
            pm.getServiceInfo(ComponentName(pkg, SimBenchBrokerService::class.java.name), 0)
        }.getOrNull()
        val brokerNotExported = brokerInfo != null &&
            brokerInfo.isEnabled &&
            !brokerInfo.exported &&
            brokerInfo.processName == pkg

        val exportInfo = runCatching {
            pm.getServiceInfo(ComponentName(pkg, SimExportForegroundService::class.java.name), 0)
        }.getOrNull()
        val exportNotExported = exportInfo != null &&
            exportInfo.isEnabled &&
            !exportInfo.exported &&
            exportInfo.processName == pkg

        val requestedPerms: Set<String>? = runCatching {
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            }
            pi.requestedPermissions?.toSet() ?: emptySet()
        }.getOrNull()

        val forbidden = setOf(
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.QUERY_ALL_PACKAGES",
        )
        val zeroDangerous = requestedPerms != null && requestedPerms.none { it in forbidden }

        return IsolationPosture(
            mainWebViewDisabled = Build.VERSION.SDK_INT < Build.VERSION_CODES.P ||
                DaytoolApplication.mainProcessWebViewDisabled,
            workerProcessIsolated = workerIsolated,
            workerNotExported = workerNotExported,
            quarantineIsolatedProcess = quarantineIsolated,
            brokerNotExported = brokerNotExported,
            exportServiceNotExported = exportNotExported,
            zeroDangerousPermissionsAdded = zeroDangerous,
        )
    }
}
