package com.example.forge.security

import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.google.android.play.core.appupdate.AppUpdateInfo
import com.google.android.play.core.appupdate.AppUpdateManager
import com.google.android.play.core.appupdate.AppUpdateManagerFactory
import com.google.android.play.core.appupdate.AppUpdateOptions
import com.google.android.play.core.install.model.AppUpdateType
import com.google.android.play.core.install.model.UpdateAvailability
import kotlinx.coroutines.tasks.await

/**
 * Two-stage remote update (Soft → Forced) driven by GET /v1/app-config + Play In-App Updates.
 *  - soft:   FLEXIBLE update, never interrupts the user's work.
 *  - forced: IMMEDIATE update (security fix, billing bug, killed version).
 * Construct in Activity.onCreate (registerForActivityResult must run before STARTED).
 * Offline: local read/export of the user's own data stays available even when forced.
 */
class ForcedUpdateManager(
    private val activity: ComponentActivity,
    private val onUserDeclinedForcedUpdate: () -> Unit,
) {
    private val manager: AppUpdateManager = AppUpdateManagerFactory.create(activity)
    private var lastRequestedType: Int = AppUpdateType.FLEXIBLE

    private val launcher = activity.registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
        if (result.resultCode != android.app.Activity.RESULT_OK && lastRequestedType == AppUpdateType.IMMEDIATE) {
            onUserDeclinedForcedUpdate()
        }
    }

    suspend fun apply(decision: AppConfigDecision) {
        if (decision.update == "none") return
        val info = runCatching { manager.appUpdateInfo.await() }.getOrNull() ?: return
        if (info.updateAvailability() != UpdateAvailability.UPDATE_AVAILABLE) return
        val type = if (decision.forcedUpdate) AppUpdateType.IMMEDIATE else AppUpdateType.FLEXIBLE
        start(info, type)
    }

    /** Call from onResume: resumes an IMMEDIATE update the user left half-way. */
    suspend fun resumeIfInProgress() {
        val info = runCatching { manager.appUpdateInfo.await() }.getOrNull() ?: return
        if (info.updateAvailability() == UpdateAvailability.DEVELOPER_TRIGGERED_UPDATE_IN_PROGRESS) {
            start(info, AppUpdateType.IMMEDIATE)
        }
    }

    /** For FLEXIBLE updates: call when InstallStatus.DOWNLOADED to restart into the new version. */
    fun completeFlexibleUpdate() {
        manager.completeUpdate()
    }

    private fun start(info: AppUpdateInfo, type: Int) {
        if (!info.isUpdateTypeAllowed(type)) return
        lastRequestedType = type
        manager.startUpdateFlowForResult(info, launcher, AppUpdateOptions.newBuilder(type).build())
    }
}
