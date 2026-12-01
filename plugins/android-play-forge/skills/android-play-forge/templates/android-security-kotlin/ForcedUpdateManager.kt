package com.example.forge.security

import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.google.android.play.core.appupdate.AppUpdateInfo
import com.google.android.play.core.appupdate.AppUpdateManager
import com.google.android.play.core.appupdate.AppUpdateManagerFactory
import com.google.android.play.core.appupdate.AppUpdateOptions
import com.google.android.play.core.install.InstallStateUpdatedListener
import com.google.android.play.core.install.model.AppUpdateType
import com.google.android.play.core.install.model.InstallStatus
import com.google.android.play.core.install.model.UpdateAvailability
import kotlinx.coroutines.tasks.await

/**
 * Two-stage remote update (Soft → Forced) driven by GET /v1/app-config + Play In-App Updates.
 *  - soft:   FLEXIBLE update, never interrupts the user's work (use registerFlexibleListener to prompt restart).
 *  - forced: IMMEDIATE update (security fix, billing bug, killed version).
 *            If Google Play cache has not yet propagated `UPDATE_AVAILABLE` (or the app is sideloaded),
 *            `onForcedUpdateUnavailable` is called so the app shows a blocking Play Store link instead
 *            of silently bypassing the forced update.
 * Construct in Activity.onCreate (registerForActivityResult must run before STARTED).
 * Offline: local read/export of the user's own data stays available even when forced.
 */
class ForcedUpdateManager(
    private val activity: ComponentActivity,
    private val onUserDeclinedForcedUpdate: () -> Unit,
    /** Fallback when decision.forcedUpdate is true but Play In-App Update is unavailable (e.g. Play Store cache lag). */
    private val onForcedUpdateUnavailable: (decision: AppConfigDecision) -> Unit = { onUserDeclinedForcedUpdate() },
) {
    private val manager: AppUpdateManager = AppUpdateManagerFactory.create(activity)
    private var lastRequestedType: Int = AppUpdateType.FLEXIBLE
    private var flexibleListener: InstallStateUpdatedListener? = null

    private val launcher = activity.registerForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { result ->
        if (result.resultCode != android.app.Activity.RESULT_OK && lastRequestedType == AppUpdateType.IMMEDIATE) {
            onUserDeclinedForcedUpdate()
        }
    }

    /** Register in onStart/onCreate when using FLEXIBLE updates so UI can prompt user to restart once downloaded. */
    fun registerFlexibleListener(onDownloaded: () -> Unit) {
        unregisterFlexibleListener()
        val listener = InstallStateUpdatedListener { state ->
            if (state.installStatus() == InstallStatus.DOWNLOADED) {
                onDownloaded()
            }
        }
        flexibleListener = listener
        manager.registerListener(listener)
    }

    /** Call in onDestroy to avoid leaking the Activity through Play Core listeners. */
    fun unregisterFlexibleListener() {
        flexibleListener?.let { manager.unregisterListener(it) }
        flexibleListener = null
    }

    suspend fun apply(decision: AppConfigDecision) {
        if (decision.update == "none" && !decision.killed) return
        val info = runCatching { manager.appUpdateInfo.await() }.getOrNull()
        val type = if (decision.forcedUpdate || decision.killed) AppUpdateType.IMMEDIATE else AppUpdateType.FLEXIBLE
        if (info == null || info.updateAvailability() != UpdateAvailability.UPDATE_AVAILABLE || !info.isUpdateTypeAllowed(type)) {
            if (decision.forcedUpdate || decision.killed) {
                // Never silently bypass a server-mandated forced update or kill switch.
                onForcedUpdateUnavailable(decision)
            }
            return
        }
        start(info, type)
    }

    /** Call from onResume: resumes an IMMEDIATE update the user left half-way, or finishes a downloaded FLEXIBLE update. */
    suspend fun resumeIfInProgress(onFlexibleDownloaded: (() -> Unit)? = null) {
        val info = runCatching { manager.appUpdateInfo.await() }.getOrNull() ?: return
        when {
            info.updateAvailability() == UpdateAvailability.DEVELOPER_TRIGGERED_UPDATE_IN_PROGRESS -> {
                start(info, AppUpdateType.IMMEDIATE)
            }
            info.installStatus() == InstallStatus.DOWNLOADED -> {
                onFlexibleDownloaded?.invoke()
            }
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
