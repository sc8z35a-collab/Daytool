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
import kotlinx.coroutines.CancellationException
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
    private val manager: AppUpdateManager = AppUpdateManagerFactory.create(activity.applicationContext)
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
        val info = try {
            manager.appUpdateInfo.await()
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            null
        }
        val isForced = decision.forcedUpdate || decision.killed
        val type = if (isForced) AppUpdateType.IMMEDIATE else AppUpdateType.FLEXIBLE
        if (info == null || info.updateAvailability() != UpdateAvailability.UPDATE_AVAILABLE || !info.isUpdateTypeAllowed(type)) {
            if (isForced) {
                // Never silently bypass a server-mandated forced update or kill switch.
                onForcedUpdateUnavailable(decision)
            }
            return
        }
        val started = start(info, type)
        if (!started && isForced) {
            onForcedUpdateUnavailable(decision)
        }
    }

    /** Call from onResume: resumes an IMMEDIATE update the user left half-way, or finishes a downloaded FLEXIBLE update. */
    suspend fun resumeIfInProgress(onFlexibleDownloaded: (() -> Unit)? = null) {
        val info = try {
            manager.appUpdateInfo.await()
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            return
        }
        when {
            info.updateAvailability() == UpdateAvailability.DEVELOPER_TRIGGERED_UPDATE_IN_PROGRESS -> {
                if (!start(info, AppUpdateType.IMMEDIATE)) {
                    onUserDeclinedForcedUpdate()
                }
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

    private fun start(info: AppUpdateInfo, type: Int): Boolean {
        if (activity.isFinishing || activity.isDestroyed) return false
        if (!info.isUpdateTypeAllowed(type)) return false
        lastRequestedType = type
        return runCatching {
            manager.startUpdateFlowForResult(info, launcher, AppUpdateOptions.newBuilder(type).build())
        }.getOrDefault(false)
    }
}
