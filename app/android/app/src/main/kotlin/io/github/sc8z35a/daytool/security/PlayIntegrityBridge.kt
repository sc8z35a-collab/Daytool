package io.github.sc8z35a.daytool.security

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager
import io.github.sc8z35a.daytool.BuildConfig
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Secua Z2 L18 — Google Play Integrity Standard API client bridge.
 *
 * Prepares a Standard Integrity Token Provider using `PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER`
 * and requests a per-request integrity token bound to [requestHash] (the server-issued
 * attestation challenge).
 *
 * Direct-APK / offline / non-Play devices cleanly return `null` without crashing, allowing
 * the server and local posture evaluator to classify the device into Trust Tier-B/C instead
 * of failing closed on non-Play hardware.
 */
class PlayIntegrityBridge(private val context: Context) {

    @Volatile
    private var cachedProvider: StandardIntegrityManager.StandardIntegrityTokenProvider? = null

    fun isConfigured(): Boolean {
        val raw = BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.trim()
        return raw.isNotEmpty() && raw.toLongOrNull() != null
    }

    /**
     * Synchronously (IO thread) requests a Standard Play Integrity token bound to [requestHash].
     * Returns null if unconfigured, Play Services unavailable, or timed out.
     */
    fun requestToken(requestHash: String, timeoutMs: Long = 8_000L): String? {
        val projectNumber = BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.trim().toLongOrNull()
            ?: return null
        if (requestHash.isBlank()) return null
        val boundedTimeoutMs = timeoutMs.coerceIn(1_000L, 60_000L)

        return try {
            val provider = getOrPrepareProvider(projectNumber, boundedTimeoutMs / 2) ?: return null
            val request = StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
                .setRequestHash(requestHash)
                .build()
            val latch = CountDownLatch(1)
            val resultRef = AtomicReference<String?>(null)
            provider.request(request)
                .addOnSuccessListener { response ->
                    resultRef.set(response.token())
                    latch.countDown()
                }
                .addOnFailureListener {
                    // Drop cached provider in case Play Services invalidated its warm handle.
                    cachedProvider = null
                    latch.countDown()
                }
                .addOnCanceledListener {
                    latch.countDown()
                }
            if (latch.await(boundedTimeoutMs, TimeUnit.MILLISECONDS)) {
                resultRef.get()
            } else {
                null
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (_: Throwable) {
            null
        }
    }

    @Synchronized
    private fun getOrPrepareProvider(
        projectNumber: Long,
        timeoutMs: Long,
    ): StandardIntegrityManager.StandardIntegrityTokenProvider? {
        cachedProvider?.let { return it }
        return try {
            val manager = IntegrityManagerFactory.createStandard(context.applicationContext)
            val req = StandardIntegrityManager.PrepareIntegrityTokenRequest.builder()
                .setCloudProjectNumber(projectNumber)
                .build()
            val latch = CountDownLatch(1)
            val ref = AtomicReference<StandardIntegrityManager.StandardIntegrityTokenProvider?>(null)
            manager.prepareIntegrityToken(req)
                .addOnSuccessListener { provider ->
                    cachedProvider = provider
                    ref.set(provider)
                    latch.countDown()
                }
                .addOnFailureListener {
                    latch.countDown()
                }
                .addOnCanceledListener {
                    latch.countDown()
                }
            if (latch.await(timeoutMs.coerceAtLeast(500L), TimeUnit.MILLISECONDS)) ref.get() else null
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (_: Throwable) {
            null
        }
    }
}
