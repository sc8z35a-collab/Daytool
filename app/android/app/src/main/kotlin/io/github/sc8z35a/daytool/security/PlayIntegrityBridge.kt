package io.github.sc8z35a.daytool.security

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager
import io.github.sc8z35a.daytool.BuildConfig
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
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

    private val cachedProvider =
        AtomicReference<StandardIntegrityManager.StandardIntegrityTokenProvider?>(null)
    private val prepareLock = Any()
    private val directExecutor = Executor { runnable -> runnable.run() }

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
        if (requestHash.isBlank() || timeoutMs <= 0L) return null

        return try {
            val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
            val prepareBudgetMs = (timeoutMs / 2).coerceAtLeast(1L)
            val provider = getOrPrepareProvider(projectNumber, prepareBudgetMs) ?: return null
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
            if (remainingMs <= 0L) return null

            val request = StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
                .setRequestHash(requestHash)
                .build()
            val latch = CountDownLatch(1)
            val resultRef = AtomicReference<String?>(null)
            provider.request(request)
                .addOnCompleteListener(directExecutor) { task ->
                    if (task.isSuccessful) {
                        resultRef.set(task.result?.token())
                    } else if (!task.isCanceled) {
                        // Only drop the exact handle that failed so a freshly prepared provider isn't clobbered.
                        cachedProvider.compareAndSet(provider, null)
                    }
                    latch.countDown()
                }
            if (latch.await(remainingMs, TimeUnit.MILLISECONDS)) {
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

    private fun getOrPrepareProvider(
        projectNumber: Long,
        timeoutMs: Long,
    ): StandardIntegrityManager.StandardIntegrityTokenProvider? {
        cachedProvider.get()?.let { return it }
        synchronized(prepareLock) {
            cachedProvider.get()?.let { return it }
            return try {
                val manager = IntegrityManagerFactory.createStandard(context.applicationContext)
                val req = StandardIntegrityManager.PrepareIntegrityTokenRequest.builder()
                    .setCloudProjectNumber(projectNumber)
                    .build()
                val latch = CountDownLatch(1)
                val ref = AtomicReference<StandardIntegrityManager.StandardIntegrityTokenProvider?>(null)
                manager.prepareIntegrityToken(req)
                    .addOnCompleteListener(directExecutor) { task ->
                        if (task.isSuccessful) {
                            val provider = task.result
                            if (provider != null) {
                                cachedProvider.set(provider)
                                ref.set(provider)
                            }
                        }
                        latch.countDown()
                    }
                if (latch.await(timeoutMs, TimeUnit.MILLISECONDS)) ref.get() else null
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                null
            } catch (_: Throwable) {
                null
            }
        }
    }
}
