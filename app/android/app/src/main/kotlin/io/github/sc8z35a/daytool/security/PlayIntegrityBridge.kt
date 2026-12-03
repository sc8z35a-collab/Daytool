package io.github.sc8z35a.daytool.security

import android.content.Context
import android.os.Looper
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager
import io.github.sc8z35a.daytool.BuildConfig
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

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
class PlayIntegrityBridge(context: Context) {

    companion object {
        private const val MAX_TIMEOUT_MS = 60_000L
        private const val MAX_REQUEST_HASH_CHARS = 500
        private const val MIN_RETRY_BUDGET_MS = 250L

        internal fun parsePositiveProjectNumber(raw: String): Long? =
            raw.trim().toLongOrNull()?.takeIf { it > 0L }

        internal fun sanitizeRequestHash(raw: String): String? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > MAX_REQUEST_HASH_CHARS) return null
            if (trimmed.any { it.code < 0x20 || it.code == 0x7F }) return null
            return trimmed
        }

        internal fun shouldRetryTokenFailure(
            failedNonCanceled: Boolean,
            budgetLeftMs: Long,
        ): Boolean = failedNonCanceled && budgetLeftMs >= MIN_RETRY_BUDGET_MS
    }

    private val appContext: Context = context.applicationContext ?: context
    private val cachedProvider =
        AtomicReference<StandardIntegrityManager.StandardIntegrityTokenProvider?>(null)
    private val prepareLock = ReentrantLock()
    private val directExecutor = Executor { runnable -> runnable.run() }

    private fun isMainThread(): Boolean = try {
        val main = Looper.getMainLooper()
        main != null && Looper.myLooper() === main
    } catch (_: Throwable) {
        false
    }

    fun isConfigured(): Boolean =
        parsePositiveProjectNumber(BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER) != null

    /**
     * Synchronously (IO thread) requests a Standard Play Integrity token bound to [requestHash].
     * Returns null if unconfigured, called on main thread, Play Services unavailable, or timed out.
     */
    fun requestToken(requestHash: String, timeoutMs: Long = 8_000L): String? {
        val projectNumber = parsePositiveProjectNumber(BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER)
            ?: return null
        val safeHash = sanitizeRequestHash(requestHash) ?: return null
        if (timeoutMs <= 0L || isMainThread()) return null
        val boundedTimeoutMs = timeoutMs.coerceAtMost(MAX_TIMEOUT_MS)

        return try {
            val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(boundedTimeoutMs)
            repeat(2) {
                val remainingBeforePrepareMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
                if (remainingBeforePrepareMs <= 0L) return null
                val prepareDeadlineNanos = System.nanoTime() +
                    TimeUnit.MILLISECONDS.toNanos((remainingBeforePrepareMs / 2).coerceAtLeast(1L))
                val provider = getOrPrepareProvider(projectNumber, prepareDeadlineNanos) ?: return null
                val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
                if (remainingMs <= 0L) return null

                val request = StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
                    .setRequestHash(safeHash)
                    .build()
                val latch = CountDownLatch(1)
                val resultRef = AtomicReference<String?>(null)
                val failedNonCanceled = AtomicBoolean(false)
                provider.request(request)
                    .addOnCompleteListener(directExecutor) { task ->
                        if (task.isSuccessful) {
                            resultRef.set(task.result?.token()?.takeIf { it.isNotBlank() })
                        } else if (!task.isCanceled) {
                            // Evict the failed provider if still cached, and allow every concurrent caller
                            // that observed the same stale provider to retry with a freshly prepared one.
                            cachedProvider.compareAndSet(provider, null)
                            failedNonCanceled.set(true)
                        }
                        latch.countDown()
                    }
                if (!latch.await(remainingMs, TimeUnit.MILLISECONDS)) {
                    return null
                }
                val token = resultRef.get()
                if (token != null) return token
                val budgetLeft = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
                if (!shouldRetryTokenFailure(failedNonCanceled.get(), budgetLeft)) {
                    return null
                }
            }
            null
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (_: Throwable) {
            null
        }
    }

    private fun getOrPrepareProvider(
        projectNumber: Long,
        prepareDeadlineNanos: Long,
    ): StandardIntegrityManager.StandardIntegrityTokenProvider? {
        cachedProvider.get()?.let { return it }
        val lockWaitMs = TimeUnit.NANOSECONDS.toMillis(prepareDeadlineNanos - System.nanoTime())
        if (lockWaitMs <= 0L) return null
        val acquired = try {
            prepareLock.tryLock(lockWaitMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return null
        }
        if (!acquired) return null
        return try {
            cachedProvider.get()?.let { return it }
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(prepareDeadlineNanos - System.nanoTime())
            if (remainingMs <= 0L) return null
            val manager = IntegrityManagerFactory.createStandard(appContext)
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
                            // Never let a late timed-out prepare callback clobber a newer cached provider.
                            cachedProvider.compareAndSet(null, provider)
                            ref.set(cachedProvider.get() ?: provider)
                        }
                    }
                    latch.countDown()
                }
            if (latch.await(remainingMs, TimeUnit.MILLISECONDS)) ref.get() else null
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (_: Throwable) {
            null
        } finally {
            prepareLock.unlock()
        }
    }
}
