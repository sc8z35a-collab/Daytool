package io.github.sc8z35a.daytool.media

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Secua Z2 L13 — 2-Tier Hybrid Media Process Isolation Coordinator (Novel Idea #2 / Q21:A).
 *
 * 1. Dispatches untrusted metadata probing and image pre-decoding to [MediaIsolatedWorkerService]
 *    (`android:isolatedProcess="true"`) over read-only/write-only [ParcelFileDescriptor] IPC,
 *    unbinds immediately after each job so the isolated process can be reaped cleanly.
 * 2. Verifies at runtime via [PackageManager] that BOTH Tier-1 (`isolatedProcess="true"`) and
 *    Tier-2 (`:media_worker`) services are properly configured and non-exported (`exported="false"`).
 */
object MediaIsolationCoordinator {

    private const val MIN_TIMEOUT_MS = 500L
    private const val MAX_TIMEOUT_MS = 30_000L

    private val isolatedDispatchCount = AtomicInteger(0)

    data class IsolationPosture(
        val tier1IsolatedProcessVerified: Boolean,
        val tier2HwWorkerVerified: Boolean,
        val isolatedJobsCompleted: Int,
        val detailJa: String,
    )

    internal fun isExpectedHwWorkerProcess(processName: String?, mainPackage: String): Boolean {
        if (mainPackage.isBlank()) return false
        return processName == "$mainPackage:media_worker"
    }

    private fun getServiceInfoCompat(pm: PackageManager, component: ComponentName): ServiceInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getServiceInfo(component, PackageManager.ComponentInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getServiceInfo(component, 0)
        }

    fun verifyManifestIsolation(context: Context): IsolationPosture {
        val pm = context.packageManager
        val pkg = context.packageName

        val tier1Ok = try {
            val info = getServiceInfoCompat(
                pm,
                ComponentName(pkg, MediaIsolatedWorkerService::class.java.name),
            )
            !info.exported && (info.flags and ServiceInfo.FLAG_ISOLATED_PROCESS) != 0
        } catch (_: Throwable) {
            false
        }

        val tier2Ok = try {
            val info = getServiceInfoCompat(
                pm,
                ComponentName(pkg, MediaHwWorkerService::class.java.name),
            )
            !info.exported && isExpectedHwWorkerProcess(info.processName, pkg)
        } catch (_: Throwable) {
            false
        }

        val count = isolatedDispatchCount.get()
        val detail = when {
            tier1Ok && tier2Ok ->
                "2段プロセス分離有効（isolatedProcess + :media_worker / 非公開・FD IPC 実績 $count 件）"
            tier1Ok || tier2Ok ->
                "一部メディア分離構成が不完全です（Tier1=$tier1Ok / Tier2=$tier2Ok）"
            else ->
                "メディア処理のプロセス分離設定を検出できませんでした"
        }
        return IsolationPosture(
            tier1IsolatedProcessVerified = tier1Ok,
            tier2HwWorkerVerified = tier2Ok,
            isolatedJobsCompleted = count,
            detailJa = detail,
        )
    }

    private fun isMainThread(): Boolean = try {
        val main = Looper.getMainLooper()
        main != null && Looper.myLooper() === main
    } catch (_: Throwable) {
        false
    }

    /**
     * Executes a single disposable isolated-process IPC request with read-only [inputFd]
     * (and optional write-only [outputFd]), closing and unbinding immediately on completion.
     * Returns null if called on the main thread or if binding/IPC times out so the caller can decide fallback policy.
     */
    fun runIsolatedJob(
        context: Context,
        what: Int,
        inputFd: ParcelFileDescriptor,
        outputFd: ParcelFileDescriptor? = null,
        maxDimension: Int? = null,
        timeoutMs: Long = 8_000L,
    ): Bundle? {
        if (isMainThread()) return null
        val boundedTimeoutMs = timeoutMs.coerceIn(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(boundedTimeoutMs)
        val appContext = context.applicationContext ?: context
        val replyThread = HandlerThread("daytool-isolated-reply").apply { start() }
        val connectedLatch = CountDownLatch(1)
        val replyLatch = CountDownLatch(1)
        val serviceRef = AtomicReference<Messenger?>(null)
        val resultRef = AtomicReference<Bundle?>(null)

        val replyMessenger = Messenger(
            object : Handler(replyThread.looper) {
                override fun handleMessage(msg: Message) {
                    try {
                        resultRef.set(msg.data?.let { Bundle(it) } ?: Bundle())
                    } finally {
                        replyLatch.countDown()
                    }
                }
            },
        )

        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                serviceRef.set(service?.let { Messenger(it) })
                connectedLatch.countDown()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                serviceRef.set(null)
                connectedLatch.countDown()
                replyLatch.countDown()
            }

            override fun onBindingDied(name: ComponentName?) {
                serviceRef.set(null)
                connectedLatch.countDown()
                replyLatch.countDown()
            }

            override fun onNullBinding(name: ComponentName?) {
                serviceRef.set(null)
                connectedLatch.countDown()
                replyLatch.countDown()
            }
        }

        val intent = Intent(appContext, MediaIsolatedWorkerService::class.java)
        var bindCalled = false
        return try {
            bindCalled = true
            val bound = appContext.bindService(intent, conn, Context.BIND_AUTO_CREATE)
            val connectBudgetMs = (boundedTimeoutMs / 2).coerceAtLeast(100L)
            if (!bound || !connectedLatch.await(connectBudgetMs, TimeUnit.MILLISECONDS)) {
                return null
            }
            val remote = serviceRef.get() ?: return null
            val requestBundle = Bundle().apply {
                putParcelable(MediaIsolatedWorkerService.EXTRA_INPUT_FD, inputFd)
                if (outputFd != null) {
                    putParcelable(MediaIsolatedWorkerService.EXTRA_OUTPUT_FD, outputFd)
                }
                if (maxDimension != null && maxDimension > 0) {
                    putInt(MediaIsolatedWorkerService.EXTRA_MAX_DIMENSION, maxDimension)
                }
            }
            val msg = Message.obtain(null, what).apply {
                data = requestBundle
                replyTo = replyMessenger
            }
            remote.send(msg)
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
            if (remainingMs <= 0L || !replyLatch.await(remainingMs, TimeUnit.MILLISECONDS)) {
                return null
            }
            val res = resultRef.get()
            if (res?.getBoolean(MediaIsolatedWorkerService.RESULT_OK, false) == true) {
                isolatedDispatchCount.incrementAndGet()
                res
            } else {
                null
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (_: Throwable) {
            null
        } finally {
            if (bindCalled) {
                try {
                    appContext.unbindService(conn)
                } catch (_: Throwable) {}
            }
            replyThread.quitSafely()
        }
    }
}
