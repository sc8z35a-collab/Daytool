package io.github.sc8z35a.daytool.pass.internal

import android.content.Context
import android.os.SystemClock
import android.provider.Settings

/** One reading of the clocks PASS trusts: time since boot and the boot counter. */
data class ClockReading(
    /** `SystemClock.elapsedRealtime()`: monotonic, includes deep sleep, reset by reboot. */
    val elapsedMs: Long,
    /** `Settings.Global.BOOT_COUNT`, or null when the setting cannot be read. */
    val bootCount: Int?,
    /** Wall clock, recorded for the log only: never used to measure a lockout. */
    val wallMs: Long,
)

/** Persistent (hardware-sealed) authentication and lockout state. */
data class LockoutState(
    val failCount: Int = 0,
    /** Lockouts so far without a successful sign-in in between (20 → 40 → 80 → 160 min). */
    val lockouts: Int = 0,
    /** Lockout end on the elapsed-time clock of [lockoutBootCount]; 0 = no lockout. */
    val untilElapsedMs: Long = 0,
    val lockoutBootCount: Int = -1,
    /** Remaining time measured at the last check: restarted from here after a reboot. */
    val remainingAtLastCheckMs: Long = 0,
    /** Last readings, to detect a clock that runs backwards inside one boot. */
    val lastElapsedMs: Long = 0,
    val lastBootCount: Int = -1,
    /** An unlock attempt started and never reported back (app killed mid-attempt). */
    val attemptInFlight: Boolean = false,
)

/**
 * Lockout rules (pure, unit-tested):
 * - every 3rd failure (password or recovery code) locks PASS for 20 min, then 40, 80 and
 *   160 min (cap) for the following lockouts until a successful sign-in;
 * - only the monotonic `elapsedRealtime` clock is used, so changing the date and time
 *   does nothing;
 * - a reboot cannot shorten a lockout: the remaining time measured at the last check is
 *   restarted on the new boot (fail-closed), so waiting across the reboot never counts;
 * - force-stopping the app changes nothing (elapsed time keeps running);
 * - an attempt that was started but never finished (app killed during the key
 *   derivation) counts as a failure.
 */
object LockoutPolicy {
    const val FAILS_PER_LOCKOUT = 3
    private const val MINUTE = 60_000L
    val DURATIONS_MIN = longArrayOf(20, 40, 80, 160)

    fun durationMs(lockoutIndex: Int): Long =
        DURATIONS_MIN[lockoutIndex.coerceIn(0, DURATIONS_MIN.size - 1)] * MINUTE

    private fun safeAdd(a: Long, b: Long): Long {
        if (b > 0L && a > Long.MAX_VALUE - b) return Long.MAX_VALUE
        if (b < 0L && a < Long.MIN_VALUE - b) return Long.MIN_VALUE
        return a + b
    }

    private fun rebooted(state: LockoutState, now: ClockReading): Boolean {
        val nowHasBoot = now.bootCount != null && now.bootCount >= 0
        val prevHasBoot = state.lockoutBootCount >= 0
        return when {
            nowHasBoot && prevHasBoot -> now.bootCount != state.lockoutBootCount
            nowHasBoot != prevHasBoot -> true
            else -> now.elapsedMs < state.lastElapsedMs
        }
    }

    /** Remaining lockout and the state to persist (re-anchored after a reboot). */
    fun remaining(state: LockoutState, now: ClockReading): Pair<Long, LockoutState> {
        if (state.untilElapsedMs <= 0L) return 0L to observe(state, now)
        val anchored = if (rebooted(state, now)) {
            val safeRemaining = state.remainingAtLastCheckMs.coerceAtLeast(0L)
            state.copy(
                untilElapsedMs = safeAdd(now.elapsedMs, safeRemaining),
                lockoutBootCount = now.bootCount ?: -1,
            )
        } else {
            state
        }
        val left = when {
            anchored.untilElapsedMs <= now.elapsedMs -> 0L
            now.elapsedMs < 0L && anchored.untilElapsedMs > Long.MAX_VALUE + now.elapsedMs -> Long.MAX_VALUE
            else -> anchored.untilElapsedMs - now.elapsedMs
        }
        val next = if (left == 0L) {
            anchored.copy(untilElapsedMs = 0L, remainingAtLastCheckMs = 0L)
        } else {
            anchored.copy(remainingAtLastCheckMs = left)
        }
        return left to observe(next, now)
    }

    private fun observe(state: LockoutState, now: ClockReading) =
        state.copy(
            lastElapsedMs = now.elapsedMs,
            lastBootCount = now.bootCount ?: state.lastBootCount,
        )

    /** True when the boot counter decreased or the elapsed clock went backwards within the same boot (tampering). */
    fun clockRolledBack(state: LockoutState, now: ClockReading): Boolean {
        if (now.bootCount == null || state.lastBootCount < 0) return false
        if (now.bootCount < state.lastBootCount) return true
        return now.bootCount == state.lastBootCount &&
            safeAdd(now.elapsedMs, 1_000L) < state.lastElapsedMs
    }

    fun beginAttempt(state: LockoutState, now: ClockReading): LockoutState =
        observe(state.copy(attemptInFlight = true), now)

    /** Counts a failure; returns the new state and the lockout length if one starts. */
    fun registerFailure(state: LockoutState, now: ClockReading): Pair<LockoutState, Long> {
        val currentFails = state.failCount.coerceAtLeast(0)
        // Avoid Int.MAX_VALUE overflow while preserving modulo FAILS_PER_LOCKOUT cadence.
        val fails = if (currentFails >= Int.MAX_VALUE - FAILS_PER_LOCKOUT) {
            (currentFails % FAILS_PER_LOCKOUT) + 1
        } else {
            currentFails + 1
        }
        var next = state.copy(failCount = fails, attemptInFlight = false)
        var started = 0L
        if (fails % FAILS_PER_LOCKOUT == 0) {
            val currentLockouts = state.lockouts.coerceAtLeast(0)
            started = durationMs(currentLockouts)
            next = next.copy(
                lockouts = minOf(currentLockouts, DURATIONS_MIN.size - 1) + 1,
                untilElapsedMs = safeAdd(now.elapsedMs, started),
                lockoutBootCount = now.bootCount ?: -1,
                remainingAtLastCheckMs = started,
            )
        }
        return observe(next, now) to started
    }

    /** An attempt left in flight by a killed process is a failure. */
    fun settleStaleAttempt(state: LockoutState, now: ClockReading): Pair<LockoutState, Long> =
        if (state.attemptInFlight) registerFailure(state, now) else state to 0L

    fun registerSuccess(state: LockoutState, now: ClockReading): LockoutState =
        observe(LockoutState(lastElapsedMs = now.elapsedMs, lastBootCount = now.bootCount ?: -1), now)
}

/** Reads the clocks on a device. */
class PassMonotonicClock(private val context: Context) {
    fun now(): ClockReading = ClockReading(
        elapsedMs = SystemClock.elapsedRealtime(),
        bootCount = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT)
        } catch (_: Throwable) {
            null
        },
        wallMs = System.currentTimeMillis(),
    )
}
