package io.github.sc8z35a.daytool.pass

import io.github.sc8z35a.daytool.pass.internal.ClockReading
import io.github.sc8z35a.daytool.pass.internal.LockoutPolicy
import io.github.sc8z35a.daytool.pass.internal.LockoutState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PassLockoutPolicyTest {
    private val min = 60_000L

    private fun at(elapsed: Long, boot: Int? = 7, wall: Long = 1_700_000_000_000) = ClockReading(elapsed, boot, wall)

    private fun fail(s: LockoutState, now: ClockReading): Pair<LockoutState, Long> = LockoutPolicy.registerFailure(s, now)

    @Test
    fun everyThirdFailureLocksAndDoubles() {
        var s = LockoutState()
        var t = 1_000L
        val lengths = mutableListOf<Long>()
        repeat(12) {
            val (n, started) = fail(s, at(t))
            s = n
            if (started > 0) {
                lengths += started
                // wait the whole lockout out
                t += started + 1
                s = LockoutPolicy.remaining(s, at(t)).second
            }
            t += 10
        }
        assertEquals(listOf(20 * min, 40 * min, 80 * min, 160 * min), lengths)
        // The 5th lockout stays at the 160 minute cap
        repeat(3) { s = fail(s, at(t)).first }
        assertEquals(160 * min, LockoutPolicy.remaining(s, at(t)).first)
    }

    @Test
    fun successResetsTheEscalation() {
        var s = LockoutState()
        repeat(3) { s = fail(s, at(1_000)).first }
        s = LockoutPolicy.remaining(s, at(1_000 + 20 * min + 1)).second
        s = LockoutPolicy.registerSuccess(s, at(1_000 + 20 * min + 2))
        assertEquals(0, s.failCount)
        repeat(3) { s = fail(s, at(1_000 + 21 * min)).first }
        assertEquals(20 * min, LockoutPolicy.remaining(s, at(1_000 + 21 * min)).first)
    }

    @Test
    fun wallClockChangesDoNothing() {
        var s = LockoutState()
        repeat(3) { s = fail(s, at(5_000, wall = 1_700_000_000_000)).first }
        // The user moves the date one day ahead: elapsed time barely moved.
        val (left, _) = LockoutPolicy.remaining(s, at(6_000, wall = 1_700_000_000_000 + 86_400_000))
        assertEquals(20 * min - 1_000, left)
    }

    @Test
    fun rebootRestartsTheRemainingTimeInsteadOfShorteningIt() {
        var s = LockoutState()
        repeat(3) { s = fail(s, at(10_000, boot = 7)).first }
        // 5 minutes later the screen is checked (remaining persisted: 15 min)
        s = LockoutPolicy.remaining(s, at(10_000 + 5 * min, boot = 7)).second
        // Reboot: elapsed restarts near zero, boot count increments
        val (left, anchored) = LockoutPolicy.remaining(s, at(3_000, boot = 8))
        assertEquals(15 * min, left)
        // Later in the new boot, the countdown continues from there
        assertEquals(10 * min, LockoutPolicy.remaining(anchored, at(3_000 + 5 * min, boot = 8)).first)
        // Without a boot counter, a smaller elapsed time is treated as a reboot too
        val (left2, _) = LockoutPolicy.remaining(s.copy(lockoutBootCount = -1), at(1_000, boot = null))
        assertEquals(15 * min, left2)
    }

    @Test
    fun forceStopDoesNotHelp() {
        var s = LockoutState()
        repeat(3) { s = fail(s, at(10_000)).first }
        // App killed and restarted 1 minute later, same boot: the state is re-read
        val (left, _) = LockoutPolicy.remaining(s, at(10_000 + min))
        assertEquals(19 * min, left)
    }

    @Test
    fun clockRollbackWithinABootIsTampering() {
        var s = LockoutPolicy.remaining(LockoutState(), at(50_000, boot = 3)).second
        assertFalse(LockoutPolicy.clockRolledBack(s, at(60_000, boot = 3)))
        assertTrue(LockoutPolicy.clockRolledBack(s, at(20_000, boot = 3)))
        assertFalse(LockoutPolicy.clockRolledBack(s, at(20_000, boot = 4)))
        s = s.copy(lastBootCount = -1)
        assertFalse(LockoutPolicy.clockRolledBack(s, at(20_000, boot = 3)))
    }

    @Test
    fun attemptKilledMidwayCountsAsFailure() {
        var s = LockoutState(failCount = 2)
        s = LockoutPolicy.beginAttempt(s, at(1_000))
        assertTrue(s.attemptInFlight)
        val (settled, started) = LockoutPolicy.settleStaleAttempt(s, at(2_000))
        assertEquals(3, settled.failCount)
        assertEquals(20 * min, started)
        assertFalse(settled.attemptInFlight)
        val (same, none) = LockoutPolicy.settleStaleAttempt(LockoutState(failCount = 1), at(2_000))
        assertEquals(1, same.failCount)
        assertEquals(0L, none)
    }
}
