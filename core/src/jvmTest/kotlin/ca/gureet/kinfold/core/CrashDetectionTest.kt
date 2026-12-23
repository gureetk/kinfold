// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.CrashDetection
import ca.gureet.kinfold.core.app.Seen
import ca.gureet.kinfold.core.crypto.Primitives
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What crash detection makes of fixes that carry no speed (PROTOCOL.md §8.2, *Crash detection*). */
class CrashDetectionTest {
    private val p = Primitives(platformCrypto())

    /** A phone in a car, with crash detection on and no fix that says how fast it goes. */
    private class Car(val phone: FamilyPhone, val startedAt: Long) {
        val crashes = phone.family.crashes

        /** Where the phone is [atMs] after the start, [m] metres up the road, give or take [accM]. */
        suspend fun fix(atMs: Long, m: Long, accM: Long = 10) = crashes.fix(startedAt + atMs, at(m), LON, accM, null)

        val asks: Boolean get() = crashes.countdownUntil != null
    }

    private suspend fun car(): Car {
        val phone = FamilyPhone(p, two(p)).also { it.t.a.login() }
        val now = phone.now()
        phone.family.drives.fix(now - 30_000, at(-450), LON, 10, 1_500, fast = true)
        assertTrue(phone.family.drives.driving)
        phone.family.crashes.setEnabled(true)
        return Car(phone, now)
    }

    /** One that drove 150 m in the last ten seconds, and has just felt an impact. */
    private suspend fun hit(): Car = car().also {
        it.fix(-10_000, -150)
        it.fix(0, 0)
        it.crashes.impact()
    }

    @Test
    fun aSpeedIsWhatIsCertainOfTheDistance() {
        fun speed(ms: Long, m: Long, accM: Long) = CrashDetection.speedCms(seen(0, 0, accM), seen(ms, m, accM))
        assertEquals(1_300, speed(10_000, 150, 10)!! / 100 * 100, "150 m, less 20 for what both leave open")
        assertEquals(0, speed(10_000, 15, 10), "within what both leave open")
        assertEquals(0, speed(12_000, 30, 40), "30 m apart, give or take 40 each, is no movement")
        assertNull(speed(10_000, 30, 40), "too soon: a car that drives on could still be within 80 m")
        assertNull(speed(500, 0, 1))
        assertNull(speed(60_000, 900, 10), "too long ago")
        assertNull(speed(-10_000, 150, 10))
    }

    @Test
    fun aCarThatStopsIsAsked() = runBlocking<Unit> {
        val c = hit()
        c.fix(2_000, 20)
        assertEquals(false, c.asks, "one fix can't tell")
        c.fix(12_000, 24)
        assertTrue(c.asks)
        assertEquals(AlertKind.CRASH_CHECK, c.phone.hooks.shown.last().kind)
        c.crashes.ok()
    }

    @Test
    fun aCarThatDrivesOnIsNot() = runBlocking<Unit> {
        val c = hit()
        c.fix(2_000, 30)
        c.fix(12_000, 180)
        // It's over: a red light some way on is no crash.
        c.fix(22_000, 180)
        c.fix(29_000, 180)
        assertEquals(false, c.asks)
    }

    /** Positions 30 m apart that may each be 40 m off are no movement, and don't call a crash off. */
    @Test
    fun inexactPositionsDontCallACrashOff() = runBlocking<Unit> {
        val c = hit()
        c.fix(2_000, 0, accM = 40)
        c.fix(12_000, 30, accM = 40)
        assertEquals(false, c.asks, "too soon to tell")
        c.fix(22_000, 0, accM = 40)
        assertTrue(c.asks)
        c.crashes.ok()
    }

    @Test
    fun oneFixThatSaysNothingLeavesTheQuestion() = runBlocking<Unit> {
        val c = car()
        c.crashes.stopWithinMs = 100
        c.fix(-10_000, -150)
        c.fix(0, 0)
        c.crashes.impact()
        c.fix(2_000, 5)
        withTimeout(10_000) { while (!c.asks) delay(10) }
        c.crashes.ok()
    }

    @Test
    fun slowTrafficIsNoCrash() = runBlocking<Unit> {
        val c = car()
        c.crashes.stopWithinMs = 100
        c.fix(-10_000, -150)
        c.fix(0, 0)
        c.crashes.impact()
        c.fix(2_000, 20)
        c.fix(12_000, 70)
        delay(400)
        assertEquals(false, c.asks)
        // What came of the first one is settled: the next impact is looked into on its own.
        c.fix(22_000, 220)
        c.crashes.impact()
        withTimeout(10_000) { while (!c.asks) delay(10) }
        c.crashes.ok()
    }

    /** Without a fix that shows it was driving, an impact is a phone that fell. */
    @Test
    fun anImpactWithoutSpeedIsNoCrash() = runBlocking<Unit> {
        val c = car()
        c.crashes.stopWithinMs = 100
        c.fix(-10_000, -10)
        c.fix(0, 0)
        c.crashes.impact()
        delay(400)
        assertEquals(false, c.asks)
    }

    private companion object {
        const val LON = -1_231_207_000L

        /** [m] metres north of where the test starts. */
        fun at(m: Long): Long = 492_827_000L + m * 899 / 10

        fun seen(ts: Long, m: Long, accM: Long) = Seen(ts, at(m), LON, accM, null, null, null)
    }
}
