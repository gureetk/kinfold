// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MotionTest {
    /** A fix [northM] metres north of a fixed point, at [s] seconds. */
    private fun fix(s: Long, northM: Double, spdCms: Long? = null, accM: Long = 10): Fix =
        Fix(s * 1_000, 491_234_567 + (northM / 111_195.0 * 1e7).toLong(), -1_231_234_567, accM, spdCms)

    @Test
    fun distances() {
        assertEquals(0, distanceM(fix(0, 0.0), fix(0, 0.0)))
        assertEquals(500, distanceM(fix(0, 0.0), fix(0, 500.0)))
    }

    @Test
    fun walkingUploadsEachFixAndStopsAfterThreeStillMinutes() {
        val m = Motion()
        assertTrue(m.add(fix(0, 0.0, 140)).upload)
        assertTrue(m.add(fix(30, 40.0, 140)).upload)
        assertEquals(40, m.add(fix(60, 80.0, 140)).movedM)
        // Standing at 80 m for three minutes, with GPS wobbling by a few metres.
        var last: Step? = null
        for (s in 90L..270L step 30) last = m.add(fix(s, 80.0 + (s % 60) / 10.0, 0))
        assertEquals(Mode.STILL, last!!.mode)
        assertTrue(last.changed)
        assertTrue(last.upload, "where it stopped goes up once")
        assertFalse(m.add(fix(300, 81.0, 0)).upload)
    }

    @Test
    fun stillWakesOnMotionOrDistance() {
        val m = Motion()
        for (s in 0L..240L step 30) m.add(fix(s, 0.0, 0))
        assertEquals(Mode.STILL, m.mode)
        assertTrue(m.motionDetected())
        assertEquals(Mode.MOVING, m.mode)
        for (s in 270L..540L step 30) m.add(fix(s, 0.0, 0))
        assertEquals(Mode.STILL, m.mode)
        val away = m.add(fix(600, 150.0))
        assertEquals(Mode.MOVING, away.mode)
        assertTrue(away.changed)
        assertTrue(away.upload)
    }

    @Test
    fun aSafeWalkWakesTheEngineAndKeepsItGoing() {
        val m = Motion()
        for (s in 0L..240L step 30) m.add(fix(s, 0.0, 0))
        assertEquals(Mode.STILL, m.mode)
        assertTrue(m.walk(true), "a walk wakes a still phone")
        assertEquals(Mode.MOVING, m.mode)
        assertFalse(m.walk(true))
        // Waiting at a crossing for five minutes: still moving, each fix up at a moving phone's rate.
        val steps = (270L..570L step 30).map { m.add(fix(it, 1.0, 0)) }
        assertTrue(steps.all { it.mode == Mode.MOVING })
        assertTrue(steps.count { it.upload } >= 5)
        assertFalse(m.walk(false))
        for (s in 600L..840L step 30) m.add(fix(s, 1.0, 0))
        assertEquals(Mode.STILL, m.mode, "after the walk, the engine stops again")
    }

    @Test
    fun drivingBatchesAMinuteOfFixes() {
        val m = Motion()
        m.add(fix(0, 0.0, 1_500))
        val second = m.add(fix(10, 150.0, 1_500))
        assertEquals(Mode.DRIVING, second.mode)
        val steps = (2L..7L).map { m.add(fix(it * 10, it * 150.0, 1_500)) }
        assertEquals(listOf(false, false, false, false, true, false), steps.map { it.upload })
        assertEquals(5, steps[4].prev.size, "the fixes since the last upload ride along")
        assertTrue(steps[4].prev.zipWithNext().all { (a, b) -> a.atMs < b.atMs }, "oldest first")
        // Slow for two minutes: back to moving.
        var last: Step? = null
        for (s in 80L..200L step 10) last = m.add(fix(s, 1_050.0 + s, 100))
        assertEquals(Mode.MOVING, last!!.mode)
    }

    @Test
    fun liveUploadsEveryFixUntilItsTimeIsUp() {
        val m = Motion()
        for (s in 0L..240L step 30) m.add(fix(s, 0.0, 0))
        assertEquals(Mode.STILL, m.mode)
        assertTrue(m.live(nowMs = 250_000, forMs = 60_000))
        assertTrue((0L..5L).map { m.add(fix(255 + it * 5, 0.0, 0)).upload }.all { it })
        assertFalse(m.tick(300_000))
        assertTrue(m.tick(310_000))
        assertEquals(Mode.MOVING, m.mode)
    }

    @Test
    fun liveEndsEarlyWhenAskedTo() {
        val m = Motion()
        assertTrue(m.live(nowMs = 0, forMs = 12 * 3_600_000L))
        assertFalse(m.tick(60_000))
        assertTrue(m.endLive(60_000))
        assertEquals(Mode.MOVING, m.mode)
        assertFalse(m.endLive(61_000))
    }

    /** Some phones give fixes twice as often as they are asked to, and the server takes only so many uploads a minute. */
    @Test
    fun liveUploadsGoByTimeAndNotByFix() {
        val m = Motion()
        m.live(nowMs = 0, forMs = 600_000)
        val steps = (1..48).map { m.add(Fix(it * 2_500L, 491_234_567 + it * 100L, -1_231_234_567, 10, 120)) }
        assertEquals(24, steps.count { it.upload }, "in two minutes")
        assertTrue(steps.drop(1).filter { it.upload }.all { it.prev.size == 1 }, "the one between goes along")
    }

    /** A safe walk that runs late, and then someone who looks on for a minute. */
    @Test
    fun whileNobodyLooksOnLiveUploadsAreFurtherApart() {
        val m = Motion()
        m.live(nowMs = 0, forMs = 3_600_000, everyMs = Motion.LATE_UPLOAD_MS)
        fun minute(from: Long) = (1..12).count { m.add(fix(from + it * 5, 0.0, 120)).upload }
        assertEquals(4, minute(0))
        assertFalse(m.live(nowMs = 60_000, forMs = 61_000))
        assertEquals(12, minute(60))
        assertEquals(4, minute(120))
        assertEquals(Mode.LIVE, m.mode)
        assertTrue(m.endLive(180_000))
    }

    /** Fixes whose upload failed go with later ones, eight at a time, whatever the phone did meanwhile. */
    @Test
    fun whatDidntGoUpGoesLater() {
        val m = Motion()
        val lost = ArrayList<Long>()
        for (s in 0L..600L step 30) {
            val f = fix(s, s * 1.4, 140)
            val step = m.add(f)
            assertTrue(step.upload)
            lost.add(f.atMs)
            m.giveBack(f, step.prev)
        }
        val came = ArrayList<Long>()
        var s = 630L
        while (came.size < lost.size) {
            val step = m.add(fix(s, s * 1.4, 140))
            assertTrue(step.prev.size <= Motion.MAX_PREV)
            assertTrue(step.prev.zipWithNext().all { (a, b) -> a.atMs < b.atMs }, "oldest first")
            assertTrue(step.prev.isNotEmpty())
            came.addAll(step.prev.map { it.atMs })
            s += 30
        }
        assertEquals(lost, came.sorted())
        assertEquals(emptyList(), m.add(fix(s, s * 1.4, 140)).prev)
    }

    /** A day without signal: what waits is bounded, keeps the way's corners, and nothing in it is older than a day. */
    @Test
    fun whatWaitsIsBounded() {
        val m = Motion()
        m.walk(true)
        // North for an hour, then south again; the turn is what a map needs most.
        val turn = 3_600L
        for (s in 0L..7_200L step 30) {
            val f = fix(s, (if (s <= turn) s else 2 * turn - s) * 1.4, 140)
            val step = m.add(f)
            if (step.upload) m.giveBack(f, step.prev)
        }
        val kept = ArrayList<Fix>()
        var s = 7_230L
        while (true) {
            val prev = m.add(fix(s, 0.0, 140)).prev
            if (prev.isEmpty()) break
            kept.addAll(prev)
            s += 30
        }
        assertEquals(Motion.MAX_WAITING, kept.size)
        assertEquals(fix(turn, turn * 1.4).latE7, kept.maxOf { it.latE7 })
        val old = fix(s + 30, 0.0, 140)
        m.giveBack(old, emptyList())
        assertEquals(emptyList(), m.add(fix(s + 90_000, 0.0, 140)).prev.filter { it.atMs == old.atMs })
    }
}
