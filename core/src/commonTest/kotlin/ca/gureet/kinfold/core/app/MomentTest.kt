// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.client.RepairNote
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Counting time by all of a phone's clocks (PROTOCOL.md §8.4). */
class MomentTest {
    private val minute = 60_000L
    private val start = Moment(1_000 * minute, 2_000 * minute, 50 * minute)

    /** [start] and later, by each clock. */
    private fun later(at: Long, wall: Long, mono: Long?) = Moment(start.at + at * minute, start.wall!! + wall * minute, mono?.let { start.mono!! + it * minute })

    @Test
    fun theClockThatSaysTheLongestCounts() {
        assertEquals(30 * minute, later(30, 30, 30).since(start))
        assertEquals(30 * minute, later(0, 0, 30).since(start), "a server that holds its clock")
        assertEquals(30 * minute, later(-600, -600, 30).since(start), "and a wall clock set back")
        assertEquals(20 * minute, later(0, 30, null).since(start), "after a restart: the wall clock, ten minutes less")
        assertEquals(5 * minute, later(5, 14, 5).since(start), "a wall clock put right by some minutes")
        assertEquals(14 * minute, later(5, 14, 5).since(start, wallMargin = 0), "which counts where too early is better than too late")
        assertEquals(-5 * minute, later(5, 5, 5).past(start.at + 10 * minute, start))
        assertEquals(2 * minute, later(0, 0, 12).past(start.at + 10 * minute, start))
    }

    @Test
    fun aRestartLosesNothing() {
        val stored = Moment.of(Moment.toJson(start))!!
        assertEquals(Moment(start.at, start.wall), stored)
        // Known again after 40 minutes by the wall clock, which counts as 30.
        val kept = stored.kept(later(0, 40, 3))
        assertEquals(start.wall, kept.wall)
        assertEquals(50 * minute, later(0, 40, 23).since(kept), "the monotonic clock goes on from there")
        // The wall clock set back in one process still counts in the next.
        val back = start.kept(later(0, -600, 40))
        assertEquals(40 * minute, later(0, -600, 40).since(back))
        val next = Moment.of(Moment.toJson(back))!!
        assertEquals(50 * minute, later(0, -580, null).since(next))
        assertSame(start, start.kept(later(3, 3, 3)), "nothing to put right")
        // Records from before a wall clock was kept count from the first look.
        assertEquals(20 * minute, later(0, 30, 20).since(Moment(start.at).kept(later(0, 0, 0))))
    }

    @Test
    fun theCountStartsAgainOnlyWhereBothClocksAgree() {
        val now = Moment(start.at - 20 * minute, start.at - 15 * minute, 60 * minute)
        assertEquals(now, start.mended(now), "a server whose clock was ahead signs the right time")
        val held = now.copy(wall = start.at)
        assertSame(start, start.mended(held), "one that signs an old time doesn't start the count again")
        assertSame(start, start.mended(later(1, 1, 1)))
    }

    @Test
    fun contactLastsThroughShortGaps() {
        val c = Contact()
        assertFalse(c.settled(0, open = false))
        c.stream(open = false, 0)
        assertFalse(c.settled(3 * minute, open = false), "a stream that never opened is no contact")
        c.stream(open = true, 10 * minute)
        assertFalse(c.settled(11 * minute, open = true))
        assertTrue(c.settled(12 * minute, open = true), "two minutes, though what waited never ended")
        c.caughtUp(12 * minute)
        c.stream(open = false, 13 * minute)
        assertTrue(c.settled(17 * minute, open = false))
        assertFalse(c.settled(18 * minute, open = false), "five minutes without")
        c.stream(open = true, 17 * minute + 1)
        assertFalse(c.settled(18 * minute, open = true), "something may have come in the gap")
        c.caughtUp(18 * minute)
        assertTrue(c.settled(18 * minute, open = true))
        // Hours on one stream, which then closes for longer.
        c.stream(open = false, 300 * minute)
        assertTrue(c.settled(304 * minute, open = false))
        c.stream(open = true, 305 * minute)
        c.caughtUp(305 * minute)
        assertFalse(c.settled(306 * minute, open = true))
        assertTrue(c.settled(307 * minute, open = true))
        // One the app stopped itself: contact until the last sign of it.
        assertFalse(c.settled(600 * minute, open = false))
        c.stream(open = true, 600 * minute)
        c.caughtUp(600 * minute)
        assertFalse(c.settled(601 * minute, open = true))
    }

    @Test
    fun walksKeepWhenTheyWereHeard() {
        val r = WalkRecords()
        r.mine = Walks.Mine(Bytes.zero(8), 1, 2, null, null, ended = false, asked = false, from = Moment(3, 4))
        r.theirs.add(Walks.Theirs(Bytes.zero(16), Bytes.zero(8), 1, 2, null, null, alerted = false, device = null, seq = 5UL, from = Moment(6)))
        val back = WalkRecords.decode(r.encode())!!
        assertEquals(r.mine, back.mine)
        assertEquals(r.theirs, back.theirs)
    }

    @Test
    fun repairModeExcusesThreeDaysInAMonth() {
        val s = MemoryStorage()
        val day = 86_400_000UL
        val first = 100UL * day
        RepairNote.seen(s, first)
        assertTrue(RepairNote.holds(s, first + 3UL * day - 1UL))
        assertFalse(RepairNote.holds(s, first + 3UL * day))
        RepairNote.seen(s, first + 20UL * day)
        assertFalse(RepairNote.holds(s, first + 20UL * day), "still the same one")
        RepairNote.seen(s, first + 30UL * day)
        assertTrue(RepairNote.holds(s, first + 30UL * day))
        // The person sets the clock back: counted from there.
        RepairNote.seen(s, 50UL * day)
        assertTrue(RepairNote.holds(s, 50UL * day))
        assertFalse(RepairNote.holds(s, 53UL * day))
    }
}
