// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.app.ArrivalChecks.Heard
import ca.gureet.kinfold.core.app.ArrivalChecks.Where
import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** "Not there by" checks: when they fall due, and what says where someone is. */
class ArrivalChecksTest {
    private val school = Place(Bytes.zero(8), Bytes.zero(16), "School", 492_827_000, -1_231_207_000, 150, true, true, null, Bytes.zero(8))

    /** A position [northM] metres north of the place's centre, at [ts], with [accM] of accuracy. */
    private fun at(northM: Long, ts: Long, accM: Long = 10) = Seen(ts, school.latE7 + northM * 90, school.lonE7, accM, null, null, null)

    @Test
    fun withNoWordNobodyCanTell() {
        assertEquals(Where.UNKNOWN, ArrivalChecks.where(school, null, null, 0))
    }

    @Test
    fun theNewestWordDecides() {
        assertEquals(Where.THERE, ArrivalChecks.where(school, Heard(true, 100), null, 0))
        assertEquals(Where.AWAY, ArrivalChecks.where(school, Heard(false, 100), null, 0))
        assertEquals(Where.AWAY, ArrivalChecks.where(school, Heard(true, 100), at(1_000, 200), 0), "a position after the arrival puts them away")
        assertEquals(Where.THERE, ArrivalChecks.where(school, Heard(true, 300), at(1_000, 200), 0), "an arrival after the position")
        assertEquals(Where.THERE, ArrivalChecks.where(school, Heard(false, 100), at(0, 200), 0), "a position after a lost arrival")
    }

    @Test
    fun aPositionCountsOnlyWhenItCanTell() {
        assertEquals(Where.THERE, ArrivalChecks.where(school, null, at(170, 0), 0), "within the leaving margin")
        assertEquals(Where.AWAY, ArrivalChecks.where(school, null, at(300, 0, accM = 50), 0))
        assertEquals(Where.UNKNOWN, ArrivalChecks.where(school, null, at(190, 0, accM = 20), 0), "its far edge is within the margin")
        assertEquals(Where.UNKNOWN, ArrivalChecks.where(school, null, at(0, 0, accM = 3_000), 0), "approximate")
        assertEquals(Where.THERE, ArrivalChecks.where(school, Heard(true, 100), at(5_000, 200, accM = 3_000), 0), "an approximate position doesn't outrank an arrival")
        assertEquals(Where.UNKNOWN, ArrivalChecks.where(school, null, at(0, 0, accM = 200), 0), "vaguer than the place")
    }

    @Test
    fun oldWordDoesntCount() {
        assertEquals(Where.UNKNOWN, ArrivalChecks.where(school, Heard(true, 100), at(0, 100), 101))
        assertEquals(Where.AWAY, ArrivalChecks.where(school, Heard(true, 100), at(1_000, 200), 150))
    }

    @Test
    fun weekdaysAtAQuarterToNine() {
        val weekdays = 31
        val at = 8 * 60 + 45
        val mondayEight = 1_796_630_400_000L
        assertEquals(1_796_633_100_000L, ArrivalChecks.nextDue(weekdays, at, "UTC", mondayEight))
        assertEquals(1_796_373_900_000L, ArrivalChecks.lastDue(weekdays, at, "UTC", mondayEight), "last Friday's")
        assertEquals(1_796_633_100_000L, ArrivalChecks.lastDue(weekdays, at, "UTC", 1_796_633_100_000L), "due at the very minute")
        assertEquals(1_796_633_100_000L, ArrivalChecks.nextDue(weekdays, at, "UTC", 1_796_464_800_000L), "from Saturday, Monday's")
        assertEquals(1_796_633_100_000L + 86_400_000L, ArrivalChecks.nextDue(weekdays, at, "UTC", 1_796_633_100_000L), "after Monday's, Tuesday's")
    }

    @Test
    fun theTimeHoldsAcrossAChangeOfClocks() {
        // Toronto's clocks went forward early on Sunday 14 March 2027: 08:45 was 13:45 UTC on the Saturday, 12:45 UTC on the Sunday.
        val saturdayAfter = 1_804_946_400_000L
        assertEquals(1_805_028_300_000L, ArrivalChecks.nextDue(127, 8 * 60 + 45, "America/Toronto", saturdayAfter))
        assertEquals(1_804_945_500_000L, ArrivalChecks.lastDue(127, 8 * 60 + 45, "America/Toronto", saturdayAfter))
    }

    @Test
    fun anUnknownZoneNeverFallsDue() {
        assertNull(ArrivalChecks.nextDue(127, 0, "Nowhere/Atlantis", 0))
        assertNull(ArrivalChecks.lastDue(127, 0, "", 1_796_630_400_000L))
    }

    @Test
    fun theRecordsKeepWhatTheyHold() {
        val r = CheckRecords()
        r.checks.add(ArrivalChecks.Check("a", Bytes.zero(16), Bytes.zero(8), 31, 525, "America/Toronto", 42, Moment(42), 0))
        r.checks.add(ArrivalChecks.Check("b", Bytes.zero(16), Bytes.zero(8), 1, 0, "UTC", 42, Moment(40, 39), 41))
        r.heard["x.y"] = Heard(true, 7)
        val back = CheckRecords.decode(r.encode())!!
        assertEquals(r.checks, back.checks)
        assertEquals(r.heard, back.heard)
    }
}
