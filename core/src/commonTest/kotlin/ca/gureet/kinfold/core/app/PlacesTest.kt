// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Arrivals and departures as a phone works them out from its own fixes (plan §9), and what it keeps of them. */
class PlacesTest {
    private val home = Place(Bytes.zero(8), Bytes.zero(16), "Home", 492_827_000, -1_231_207_000, 150, true, true, null, Bytes.zero(8))

    /** A fix [northM] metres north of the place's centre, at [ts], with [accM] of accuracy. */
    private fun at(northM: Long, ts: Long, accM: Long = 10) = Seen(ts, home.latE7 + northM * 90, home.lonE7, accM, null, null, null)

    @Test
    fun theFirstLookSaysNothing() {
        val f = Fence()
        assertFalse(f.step(at(0, 0), home))
        assertEquals(true, f.inside)
        val g = Fence()
        assertFalse(g.step(at(1_000, 0), home))
        assertEquals(false, g.inside)
    }

    @Test
    fun aClearFixCountsAtOnce() {
        val f = Fence(inside = false)
        assertTrue(f.step(at(20, 0), home), "the whole of the fix's accuracy is inside")
        assertEquals(true, f.inside)
        assertTrue(f.step(at(200, 1_000), home), "past the margin, and the fix's accuracy too")
        assertEquals(false, f.inside)
    }

    @Test
    fun aDoubtfulArrivalTakesTwoFixesApart() {
        val f = Fence(inside = false)
        // Inside, but the fix's accuracy reaches outside: once isn't enough.
        assertFalse(f.step(at(100, 0, accM = 100), home))
        assertFalse(f.step(at(100, Places.DWELL_MS - 1, accM = 100), home), "too soon after the first")
        assertTrue(f.step(at(100, Places.DWELL_MS, accM = 100), home))
        assertEquals(true, f.inside)
    }

    @Test
    fun aFixOutsideInBetweenStartsTheWaitAgain() {
        val f = Fence(inside = false)
        assertFalse(f.step(at(100, 0, accM = 100), home))
        assertFalse(f.step(at(1_000, 10_000), home))
        assertFalse(f.step(at(100, 25_000, accM = 100), home), "the first doubtful fix since the last outside")
        assertTrue(f.step(at(100, 50_000, accM = 100), home))
    }

    @Test
    fun theMarginAndVagueFixesChangeNothing() {
        val f = Fence(inside = true)
        // Just past the radius, within the margin of max(30, r/5) = 30 metres.
        assertFalse(f.step(at(170, 0), home))
        assertEquals(true, f.inside)
        // Past the margin, but the fix's accuracy reaches back inside the radius.
        assertFalse(f.step(at(200, 1_000, accM = 60), home))
        assertEquals(true, f.inside)
        // Too vague to say anything at all.
        assertFalse(f.step(at(5_000, 2_000, accM = Places.MAX_ACCURACY_M + 1), home))
        assertEquals(true, f.inside)
        // An inside fix vaguer than the radius doesn't count as inside.
        val g = Fence(inside = false)
        assertFalse(g.step(at(0, 0, accM = 151), home))
        assertFalse(g.step(at(0, Places.DWELL_MS, accM = 151), home))
        assertEquals(false, g.inside)
    }

    @Test
    fun recordsComeBackAsTheyWent() {
        val r = PlaceRecords()
        r.fences["a"] = Fence(true, false, 5, 1, 2, 150)
        r.fences["b"] = Fence(null, null, 0, 3, 4, 50)
        r.quiet.add("a")
        r.send = false
        r.whileApprox = true
        r.lastFix = 42
        r.outbox.add(Json.Obj(mapOf("t" to Json.Str("evt"), "ts" to Json.Num(41))))
        r.faults["d"] = 2
        r.told["stale"] = 7
        val back = assertNotNull(PlaceRecords.decode(r.encode()))
        assertEquals(true, back.fences.getValue("a").inside)
        assertEquals(false, back.fences.getValue("a").pending)
        assertEquals(150L, back.fences.getValue("a").radiusM)
        assertNull(back.fences.getValue("b").inside)
        assertEquals(setOf("a"), back.quiet)
        assertFalse(back.send)
        assertTrue(back.whileApprox)
        assertEquals(42L, back.lastFix)
        assertEquals(41L, back.outbox.single().long("ts"))
        assertEquals(2, back.faults["d"])
        assertEquals(7L, back.told["stale"])
        assertNull(PlaceRecords.decode("not json".encodeToByteArray()))
    }
}
