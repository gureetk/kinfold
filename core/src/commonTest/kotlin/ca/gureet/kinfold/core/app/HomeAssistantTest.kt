// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What a phone keeps about Home Assistant installs (PROTOCOL.md §8.2), and the terms an answer covers. */
class HomeAssistantTest {
    @Test
    fun termsCoverThePlaceAsItStands() {
        val t = Terms("AAAAAAAAAAA", 492_827_000, -1_231_207_000, 150)
        assertEquals(t, Terms.of(t.key))
        // Moving or resizing the place makes other terms; renaming it doesn't touch them.
        assertTrue(t != t.copy(radiusM = 200) && t != t.copy(latE7 = 492_827_001))
        assertNull(Terms.of("AAAAAAAAAAA/1/2"))
        assertNull(Terms.of("AAAAAAAAAAA/x/2/3"))
    }

    @Test
    fun recordsRoundTrip() {
        val r = PresenceRecords()
        val t = Terms("AAAAAAAAAAA", 492_827_000, -1_231_207_000, 150)
        r.homes["BBBB"] = InstallHome("AAAAAAAAAAA", 1_800_000_000_000)
        r.consents["BBBB"] = Consent(t, 1_800_000_000_500, withName = false)
        r.declined["CCCC"] = t.key
        r.asked["BBBB"] = 1_800_000_000_400
        r.sentAt["BBBB"] = 1_800_000_000_900
        r.owed.add("CCCC")
        r.dirty = true
        val back = PresenceRecords.decode(r.encode()) ?: error("didn't decode")
        assertEquals(r.homes, back.homes)
        assertEquals(r.consents, back.consents)
        assertEquals(r.declined, back.declined)
        assertEquals(r.asked, back.asked)
        assertEquals(r.sentAt, back.sentAt)
        assertEquals(r.owed, back.owed)
        assertTrue(back.dirty)
    }

    @Test
    fun aFenceKeepsWhenItsStateBegan() {
        val home = Place(ca.gureet.kinfold.core.wire.Bytes.of(ByteArray(8)), ca.gureet.kinfold.core.wire.Bytes.of(ByteArray(16)), "Home", 492_827_000, -1_231_207_000, 150, true, true, null, ca.gureet.kinfold.core.wire.Bytes.of(ByteArray(8)))
        fun at(northM: Long, ts: Long) = Seen(ts, home.latE7 + northM * 90, home.lonE7, 10, null, null, null)
        val f = Fence()
        f.reset(home)
        f.step(at(0, 1_000), home)
        assertEquals(true to 1_000L, f.inside to f.since)
        f.step(at(5_000, 9_000), home)
        assertEquals(false to 9_000L, f.inside to f.since)
        val r = PlaceRecords()
        r.fences["AAAAAAAAAAA"] = f
        assertEquals(9_000L, PlaceRecords.decode(r.encode())!!.fences["AAAAAAAAAAA"]!!.since)
        f.reset(home)
        assertEquals(0L, f.since)
    }
}
