// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** The limits on asking someone to check in (PROTOCOL.md §8.2): one every 10 minutes, six a day. */
class CheckInAsksTest {
    private val min = 60_000L
    private val hour = 60 * min
    private val now = 1_800_000_000_000L

    @Test
    fun tenMinutesApart() {
        assertNull(CheckInAsks.nextAt(emptyList(), now))
        assertEquals(now + 6 * min, CheckInAsks.nextAt(listOf(now - 4 * min), now))
        assertNull(CheckInAsks.nextAt(listOf(now - 10 * min), now))
    }

    @Test
    fun sixADay() {
        // Six in the last day, an hour apart: the seventh waits until the first is a day old.
        val six = (1..6).map { now - it * hour }
        assertEquals(now - 6 * hour + 24 * hour, CheckInAsks.nextAt(six, now))
        // Once one of them is older than a day, five remain and the next may go.
        assertNull(CheckInAsks.nextAt(six.map { it - 19 * hour }, now))
        // Older asks don't count at all.
        assertNull(CheckInAsks.nextAt(listOf(now - 25 * hour, now - 30 * hour), now))
    }

    @Test
    fun recordsRoundTrip() {
        val r = AskRecords()
        r.sent["AAAA"] = arrayListOf(now - min, now)
        r.shown["BBBB"] = arrayListOf(now - hour)
        r.mutes["BBBB"] = now + 24 * hour
        val back = AskRecords.decode(r.encode()) ?: error("didn't decode")
        assertEquals(r.sent, back.sent)
        assertEquals(r.shown, back.shown)
        assertEquals(r.mutes, back.mutes)
    }
}
