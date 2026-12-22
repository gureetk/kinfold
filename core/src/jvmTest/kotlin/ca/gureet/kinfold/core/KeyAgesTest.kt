// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.KeyAges
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** How long a phone's keys have been in and out of use, counted by its own clock (PROTOCOL.md §4.5). */
class KeyAgesTest {
    private val hour = 3_600_000UL
    private val day = 24UL * hour
    private val start = 1_800_000_000_000UL
    private val storage = MemoryStorage()
    private val a = key(1)
    private val b = key(2)

    private fun key(n: Int) = Bytes.of(ByteArray(8) { n.toByte() })

    private fun count(at: ULong, current: Bytes = a, retired: List<Bytes> = emptyList(), inLogs: Set<Bytes> = emptySet()) =
        KeyAges.count(storage, at, current, retired, inLogs)

    @Test
    fun theTimeBetweenRoundsAddsUp() {
        assertFalse(count(start).inUseFor(1UL), "nothing is known of the time before the first round")
        // A round every ten minutes for two days, most of which write nothing.
        for (i in 1..288) count(start + i.toULong() * 600_000UL)
        assertTrue(count(start + 2UL * day).inUseFor(2UL * day))
        assertFalse(count(start + 2UL * day).inUseFor(2UL * day + 1UL))
    }

    @Test
    fun aRoundWithinTheHourWritesNothing() {
        count(start)
        val kept = storage.read(Names.KEY_AGES)
        count(start + hour - 1UL)
        assertContentEquals(kept, storage.read(Names.KEY_AGES))
        count(start + hour)
        assertFalse(kept.contentEquals(storage.read(Names.KEY_AGES)))
    }

    /** A clock that starts in 1970, as after the battery died, and is then set right, or that is set years ahead, adds two days at most. */
    @Test
    fun aClockThatJumpsAddsTwoDaysAtMost() {
        count(start)
        count(0UL)
        assertTrue(count(start).inUseFor(2UL * day))
        assertFalse(count(start).inUseFor(2UL * day + 1UL))
        assertFalse(count(start + 9_000UL * day).inUseFor(4UL * day + 1UL))
        assertFalse(count(start).inUseFor(4UL * day + 1UL), "one that goes back adds nothing")
    }

    /** An old key's time starts once no log holds it, however long it was in use before. */
    @Test
    fun anOldKeysTimeStartsWhenTheLastLogLetsItGo() {
        for (i in 0..7) count(start + i.toULong() * day)
        // Replaced, and still what one circle's log holds, for three days.
        for (i in 8..10) assertEquals(emptySet(), count(start + i.toULong() * day, b, listOf(a), setOf(a)).outOfUseFor(0UL))
        assertFalse(count(start + 10UL * day, b, listOf(a), setOf(a)).inUseFor(3UL * day), "the new key's own time starts with it")
        assertEquals(setOf(a), count(start + 11UL * day, b, listOf(a)).outOfUseFor(day - 1UL))
        assertEquals(emptySet(), count(start + 11UL * day, b, listOf(a)).outOfUseFor(day))
    }

    @Test
    fun aNoteThatCantBeReadStartsAgain() {
        count(start)
        storage.write(Names.KEY_AGES, byteArrayOf(9, 9))
        assertFalse(count(start + day).inUseFor(1UL))
        assertTrue(count(start + 2UL * day).inUseFor(day))
    }
}
