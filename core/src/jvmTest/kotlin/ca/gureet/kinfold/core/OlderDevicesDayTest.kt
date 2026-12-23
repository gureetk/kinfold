// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.OLDER_DEVICES_AHEAD_MS
import ca.gureet.kinfold.core.client.OLDER_DEVICES_FOR_MS
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.allowOlderDevices
import ca.gureet.kinfold.core.client.olderDevicesUntil
import ca.gureet.kinfold.core.client.olderNeedsAdmin
import ca.gureet.kinfold.core.client.postQuantumCleared
import ca.gureet.kinfold.core.client.requirePostQuantum
import ca.gureet.kinfold.core.client.requirePostQuantumNow
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.client.setAdmin
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The day for older devices against a server that moves the phone's trusted time (PROTOCOL.md
 * §8.4, §16.7). A server moves trusted time forward with any answer and back by signing a time,
 * so the day is judged by neither: it ends a day after the entry that opened it by the highest
 * time, which no signed time lowers and no unsigned time raises, and a day after this phone first
 * verified that entry by its own wall clock, which no server sets, whichever comes first.
 */
class OlderDevicesDayTest {
    private val pq = Primitives(TestXWingCrypto(platformCrypto()))

    /** How far the test has moved A's wall clock, as time passing would, or A's person setting it. */
    private var ahead = 0L

    /** How much time the test has let pass on the clock A counts elapsed time by. */
    private var elapsed = 0L
    private val wall = { System.currentTimeMillis() + ahead }
    private val monotonic = { System.nanoTime() / 1_000_000L + elapsed }

    private val day = OLDER_DEVICES_FOR_MS
    private val hour = 3_600_000L
    private val minute = 60_000L

    /** A family of two phones with X-Wing keys, which requires post-quantum encryption, on A's clocks. */
    private suspend fun family(): Two {
        val t = two(pq, wall = wall, monotonic = monotonic)
        assertEquals(PostQuantum.ON, t.a.postQuantum())
        assertTrue(requiresPostQuantum(t.a.state(t.circle)!!))
        return t
    }

    /** A opens a day. The `created_at` of the entry that opened it. */
    private suspend fun open(t: Two): ULong {
        assertTrue(t.a.allowOlderDevices(t.circle))
        assertNotNull(t.a.olderDevicesUntil(t.circle))
        assertFalse(t.a.olderNeedsAdmin(t.circle))
        assertFalse(t.a.requirePostQuantum(t.circle), "not within the day")
        return assertNotNull(postQuantumCleared(t.a.entries(t.circle))).at
    }

    /** A's stored records of the entries that opened a day: the `seq` of each, and the time A's own clock gave it. */
    private fun records(t: Two): Map<Long, Long> {
        val raw = assertNotNull(t.storage.read(Names.olderDay(t.circle)), "A keeps its records")
        assertEquals(0, (raw.size - 1) % 16)
        assertEquals(1, raw[0].toInt(), "the stored form's version")
        val r = Reader(raw.copyOfRange(1, raw.size))
        return List((raw.size - 1) / 16) { r.u64().toLong() to r.u64().toLong() }.toMap()
    }

    /** The one of [records] for the last day. */
    private fun stored(t: Two): Pair<Long, Long> = records(t).maxBy { it.key }.toPair()

    /**
     * The server signs A the time of the entry that opened the day, at every login. A's trusted time
     * goes back with it, and its highest time stands where it was, so neither ends the day. A's own
     * record of when it first saw the entry does, by its wall clock: A's phone makes the family
     * require post-quantum encryption again.
     */
    @Test
    fun aSignedTimeSetBackDoesntHoldTheDayOpen() = runBlocking {
        val t = family()
        val a = t.a
        val opened = open(t)

        // 23 hours pass, and the server signs the time it signed then.
        elapsed += 23 * hour
        ahead = 23 * hour
        a.login()
        val stood = a.clock.highest()
        assertTrue(a.clock.now() < opened + hour.toULong(), "trusted time went back with the server's")
        assertTrue(stood >= opened + (23 * hour - minute).toULong(), "the highest time didn't")
        assertNotNull(a.olderDevicesUntil(t.circle), "an hour of the day is left")
        assertFalse(a.requirePostQuantum(t.circle))

        elapsed += 2 * hour
        ahead = 25 * hour
        a.login()
        assertTrue(a.clock.now() < opened + (3 * hour).toULong(), "trusted time is still within the day")
        assertTrue(a.clock.highest() < opened + day.toULong(), "and so is the highest time")
        assertNull(a.olderDevicesUntil(t.circle), "the day is over by A's own clock")
        assertTrue(a.olderNeedsAdmin(t.circle))
        assertTrue(a.requirePostQuantum(t.circle))
        assertTrue(requiresPostQuantum(a.state(t.circle)!!))
    }

    /**
     * The server keeps every clock it can reach where it was. The day ends all the same, a day
     * after A first verified the entry by its own wall clock. A clock that its person sets back
     * gives a day from where they set it, and no more.
     */
    @Test
    fun theDayEndsByThePhonesOwnClockToo() = runBlocking {
        val t = family()
        val a = t.a
        val before = wall()
        val opened = open(t)
        val seq = assertNotNull(postQuantumCleared(a.entries(t.circle))).seq
        val (noted, at) = stored(t)
        assertEquals(seq, noted)
        assertTrue(at in before..wall())

        ahead = day - minute
        val until = assertNotNull(a.olderDevicesUntil(t.circle), "a minute of the day is left")
        assertTrue(until <= opened + day.toULong())
        assertFalse(a.requirePostQuantum(t.circle))
        ahead = day + minute
        assertTrue(a.clock.highest() < opened + hour.toULong(), "no time has passed that the server signed")
        assertNull(a.olderDevicesUntil(t.circle), "the day is over by A's own clock")
        assertTrue(a.olderNeedsAdmin(t.circle))
        assertTrue(a.requirePostQuantum(t.circle))
        assertEquals(seq to at, stored(t), "the record is kept as it was noted")

        // A new day, noted while A's clock is a day ahead. Its person sets the clock back: the
        // record comes back with it, and the day runs from there.
        open(t)
        assertTrue(stored(t).second >= before + day)
        assertEquals(listOf(seq, stored(t).first), records(t).keys.sorted(), "the first day's record stands, for a process that hasn't read further")
        ahead = 0
        assertNotNull(a.olderDevicesUntil(t.circle))
        assertTrue(stored(t).second <= wall(), "a record ahead of the clock is lowered to it")
        ahead = day - minute
        assertNotNull(a.olderDevicesUntil(t.circle))
        ahead = day + minute
        assertNull(a.olderDevicesUntil(t.circle))
        assertTrue(a.requirePostQuantum(t.circle))
    }

    /**
     * Another process of A's phone has read further, and noted a later day. This one still notes
     * the day it knows, beside that, and ends it by its own clock.
     */
    @Test
    fun anotherProcesssLaterDayTakesNoDaysRecord() = runBlocking {
        val t = family()
        val a = t.a
        t.storage.write(Names.olderDay(t.circle), encode { u8(1); u64(99UL); u64(12_345UL) })
        open(t)
        val seq = assertNotNull(postQuantumCleared(a.entries(t.circle))).seq
        assertEquals(setOf(seq, 99L), records(t).keys)
        assertEquals(12_345L, records(t)[99L])
        ahead = day - minute
        assertNotNull(a.olderDevicesUntil(t.circle), "a minute of the day is left")
        ahead = day + minute
        assertNull(a.olderDevicesUntil(t.circle), "the day is over by A's own clock")
        assertTrue(a.requirePostQuantum(t.circle))
    }

    /**
     * Whoever answers for the server, without its key, says a time two days ahead. An honest day
     * isn't ended by that: no admin's phone requires post-quantum encryption a day early. And an
     * entry dated far ahead of any time the server signed, as another admin's changed app could
     * write one, opens no day.
     */
    @Test
    fun anUnsignedTimeNeitherEndsADayNorOpensOne() = runBlocking {
        val t = family()
        val a = t.a
        val opened = open(t)

        t.server.unsignedSkew = 2 * day
        a.sync(t.circle)
        assertTrue(a.clock.now() < opened + hour.toULong(), "trusted time takes no such time")
        assertTrue(a.clock.highest() < opened + hour.toULong(), "nor does the highest time")
        assertNotNull(a.olderDevicesUntil(t.circle), "the day is still open")
        assertFalse(a.olderNeedsAdmin(t.circle))
        assertFalse(a.requirePostQuantum(t.circle))

        // An admin ends the day, and another opens one that their phone dates two days ahead.
        t.server.unsignedSkew = 0L
        a.setAdmin(t.circle, t.b.accountId, true)
        assertTrue(a.requirePostQuantumNow(t.circle))
        a.sync(t.circle)
        val st = a.state(t.circle)!!
        t.server.entries.add(fromB(t, st.seq + 1, st.head, opened + (2 * day).toULong(), st.options and Options.PQ_ONLY.inv()))
        a.sync(t.circle)
        assertFalse(requiresPostQuantum(a.state(t.circle)!!))
        val dated = assertNotNull(postQuantumCleared(a.entries(t.circle))).at
        assertTrue(dated > a.clock.highest() + OLDER_DEVICES_AHEAD_MS.toULong(), "the entry is dated far ahead of the signed time")
        assertNull(a.olderDevicesUntil(t.circle), "it opens no day")
        assertTrue(a.olderNeedsAdmin(t.circle))
        assertTrue(a.requirePostQuantum(t.circle), "and A requires it again at once")
        assertTrue(requiresPostQuantum(a.state(t.circle)!!))
    }

    /** B's `SET_OPTIONS` that leaves [options] set, at [seq] on [prev], dated [at]. */
    private suspend fun fromB(t: Two, seq: Long, prev: Bytes, at: ULong, options: Long): ByteArray {
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.SET_OPTIONS.code, t.circle, seq.toULong(), prev, at, t.b.deviceId, t.a.state(t.circle)!!.epoch,
        )
        return LogEntry.build(pq, t.b.signing, header, Body.SetOptions(options).encode())
    }

    /**
     * A's phone starts after two hours off, a day having ended before, and goes to require
     * post-quantum encryption with the highest time its last run saved. Another admin's phone got
     * there first: B required it, then opened a new day. A's entry is refused as a conflict, and A
     * reads B's. A judges the new day by its clocks as they are then, after the login its append
     * made, and leaves the day alone. Judged by the time A read before the append, B's entry
     * would look dated two hours ahead, and A would end an honest day.
     */
    @Test
    fun aDayAnotherAdminOpenedMeanwhileIsLeftAlone() = runBlocking {
        val t = family()
        t.a.setAdmin(t.circle, t.b.accountId, true)
        val opened = open(t)

        // 25 hours pass, for the server too, and A's phone stops. What its last run saved:
        ahead += 25 * hour
        t.server.skew += 25 * hour
        val then = opened + (25 * hour).toULong()
        t.storage.write(Names.CLOCK, encode { repeat(3) { u64(then) } })

        // Two more hours. B requires post-quantum encryption, and opens a day.
        ahead += 2 * hour
        t.server.skew += 2 * hour
        val now = then + (2 * hour).toULong()
        val st = t.a.state(t.circle)!!
        val set = fromB(t, st.seq + 1, st.head, now, st.options or Options.PQ_ONLY)
        val cleared = fromB(t, st.seq + 2, LogEntry.hash(pq, set), now, st.options and Options.PQ_ONLY.inv())
        t.server.first.addAll(listOf(set, cleared))

        val a = assertNotNull(Client.load(pq, t.server, t.storage, wall = wall))
        a.listener = t.saw
        assertFalse(a.clock.hasSigned)
        assertNull(a.olderDevicesUntil(t.circle), "the day A knows of is over")
        val posted = t.server.entries.size

        assertFalse(a.requirePostQuantum(t.circle), "A leaves B's day alone")
        assertTrue(a.clock.hasSigned, "A logged in to append")
        assertTrue(t.server.first.isEmpty(), "A's entry met B's")
        assertEquals(posted + 2, t.server.entries.size, "nothing of A's reached the log")
        val stNow = a.state(t.circle)!!
        assertFalse(requiresPostQuantum(stNow))
        val by = assertNotNull(postQuantumCleared(a.entries(t.circle)))
        assertEquals(t.b.deviceId, by.by)
        assertEquals(now + day.toULong(), a.olderDevicesUntil(t.circle))
        assertFalse(a.olderNeedsAdmin(t.circle))
        assertTrue(t.saw.failed.isEmpty(), t.saw.failed.toString())
    }
}
