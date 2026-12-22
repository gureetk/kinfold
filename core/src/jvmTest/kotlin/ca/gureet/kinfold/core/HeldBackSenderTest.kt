// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode
import kotlin.test.assertFailsWith
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A server that holds a sender back, and signs it an old time (PROTOCOL.md §7.6, §8.4). B's phone
 * has published its X-Wing key, which everyone else's log holds, but the server keeps telling B
 * that it failed, so B goes on sealing suite 0x0001 on the head it knows. The server also signs B
 * the same old time at every login, so that B's `sent_at` never leaves the day after its key
 * entered the log. The receiver ends that day by its own wall clock, which the server doesn't set,
 * a day after it first saw the key, however long B's envelopes say they live.
 */
class HeldBackSenderTest {
    private val p = Primitives(platformCrypto())

    /** How far the test has moved A's wall clock, as time passing would, or A's person setting it. */
    private var ahead = 0L
    private val wall = { System.currentTimeMillis() + ahead }

    private val day = Envelopes.PQ_GRACE_MS.toLong()

    /** The longest an envelope may live (§7.1), as for the identity key B sends its own phones: no more of the day for it. */
    private val ttlS = 2_592_000L
    private val minute = 60_000L

    /** An X-Wing public key from the vectors: nothing here is sealed to it. */
    private fun xwingPub(person: String): ByteArray =
        Vectors.group("identities").getAsJsonObject(person).getAsJsonObject("devices").getAsJsonObject("phone")
            .getAsJsonArray("deks")[0].asJsonObject.hex("pq_pub")

    /** [keys]'s `UPDATE_KEY` on A's log: its bundle as it is, with the X-Wing key [pq] beside it. */
    private suspend fun withXWing(t: Two, keys: DeviceKeys, pq: ByteArray): ByteArray {
        val st = t.a.state(t.circle)!!
        val b = keys.bundle
        val bundle = KeyBundle.sign(p, keys.signing, keys.accountId, b.dekPub.toByteArray(), b.notBefore, b.notAfter, b.protoMax, b.features, pq)
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.UPDATE_KEY.code, t.circle, (st.seq + 1).toULong(), st.head, t.a.clock.now(), keys.deviceId, st.epoch,
        )
        return LogEntry.build(p, keys.signing, header, Body.UpdateKey(bundle).encode())
    }

    /**
     * What B is left knowing: [head], the log with A's X-Wing key and without B's own, whose entry
     * the server tells it failed; and [a], A's phone with the key it had before, which is the one
     * this test's A can open. Its X-Wing key here is borrowed from the vectors, and no body is
     * sealed to it.
     */
    private class Known(val head: Bytes, val a: Device)

    /**
     * B's heartbeat to A, sealed with suite 0x0001 on the head B [known], and stamped [sentAt],
     * the time the server signed for B.
     */
    private suspend fun fromB(t: Two, known: Known, seq: ULong, sentAt: ULong): ByteArray {
        val env = Envelope.seal(
            p, t.b.signing,
            EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, seq, sentAt, ttlS, known.head),
            listOf(known.a),
            Payloads.heartbeat(sentAt, emptyList()).encode(),
            senderPq = false,
        )
        assertEquals(Protocol.SUITE, Envelope.parse(env).recipients.single().suite)
        return encode {
            u64(sentAt)
            bytes(Envelope.copyFor(env, t.a.keys.deviceId)!!)
        }
    }

    /** A's stored records for the circle, each a device ID, a `pq_seq`, and the time A's own clock gave it. */
    private fun records(t: Two): List<Triple<Bytes, Long, Long>> {
        val raw = assertNotNull(t.storage.read(Names.pqSince(t.circle)), "A keeps its records")
        assertEquals(1, raw[0].toInt(), "the stored form's version")
        assertEquals(0, (raw.size - 1) % 32)
        val r = Reader(raw.copyOfRange(1, raw.size))
        return List((raw.size - 1) / 32) { Triple(Bytes.of(r.bytes(16)), r.u64().toLong(), r.u64().toLong()) }
    }

    /** [records] by device ID, where there is one for each device. */
    private fun stored(t: Two): Map<Bytes, Pair<Long, Long>> =
        records(t).also { all -> assertEquals(all.size, all.distinctBy { it.first }.size, "one record for each device") }.associate { it.first to (it.second to it.third) }

    /** Both phones publish X-Wing keys, A's first, so that only B's entry is past the head B knows. */
    private suspend fun bothPublish(t: Two): Known {
        val before = t.a.state(t.circle)!!.device(t.a.keys.deviceId)!!
        t.server.entries.add(withXWing(t, t.a.keys, xwingPub("theo")))
        t.a.sync(t.circle)
        val head = t.a.state(t.circle)!!.head
        t.server.entries.add(withXWing(t, t.b, xwingPub("nora")))
        t.a.sync(t.circle)
        val st = t.a.state(t.circle)!!
        assertTrue(st.device(t.a.keys.deviceId)!!.pq && st.device(t.b.deviceId)!!.pq)
        assertEquals(2L to 3L, st.device(t.a.keys.deviceId)!!.pqSeq to st.device(t.b.deviceId)!!.pqSeq)
        assertEquals(2L, st.seqOf(head))
        return Known(head, before)
    }

    @Test
    fun anOldSignedTimeDoesNotStretchTheDay() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        t.a.login()
        // Anything kept there in another form is no record, and the records are noted afresh.
        t.storage.write(Names.pqSince(t.circle), ByteArray(16) { 7 })
        val known = bothPublish(t)
        val at = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId)!!.pqAt)
        // The time the server goes on signing for B: a minute after its key entered the log.
        val old = at + minute.toULong()

        // A noted, by its own clock, when each phone's first X-Wing entry reached its log.
        val records = stored(t)
        assertEquals(setOf(t.a.keys.deviceId, t.b.deviceId), records.keys)
        assertEquals(2L to 3L, records.getValue(t.a.keys.deviceId).first to records.getValue(t.b.deviceId).first)
        val noted = records.getValue(t.b.deviceId).second
        assertTrue(noted in (wall() - minute)..wall(), "by A's wall clock")

        // Within the day, B's X25519 body on the head it knows is the grace an honest sender gets.
        t.a.receive(fromB(t, known, 1UL, old))
        assertEquals(1, t.saw.delivered.size)
        assertTrue(t.saw.refused.isEmpty(), t.saw.refused.toString())

        // Almost a day later by A's own clock, with the same old sent_at: still the grace.
        ahead = day - minute
        t.a.receive(fromB(t, known, 2UL, old))
        assertEquals(2, t.saw.delivered.size, t.saw.refused.toString())

        // Past the day by A's own clock: refused, naming B, though sent_at is a minute after pq_at,
        // trusted time never moved, and the envelope says it lives 30 days. Counting its lifetime
        // would have let the server's old time keep B's envelopes coming for a month.
        ahead = day + minute
        t.a.receive(fromB(t, known, 3UL, old))
        assertEquals(2, t.saw.delivered.size)
        assertEquals(listOf(Reason.DOWNGRADED), t.saw.refused)
        assertEquals(t.b.deviceId, t.saw.refusedFrom.single()?.id)

        // The record is kept as it was noted: a later look at the log doesn't start the day again.
        t.a.sync(t.circle)
        assertEquals(noted, stored(t).getValue(t.b.deviceId).second)
        t.a.receive(fromB(t, known, 4UL, old))
        assertEquals(listOf(Reason.DOWNGRADED, Reason.DOWNGRADED), t.saw.refused)
    }

    /** An envelope that came within the day, and that the app then failed on, isn't a downgrade once it is tried again after it. */
    @Test
    fun whatWaitedHereIsJudgedByWhenItCame() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        t.a.login()
        val known = bothPublish(t)
        val old = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId)!!.pqAt) + minute.toULong()
        val record = fromB(t, known, 1UL, old)
        ahead = day - minute
        t.a.listener = object : ClientListener {
            override suspend fun delivered(delivery: Delivery): Unit = throw IllegalStateException("the app can't act on it now")
        }
        assertFailsWith<IllegalStateException> { t.a.receive(record) }
        t.a.listener = t.saw
        ahead = 3 * day
        t.a.retryPending()
        assertEquals(1, t.saw.delivered.size, t.saw.refused.toString())
        // One that comes only now is.
        t.a.receive(fromB(t, known, 2UL, old))
        assertEquals(listOf(Reason.DOWNGRADED), t.saw.refused)
    }

    /** A wall clock set back leaves a record in the future: the record comes down to the clock, and the day counts from there. */
    @Test
    fun aRecordAheadOfTheClockIsLoweredToIt() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        t.a.login()
        val known = bothPublish(t)
        val old = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId)!!.pqAt) + minute.toULong()
        val noted = stored(t).getValue(t.b.deviceId).second
        val hour = 60 * minute

        ahead = -hour
        t.a.receive(fromB(t, known, 1UL, old))
        assertEquals(1, t.saw.delivered.size, t.saw.refused.toString())
        val lowered = stored(t).getValue(t.b.deviceId).second
        assertTrue(lowered in (noted - hour - minute)..(noted - hour + minute), "lowered to the clock: $noted, $lowered")

        // The day ends a day after the lowered record, an hour before the first one would have ended it.
        ahead = -hour + day + minute
        t.a.receive(fromB(t, known, 2UL, old))
        assertEquals(listOf(Reason.DOWNGRADED), t.saw.refused)
        assertEquals(lowered, stored(t).getValue(t.b.deviceId).second, "and stays where it was lowered to")
    }

    /**
     * The processes of a device share its records, and one can hold more of the log than another.
     * Once B's phone was removed and added again, it has two: for the entry this process knows, and
     * for the one another process has read. Neither takes the other's place, so each process ends
     * B's day by its own clock.
     */
    @Test
    fun eachEntryKeepsItsOwnRecord() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        t.a.login()
        // As from processes that read further, and from one that noted an entry this log is past.
        val others = listOf(Triple(t.b.deviceId, 1L, 11_111L), Triple(t.b.deviceId, 99L, 12_345L))
        t.storage.write(Names.pqSince(t.circle), encode {
            u8(1)
            for ((id, seq, at) in others) {
                bytes(id)
                u64(seq.toULong())
                u64(at.toULong())
            }
        })
        val known = bothPublish(t)
        val records = records(t)
        assertEquals(others, records.filter { it.first == t.b.deviceId && it.second != 3L }, "the others' records stand")
        val noted = records.single { it.first == t.b.deviceId && it.second == 3L }.third
        assertTrue(noted in (wall() - minute)..wall(), "and this process notes the entry it holds beside them")
        assertEquals(2L, records.single { it.first == t.a.keys.deviceId }.second)
        assertEquals(4, records.size)

        // So B's day ends by A's own clock, whatever time the server signs B.
        val old = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId)!!.pqAt) + minute.toULong()
        t.a.receive(fromB(t, known, 1UL, old))
        assertEquals(1, t.saw.delivered.size, t.saw.refused.toString())
        ahead = day + minute
        t.a.receive(fromB(t, known, 2UL, old))
        assertEquals(listOf(Reason.DOWNGRADED), t.saw.refused)
        assertEquals(records, records(t))
    }
}
