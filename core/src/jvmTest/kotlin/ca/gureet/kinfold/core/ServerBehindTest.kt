// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * What a phone notices over time: a server that serves less of a family's log than the phone
 * verified (PROTOCOL.md §6.7), told after a day by the phone's own clock, and a member's device
 * whose messages fail by its own doing (§7.6).
 */
class ServerBehindTest {
    private val p = Primitives(platformCrypto())

    /** How far the test has moved A's wall clock. */
    private var ahead = 0L
    private val wall = { System.currentTimeMillis() + ahead }
    private val day = 86_400_000L
    private val minute = 60_000L

    private class Hears : ClientListener {
        var behind = 0
        val refused = ArrayList<Reason>()
        val unreadable = ArrayList<Pair<Bytes, ULong>>()

        override suspend fun serverBehind(circleId: Bytes) {
            behind++
        }

        override suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device?) {
            refused.add(reason)
        }

        override suspend fun unreadable(circleId: Bytes, sender: Device, seq: ULong) {
            unreadable.add(sender.id to seq)
        }
    }

    private suspend fun behind(a: Client, t: Two) {
        assertFailsWith<ClientException> { a.sync(t.circle) }
    }

    @Test
    fun aShorterLogIsToldAfterADay() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        t.a.login()
        val hears = Hears().also { t.a.listener = it }
        val head = t.a.state(t.circle)!!.head
        t.server.serve = 1
        // However the server moves its time: only this phone's own clock counts.
        t.server.skew = 40 * day
        behind(t.a, t)
        ahead += day - minute
        behind(t.a, t)
        assertEquals(0, hears.behind)
        ahead += 2 * minute
        behind(t.a, t)
        assertEquals(1, hears.behind)

        // Once for as long as it lasts, across a restart, and the phone keeps its log and sends by it.
        val again = assertNotNull(Client.load(p, t.server, t.storage, wall = wall)).also { it.listener = hears }
        ahead += 3 * day
        behind(again, t)
        assertEquals(1, hears.behind)
        assertEquals(head, again.state(t.circle)!!.head)
        assertNotNull(again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())))
        assertEquals(head, Envelope.parse(t.server.uploads.last()).header.logHead)

        // The log is back: the next time starts a day of its own.
        t.server.serve = null
        again.sync(t.circle)
        assertNull(t.storage.read(Names.behind(t.circle)))
        t.server.serve = 1
        behind(again, t)
        ahead += day - minute
        behind(again, t)
        assertEquals(1, hears.behind)
        ahead += 2 * minute
        behind(again, t)
        assertEquals(2, hears.behind)
    }

    /** A clock that was set back starts the day from there, and a server that catches up in between ends it. */
    @Test
    fun aDayOfItsOwn() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        t.a.login()
        val hears = Hears().also { t.a.listener = it }
        t.server.serve = 1
        behind(t.a, t)
        ahead -= 10 * day
        behind(t.a, t)
        ahead += day - minute
        behind(t.a, t)
        t.server.serve = null
        t.a.sync(t.circle)
        t.server.serve = 1
        ahead += 2 * minute
        behind(t.a, t)
        assertEquals(0, hears.behind)
        ahead += day
        behind(t.a, t)
        assertEquals(1, hears.behind)
    }

    /** B sends what it may not, what can't be read, and a body the server changed: only the first two are its own doing. */
    @Test
    fun whatFailsByItsSendersDoing() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        t.a.login()
        val hears = Hears().also { t.a.listener = it }
        val st = t.a.state(t.circle)!!
        suspend fun fromB(seq: ULong, payload: ByteArray, change: (ByteArray) -> Unit = {}) {
            val now = t.a.clock.now()
            val env = Envelope.seal(
                p, t.b.signing, EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, seq, now, 3_600L, st.head),
                Envelopes.circleRecipients(st, t.b.deviceId), payload, st.device(t.b.deviceId)!!.pq,
            )
            t.a.receive(
                encode {
                    u64(now)
                    bytes(Envelope.copyFor(env, t.a.keys.deviceId)!!.also(change))
                },
            )
        }
        val beat = Payloads.heartbeat(t.a.clock.now(), emptyList()).encode()
        fromB(1UL, "not a payload".encodeToByteArray())
        fromB(2UL, """{"t":"sig","k":"live_req"}""".encodeToByteArray())
        fromB(3UL, beat) { it[it.size - 1] = (it.last().toInt() xor 1).toByte() }
        fromB(4UL, beat)
        fromB(4UL, beat)
        assertEquals(listOf(Reason.BAD_PAYLOAD, Reason.NOT_ALLOWED, Reason.BAD_WRAP_BODY, Reason.REPLAY), hears.refused)
        assertEquals(listOf(t.b.deviceId to 1UL, t.b.deviceId to 2UL), hears.unreadable)
    }
}
