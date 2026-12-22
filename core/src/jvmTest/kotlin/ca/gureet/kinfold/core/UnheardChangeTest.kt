// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.FormerDevice
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A server that hides a removal from B's phone (PROTOCOL.md §7.6): B goes on sending to C, whom A
 * removed, on the head it knows. A phone that knows of the removal opens what B sends, and names B
 * once the removal has stood in its own log for more than a day by its own clock.
 */
class UnheardChangeTest {
    private val p = Primitives(platformCrypto())

    /** How far the test has moved A's wall clock. */
    private var ahead = 0L
    private val wall = { System.currentTimeMillis() + ahead }

    private val day = Envelopes.UNHEARD_AFTER_MS.toLong()
    private val minute = 60_000L

    /** One telling: whose device, the devices it still sends to, and those it doesn't. */
    private data class Told(val sender: Bytes, val goes: List<Pair<Bytes, DeviceKind>>, val misses: List<Bytes>)

    private class Hears : ClientListener {
        val unheard = ArrayList<Told>()
        val leftOut = ArrayList<List<Bytes>>()
        val refused = ArrayList<Reason>()
        var delivered = 0
        var broken = false

        override suspend fun delivered(delivery: Delivery) {
            check(!broken) { "the app can't act on it now" }
            delivered++
        }

        override suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device?) {
            refused.add(reason)
        }

        override suspend fun unheard(circleId: Bytes, sender: Device, goes: List<FormerDevice>, misses: List<Device>) {
            unheard.add(Told(sender.id, goes.map { it.id to it.kind }, misses.map { it.id }))
        }

        override suspend fun leftOut(circleId: Bytes, sender: Device, devices: List<Device>) {
            leftOut.add(devices.map { it.id })
        }
    }

    private var seq = 0UL

    /** B's heartbeat as B seals it when the family is [known] to it: on that head, to everyone in it but [but]. */
    private suspend fun fromB(t: Two, known: CircleState, but: Set<Bytes> = emptySet(), sentAt: ULong = t.a.clock.now(), to: Client = t.a): ByteArray {
        val env = Envelope.seal(
            p, t.b.signing,
            EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, ++seq, sentAt, 3_600L, known.head),
            Envelopes.circleRecipients(known, t.b.deviceId).filter { it.id !in but },
            Payloads.heartbeat(sentAt, emptyList()).encode(),
            known.device(t.b.deviceId)!!.pq,
        )
        return encode {
            u64(sentAt)
            bytes(Envelope.copyFor(env, to.keys.deviceId)!!)
        }
    }

    private class World(val t: Two, val c: DeviceKeys, val hears: Hears)

    /** A, B and C, with C's phone in A's log for a day already. */
    private suspend fun three(): World {
        val t = two(p, wall = wall)
        t.a.login()
        val c = third(p, t)
        ahead += 2 * day
        return World(t, c, Hears().also { t.a.listener = it })
    }

    @Test
    fun aRemovalHeldBackFromASenderIsToldWithinADay() = runBlocking<Unit> {
        val w = three()
        val t = w.t
        val known = t.a.state(t.circle)!!
        t.a.receive(fromB(t, known))
        t.a.removeMember(t.circle, w.c.accountId)
        val removed = ahead

        // What B sent before it could know, and what an honest server stored before the removal, comes within the day.
        t.a.receive(fromB(t, known))
        ahead = removed + day - minute
        t.a.receive(fromB(t, known))
        assertEquals(3, w.hears.delivered, w.hears.refused.toString())
        assertEquals(emptyList(), w.hears.unheard)

        // A day on by A's own clock. The server signs B whatever time it likes: B's `sent_at` plays no part.
        ahead = removed + day + minute
        t.a.receive(fromB(t, known, sentAt = t.a.clock.now() - minute.toULong()))
        assertEquals(4, w.hears.delivered, "it is still opened")
        assertEquals(listOf(Told(t.b.deviceId, listOf(w.c.deviceId to DeviceKind.PHONE), emptyList())), w.hears.unheard)

        // On the head B should know, there is nothing to tell.
        t.a.receive(fromB(t, t.a.state(t.circle)!!))
        assertEquals(1, w.hears.unheard.size)
        assertEquals(emptyList(), w.hears.leftOut)
    }

    @Test
    fun aDeviceThatGetsNothingIsNamedToo() = runBlocking<Unit> {
        val w = three()
        val t = w.t
        val known = t.a.state(t.circle)!!
        val d = third(p, t)
        t.a.removeMember(t.circle, w.c.accountId)
        ahead += day + minute
        t.a.receive(fromB(t, known))
        assertEquals(listOf(Told(t.b.deviceId, listOf(w.c.deviceId to DeviceKind.PHONE), listOf(d.deviceId))), w.hears.unheard)
    }

    /** The records are kept: an app that starts again doesn't start the day again. A clock set back starts it from there. */
    @Test
    fun theDayGoesOnAcrossARestart() = runBlocking<Unit> {
        val w = three()
        val t = w.t
        val known = t.a.state(t.circle)!!
        t.a.removeMember(t.circle, w.c.accountId)
        val removed = ahead
        suspend fun again(): Hears {
            val a = assertNotNull(Client.load(p, t.server, t.storage, wall = wall))
            val hears = Hears()
            a.listener = hears
            a.receive(fromB(t, known, to = a))
            assertEquals(1, hears.delivered, hears.refused.toString())
            return hears
        }
        ahead = removed + day - minute
        assertEquals(0, again().unheard.size)
        ahead = removed + day + minute
        assertEquals(1, again().unheard.size)
        ahead = removed - 5 * day
        assertEquals(0, again().unheard.size)
        ahead = removed - 4 * day + minute
        assertEquals(1, again().unheard.size)
    }

    /** An envelope that came within the day and that the app then failed on is judged by when it came. */
    @Test
    fun whatWaitedHereIsJudgedByWhenItCame() = runBlocking<Unit> {
        val w = three()
        val t = w.t
        val known = t.a.state(t.circle)!!
        t.a.removeMember(t.circle, w.c.accountId)
        ahead += day - minute
        w.hears.broken = true
        assertFailsWith<IllegalStateException> { t.a.receive(fromB(t, known)) }
        w.hears.broken = false
        ahead += 3 * day
        t.a.retryPending()
        assertEquals(1, w.hears.delivered)
        assertEquals(emptyList(), w.hears.unheard)
    }

    /** B names everyone but C, on the log that has C: no honest server takes that, and A says so. */
    @Test
    fun aSenderThatLeavesSomeoneOutIsNamed() = runBlocking<Unit> {
        val w = three()
        val t = w.t
        t.a.receive(fromB(t, t.a.state(t.circle)!!, but = setOf(w.c.deviceId)))
        assertEquals(1, w.hears.delivered)
        assertEquals(listOf(listOf(w.c.deviceId)), w.hears.leftOut)
        assertEquals(emptyList(), w.hears.unheard)
    }

    /** The records go with the circle. */
    @Test
    fun theRecordsGoWithTheCircle() = runBlocking<Unit> {
        val w = three()
        assertTrue(w.t.storage.read(Names.changesSeen(w.t.circle))!!.size > 1)
        w.t.a.dropCircle(w.t.circle)
        assertNull(w.t.storage.read(Names.changesSeen(w.t.circle)))
    }
}
