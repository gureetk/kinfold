// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyEvents
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.app.LogLines
import ca.gureet.kinfold.core.app.Reach
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A phone in the family sends with X25519 alone when the log says both devices have X-Wing keys
 * (PROTOCOL.md §7.6 `downgraded`): the receiving phone refuses it, names the sender, and tells
 * its person at most once a day for that device.
 */
class DowngradeAlertTest {
    private val p = Primitives(platformCrypto())

    private class Host(private val c: Client, override val storage: Storage) : FamilyHost {
        /** How far the family's clock is ahead of the client's, as trusted time that a server pushed on. */
        var ahead = 0UL
        val lines = ArrayList<String>()

        override suspend fun client(): Client = c

        override fun hasDevice(): Boolean = true

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            lines.add(LogLines.format(now(), event, fields))
        }

        override fun now(): ULong = c.clock.now() + ahead

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private class Hooks : FamilyHooks {
        val shown = ArrayList<Alert>()

        override fun sharing(): Boolean = false

        override fun live(forMs: Long, everyMs: Long) {}

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun alert(alert: Alert) {
            shown.add(alert)
        }

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {}
    }

    /** An X-Wing public key from the vectors: the receiver never opens a body sealed to it here. */
    private fun xwingPub(person: String, device: String): ByteArray =
        Vectors.group("identities").getAsJsonObject(person).getAsJsonObject("devices").getAsJsonObject(device)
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

    /** A circle envelope from B to A on A's head, as the server delivers it, sealed with suite 0x0001 for A, and for [other] if there is one. */
    private suspend fun fromB(t: Two, seq: ULong, payload: Json.Obj, other: Device? = null): ByteArray {
        val st = t.a.state(t.circle)!!
        val now = t.a.clock.now()
        val env = Envelope.seal(
            p, t.b.signing,
            EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, seq, now, 3_600L, st.head),
            listOfNotNull(st.device(t.a.keys.deviceId)!!, other),
            payload.encode(),
            senderPq = false, // as a sender whose log never showed it its own X-Wing key would
        )
        assertTrue(Envelope.parse(env).recipients.all { it.suite == Protocol.SUITE })
        return encode {
            u64(now)
            bytes(Envelope.copyFor(env, t.a.keys.deviceId)!!)
        }
    }

    /** B's tablet with an X-Wing key, and the `ADD_DEVICE` by which B's phone adds it to A's log. */
    private suspend fun tablet(t: Two): Pair<DeviceKeys, ByteArray> {
        val st = t.a.state(t.circle)!!
        val now = t.a.clock.now()
        val keys = DeviceKeys.create(p, DeviceKind.TABLET, now, t.ik)
        val b = keys.bundle
        val bundle = KeyBundle.sign(p, keys.signing, keys.accountId, b.dekPub.toByteArray(), b.notBefore, b.notAfter, b.protoMax, b.features, xwingPub("nora", "tablet"))
        val header = EntryHeader(Protocol.VERSION, Protocol.SUITE, EntryType.ADD_DEVICE.code, t.circle, (st.seq + 1).toULong(), st.head, now, t.b.deviceId, st.epoch)
        return keys to LogEntry.build(p, t.b.signing, header, Body.AddDevice(keys.cert, bundle).encode())
    }

    /**
     * B's phone seals a sound copy for A, which has no X-Wing key, and one with X25519 alone for B's
     * own tablet, which has: the server needn't show that one to the tablet. A opens its own copy,
     * and tells its person of the other's, under the same limit as a copy it refused.
     */
    @Test
    fun anothersDowngradedCopyIsToldToo() = runBlocking<Unit> {
        val t = two(p)
        val host = Host(t.a, MemoryStorage())
        val family = Family(host)
        val hooks = Hooks()
        val events = FamilyEvents(family, host, hooks, Reach { "noon" })
        t.a.listener = object : ClientListener by events {
            override suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device?) {
                t.saw.refused(circleId, reason, sender)
                events.refused(circleId, reason, sender)
            }

            override suspend fun downgraded(circleId: Bytes, sender: Device, receivers: List<Device>) {
                t.saw.downgraded(circleId, sender, receivers)
                events.downgraded(circleId, sender, receivers)
            }

            override suspend fun delivered(delivery: Delivery) {
                t.saw.delivered(delivery)
                events.delivered(delivery)
            }
        }
        val (tablet, added) = tablet(t)
        t.server.entries.add(added)
        t.a.sync(t.circle)
        val classical = t.a.state(t.circle)!!.device(tablet.deviceId)!!
        assertTrue(classical.pq)

        // Before B's phone has an X-Wing key of its own, X25519 is the suite for every copy.
        t.a.receive(fromB(t, 1UL, Json.Obj(mapOf("t" to Json.Str("profile"), "name" to Json.Str("Bea"))), classical))
        assertEquals(1, t.saw.delivered.size, t.saw.refused.toString())
        assertTrue(t.saw.downgraded.isEmpty() && hooks.shown.isEmpty())

        t.server.entries.add(withXWing(t, t.b, xwingPub("nora", "phone")))
        t.a.sync(t.circle)
        val to = t.a.state(t.circle)!!.device(tablet.deviceId)!!
        t.a.receive(fromB(t, 2UL, Payloads.heartbeat(t.a.clock.now(), emptyList()), to))
        assertEquals(2, t.saw.delivered.size, "A opens its own copy: ${t.saw.refused}")
        assertEquals(listOf(t.b.deviceId to listOf(tablet.deviceId)), t.saw.downgraded)
        val told = hooks.shown.single()
        assertEquals(AlertKind.DOWNGRADED, told.kind)
        assertEquals("Bea's phone sent without post-quantum encryption", told.title)
        assertTrue("A message it sent to Bea's tablet wasn't protected against future quantum computers" in told.text, told.text)
        assertFalse("didn't open" in told.text, told.text)
        assertTrue("Your server may be keeping your family's changes from that device" in told.text, told.text)

        // Once a day for the device, however it is noticed: by another such envelope, or by a copy of its own that A refuses.
        t.a.receive(fromB(t, 3UL, Payloads.heartbeat(t.a.clock.now(), emptyList()), to))
        assertEquals(2, t.saw.downgraded.size)
        t.server.entries.add(withXWing(t, t.a.keys, xwingPub("theo", "phone")))
        t.a.sync(t.circle)
        t.a.receive(fromB(t, 4UL, Payloads.heartbeat(t.a.clock.now(), emptyList()), to))
        assertEquals(listOf(Reason.DOWNGRADED), t.saw.refused)
        assertEquals(3, t.saw.delivered.size)
        assertEquals(1, hooks.shown.size)
        val lines = host.lines.filter { "\"e\":\"downgraded\"" in it }
        assertEquals(listOf(true, false, false), lines.map { "\"told\":true" in it }, lines.joinToString("\n"))
        assertTrue(host.lines.none { "Bea" in it }, host.lines.joinToString("\n"))
    }

    @Test
    fun aDowngradedEnvelopeIsToldNamingItsSender() = runBlocking<Unit> {
        // The phone's own wall clock, which this test moves as time passing would.
        var wallAhead = 0L
        val t = two(p, wall = { System.currentTimeMillis() + wallAhead })
        val host = Host(t.a, MemoryStorage())
        val family = Family(host)
        val hooks = Hooks()
        val events = FamilyEvents(family, host, hooks, Reach { "noon" })
        val from = ArrayList<Device?>()
        t.a.listener = object : ClientListener by events {
            override suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device?) {
                t.saw.refused(circleId, reason, sender)
                events.refused(circleId, reason, sender)
            }
        }

        // B names its person, while neither phone has an X-Wing key: X25519 is the suite.
        t.a.receive(fromB(t, 1UL, Json.Obj(mapOf("t" to Json.Str("profile"), "name" to Json.Str("Bea")))))
        assertEquals("Bea", family.nameOf(t.b.accountId))

        // Both phones publish X-Wing keys, and A's log holds both.
        t.server.entries.add(withXWing(t, t.b, xwingPub("nora", "phone")))
        t.a.sync(t.circle)
        t.server.entries.add(withXWing(t, t.a.keys, xwingPub("theo", "phone")))
        t.a.sync(t.circle)
        val st = t.a.state(t.circle)!!
        assertTrue(st.device(t.a.keys.deviceId)!!.pq && st.device(t.b.deviceId)!!.pq)

        // B sends with X25519 on that head: refused, naming B's phone and its account.
        t.a.receive(fromB(t, 2UL, Payloads.heartbeat(t.a.clock.now(), emptyList())))
        assertEquals(listOf(Reason.DOWNGRADED), t.saw.refused)
        val sender = assertNotNull(t.saw.refusedFrom.single())
        assertEquals(t.b.deviceId, sender.id)
        assertEquals(t.b.accountId, sender.accountId)
        val told = hooks.shown.single()
        assertEquals(AlertKind.DOWNGRADED, told.kind)
        assertEquals(t.b.accountId, told.account)
        assertEquals("Bea's phone sent without post-quantum encryption", told.title)
        assertTrue("wasn't protected against future quantum computers" in told.text, told.text)

        // Again within the day: refused, and not told again.
        t.a.receive(fromB(t, 3UL, Payloads.heartbeat(t.a.clock.now(), emptyList())))
        assertEquals(listOf(Reason.DOWNGRADED, Reason.DOWNGRADED), t.saw.refused)
        assertEquals(1, hooks.shown.size)

        // The alert is in the list at once, with nothing else to refresh it.
        assertEquals(listOf(told.title), family.ui.value.alerts.map { it.title })

        // Trusted time pushed 40 days on, which a server can do with any answer: the day is counted
        // by the phone's own clock, so delivering the envelope again tells the person nothing new.
        host.ahead = 40UL * 86_400_000UL
        t.a.receive(fromB(t, 4UL, Payloads.heartbeat(t.a.clock.now(), emptyList())))
        assertEquals(1, hooks.shown.size)

        // A day later by the phone's own clock: told again. The first alert is still listed, though
        // by trusted time it is more than the 30 days old that the list keeps.
        wallAhead = Family.DOWNGRADED_EVERY_MS
        t.a.receive(fromB(t, 5UL, Payloads.heartbeat(t.a.clock.now(), emptyList())))
        assertEquals(2, hooks.shown.size)
        assertEquals(told.title, hooks.shown[1].title)
        assertEquals(told.tag, hooks.shown[1].tag, "the same device's notification")
        assertEquals(2, family.ui.value.alerts.size, "a server that pushes time on doesn't empty the list")

        // The clock set back behind the time that was kept: told again, not kept waiting until the clock passes it.
        wallAhead = 0L
        t.a.receive(fromB(t, 6UL, Payloads.heartbeat(t.a.clock.now(), emptyList())))
        assertEquals(3, hooks.shown.size)

        // The log says which device, never a name or what it sent.
        val lines = host.lines.filter { "\"e\":\"downgraded\"" in it }
        assertEquals(listOf(true, false, false, true, true), lines.map { "\"told\":true" in it }, lines.joinToString("\n"))
        assertTrue(host.lines.none { "Bea" in it || "\"hb\"" in it }, host.lines.joinToString("\n"))
    }
}
