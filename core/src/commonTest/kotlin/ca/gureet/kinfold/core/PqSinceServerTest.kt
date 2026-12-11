// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A receiving phone's own record of when its X-Wing key entered its log (PROTOCOL.md §7.6), with a
 * real server; only on the JVM, whose phones use [TestXWingCrypto]. A device's `pq_at` is the
 * trusted time of whichever device wrote the entry, which a server can push forward, so the phone
 * also keeps the time by its own clock and measures its day of grace from the earlier of the two.
 */
class PqSinceServerTest {
    private class Inbox : ClientListener {
        val got = ArrayList<Json.Obj>()
        val refused = ArrayList<Reason>()
        val from = ArrayList<Device?>()

        override suspend fun delivered(delivery: Delivery) {
            got.add(delivery.payload)
        }

        override suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device?) {
            refused.add(reason)
            from.add(sender)
        }
    }

    /** Keeps each envelope its device posts. */
    private class Recording(private val inner: Transport) : Transport by inner {
        val posted = ArrayList<Envelope>()

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            if (request.method == "POST" && request.url.endsWith("/envelopes")) request.body?.let { posted.add(Envelope.parse(it)) }
            return inner.exchange(request)
        }
    }

    @Test
    fun aReceiverJudgesByItsOwnRecord() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { run(server.transport, admin) } }
    }

    /**
     * A has X-Wing and R doesn't yet. A sends R a check-in, with suite 0x0001 as the log asks, on a
     * head where R has no X-Wing key; the server keeps it for R. R's system gains X-Wing and R
     * publishes its key: its record of when that entry reached its log appears beside it. Then
     * R's record says the key reached its log two days before the entry's `created_at`, as when a
     * server had pushed the trusted time the entry was dated by two days ahead. Judged by `pq_at`
     * alone, A's check-in was sent before R had its key, inside the day of grace. Judged by the
     * record, it was sent two days after, so R refuses it as `downgraded`, naming A's phone.
     */
    private suspend fun CoroutineScope.run(transport: Transport, admin: (List<String>) -> String) {
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val aTransport = Recording(transport)
        val a = Client.setUp(Primitives(TestXWingCrypto(platformCrypto())), aTransport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val rStorage = MemoryStorage()
        val r = joined(Primitives(ClassicalCrypto(platformCrypto())), transport, a, circle, rStorage)
        a.sync(circle)
        a.send(circle, Payloads.checkIn(a.clock.now(), 435_000_000, -805_000_000, 10, "before"))
        val sent = aTransport.posted.last()
        assertEquals(Protocol.SUITE, sent.recipients.single { it.id == r.keys.deviceId }.suite)
        assertNull(records(rStorage, circle)[r.keys.deviceId], "no record for R before it has an X-Wing key")

        // R gains X-Wing; its record appears as its UPDATE_KEY enters its verified log.
        val gaining = assertNotNull(Client.load(Primitives(TestXWingCrypto(platformCrypto())), transport, rStorage))
        gaining.start()
        val wallBefore = wallMillis().toULong()
        val gained = gaining.renewKeys()
        val wallAfter = wallMillis().toULong()
        assertTrue(gained.rotated)
        assertEquals(1, gained.published)
        val me = assertNotNull(gaining.state(circle)!!.device(r.keys.deviceId))
        assertTrue(me.pq)
        val pqSeq = assertNotNull(me.pqSeq)
        val pqAt = assertNotNull(me.pqAt)
        val (seq, at) = assertNotNull(records(rStorage, circle)[r.keys.deviceId], "the record appears")
        assertEquals(pqSeq, seq, "it is for the entry that gave R its X-Wing key")
        assertTrue(at in wallBefore..wallAfter, "by R's own clock, when that entry reached its log")

        // By pq_at alone, A's check-in is inside the day of grace.
        val st = gaining.state(circle)!!
        val headSeq = assertNotNull(st.seqOf(sent.header.logHead))
        assertTrue(headSeq < pqSeq)
        val sender = assertNotNull(st.device(a.keys.deviceId))
        assertNull(Envelopes.suiteRefusal(Protocol.SUITE, sender, me, sent.header.sentAt, headSeq, null))

        // R's record says two days before pq_at; R judges by it.
        val earlier = pqAt - 2UL * 86_400_000UL
        val moved = records(rStorage, circle) + (r.keys.deviceId to (seq to earlier))
        rStorage.write(Names.pqSince(circle), encode {
            u8(1)
            for ((id, record) in moved.entries.sortedBy { it.key }) {
                bytes(id)
                u64(record.first.toULong())
                u64(record.second)
            }
        })
        assertEquals(Reason.DOWNGRADED, Envelopes.suiteRefusal(Protocol.SUITE, sender, me, sent.header.sentAt, headSeq, earlier))
        val receiving = assertNotNull(Client.load(Primitives(TestXWingCrypto(platformCrypto())), transport, rStorage))
        val inbox = Inbox()
        receiving.listener = inbox
        receiving.start()
        withTimeout(WAIT_MS) { while (inbox.refused.isEmpty() && inbox.got.isEmpty()) if (receiving.fetchInbox() == 0) delay(200) }
        assertEquals(listOf(Reason.DOWNGRADED), inbox.refused)
        assertEquals(a.keys.deviceId, inbox.from.single()?.id, "naming A's phone")
        assertTrue(inbox.got.none { it.string("note") == "before" })
        // The record stands: a later look at the log doesn't move it.
        receiving.sync(circle)
        assertEquals(earlier, records(rStorage, circle)[r.keys.deviceId]?.second)
    }

    /**
     * The records a phone keeps for [circle], as it stores them: one for each device with an
     * X-Wing key, by device ID, with the `seq` of the entry that gave the device its key and the
     * phone's own wall-clock time when that entry first stood in its verified log.
     */
    private fun records(storage: Storage, circle: Bytes): Map<Bytes, Pair<Long, ULong>> {
        val raw = storage.read(Names.pqSince(circle)) ?: return emptyMap()
        return readAll(raw) {
            assertEquals(1, u8(), "the version of the records")
            val out = HashMap<Bytes, Pair<Long, ULong>>()
            repeat((raw.size - 1) / 32) { out[Bytes.of(bytes(16))] = u64().toLong() to u64() }
            out
        }
    }

    private suspend fun CoroutineScope.joined(p: Primitives, transport: Transport, a: Client, circle: Bytes, storage: Storage): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, storage, invite)
        val joining = async { d.join(invite, "R", timeoutMs = 60_000) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        // The family requires post-quantum encryption from its founding: A lets R in as an admin would.
        a.admit(pending, asks.single(), allowOlder = true)
        assertEquals(circle, joining.await().circleId)
        return d
    }

    private companion object {
        const val WAIT_MS = 30_000L
    }
}
