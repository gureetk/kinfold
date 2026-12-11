// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.attempt
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.rekey
import ca.gureet.kinfold.core.client.setOptions
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.Volatile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Post-quantum encryption with a real server (PROTOCOL.md §4.4 to §4.6, §6.4); only on the JVM.
 * Its platform has no X-Wing, so the phones that have one use [TestXWingCrypto], a stand-in with
 * X-Wing's sizes, and the server checks what they publish and send as it would a phone's.
 *
 * A and B have X-Wing and C doesn't: A's envelopes are wrapped to B with suite 0x0002 and to C
 * with 0x0001, and the family can't be locked to post-quantum while C is classical. C's system
 * gains X-Wing, as with an update: on its next start C makes a bundle with an X-Wing key at once,
 * and A's envelopes to C turn to X-Wing too. A locks the family and starts a new epoch. Then B's
 * system loses X-Wing: B says so, and makes no new bundle without an X-Wing key.
 *
 * A device with an X-Wing key that the server won't take into the family's log isn't "on": every
 * sender still wraps to it with suite 0x0001. It says it is starting, tells its person once when
 * a day has gone by, and is on once the key is in the log.
 */
class PostQuantumServerTest {
    private class Inbox : ClientListener {
        val got = ArrayList<Json.Obj>()
        val failures = ArrayList<Throwable>()

        override suspend fun delivered(delivery: Delivery) {
            got.add(delivery.payload)
        }

        override suspend fun failed(what: String, error: Throwable) {
            failures.add(error)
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

    /** Turns away each `UPDATE_KEY` its device posts while [refuse] is set, as a server that won't take a new key would. */
    private class Refusing(private val inner: Transport) : Transport by inner {
        @Volatile
        var refuse = true
        var refused = 0

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val body = request.body
            if (refuse && request.method == "POST" && request.url.endsWith("/log") && body != null && isUpdateKey(body)) {
                refused++
                return HttpResponse(422, mapOf("Content-Type" to "application/json"), "{\"error\":\"bad_entry\",\"message\":\"refused\"}".encodeToByteArray())
            }
            return inner.exchange(request)
        }

        private fun isUpdateKey(entry: ByteArray): Boolean = attempt { LogEntry.parse(entry).header.typeCode == EntryType.UPDATE_KEY.code }.getOrDefault(false)
    }

    /** Counts what the client tells its app about the key it couldn't publish. */
    private class Watching : ClientListener {
        var told = 0
        val failures = ArrayList<Throwable>()

        override suspend fun keyNotPublished() {
            told++
        }

        override suspend fun failed(what: String, error: Throwable) {
            failures.add(error)
        }
    }

    @Test
    fun aKeyTheServerRefusesIsNotOn() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { refused(server.transport, admin) } }
    }

    private suspend fun CoroutineScope.refused(transport: Transport, admin: (List<String>) -> String) {
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val aTransport = Recording(transport)
        val a = Client.setUp(Primitives(TestXWingCrypto(platformCrypto())), aTransport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val cStorage = MemoryStorage()
        val c = joined(Primitives(ClassicalCrypto(platformCrypto())), transport, a, circle, "C", cStorage)
        assertEquals(PostQuantum.UNSUPPORTED, c.postQuantum())

        // C's system gains X-Wing, but the server turns away the UPDATE_KEY that would publish it.
        // C's own clock is moved by [skew], to pass a day without waiting.
        val refusing = Refusing(transport)
        var skew = 0L
        suspend fun load() = Client.load(Primitives(TestXWingCrypto(platformCrypto())), refusing, cStorage) { wallMillis() + skew }
        val saw = Watching()
        val c2 = assertNotNull(load())
        c2.listener = saw
        c2.start()
        assertEquals(PostQuantum.STARTING, c2.postQuantum())
        val first = c2.renewKeys()
        assertTrue(first.rotated)
        assertEquals(0, first.published)
        assertEquals(1, refusing.refused)
        assertEquals(422, assertIs<ApiException>(saw.failures.single()).status)
        assertTrue(c2.keys.bundle.pq, "it holds an X-Wing key...")
        assertEquals(PostQuantum.STARTING, c2.postQuantum(), "...which no log holds, so it isn't on")
        assertFalse(c2.state(circle)!!.device(c2.keys.deviceId)!!.pq)

        // Every sender still wraps to it with suite 0x0001, since the log holds its old bundle.
        a.sync(circle)
        a.send(circle, a.checkIn("held"))
        assertEquals(Protocol.SUITE, suites(aTransport.posted.last()).getValue(c2.keys.deviceId))

        // Nothing is said within the day, however many rounds there are.
        skew = DAY_MS - 600_000
        c2.renewKeys()
        assertEquals(0, saw.told)
        assertEquals(PostQuantum.STARTING, c2.postQuantum())

        // A day after the first round that failed, the person is told, once.
        skew = DAY_MS
        c2.renewKeys()
        assertEquals(1, saw.told)
        skew = 3 * DAY_MS
        c2.renewKeys()
        assertEquals(1, saw.told)

        // After a restart it is still once, and still not on.
        val c3 = assertNotNull(load())
        val again = Watching()
        c3.listener = again
        c3.start()
        assertEquals(PostQuantum.STARTING, c3.postQuantum())
        c3.renewKeys()
        assertEquals(0, again.told)
        assertEquals(2, refusing.refused, "the restarted device tried again")

        // The server takes the key: it is on, and the person isn't told again.
        refusing.refuse = false
        val published = c3.renewKeys(force = true)
        assertEquals(1, published.published)
        assertEquals(PostQuantum.ON, c3.postQuantum())
        assertEquals(0, again.told)
        a.sync(circle)
        assertTrue(a.state(circle)!!.device(c3.keys.deviceId)!!.pq)
        a.send(circle, a.checkIn("taken"))
        assertEquals(Protocol.SUITE_XWING, suites(aTransport.posted.last()).getValue(c3.keys.deviceId))

        // The key being in the log ended that stretch: a new one that fails is counted from its own start.
        refusing.refuse = true
        assertTrue(c3.renewKeys(force = true).rotated)
        assertEquals(PostQuantum.STARTING, c3.postQuantum(), "the new bundle isn't in the log")
        skew += DAY_MS - 600_000
        c3.renewKeys()
        assertEquals(0, again.told)
        skew += 600_000
        c3.renewKeys()
        assertEquals(1, again.told)
    }

    @Test
    fun aFamilyGoesPostQuantum() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { run(server.transport, admin) } }
    }

    private suspend fun CoroutineScope.run(transport: Transport, admin: (List<String>) -> String) {
        val pq = Primitives(TestXWingCrypto(platformCrypto()))
        val classical = Primitives(ClassicalCrypto(platformCrypto()))
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val aTransport = Recording(transport)
        val a = Client.setUp(pq, aTransport, MemoryStorage(), code)
        assertTrue(a.keys.bundle.pq, "a device that passes the self-test publishes an X-Wing key from the start")
        assertEquals(PostQuantum.ON, a.postQuantum())
        val circle = a.createCircle("Home")
        val bStorage = MemoryStorage()
        val b = joined(pq, transport, a, circle, "B", bStorage)
        val cStorage = MemoryStorage()
        val c = joined(classical, transport, a, circle, "C", cStorage)
        assertFalse(c.keys.bundle.pq)
        assertEquals(PostQuantum.UNSUPPORTED, c.postQuantum())
        assertFalse(c.renewKeys().rotated, "a classical device has nothing to gain")

        // Each wrap has the suite its recipient's bundle allows (§4.6), and everyone reads it.
        val bInbox = Inbox().also { b.listener = it }
        val cInbox = Inbox().also { c.listener = it }
        a.sync(circle)
        a.send(circle, a.checkIn("mixed"))
        assertEquals(mapOf(b.keys.deviceId to Protocol.SUITE_XWING, c.keys.deviceId to Protocol.SUITE), suites(aTransport.posted.last()))
        assertTrue(waitFor(b, bInbox) { it.string("note") == "mixed" })
        assertTrue(waitFor(c, cInbox) { it.string("note") == "mixed" })

        // A family can't be locked to post-quantum while one of its devices is classical (§6.4).
        assertFails { a.setOptions(circle, Options.PQ_ONLY) }
        assertEquals(0L, a.state(circle)!!.options)

        // C's system gains X-Wing. On its next start C makes a bundle with an X-Wing key at once
        // (§4.5), and once only; A's next envelope is wrapped to it with X-Wing.
        val c2 = assertNotNull(Client.load(Primitives(TestXWingCrypto(platformCrypto())), transport, cStorage))
        c2.listener = cInbox
        c2.start()
        assertEquals(PostQuantum.STARTING, c2.postQuantum())
        val gained = c2.renewKeys()
        assertTrue(gained.rotated)
        assertEquals(1, gained.published)
        assertTrue(c2.keys.bundle.pq)
        assertEquals(PostQuantum.ON, c2.postQuantum())
        assertFalse(c2.renewKeys().rotated, "nothing more to gain")
        a.sync(circle)
        assertTrue(a.state(circle)!!.device(c2.keys.deviceId)!!.pq)
        a.send(circle, a.checkIn("gained"))
        assertEquals(setOf(Protocol.SUITE_XWING), suites(aTransport.posted.last()).values.toSet())
        assertTrue(waitFor(c2, cInbox) { it.string("note") == "gained" })

        // Now A locks the family. The next secret mustn't travel under X25519 alone, so a new
        // epoch is due; A starts it, and everyone reads what comes under it.
        a.setOptions(circle, Options.PQ_ONLY)
        assertTrue(a.state(circle)!!.rekeyPending)
        val epoch = a.state(circle)!!.epoch
        assertTrue(a.rekey(circle))
        assertEquals(epoch + 1, a.state(circle)!!.epoch)
        a.send(circle, a.checkIn("locked"))
        assertTrue(waitFor(b, bInbox) { it.string("note") == "locked" })
        assertTrue(waitFor(c2, cInbox) { it.string("note") == "locked" })
        assertTrue(epoch + 1 in c2.secrets(circle))

        // B's system loses X-Wing. B keeps its keys and its bundle, says it has lost post-quantum
        // encryption, and makes no bundle without an X-Wing key: it has to be removed and added
        // again.
        val b2 = assertNotNull(Client.load(classical, transport, bStorage))
        val b2Inbox = Inbox().also { b2.listener = it }
        b2.start()
        assertEquals(PostQuantum.LOST, b2.postQuantum())
        val stuck = b2.renewKeys(force = true)
        assertFalse(stuck.rotated)
        assertEquals(b.keys.keyId, b2.keys.keyId)
        assertIs<PostQuantumLostException>(b2Inbox.failures.single())
    }

    private fun suites(envelope: Envelope): Map<Bytes, Int> = envelope.recipients.associate { it.id to it.suite }

    private fun Client.checkIn(note: String): Json.Obj = Payloads.checkIn(clock.now(), 435_000_000, -805_000_000, 10, note)

    private suspend fun waitFor(c: Client, inbox: Inbox, match: (Json.Obj) -> Boolean): Boolean {
        withTimeout(WAIT_MS) {
            while (inbox.got.none(match)) if (c.fetchInbox() == 0) delay(200)
        }
        return true
    }

    private suspend fun CoroutineScope.joined(p: Primitives, transport: Transport, a: Client, circle: Bytes, name: String, storage: Storage): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, storage, invite)
        val joining = async { d.join(invite, name, timeoutMs = 60_000) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        a.admit(pending, asks.single())
        assertEquals(circle, joining.await().circleId)
        return d
    }

    private companion object {
        const val WAIT_MS = 30_000L
        const val DAY_MS = 86_400_000L
    }
}
