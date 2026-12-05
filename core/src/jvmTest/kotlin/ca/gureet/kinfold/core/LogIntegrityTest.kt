// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.ForkedException
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.client.WebSocket
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.leave
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.setAdmin
import ca.gureet.kinfold.core.crypto.Label
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.SigningKey
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberTerms
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.Joining
import ca.gureet.kinfold.core.server.Login
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A server that lies about a circle's log, and a phone that must notice: a fork it hides from one
 * phone (PROTOCOL.md §7.7), a log shorter than the one the phone verified (§6.7), another circle's
 * log, and a log it reports but never serves.
 */
class LogIntegrityTest {
    private val p = Primitives(platformCrypto())

    /** What the client told its listener. */
    private class Seen : ClientListener {
        val refused = ArrayList<Reason>()
        val delivered = ArrayList<Delivery>()
        val differs = ArrayList<Device>()
        val failed = ArrayList<String>()
        val forked = ArrayList<Device>()

        override suspend fun delivered(delivery: Delivery) {
            delivered.add(delivery)
        }

        override suspend fun refused(circleId: Bytes?, reason: Reason) {
            refused.add(reason)
        }

        override suspend fun stateDiffers(circleId: Bytes, sender: Device) {
            differs.add(sender)
        }

        override suspend fun forked(circleId: Bytes, sender: Device) {
            forked.add(sender)
        }

        override suspend fun failed(what: String, error: Throwable) {
            failed.add("$what: $error")
        }
    }

    /**
     * A server as the client sees one, in memory, and free to lie: [serve] is how much of the log
     * it shows (null for all of it), and [logFor] the circle whose log it serves under any ID.
     */
    private class Server(private val p: Primitives, private val key: SigningKey) : Transport {
        val entries = ArrayList<ByteArray>()
        var circle: Bytes? = null
        var joinRequest: ByteArray? = null
        val uploads = ArrayList<ByteArray>()
        var serve: Int? = null

        /** How far the server's clock is from the true time, in milliseconds. */
        var skew = 0L

        /** Serves the log from the top whatever is asked, and reports one entry more than it has. */
        var teasing = false
        var logGets = 0

        override suspend fun connect(url: String, headers: Map<String, String>, pingIntervalMs: Long): WebSocket = throw TransportException("no stream here")

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val path = request.url.removePrefix(URL)
            val body = request.body ?: ByteArray(0)
            val now = (System.currentTimeMillis() + skew).toULong()
            return when {
                path == "/v1/auth/challenge" -> {
                    val device = Bytes.of(Base64Url.decode(assertNotNull(Json.parseObject(body, Json.Limits.MESSAGE)).string("device_id")!!)!!)
                    val challenge = p.random(32)
                    val expires = now + 60_000UL
                    val sig = p.sign(key, Label.AUTH_CHALLENGE, Login.challengeSigned(challenge, device, expires))
                    json("challenge" to str(challenge), "expires_at" to Json.Num(expires.toLong()), "challenge_sig" to str(sig))
                }
                path == "/v1/auth/session" -> json("token" to str(p.random(32)), "expires_at" to Json.Num((now + 3_600_000UL).toLong()))
                path == "/v1/circles" && request.method == "POST" -> {
                    entries.add(body)
                    circle = LogEntry.circleId(p, body)
                    json("circle_id" to str(circle!!.toByteArray()))
                }
                path.endsWith("/log") && request.method == "POST" -> {
                    entries.add(body)
                    json("seq" to Json.Num(entries.size - 1L), "head" to str(LogEntry.hash(p, body).toByteArray()))
                }
                // Any circle's log is the one circle's: the server swaps logs (C-3).
                path.contains("/log") && request.method == "GET" -> {
                    if (++logGets > 5_000) throw TransportException("the test has seen enough")
                    val shown = entries.take(serve ?: entries.size)
                    val after = if (teasing) -1 else Regex("after=(\\d+)").find(path)?.groupValues?.get(1)?.toInt() ?: -1
                    HttpResponse(
                        200,
                        mapOf(
                            "Kinfold-Time" to now.toString(),
                            "Kinfold-Seq" to (shown.size - (if (teasing) 0 else 1)).toString(),
                            "Kinfold-Head" to Base64Url.encode(LogEntry.hash(p, shown.last()).toByteArray()),
                        ),
                        frames(*shown.drop(after + 1).toTypedArray()),
                    )
                }
                path == "/v1/invites" -> json()
                path.endsWith("/requests") -> HttpResponse(200, emptyMap(), frames(assertNotNull(joinRequest)))
                path.endsWith("/result") -> HttpResponse(204, emptyMap(), ByteArray(0))
                path.endsWith("/envelopes") -> {
                    uploads.add(body)
                    json("received_at" to Json.Num(now.toLong()))
                }
                else -> HttpResponse(404, emptyMap(), Json.Obj(mapOf("error" to Json.Str("not_found"))).encode())
            }
        }

        private fun str(b: ByteArray) = Json.Str(Base64Url.encode(b))

        private fun json(vararg fields: Pair<String, Json>) =
            HttpResponse(200, mapOf("Kinfold-Time" to (System.currentTimeMillis() + skew).toString()), Json.Obj(linkedMapOf(*fields)).encode())
    }

    /** A circle of two: [a], a client, and B, whose keys the test holds and whose phone it plays. */
    private class Two(
        val server: Server,
        val serverKey: Bytes,
        val storage: MemoryStorage,
        val a: Client,
        val saw: Seen,
        val circle: Bytes,
        val b: DeviceKeys,
    )

    /** With [teenForMs], B is invited as a teen whose settings end that soon, and admitted after they have. */
    private suspend fun two(teenForMs: Long? = null): Two {
        val key = p.crypto.ed25519(p.random(32))
        val serverKey = Bytes.of(key.publicKey)
        val server = Server(p, key)
        val storage = MemoryStorage()
        val clock = TrustedClock()
        val a = Client.adopt(p, server, storage, clock, URL, serverKey, DeviceKeys.create(p, DeviceKind.PHONE, clock.now()))
        val saw = Seen()
        a.listener = saw
        val circle = a.createCircle("Family")
        val pending = if (teenForMs == null) {
            a.invite(circle, "Family", "A")
        } else {
            val terms = MemberTerms(Role.TEEN.code, clock.now() + teenForMs.toULong(), listOf(a.keys.accountId), Rules.DEFAULT)
            a.invite(circle, "Family", "A", terms = terms, guardianNames = listOf("A"))
        }
        val ik = p.random(32)
        val b = DeviceKeys.create(p, DeviceKind.PHONE, clock.now(), ik)
        val commit = pending.invite.termsCommit(p)
        val consent = Joining.consent(p, p.crypto.ed25519(ik), circle, pending.inviteId, b.cert, b.bundle, commit)
        server.joinRequest = Joining.request(p, pending.invite.secret, b.cert, b.chain, b.bundle, commit, consent, "B")
        if (teenForMs != null) delay(teenForMs + 200)
        assertEquals(b.deviceId, assertNotNull(a.admit(pending)).deviceId)
        assertEquals(1L, a.state(circle)!!.seq)
        return Two(server, serverKey, storage, a, saw, circle, b)
    }

    /** An entry B signed and the server took, which it can then hide from A. */
    private suspend fun hiddenEntry(t: Two, on: Client = t.a, later: ULong = 0UL): ByteArray {
        val st = on.state(t.circle)!!
        val now = t.a.clock.now()
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.UPDATE_KEY.code, t.circle, (st.seq + 1).toULong(), st.head, now, t.b.deviceId, st.epoch,
        )
        return LogEntry.build(p, t.b.signing, header, Body.UpdateKey(t.b.rotated(p, now + later).bundle).encode())
    }

    /** B's SOS to A, at the head [head]. */
    private suspend fun sosFromB(t: Two, head: Bytes): ByteArray {
        val st = t.a.state(t.circle)!!
        val now = t.a.clock.now()
        val sos = Json.Obj(mapOf("t" to Json.Str("sos"), "ts" to Json.Num(now.toLong()), "state" to Json.Str("start")))
        val env = Envelope.seal(
            p, t.b.signing,
            EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, 1UL, now, 3_600L, head),
            listOf(st.device(t.a.keys.deviceId)!!),
            sos.encode(),
        )
        return encode {
            u64(now)
            bytes(env)
        }
    }

    /**
     * The server hides B's `UPDATE_KEY` from A, and B's SOS names it. A stops sending to the
     * circle and names B's phone, across a restart, until the server serves the entry.
     */
    @Test
    fun aForkedLogStopsSendingAndNamesTheDevice() = runBlocking<Unit> {
        val t = two()
        val hidden = hiddenEntry(t)
        t.server.entries.add(hidden)
        t.server.serve = 2
        t.a.receive(sosFromB(t, LogEntry.hash(p, hidden)))
        assertEquals(listOf(t.b.deviceId), t.saw.forked.map { it.id })
        assertEquals(t.b.deviceId, t.a.forkedBy(t.circle))
        val uploads = t.server.uploads.size
        assertFailsWith<ForkedException> { t.a.send(t.circle, Payloads.heartbeat(t.a.clock.now(), emptyList())) }
        assertEquals(uploads, t.server.uploads.size, "nothing went up")

        // A restart remembers it.
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        assertEquals(t.b.deviceId, again.forkedBy(t.circle))
        assertFailsWith<ForkedException> { again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())) }

        // Once the server serves the entry, the phone sends again, to B's new key.
        t.server.serve = null
        again.sync(t.circle)
        assertNull(again.forkedBy(t.circle))
        assertNotNull(again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())))
        val wrap = Envelope.parse(t.server.uploads.last()).wraps.single { it.recipient == t.b.deviceId }
        assertTrue(wrap.keyId != t.b.keyId, "wrapped to B's new key")
    }

    /** The person, having checked with B, lets the phone send again. */
    @Test
    fun thePersonCanLetAForkedPhoneSendAgain() = runBlocking<Unit> {
        val t = two()
        val hidden = hiddenEntry(t)
        t.server.entries.add(hidden)
        t.server.serve = 2
        t.a.receive(sosFromB(t, LogEntry.hash(p, hidden)))
        t.a.sendAgain(t.circle)
        assertNull(t.a.forkedBy(t.circle))
        assertNotNull(t.a.send(t.circle, Payloads.heartbeat(t.a.clock.now(), emptyList())))
    }

    /**
     * Two processes on one phone's files, as an iPhone's app and its extension are, each add the
     * same new entry to the log's file. The next start keeps the whole verified log, and a server
     * that then serves less of it is refused.
     */
    @Test
    fun aLogAddedToTwiceKeepsWhatWasVerified() = runBlocking<Unit> {
        val t = two()
        val app = assertNotNull(Client.load(p, t.server, t.storage))
        val extension = assertNotNull(Client.load(p, t.server, t.storage))
        t.server.entries.add(hiddenEntry(t))
        app.sync(t.circle)
        extension.sync(t.circle)

        val next = assertNotNull(Client.load(p, t.server, t.storage))
        assertEquals(2L, next.state(t.circle)!!.seq)
        assertEquals(3, Client.load(p, t.server, t.storage)!!.let { framesIn(t.storage.read(Names.log(t.circle))!!) }, "written back without the copy")

        t.server.serve = 1
        assertFailsWith<ClientException> { next.sync(t.circle) }
        assertEquals(2L, next.state(t.circle)!!.seq)
        assertTrue(next.state(t.circle)!!.device(t.b.deviceId) != null)
    }

    /** A crash cut an addition short: the next start drops the cut-off bytes, so that what is added after them reads. */
    @Test
    fun aCutOffAdditionIsDroppedAndTheLogKept() = runBlocking<Unit> {
        val t = two()
        t.storage.append(Names.log(t.circle), byteArrayOf(0, 0, 1, 0, 9, 9, 9))
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        assertEquals(1L, again.state(t.circle)!!.seq)
        t.server.entries.add(hiddenEntry(t))
        again.sync(t.circle)
        assertEquals(2L, assertNotNull(Client.load(p, t.server, t.storage)).state(t.circle)!!.seq)
    }

    /** The log's file lost its last entry; the highest entry verified, kept apart, still holds a shorter log off. */
    @Test
    fun aLogThatLostEntriesStillRefusesAShorterOne() = runBlocking<Unit> {
        val t = two()
        t.server.entries.add(hiddenEntry(t))
        t.a.sync(t.circle)
        val kept = t.a.entries(t.circle)
        t.storage.write(Names.log(t.circle), frames(*kept.take(2).toTypedArray()))
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        assertEquals(1L, again.state(t.circle)!!.seq)
        t.server.serve = 2
        assertFailsWith<ClientException> { again.sync(t.circle) }
        // Served whole, the same log is taken back.
        t.server.serve = null
        again.sync(t.circle)
        assertEquals(2L, again.state(t.circle)!!.seq)
    }

    /** Circle X's log, served under circle Y's ID, is refused. */
    @Test
    fun anotherCirclesLogIsRefused() = runBlocking<Unit> {
        val t = two()
        val other = Bytes.of(ByteArray(16) { 0x59 })
        t.a.addCircle(other)
        assertFailsWith<ClientException> { t.a.sync(other) }
        assertEquals(-1L, t.a.state(other)!!.seq)
    }

    /** A server that reports one entry more than it serves, and serves only what the phone holds, gets one more request, not thousands. */
    @Test
    fun syncStopsWhenTheServerServesNothingNew() = runBlocking<Unit> {
        val t = two()
        t.server.logGets = 0
        t.server.teasing = true
        assertFailsWith<ClientException> { t.a.sync(t.circle) }
        assertEquals(1, t.server.logGets)
    }

    /** While forked, the phone posts nothing to the log either, but it may still leave. */
    @Test
    fun aForkedPhoneWritesNothingToTheLogButMayLeave() = runBlocking<Unit> {
        val t = two()
        t.a.setAdmin(t.circle, t.b.accountId, true) // so that A, not the only admin, may leave
        val hidden = hiddenEntry(t)
        t.server.entries.add(hidden)
        t.server.serve = 3
        t.a.receive(sosFromB(t, LogEntry.hash(p, hidden)))
        val posted = t.server.entries.size
        assertFailsWith<ForkedException> { t.a.removeMember(t.circle, t.b.accountId) }
        assertEquals(posted, t.server.entries.size, "nothing was posted")
        t.a.leave(t.circle)
        assertEquals(posted + 1, t.server.entries.size, "the leave was posted")
        assertNull(t.a.state(t.circle))
    }

    /** A phone whose log holds less than it verified sends nothing until the server serves the rest. */
    @Test
    fun aPhoneBehindWhatItVerifiedSendsNothing() = runBlocking<Unit> {
        val t = two()
        t.server.entries.add(hiddenEntry(t))
        t.a.sync(t.circle)
        t.storage.write(Names.log(t.circle), frames(*t.a.entries(t.circle).take(2).toTypedArray()))
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        val uploads = t.server.uploads.size
        assertFailsWith<ClientException> { again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())) }
        assertFailsWith<ClientException> { again.removeMember(t.circle, t.b.accountId) }
        assertEquals(uploads, t.server.uploads.size)
        again.sync(t.circle)
        assertNotNull(again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())))
    }

    /**
     * Below the top it verified, a phone takes a branch into its log's file only once the branch
     * reaches the top: one that ends short of it, or differs there, is dropped, and the real log
     * is taken afterwards.
     */
    @Test
    fun aBranchThatEndsBelowTheTopNeverReachesTheFile() = runBlocking<Unit> {
        val t = two()
        val real = listOf(hiddenEntry(t))
        t.server.entries.addAll(real)
        t.a.sync(t.circle)
        t.server.entries.add(hiddenEntry(t))
        t.a.sync(t.circle)
        assertEquals(3L, t.a.state(t.circle)!!.seq)
        val log = t.a.entries(t.circle)
        t.storage.write(Names.log(t.circle), frames(*log.take(2).toTypedArray()))
        val again = assertNotNull(Client.load(p, t.server, t.storage))

        // Another entry at seq 2, on the phone's entry 1, signed by B, and nothing after it: it
        // verifies, and is held below the top until the page ends short of it.
        t.server.entries.removeAt(t.server.entries.lastIndex)
        t.server.entries.removeAt(t.server.entries.lastIndex)
        val other = hiddenEntry(t, on = again, later = 7UL)
        assertTrue(!other.contentEquals(log[2]))
        t.server.entries.add(other)
        val e = assertFailsWith<ClientException> { again.sync(t.circle) }
        assertTrue("holds less" in (e.message ?: ""), "the branch was held, then dropped: ${e.message}")
        assertEquals(1L, again.state(t.circle)!!.seq, "the branch was dropped")
        assertEquals(2, framesIn(t.storage.read(Names.log(t.circle))!!), "and never reached the file")

        t.server.entries.removeAt(t.server.entries.lastIndex)
        t.server.entries.addAll(log.drop(2))
        again.sync(t.circle)
        assertEquals(3L, again.state(t.circle)!!.seq)
        assertEquals(4, framesIn(t.storage.read(Names.log(t.circle))!!))
    }

    /** Two entries at one seq in the log's file, as two processes served differently would leave: the next start marks a fork. */
    @Test
    fun twoHistoriesInTheFileMarkAFork() = runBlocking<Unit> {
        val t = two()
        t.server.entries.add(hiddenEntry(t))
        t.a.sync(t.circle)
        val st = t.a.state(t.circle)!!
        val now = t.a.clock.now()
        val header = EntryHeader(Protocol.VERSION, Protocol.SUITE, EntryType.UPDATE_KEY.code, t.circle, 2UL, t.a.entries(t.circle)[1].let { LogEntry.hash(p, it) },
            now, t.b.deviceId, st.epoch)
        val other = LogEntry.build(p, t.b.signing, header, Body.UpdateKey(t.b.rotated(p, now + 1UL).bundle).encode())
        t.storage.append(Names.log(t.circle), frames(other))
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        assertEquals(t.b.deviceId, again.forkedBy(t.circle))
        assertFailsWith<ForkedException> { again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())) }
    }

    /** Let through, the same device naming the same head marks no fork again; the listener hears of it once. */
    @Test
    fun aHeadLetThroughMarksNoForkAgain() = runBlocking<Unit> {
        val t = two()
        val hidden = hiddenEntry(t)
        t.server.entries.add(hidden)
        t.server.serve = 2
        t.a.receive(sosFromB(t, LogEntry.hash(p, hidden)))
        t.a.sendAgain(t.circle)
        t.a.receive(sosFromB(t, LogEntry.hash(p, hidden)))
        assertNull(t.a.forkedBy(t.circle))
        assertEquals(1, t.saw.forked.size)
        // Over a restart too.
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        again.listener = t.saw
        again.receive(sosFromB(t, LogEntry.hash(p, hidden)))
        assertNull(again.forkedBy(t.circle))
    }

    private fun framesIn(data: ByteArray): Int = ca.gureet.kinfold.core.client.framesLenient(data).size

    private companion object {
        const val URL = "https://kinfold.test"
    }
}
