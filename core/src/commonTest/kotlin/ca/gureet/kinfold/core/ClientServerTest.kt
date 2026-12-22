// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.JoinException
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.StoredItem
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.apnsRegistration
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.decline
import ca.gureet.kinfold.core.client.deleteAccount
import ca.gureet.kinfold.core.client.downloadRegion
import ca.gureet.kinfold.core.client.endWatch
import ca.gureet.kinfold.core.client.grantOf
import ca.gureet.kinfold.core.client.grantWatch
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.leave
import ca.gureet.kinfold.core.client.regions
import ca.gureet.kinfold.core.client.registerWatch
import ca.gureet.kinfold.core.client.rekey
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.setAdmin
import ca.gureet.kinfold.core.client.storedObject
import ca.gureet.kinfold.core.client.storedObjects
import ca.gureet.kinfold.core.client.syncObjects
import ca.gureet.kinfold.core.client.watches
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.identity.SafetyCode
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A server to test the client layer against, and the platform's transport, set to trust it.
 * [spareSetupCode] is a second setup code, for a test that needs a family of its own; only the
 * JVM gets one, and only the JVM can reach the server's admin socket.
 */
class TestServer(
    val url: String,
    val setupCode: String,
    val transport: Transport,
    val spareSetupCode: String? = null,
    /** Makes an account, by its base64url ID, one of the server's operators (`kinfold operator add`); only on the JVM. */
    val makeOperator: ((String) -> Unit)? = null,
    /** Runs one of the operator's commands, such as `kinfold setup`, and gives what it printed; only on the JVM. */
    val admin: ((List<String>) -> String)? = null,
    /** Backs the server up (`kinfold backup`) and gives the backup's file; only on the JVM. */
    val backup: (() -> String)? = null,
    /**
     * Stops the server, restores a backup file into its data directory (`kinfold restore`, which
     * starts repair mode) and starts it again; only on the JVM.
     */
    val restore: ((String) -> Unit)? = null,
)

/**
 * The server `test-with-server.sh` started, if it did: it passes the server's URL, a setup code and
 * its certificate to Gradle as `kinfold.server`, `kinfold.setup` and `kinfold.cacert`, and the build
 * hands them on to the tests on the JVM and on Android devices. Null without them, and on a
 * platform without a transport yet.
 */
expect fun testServer(): TestServer?

/** Runs [block] on this thread until it ends. */
expect fun <T> blocking(block: suspend CoroutineScope.() -> T): T

/** Marks the test as skipped, where the platform's test runner has the notion, and returns. */
expect fun skip(why: String)

/**
 * The client layer against a real server, built from `server/` and started with TLS by
 * `test-with-server.sh`, over each platform's own transport. Skipped without a server.
 *
 * Two devices go through what the apps need: setting up from a setup code, a circle, an invite
 * and a join, shown with its name and safety code before it is allowed, and another turned down,
 * envelopes both ways on the stream, a watch grant and its end, a live-view request with `locate`,
 * an alert fetched from the inbox, a restart from storage, a session that ends, and an error;
 * then places, kept on the server as stored objects; a removal by an admin, which hands out a new
 * epoch and after which the admin's phone puts back the removed member's place; and a member
 * leaving, which an admin's rekey follows. The server's health is for its operators only.
 */
class ClientServerTest {
    /** What a device was told, for the test to wait on. */
    private class Recorder : ClientListener {
        val deliveries = Channel<Delivery>(Channel.UNLIMITED)
        val connected = Channel<Unit>(Channel.UNLIMITED)
        val failures = Channel<String>(Channel.UNLIMITED)
        val logs = Channel<Long>(Channel.UNLIMITED)
        val differs = Channel<Device>(Channel.UNLIMITED)
        val objects = Channel<StoredItem>(Channel.UNLIMITED)
        val rewrites = Channel<Pair<StoredItem, Bytes?>>(Channel.UNLIMITED)

        /** What the device does with each delivery as it comes, from the coroutine that read it. */
        @kotlin.concurrent.Volatile
        var answer: (suspend (Delivery) -> Unit)? = null

        override suspend fun logChanged(circleId: Bytes, seq: Long) {
            logs.send(seq)
        }

        override suspend fun delivered(delivery: Delivery) {
            deliveries.send(delivery)
            answer?.invoke(delivery)
        }

        override suspend fun stream(change: StreamChange) {
            if (change is StreamChange.Connected) connected.send(Unit)
        }

        override suspend fun stateDiffers(circleId: Bytes, sender: Device) {
            differs.send(sender)
        }

        override suspend fun failed(what: String, error: Throwable) {
            failures.send("$what: $error")
        }

        override suspend fun objectChanged(item: StoredItem) {
            objects.send(item)
        }

        override suspend fun objectRewritten(item: StoredItem, replaced: Bytes?) {
            rewrites.send(item to replaced)
        }

        override suspend fun objectRefused(circleId: Bytes, objectId: Bytes?, author: Bytes?, reason: Reason) {
            failures.send("a stored object refused: ${reason.code}")
        }

        suspend fun objectChange(match: (StoredItem) -> Boolean): StoredItem = withTimeout(WAIT_MS) {
            var item = objects.receive()
            while (!match(item)) item = objects.receive()
            item
        }

        suspend fun delivery(match: (Delivery) -> Boolean): Delivery = withTimeout(WAIT_MS) {
            var d = deliveries.receive()
            while (!match(d)) d = deliveries.receive()
            d
        }

        suspend fun streamOpen() = withTimeout(WAIT_MS) { connected.receive() }

        suspend fun logAt(seq: Long) = withTimeout(WAIT_MS) {
            while (logs.receive() < seq) continue
        }

        fun failed(): List<String> = generateSequence { failures.tryReceive().getOrNull() }.toList()
    }

    @Test
    fun twoDevicesThroughARealServer() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        blocking { withTimeout(180_000) { twoDevices(server) } }
    }

    private suspend fun CoroutineScope.twoDevices(server: TestServer) {
        val p = Primitives(platformCrypto())
        val transport = server.transport

        // A: the first device, from the setup code, founds a circle.
        val a = Client.setUp(p, transport, MemoryStorage(), server.setupCode)
        val aSaw = Recorder()
        a.listener = aSaw
        assertEquals(server.url, a.serverUrl)
        assertTrue("stream_post" in a.features)
        // The server's health is for its operators only (API.md §4).
        assertNull(a.serverStatus())
        server.makeOperator?.let { make ->
            make(Base64Url.encode(a.keys.accountId.toByteArray()))
            val health = a.serverStatus()!!
            assertTrue(health.uptimeMs!! >= 0)
            assertEquals(true, health.clockSynced)
            assertEquals(false, health.repair)
            assertNull(health.lastBackupAt, "no backup yet")
            assertTrue(health.freeDisk!! > 0)
        }
        val circle = a.createCircle("Family")
        assertEquals(listOf(circle), a.circles())
        assertEquals("Family", a.state(circle)!!.name)

        // A invites B with a registration token in the invite; B joins while A admits.
        val pending = a.invite(circle, "Family", "A")
        assertTrue(pending.invite.regToken.size > 0, "the server mints tokens with invites")
        val invite = Invite.fromCode(pending.code)
        val bStorage = MemoryStorage()
        val b = Client.forInvite(p, transport, bStorage, invite)
        val bSaw = Recorder()
        b.listener = bSaw
        val joining = async { b.join(invite, "B", timeoutMs = 60_000) }
        // A sees who asks, with the keys for the safety code both screens show, before allowing it.
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        val ask = asks.single()
        assertEquals("B", ask.name)
        assertEquals(b.keys.deviceId, ask.deviceId)
        assertEquals(b.keys.accountId, ask.accountId)
        val aKey = a.keys.identityPub
        val bKey = b.keys.identityPub
        assertEquals(SafetyCode.code(p, bKey, aKey), SafetyCode.code(p, ask.ikPub.toByteArray(), aKey))
        val admitted = a.admit(pending, ask)
        assertEquals(b.keys.deviceId, admitted.deviceId)
        assertEquals("B", admitted.name)
        aSaw.logAt(1)
        val joined = joining.await()
        assertEquals(circle, joined.circleId)
        assertTrue(joined.detailsMatched)
        val bState = b.state(circle)!!
        assertEquals("Family", bState.name)
        assertEquals(2, bState.members.size)
        assertEquals(a.state(circle)!!.head, bState.head)

        // C asks to join with another invite, and A turns it down: C's join ends, and C is in no circle.
        val second = a.invite(circle, "Family", "A")
        val c = Client.forInvite(p, transport, MemoryStorage(), Invite.fromCode(second.code))
        val cJoining = async { assertFailsWith<JoinException> { c.join(Invite.fromCode(second.code), "C", timeoutMs = 60_000) } }
        while (a.joinAsks(second).isEmpty()) delay(200)
        a.decline(second)
        assertEquals(JoinException.Why.DECLINED, cJoining.await().why)
        assertEquals(emptyList(), c.circles())
        assertEquals(2, a.state(circle)!!.members.size)

        // Both keep a stream open.
        val aStream = launch { a.runStream(pingIntervalMs = 2_000) }
        var bStream = launch { b.runStream(pingIntervalMs = 2_000) }
        aSaw.streamOpen()
        bSaw.streamOpen()

        // A's position reaches B on its stream; B's, uploaded on its stream, reaches A.
        a.send(circle, Payloads.loc(a.clock.now(), 492_827_000, -1_231_207_000, 12))
        val fromA = bSaw.delivery { it.payload.string("t") == "loc" }
        assertEquals(492_827_000L, fromA.payload.long("lat"))
        assertTrue(fromA.seq > 0UL)
        assertEquals(a.keys.deviceId, fromA.sender.id)
        assertEquals(EnvelopeHeader.CIRCLE, fromA.kind)
        // Trusted time trails the server's clock by the time its last answer took to arrive.
        assertTrue(fromA.openedAt + 1_000UL >= fromA.receivedAt)
        assertNotNull(b.send(circle, Payloads.loc(b.clock.now(), 491_000_000, -1_230_000_000, 30)))
        assertEquals(b.keys.deviceId, aSaw.delivery { it.payload.long("lat") == 491_000_000L }.sender.id)

        // A heartbeat carries the state hash at its head (§6.9), and B's own is the same. B is
        // told of one that differs, which changes nothing else.
        a.send(circle, Payloads.heartbeat(a.clock.now(), listOf("sharing")))
        val hb = bSaw.delivery { it.payload.string("t") == "hb" }
        assertContentEquals(b.state(circle)!!.stateHash(p)!!.toByteArray(), Base64Url.decode(hb.payload.string("sh")!!))
        assertTrue(bSaw.differs.tryReceive().isFailure)
        a.send(circle, Payloads.heartbeat(a.clock.now(), listOf("sharing"), mapOf("sh" to Json.Str("AAAAAAAAAAA"))))
        assertEquals(a.keys.deviceId, withTimeout(WAIT_MS) { bSaw.differs.receive() }.id)

        // B answers while handling a delivery, as an app does. Its stream reads nothing more until
        // the answer is sent, so the answer goes by HTTP at once: on the stream, it would wait for
        // a result that nobody reads until the upload timed out after 30 seconds, and B would
        // hear nothing meanwhile.
        val answered = CompletableDeferred<Unit>()
        bSaw.answer = { d ->
            if (d.payload.long("lat") == 492_900_000L) {
                b.send(circle, Payloads.loc(b.clock.now(), 491_100_000, -1_230_000_000, 30))
                answered.complete(Unit)
            }
        }
        a.send(circle, Payloads.loc(a.clock.now(), 492_900_000, -1_231_207_000, 12))
        aSaw.delivery { it.payload.long("lat") == 491_100_000L }
        withTimeout(10_000) { answered.await() }
        bSaw.answer = null

        // B lets A watch it for silence; A registers the grant; each sees the watch.
        b.grantWatch(circle, a.keys.accountId, afterMin = 60)
        val grant = assertNotNull(grantOf(aSaw.delivery { it.payload.string("t") == "watch_grant" }.payload))
        a.registerWatch(grant)
        assertEquals(listOf(b.keys.deviceId), a.authed { a.api.watches(circle) }.map { it.watchedDevice })
        assertEquals(listOf(a.keys.accountId), b.watches(circle).map { it.watcherAccount })

        // A asks B for a live update, with locate; B has a stream, so the request comes at once.
        a.send(circle, Payloads.liveRequest(), to = listOf(b.keys.deviceId), wake = Wake.LOCATE)
        val liveReq = bSaw.delivery { it.payload.string("t") == "sig" }
        assertEquals(EnvelopeHeader.DIRECT, liveReq.kind)

        // B goes offline; A's alert, with notify, waits in B's inbox. If B's stream closed before the
        // cursor covering the live-view request reached it, that record comes again, and B's replay
        // record drops it.
        bStream.cancelAndJoin()
        a.send(circle, Payloads.sos(a.clock.now(), "start", 1, 2, 3), wake = Wake.NOTIFY)
        assertTrue(b.fetchInbox() in 1..2)
        assertEquals("start", bSaw.delivery { it.payload.string("t") == "sos" }.payload.string("state"))

        // B starts again from what it kept: the same circle and head, nothing new in the inbox,
        // and sequence numbers that carry on, so A takes its next position.
        val b2Transport = Holding(transport)
        val b2 = assertNotNull(Client.load(p, b2Transport, bStorage))
        val b2Saw = Recorder()
        b2.listener = b2Saw
        b2.start()
        assertEquals(listOf(circle), b2.circles())
        assertEquals(a.state(circle)!!.head, b2.state(circle)!!.head)
        assertEquals(0, b2.fetchInbox())
        b2.send(circle, Payloads.loc(b2.clock.now(), 490_000_000, -1_229_000_000, 25))
        aSaw.delivery { it.payload.long("lat") == 490_000_000L }
        bStream = launch { b2.runStream(pingIntervalMs = 2_000) }
        b2Saw.streamOpen()

        // B makes a new encryption key (§4.5) and publishes it with UPDATE_KEY; A's view of the
        // circle shows it once A catches up, and A's next envelope is wrapped to it.
        val before = assertNotNull(a.state(circle))
        val renewal = b2.renewKeys(force = true)
        assertTrue(renewal.rotated)
        assertEquals(1, renewal.published)
        val oldKey = assertNotNull(before.device(b2.keys.deviceId)).keyId
        assertTrue(oldKey != b2.keys.keyId)
        a.sync(circle)
        assertEquals(b2.keys.keyId, a.state(circle)!!.device(b2.keys.deviceId)!!.keyId)
        a.send(circle, Payloads.loc(a.clock.now(), 489_000_000, -1_228_000_000, 20))
        assertEquals(489_000_000L, b2Saw.delivery { it.payload.long("lat") == 489_000_000L }.payload.long("lat"))
        // An envelope sealed on A's view from before, to B's old key, as one in flight would be,
        // still opens: B keeps the retired key.
        val stale = EnvelopeHeader(EnvelopeHeader.CIRCLE, circle, a.keys.deviceId, 1_000_000UL, a.clock.now(), Client.DEFAULT_TTL_S, before.head)
        val inFlight = Envelope.seal(
            p, a.keys.signing, stale, Envelopes.circleRecipients(before, a.keys.deviceId),
            Payloads.loc(a.clock.now(), 488_000_000, -1_227_000_000, 20).encode(), checkNotNull(before.device(a.keys.deviceId)).pq,
        )
        assertTrue(Envelope.parse(inFlight).recipients.any { it.keyId == oldKey })
        b2.receive(encode {
            u64(a.clock.now())
            bytes(Envelope.copyFor(inFlight, b2.keys.deviceId)!!)
        })
        b2Saw.delivery { it.payload.long("lat") == 488_000_000L }
        // The retired key is kept in storage, for the next start; nothing is due again yet.
        assertEquals(listOf(oldKey), assertNotNull(Client.load(p, transport, bStorage)).keys.retired.map { it.keyId })
        val again = b2.renewKeys()
        assertTrue(!again.rotated && again.published == 0 && again.dropped == 0)

        // B ends A's watch, as its person may at any time, naming the newest grant it gave A;
        // ending it again changes nothing. The grant A holds can't bring the watch back, and one
        // B gives afterwards registers at once.
        b2.endWatch(circle, a.keys.accountId, grant.issuedAt)
        b2.endWatch(circle, a.keys.accountId, grant.issuedAt)
        assertEquals(emptyList(), a.watches(circle).map { it.watchedDevice })
        assertEquals(409, assertFailsWith<ApiException> { a.registerWatch(grant) }.status)
        b2.grantWatch(circle, a.keys.accountId, afterMin = 60)
        val fresh = assertNotNull(grantOf(aSaw.delivery { it.payload.string("t") == "watch_grant" && grantOf(it.payload)?.issuedAt != grant.issuedAt }.payload))
        a.registerWatch(fresh)
        assertEquals(listOf(b.keys.deviceId), a.watches(circle).map { it.watchedDevice })
        b2.endWatch(circle, a.keys.accountId, fresh.issuedAt)
        assertEquals(emptyList(), a.watches(circle).map { it.watchedDevice })

        // B's stream drops, and A's log entry meanwhile tells no one on B's side: once B's stream is
        // back, B catches up by itself instead of waiting for the next change.
        bStream.cancelAndJoin()
        assertTrue(a.renewKeys(force = true).rotated)
        val grown = a.state(circle)!!.seq
        assertTrue(grown > b2.state(circle)!!.seq)
        bStream = launch { b2.runStream(pingIntervalMs = 2_000) }
        b2Saw.logAt(grown)
        assertEquals(a.keys.keyId, b2.state(circle)!!.device(a.keys.deviceId)!!.keyId)

        // The regions on offer, with the attribution a map drawn from them shows (API.md §13).
        val regions = a.regions()
        assertEquals("© OpenStreetMap contributors", regions.attribution)
        for (r in regions.regions) assertTrue(r.size > 0 && r.etag.length == 45, r.id)
        // Each one's file, whole, to a device with a session: the file the list describes. The apps
        // download it into a file; here it is small enough to hold.
        for (r in regions.regions.filter { it.size <= 16L shl 20 }) {
            val body = a.downloadRegion(r) { url, headers ->
                val res = transport.exchange(HttpRequest("GET", url, headers, null, r.size.toInt(), 60_000))
                assertEquals(200, res.status, r.id)
                assertEquals(r.etag, res.header("ETag"), r.id)
                res.body
            }
            assertEquals(r.sha256, Bytes.of(p.crypto.sha256(body)), r.id)
        }

        // A session that ends is renewed on the next call.
        a.logout()
        a.sync(circle)
        // Calls that find the session gone at the same moment share one login, where twelve would
        // be refused (a device may ask for ten challenges a minute): a session ended here...
        a.logout()
        coroutineScope { List(12) { async { a.regions() } }.awaitAll() }
        // ...and one ended on the server alone, which refuses each call with 401 first.
        a.api.endSession()
        coroutineScope { List(12) { async { a.regions() } }.awaitAll() }

        // An error carries its status and code: this server holds no Apple key.
        val e = assertFailsWith<ApiException> { b2.registerPush(apnsRegistration(ByteArray(32), null, "sandbox")) }
        assertEquals(403, e.status)

        places(p, transport, bStorage, circle, a, aSaw, b2, b2Saw, b2Transport)
        membership(p, transport, circle, a, aSaw, b2, b2Saw)

        aStream.cancelAndJoin()
        bStream.cancelAndJoin()
        for (r in listOf(aSaw, bSaw, b2Saw)) assertEquals(emptyList(), r.failed())
    }

    /**
     * Places, which are stored objects (§8.7): one that A makes reaches B on its stream, and B's
     * change reaches A. A change B builds on a revision that A's has meanwhile replaced on the
     * server is built again on A's. A deletion stands against a change made after it. B, started
     * again, holds what it held.
     */
    private suspend fun places(p: Primitives, transport: Transport, bStorage: MemoryStorage, circle: Bytes, a: Client, aSaw: Recorder, b2: Client, b2Saw: Recorder, b2Transport: Holding) {
        fun edited(o: Json.Obj, vararg changes: Pair<String, Json>) = Json.Obj(o.fields + changes)
        val n = Bytes.of(p.random(8))
        val home = assertNotNull(a.writeObject(circle, Payloads.place(p, a.keys.accountId, n, "Home", 492_827_000, -1_231_207_000, 150)))
        assertEquals(1UL, home.rev)
        assertEquals(a.keys.deviceId, home.author)
        val atB = b2Saw.objectChange { it.objectId == home.objectId }
        assertEquals("Home", atB.payload.string("name"))
        assertEquals(a.keys.accountId, atB.authorAccount)

        val renamed = assertNotNull(b2.writeObject(circle, home.objectId) { held -> edited(held!!.payload, "name" to Json.Str("Home!")) })
        assertEquals(2UL, renamed.rev)
        assertEquals("Home!", aSaw.objectChange { it.rev == 2UL }.payload.string("name"))

        // B changes the radius of revision 2, but A's revision 3 reaches the server first: the
        // server says so, and B fetches A's revision, checks it, and makes its change again on it.
        var raced = false
        val merged = assertNotNull(
            b2.writeObject(circle, home.objectId) { held ->
                if (!raced) {
                    raced = true
                    assertEquals(3UL, a.writeObject(circle, edited(held!!.payload, "name" to Json.Str("Our home")))?.rev)
                }
                edited(held!!.payload, "r" to Json.Num(200))
            },
        )
        assertEquals(4UL, merged.rev)
        assertEquals("Our home", merged.payload.string("name"))
        assertEquals(200L, merged.payload.long("r"))
        assertEquals(200L, aSaw.objectChange { it.rev == 4UL }.payload.long("r"))

        // B's next change is on its way when A renames the place, and a listing runs before B's
        // answer comes, as one does when the stream says A's revision arrived. The listing leaves
        // B's write to itself: sending the same bytes again would, on the server's refusal, put
        // B's whole revision over A's and lose the new name.
        val held = b2Transport.holdNext { it.method == "PUT" && "/objects/" in it.url }
        val widened = coroutineScope {
            val writing = async { b2.writeObject(circle, home.objectId) { o -> edited(o!!.payload, "r" to Json.Num(300)) } }
            held.arrived.await()
            assertEquals(5UL, a.writeObject(circle, edited(merged.payload, "name" to Json.Str("Our place")))?.rev)
            b2.syncObjects(circle)
            held.release.complete(Unit)
            assertNotNull(writing.await())
        }
        assertEquals(6UL, widened.rev)
        assertEquals("Our place", widened.payload.string("name"))
        assertEquals(300L, widened.payload.long("r"))
        val widenedAtA = aSaw.objectChange { it.rev == 6UL }
        assertEquals("Our place", widenedAtA.payload.string("name"))
        assertEquals(300L, widenedAtA.payload.long("r"))

        // A deletes it, and the deletion stands: a change B makes afterwards, on top of it, writes nothing.
        assertTrue(assertNotNull(a.writeObject(circle, Payloads.placeDeletion(p, a.keys.accountId, n))).deleted)
        assertTrue(b2Saw.objectChange { it.rev == 7UL }.deleted)
        assertNull(b2.writeObject(circle, Payloads.place(p, a.keys.accountId, n, "Home", 1, 2, 3)))
        assertEquals(listOf(home.objectId), b2.storedObjects(circle, "place").map { it.objectId })
        assertEquals(0, b2.syncObjects(circle))

        // What B kept is there after a start.
        val again = assertNotNull(Client.load(p, transport, bStorage))
        val kept = assertNotNull(again.storedObject(circle, home.objectId))
        assertEquals(7UL, kept.rev)
        assertEquals(a.keys.deviceId, kept.author)
        assertTrue(kept.deleted)
    }

    /**
     * Who is in the circle (§6.4): a device that lost its epoch secrets and gets them back with a
     * `refresh` (§8.5), a member B can't remove, an admin's removal with a new epoch
     * that B takes and the person removed doesn't, a new admin, a member leaving and the rekey
     * that follows.
     */
    private suspend fun CoroutineScope.membership(p: Primitives, transport: Transport, circle: Bytes, a: Client, aSaw: Recorder, b2: Client, b2Saw: Recorder) {
        // D joins with a third invite. B isn't an admin, so its phone won't post D's removal.
        val third = a.invite(circle, "Family", "A")
        val dStorage = MemoryStorage()
        val dTransport = Losing(transport)
        var d = Client.forInvite(p, dTransport, dStorage, Invite.fromCode(third.code))
        val dJoining = async { d.join(Invite.fromCode(third.code), "D", timeoutMs = 60_000) }
        while (a.admit(third) == null) delay(200)
        dJoining.await()
        val epoch = a.state(circle)!!.epoch

        // D loses its epoch secrets, as a device whose wrap didn't open lacks one (§5.6). Started
        // again, it can't read the circle's private state, nor the place sealed under the current
        // epoch's secret, which it lists as it starts: it asks at once (§8.7), a phone that holds
        // them answers within seconds, and D takes them, checked against the log.
        dStorage.delete(Names.secrets(circle))
        a.refreshWithinMs = 500
        b2.refreshWithinMs = 500
        d = assertNotNull(Client.load(p, dTransport, dStorage))
        d.start()
        assertEquals(0L, d.state(circle)!!.privateUnknownFrom)
        assertEquals(emptyList(), d.askForMissingSecrets(circle), "asked already")
        withTimeout(WAIT_MS) { while (d.secrets(circle).size <= epoch.toInt()) if (d.fetchInbox() == 0) delay(200) }
        for (e in 0..epoch) assertContentEquals(a.secrets(circle)[e], d.secrets(circle)[e])
        assertNull(d.state(circle)!!.privateUnknownFrom)
        assertEquals("Family", d.state(circle)!!.name)
        assertEquals(emptyList(), d.askForMissingSecrets(circle))
        // The place held for want of the secret opened once it came.
        assertTrue(d.storedObjects(circle, "place").single().deleted)
        assertFailsWith<ClientException> { b2.removeMember(circle, d.keys.accountId) }

        // D makes a place, and the server's answer is lost on the way: D keeps the bytes it signed,
        // and sends the same ones again with its next listing, which the server takes as a repeat.
        dTransport.loseNext = true
        assertFailsWith<TransportException> { d.writeObject(circle, Payloads.place(p, d.keys.accountId, Bytes.of(p.random(8)), "School", 1, 2, 100)) }
        assertEquals(0, d.syncObjects(circle))
        val school = d.storedObjects(circle, "place").single { !it.deleted }
        assertEquals(1UL, school.rev)
        assertEquals(d.keys.deviceId, school.author)
        assertEquals(1UL, b2Saw.objectChange { it.objectId == school.objectId }.rev)
        assertEquals(1UL, aSaw.objectChange { it.objectId == school.objectId }.rev)

        // A removes D. An admin who stays starts a new epoch, its secret wrapped to every device that
        // stays: B takes it, and it matches the log. D's log ends at its removal, and D can send no more.
        // No device shows what D wrote any more, so A puts D's place back at once, as its own (§8.7);
        // B, which would wait up to a minute to do so, takes A's instead.
        b2.rewriteWithinMs = 600_000
        a.removeMember(circle, d.keys.accountId)
        val (back, replaced) = withTimeout(WAIT_MS) { aSaw.rewrites.receive() }
        assertNull(replaced, "D is no longer in the circle")
        assertEquals(school.objectId, back.objectId)
        assertEquals(2UL, back.rev)
        assertEquals(a.keys.deviceId, back.author)
        assertEquals(school.payload, back.payload)
        assertEquals(a.keys.deviceId, b2Saw.objectChange { it.objectId == school.objectId && it.rev == 2UL }.author)
        val removed = a.state(circle)!!
        assertEquals(epoch + 1, removed.epoch)
        assertEquals(setOf(a.keys.accountId, b2.keys.accountId), removed.members.keys)
        b2Saw.logAt(removed.seq)
        val secret = assertNotNull(b2.secrets(circle)[epoch + 1])
        assertEquals(removed.commits[epoch + 1], Details.epochCommit(p, epoch + 1, secret))
        assertContentEquals(a.secrets(circle)[epoch + 1], secret)
        d.sync(circle)
        assertEquals(removed.head, d.state(circle)!!.head)
        assertNull(d.state(circle)!!.device(d.keys.deviceId))
        assertNull(d.secrets(circle)[epoch + 1])
        assertFailsWith<ClientException> { d.send(circle, Payloads.loc(d.clock.now(), 1, 2, 3)) }
        // D, in no circle now, deletes its account (API.md §5). The server forgets it, so D can't
        // log in again; deleting it again, as another of its devices would, counts as done.
        d.deleteAccount()
        assertEquals(401, assertFailsWith<ApiException> { d.login() }.status)
        d.deleteAccount()
        // Removing someone who has gone changes nothing.
        a.removeMember(circle, d.keys.accountId)
        assertEquals(removed.seq, a.state(circle)!!.seq)

        // A makes B an admin. B leaves: that starts no epoch, since B would know its secret, and
        // leaves a rekey pending, which A's rekey ends with a new epoch, once.
        a.setAdmin(circle, b2.keys.accountId, true)
        b2Saw.logAt(removed.seq + 1)
        assertEquals(true, b2.state(circle)!!.members[b2.keys.accountId]?.admin)
        // An account in a circle can't be deleted: it leaves first.
        assertFailsWith<ClientException> { b2.deleteAccount() }
        b2.leave(circle)
        assertEquals(emptyList(), b2.circles())
        a.sync(circle)
        val left = a.state(circle)!!
        assertEquals(setOf(a.keys.accountId), left.members.keys)
        assertEquals(epoch + 1, left.epoch)
        assertTrue(left.rekeyPending)
        assertTrue(a.rekey(circle))
        val rekeyed = a.state(circle)!!
        assertEquals(epoch + 2, rekeyed.epoch)
        assertFalse(rekeyed.rekeyPending)
        assertEquals(rekeyed.commits[epoch + 2], Details.epochCommit(p, epoch + 2, assertNotNull(a.secrets(circle)[epoch + 2])))
        assertFalse(a.rekey(circle))
        // The only admin stays one.
        assertFailsWith<ClientException> { a.setAdmin(circle, a.keys.accountId, false) }
    }

    /** [inner], but the answer to the next object write is lost on the way once [loseNext] is set. */
    private class Losing(private val inner: Transport) : Transport by inner {
        @kotlin.concurrent.Volatile
        var loseNext = false

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val response = inner.exchange(request)
            if (loseNext && request.method == "PUT" && "/objects/" in request.url) {
                loseNext = false
                throw TransportException("the answer was lost")
            }
            return response
        }
    }

    /** [inner], but the next request [holdNext] matches waits, once it has [Hold.arrived], until the test [Hold.release]s it. */
    private class Holding(private val inner: Transport) : Transport by inner {
        class Hold(val match: (HttpRequest) -> Boolean) {
            val arrived = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
        }

        private val lock = Mutex()
        private var hold: Hold? = null

        suspend fun holdNext(match: (HttpRequest) -> Boolean): Hold = Hold(match).also { lock.withLock { hold = it } }

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val h = lock.withLock { hold?.takeIf { it.match(request) }?.also { hold = null } }
            if (h != null) {
                h.arrived.complete(Unit)
                h.release.await()
            }
            return inner.exchange(request)
        }
    }

    private companion object {
        const val WAIT_MS = 20_000L
    }
}
