package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.framesLenient
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.storedObjects
import ca.gureet.kinfold.core.client.syncObjects
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.objects.StoredObject
import ca.gureet.kinfold.core.rendezvous.Joining
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The parts of the log's hold and the kept places that no other test holds in place: each test
 * fails when its part is undone.
 */
class LogHoldTest {
    private val p = Primitives(platformCrypto())

    /** An `UPDATE_KEY` by B on entry [on] of [log], at the seq after it. */
    private suspend fun keyUpdateOn(t: Two, log: List<ByteArray>, on: Int): ByteArray {
        val now = t.a.clock.now()
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.UPDATE_KEY.code, t.circle, (on + 1).toULong(), LogEntry.hash(p, log[on]), now, t.b.deviceId,
            t.a.state(t.circle)!!.epoch,
        )
        return LogEntry.build(p, t.b.signing, header, Body.UpdateKey(t.b.rotated(p, now + (on + 7).toULong()).bundle).encode())
    }

    /** A's log of four entries (two of them B's key renewals), with the file cut back to the first two. */
    private suspend fun cutBack(t: Two): List<ByteArray> {
        t.server.entries.add(keyUpdateOn(t, t.a.entries(t.circle), 1))
        t.a.sync(t.circle)
        t.server.entries.add(keyUpdateOn(t, t.a.entries(t.circle), 2))
        t.a.sync(t.circle)
        val log = t.a.entries(t.circle)
        assertEquals(4, log.size)
        t.storage.write(Names.log(t.circle), frames(*log.take(2).toTypedArray()))
        return log
    }

    /**
     * A branch at the next seq that ends below the top: it verifies, is staged, and is dropped
     * when the page ends below the top.
     */
    @Test
    fun aBranchAtTheNextSeqThatEndsBelowTheTopIsDropped() = runBlocking<Unit> {
        val t = two(p)
        val log = cutBack(t)
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        val other = keyUpdateOn(t, log, 1) // another entry 2, on entry 1
        assertTrue(!other.contentEquals(log[2]))
        t.server.entries.clear()
        t.server.entries.addAll(log.take(2))
        t.server.entries.add(other)
        val e = assertFailsWith<ClientException> { again.sync(t.circle) }
        assertTrue("less of the circle's log than this device verified" in e.message!!, e.message)
        assertEquals(1L, again.state(t.circle)!!.seq, "the branch was dropped")
        assertEquals(2, again.entries(t.circle).size)
        assertEquals(2, framesLenient(t.storage.read(Names.log(t.circle))!!).size, "and never reached the file")

        t.server.entries.clear()
        t.server.entries.addAll(log)
        again.sync(t.circle)
        assertEquals(LogEntry.hash(p, log[3]), again.state(t.circle)!!.head)
        assertEquals(4, framesLenient(t.storage.read(Names.log(t.circle))!!).size)
    }

    /** A branch that reaches the top's seq with another entry there is dropped whole. */
    @Test
    fun aBranchThatDiffersAtTheTopIsDropped() = runBlocking<Unit> {
        val t = two(p)
        val log = cutBack(t)
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        val other2 = keyUpdateOn(t, log, 1)
        val other3 = keyUpdateOn(t, log.take(2) + other2, 2)
        t.server.entries.clear()
        t.server.entries.addAll(log.take(2) + other2 + other3)
        val e = assertFailsWith<ClientException> { again.sync(t.circle) }
        assertTrue("branched" in e.message!!, e.message)
        assertEquals(1L, again.state(t.circle)!!.seq)
        assertEquals(2, framesLenient(t.storage.read(Names.log(t.circle))!!).size)
    }

    /** A log whose file holds another entry than the stored top names, at the top's seq, marks a fork at load. */
    @Test
    fun aLogThatHoldsAnotherEntryAtTheTopMarksAFork() = runBlocking<Unit> {
        val t = two(p)
        val log = cutBack(t)
        val other2 = keyUpdateOn(t, log, 1)
        val other3 = keyUpdateOn(t, log.take(2) + other2, 2)
        t.storage.write(Names.log(t.circle), frames(*(log.take(2) + other2 + other3).toTypedArray()))
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        assertEquals(t.b.deviceId, again.forkedBy(t.circle))
    }

    /** A storage in which another process raises the top just before this one writes its own. */
    private class Raced(private val inner: MemoryStorage, private val name: String, private val higher: ByteArray) : Storage {
        var raced = false

        override fun read(name: String): ByteArray? = inner.read(name)

        override fun write(name: String, data: ByteArray) = inner.write(name, data)

        override fun append(name: String, data: ByteArray) = inner.append(name, data)

        override fun delete(name: String) = inner.delete(name)

        override fun update(name: String, change: (ByteArray?) -> ByteArray?) {
            if (name == this.name && !raced) {
                raced = true
                inner.write(name, higher)
            }
            inner.update(name, change)
        }

        override val identityVault: IdentityVault get() = inner.identityVault
    }

    /** The top is written only upward: one that another process raised meanwhile stays. */
    @Test
    fun theStoredTopIsNeverLowered() = runBlocking<Unit> {
        val t = two(p)
        val higher = encode {
            u64(9UL)
            bytes(ByteArray(32) { 7 })
        }
        val raced = Raced(t.storage, Names.logTop(t.circle), higher)
        val again = assertNotNull(Client.load(p, t.server, raced))
        t.server.entries.add(keyUpdateOn(t, t.a.entries(t.circle), 1))
        again.sync(t.circle) // takes entry 2 and goes to write (2, head) as the top
        assertTrue(raced.raced)
        assertEquals(9UL, readAll(t.storage.read(Names.logTop(t.circle))!!) { u64().also { bytes(32) } })
    }

    /** The top another process stored is read before a page is applied: what the app is served below it is held. */
    @Test
    fun theTopAnotherProcessRaisedIsReadBeforeAPageIsApplied() = runBlocking<Unit> {
        val t = two(p)
        val base = t.a.entries(t.circle)
        val extension = assertNotNull(Client.load(p, t.server, t.storage))
        t.server.entries.add(keyUpdateOn(t, base, 1))
        extension.sync(t.circle)
        t.server.entries.add(keyUpdateOn(t, extension.entries(t.circle), 2))
        extension.sync(t.circle)
        assertEquals(4, framesLenient(t.storage.read(Names.log(t.circle))!!).size)

        val other = keyUpdateOn(t, base, 1)
        t.server.entries.clear()
        t.server.entries.addAll(base + other)
        assertFailsWith<ClientException> { t.a.sync(t.circle) } // the app, in memory at entry 1
        assertEquals(1L, t.a.state(t.circle)!!.seq)
        assertEquals(4, framesLenient(t.storage.read(Names.log(t.circle))!!).size, "the other entry 2 didn't reach the file")
    }

    /** A third member, C, admitted by A; the test holds C's keys. */
    private suspend fun third(t: Two): DeviceKeys {
        val pending = t.a.invite(t.circle, "Family", "A")
        val ik = p.random(32)
        val c = DeviceKeys.create(p, DeviceKind.PHONE, t.a.clock.now(), ik)
        val commit = pending.invite.termsCommit(p)
        val consent = Joining.consent(p, p.crypto.ed25519(ik), t.circle, pending.inviteId, c.cert, c.bundle, commit)
        t.server.joinRequest = Joining.request(p, pending.invite.secret, c.cert, c.chain, c.bundle, commit, consent, "C")
        assertEquals(c.deviceId, assertNotNull(t.a.admit(pending)).deviceId)
        return c
    }

    /** A server that lists [listed] as a circle's objects, with the cursor "c1", and notes the cursor it was asked from. */
    private class Listing(private val inner: LyingServer) : Transport by inner {
        val listed = ArrayList<ByteArray>()
        val since = ArrayList<String?>()

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val path = request.url.removePrefix(TEST_URL)
            if (request.method == "GET" && Regex("/v1/circles/[^/]+/objects(\\?.*)?").matches(path)) {
                since.add(Regex("since=([^&]+)").find(path)?.groupValues?.get(1))
                return HttpResponse(200, mapOf("Kinfold-Cursor" to "c1"), frames(*listed.toTypedArray()))
            }
            if (request.method == "GET" && "/objects/" in path) {
                val id = path.substringAfterLast('/')
                val o = listed.lastOrNull { ca.gureet.kinfold.core.wire.Base64Url.encode(StoredObject.parse(it).objectId.toByteArray()) == id }
                return if (o != null) HttpResponse(200, emptyMap(), o) else HttpResponse(404, emptyMap(), """{"error":"not_found"}""".encodeToByteArray())
            }
            return inner.exchange(request)
        }
    }

    /**
     * A kept record that doesn't open, as when an epoch secret is missing, is a floor (no older
     * revision of that object is taken), and the next listing starts from the top although
     * `objstate-` holds a cursor.
     */
    @Test
    fun aRecordThatDoesNotOpenIsAFloorAndSetsTheCursorBack() = runBlocking<Unit> {
        val t = two(p)
        val c = third(t)
        val listing = Listing(t.server)
        val a = assertNotNull(Client.load(p, listing, t.storage))
        val n = Bytes.of(p.random(8))
        assertNotNull(a.writeObject(t.circle, Payloads.place(p, a.keys.accountId, n, "Home", 436_532_000L, -793_832_000L, 150L)))
        a.removeMember(t.circle, c.accountId) // epoch 1
        assertEquals(1L, a.state(t.circle)!!.epoch)
        assertNotNull(a.writeObject(t.circle, Payloads.place(p, a.keys.accountId, n, "Home, moved", 436_532_000L, -793_832_000L, 150L)))
        assertEquals(listOf(2UL), a.storedObjects(t.circle, "place").map { it.rev })
        a.syncObjects(t.circle)
        assertEquals("c1", listing.since.last(), "the listing goes on from the stored cursor")

        // The file as a compaction would leave it (the newest record only), and epoch 1's secret gone.
        val records = framesLenient(t.storage.read(Names.objects(t.circle))!!)
        t.storage.write(Names.objects(t.circle), frames(records.last()))
        val secrets = t.storage.read(Names.secrets(t.circle))!!
        assertEquals(72, secrets.size)
        t.storage.write(Names.secrets(t.circle), secrets.copyOf(36))

        val without = assertNotNull(Client.load(p, listing, t.storage))
        assertEquals(emptyList(), without.storedObjects(t.circle, "place").map { it.rev })
        // The server lists the first revision, which it should no longer hold.
        listing.listed.add(t.server.objects.first())
        listing.since.clear()
        without.syncObjects(t.circle)
        assertEquals(listOf<String?>(null), listing.since, "listed from the top, not from the stored cursor")
        assertEquals(emptyList(), without.storedObjects(t.circle, "place").map { it.rev }, "the older revision was not taken")
        assertEquals(1, framesLenient(t.storage.read(Names.objects(t.circle))!!).size, "and the record that didn't open is still there")
    }
}
