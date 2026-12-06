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
            st.device(t.b.deviceId)!!.pq,
        )
        return encode {
            u64(now)
            bytes(Envelope.copyFor(env, t.a.keys.deviceId)!!)
        }
    }

    /**
     * The server hides B's `UPDATE_KEY` from A, and B's SOS names it. A stops sending to the
     * circle and names B's phone, across a restart, until the server serves the entry.
     */
    @Test
    fun aForkedLogStopsSendingAndNamesTheDevice() = runBlocking<Unit> {
        val t = two(p)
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
        val mine = Envelope.parse(t.server.uploads.last()).recipients.single { it.id == t.b.deviceId }
        assertTrue(mine.keyId != t.b.keyId, "wrapped to B's new key")
    }

    /** The person, having checked with B, lets the phone send again. */
    @Test
    fun thePersonCanLetAForkedPhoneSendAgain() = runBlocking<Unit> {
        val t = two(p)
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
        val t = two(p)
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
        val t = two(p)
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
        val t = two(p)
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
        val t = two(p)
        val other = Bytes.of(ByteArray(16) { 0x59 })
        t.a.addCircle(other)
        assertFailsWith<ClientException> { t.a.sync(other) }
        assertEquals(-1L, t.a.state(other)!!.seq)
    }

    /** A server that reports one entry more than it serves, and serves only what the phone holds, gets one more request, not thousands. */
    @Test
    fun syncStopsWhenTheServerServesNothingNew() = runBlocking<Unit> {
        val t = two(p)
        t.server.logGets = 0
        t.server.teasing = true
        assertFailsWith<ClientException> { t.a.sync(t.circle) }
        assertEquals(1, t.server.logGets)
    }

    /** While forked, the phone posts nothing to the log either, but it may still leave. */
    @Test
    fun aForkedPhoneWritesNothingToTheLogButMayLeave() = runBlocking<Unit> {
        val t = two(p)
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
        val t = two(p)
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
        val t = two(p)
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
        val t = two(p)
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
        val t = two(p)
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
}
