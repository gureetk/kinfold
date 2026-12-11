package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.app.Seen as Fix
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.EpochWraps
import ca.gureet.kinfold.core.client.ForkedException
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.framesLenient
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.setAdmin
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.objects.StoredObject
import ca.gureet.kinfold.core.objects.StoredObjects
import ca.gureet.kinfold.core.rendezvous.Joining
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A server that serves a branch below the top this phone verified, or a log cut back below it
 * (PROTOCOL.md §6.7, §7.7): what the branch brings stays apart from the phone's state until the
 * entry at the top matches, and a cut-back phone says why it has stopped sending.
 */
class HeldBranchTest {
    private val p = Primitives(platformCrypto())

    /** An `UPDATE_KEY` by [keys] on [on]'s current head. */
    private suspend fun keyUpdate(t: Two, keys: DeviceKeys, on: Client = t.a): ByteArray {
        val st = on.state(t.circle)!!
        val now = on.clock.now()
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.UPDATE_KEY.code, t.circle, (st.seq + 1).toULong(), st.head, now, keys.deviceId, st.epoch,
        )
        return LogEntry.build(p, keys.signing, header, Body.UpdateKey(keys.rotated(p, now).bundle).encode())
    }

    /** A circle envelope from [keys] to A, naming [head]. */
    private suspend fun envelopeFrom(t: Two, keys: DeviceKeys, head: Bytes, seq: ULong, to: Client = t.a): ByteArray {
        val st = to.state(t.circle)!!
        val now = to.clock.now()
        val env = Envelope.seal(
            p, keys.signing,
            EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, keys.deviceId, seq, now, 3_600L, head),
            listOf(st.device(to.keys.deviceId)!!),
            Payloads.heartbeat(now, emptyList()).encode(),
            st.device(keys.deviceId)?.pq == true,
        )
        return encode {
            u64(now)
            bytes(Envelope.copyFor(env, to.keys.deviceId)!!) // what the server delivers: the envelope and this device's body
        }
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

    /**
     * An entry by [by], an admin on [on]'s state, that removes [gone] and starts the next epoch
     * with [secret], wrapped to every device that stays: what a member who is, or was, an admin
     * can sign for a server that serves it as a branch.
     */
    private suspend fun removalBy(t: Two, by: DeviceKeys, gone: Bytes, secret: ByteArray, on: Client = t.a): ByteArray {
        val st = on.state(t.circle)!!
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.REMOVE_MEMBER.code, t.circle, (st.seq + 1).toULong(), st.head, on.clock.now(), by.deviceId, st.epoch,
        )
        val wraps = EpochWraps.seal(p, st, header, st.receivingDevices().filter { it.accountId != gone }, secret)
        return LogEntry.build(p, by.signing, header, Body.RemoveMember(gone, Details.epochCommit(p, st.epoch + 1, secret), wraps).encode())
    }

    private fun secretsIn(storage: Storage, circle: Bytes): Map<Long, ByteArray> {
        val data = storage.read(Names.secrets(circle)) ?: return emptyMap()
        val out = LinkedHashMap<Long, ByteArray>()
        var at = 0
        while (data.size - at >= 36) {
            var epoch = 0L
            for (i in 0 until 4) epoch = (epoch shl 8) or (data[at + i].toLong() and 0xff)
            out[epoch] = data.copyOfRange(at + 4, at + 36)
            at += 36
        }
        return out
    }

    /**
     * A branch below the top whose entry starts an epoch, with a secret its author chose, is
     * dropped with its secret: when the real log starts that epoch, the phone takes the real
     * secret, and seals under it. One process, with the log's file cut back.
     */
    @Test
    fun aDroppedBranchLeavesNoEpochSecret() = runBlocking<Unit> {
        val t = two(p)
        val c = third(t)
        t.a.setAdmin(t.circle, t.b.accountId, true) // entry 3: B is an admin
        val base = t.a.entries(t.circle)
        assertEquals(4, base.size)

        // What B, an admin at entry 3, signs for the server: entry 4', which starts epoch 1 with a secret B chose.
        val theirs = p.random(32)
        val branch = removalBy(t, t.b, c.accountId, theirs)

        // The real log goes on without a new epoch: entries 4 and 5.
        t.server.entries.add(keyUpdate(t, c))
        t.a.sync(t.circle)
        t.server.entries.add(keyUpdate(t, t.b))
        t.a.sync(t.circle)
        val real = t.a.entries(t.circle)
        assertEquals(6, real.size)
        assertEquals(0L, t.a.state(t.circle)!!.epoch)

        // The phone's file holds less than its top (entries 0 to 3 of 6).
        t.storage.write(Names.log(t.circle), frames(*real.take(4).toTypedArray()))
        val again = assertNotNull(Client.load(p, t.server, t.storage))

        // The server serves the branch, which ends below the top: it is dropped, as the fix intends.
        t.server.entries.clear()
        t.server.entries.addAll(base)
        t.server.entries.add(branch)
        assertFailsWith<ClientException> { again.sync(t.circle) }
        assertEquals(3L, again.state(t.circle)!!.seq, "the branch was dropped")
        assertEquals(4, framesLenient(t.storage.read(Names.log(t.circle))!!).size, "and never reached the log's file")

        // And so was its epoch secret, in memory and in storage.
        assertNull(again.secrets(t.circle)[1L], "the branch's secret for epoch 1 isn't held")
        assertNull(secretsIn(t.storage, t.circle)[1L], "or stored")

        // The real log comes back, and then A removes B: the real epoch 1, with a secret A makes and wraps to itself.
        t.server.entries.clear()
        t.server.entries.addAll(real)
        again.sync(t.circle)
        again.removeMember(t.circle, t.b.accountId)
        val st = again.state(t.circle)!!
        assertEquals(1L, st.epoch)
        assertNull(st.device(t.b.deviceId), "B is out")
        val held = assertNotNull(again.secrets(t.circle)[1L])
        assertTrue(!theirs.contentEquals(held), "A holds its own secret as epoch 1's")
        assertEquals(st.commits[1L], Details.epochCommit(p, 1L, held), "the one the log commits to")

        // A's next place is sealed under it: B's secret doesn't open it.
        val place = Payloads.place(p, again.keys.accountId, Bytes.of(p.random(8)), "Grandma's house", 436_532_000L, -793_832_000L, 150L)
        assertNotNull(again.writeObject(t.circle, place))
        val stored = StoredObject.parse(t.server.objects.last())
        assertEquals(1L, stored.epoch)
        assertNull(StoredObjects.payloadOf(p, stored, theirs), "B's secret doesn't open A's place")
        assertNotNull(StoredObjects.payloadOf(p, stored, held))

        val later = assertNotNull(Client.load(p, t.server, t.storage))
        assertContentEquals(held, later.secrets(t.circle)[1L], "and after a restart")
    }

    /**
     * The same on an iPhone, with no file lost: the app and its extension are two clients on one
     * storage. The extension has verified entries 4 and 5 and raised the stored top; the app, in
     * memory at entry 3, reads the top and so stages what it is served below it. Served B's
     * branch, it drops it, and writes none of it to the shared files.
     */
    @Test
    fun onAnIphoneTheAppStoresNothingOfABranch() = runBlocking<Unit> {
        val t = two(p)
        val c = third(t)
        t.a.setAdmin(t.circle, t.b.accountId, true)
        val base = t.a.entries(t.circle)
        val theirs = p.random(32)
        val branch = removalBy(t, t.b, c.accountId, theirs)

        val extension = assertNotNull(Client.load(p, t.server, t.storage))
        t.server.entries.add(keyUpdate(t, c))
        extension.sync(t.circle)
        t.server.entries.add(keyUpdate(t, t.b, on = extension))
        extension.sync(t.circle)
        val real = extension.entries(t.circle)
        assertEquals(6, framesLenient(t.storage.read(Names.log(t.circle))!!).size, "the file holds all six entries")
        assertEquals(3L, t.a.state(t.circle)!!.seq, "the app's memory is at entry 3")

        t.server.entries.clear()
        t.server.entries.addAll(base)
        t.server.entries.add(branch)
        assertFailsWith<ClientException> { t.a.sync(t.circle) }
        assertEquals(3L, t.a.state(t.circle)!!.seq)
        assertNull(secretsIn(t.storage, t.circle)[1L], "the branch's secret isn't in the shared file")
        assertEquals(6, framesLenient(t.storage.read(Names.log(t.circle))!!).size, "and the log's file is as the extension left it")

        t.server.entries.clear()
        t.server.entries.addAll(real)
        val next = assertNotNull(Client.load(p, t.server, t.storage)) // the extension's next run
        assertNull(next.secrets(t.circle)[1L])
        t.a.sync(t.circle)
        assertEquals(5L, t.a.state(t.circle)!!.seq, "the app takes the real log")
    }

    /** A server that reports one entry more than it serves, and then fails every request for the log. */
    private class Stalling(private val inner: LyingServer) : Transport by inner {
        var logGets = 0

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            if (request.method == "GET" && request.url.contains("/log")) {
                if (++logGets > 1) return HttpResponse(503, emptyMap(), """{"error":"unavailable"}""".encodeToByteArray())
                val r = inner.exchange(request)
                val seq = r.header("Kinfold-Seq")!!.toLong()
                val headers = mapOf("Kinfold-Time" to r.header("Kinfold-Time")!!, "Kinfold-Seq" to (seq + 1).toString(), "Kinfold-Head" to Base64Url.encode(ByteArray(32)))
                return HttpResponse(r.status, headers, r.body)
            }
            return inner.exchange(request)
        }
    }

    /**
     * A server that says "more" and then answers the next request with an error leaves nothing
     * of a branch below the top behind: the phone's state stays the one it verified, envelopes on
     * the branch aren't opened, and it sends nothing until the server serves the rest.
     */
    @Test
    fun aBranchAServerStopsServingIsNotThePhonesState() = runBlocking<Unit> {
        val t = two(p)
        val c = third(t)
        t.a.setAdmin(t.circle, t.b.accountId, true)
        val base = t.a.entries(t.circle)
        val theirs = p.random(32)
        val branch = removalBy(t, t.b, c.accountId, theirs) // B's entry 4': C is out

        // The real log: A removes B (entry 4), and C renews its key (entry 5).
        t.a.removeMember(t.circle, t.b.accountId)
        t.server.entries.add(keyUpdate(t, c))
        t.a.sync(t.circle)
        val real = t.a.entries(t.circle)
        assertEquals(6, real.size)
        assertNull(t.a.state(t.circle)!!.device(t.b.deviceId))

        t.storage.write(Names.log(t.circle), frames(*real.take(4).toTypedArray()))
        t.server.entries.clear()
        t.server.entries.addAll(base)
        t.server.entries.add(branch)
        val stalling = Stalling(t.server)
        val again = assertNotNull(Client.load(p, stalling, t.storage))
        val saw = Seen()
        again.listener = saw

        assertFails { again.sync(t.circle) } // the second page never comes
        val st = again.state(t.circle)!!
        assertEquals(LogEntry.hash(p, real[3]), st.head, "the phone's state is the log its file holds")
        assertNotNull(st.device(c.deviceId), "C, whom the branch removes, is a member")
        assertEquals(4, framesLenient(t.storage.read(Names.log(t.circle))!!).size, "none of the branch is in the file")

        // An envelope from B naming B's entry isn't opened.
        again.receiveSafely(envelopeFrom(t, t.b, LogEntry.hash(p, branch), 7UL, to = again))
        assertEquals(0, saw.delivered.size, "B's envelope wasn't delivered")
        assertTrue(again.behind(t.circle))
        assertFailsWith<ClientException> { again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())) }
        assertTrue(!theirs.contentEquals(secretsIn(t.storage, t.circle)[1L]))
    }

    private class Host(private val c: Client, override val storage: Storage) : FamilyHost {
        override suspend fun client(): Client = c

        override fun hasDevice(): Boolean = true

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = c.clock.now()

        override fun timeOfDay(ms: Long): String = "noon"
    }

    /**
     * A phone that holds less of the log than it verified sends nothing, and says so: the
     * family's state says it has stopped sending, so the home screen shows a card and the SOS
     * and check-in screens don't blame the network. The server is reachable; it serves a log cut
     * back below what this phone verified (§6.7's rollback).
     */
    @Test
    fun aCutBackPhoneSendsNothingAndSaysSo() = runBlocking<Unit> {
        val t = two(p)
        t.server.entries.add(keyUpdate(t, t.b))
        t.a.sync(t.circle)
        t.storage.write(Names.log(t.circle), frames(*t.a.entries(t.circle).take(2).toTypedArray()))
        t.server.serve = 2 // the server serves the cut-back log, and goes on answering
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        val family = Family(Host(again, t.storage))
        val alerts = ArrayList<Alert>()
        family.onAlert = { alerts.add(it) }
        val failed = ArrayList<String>()
        again.listener = object : ClientListener {
            override suspend fun forked(circleId: Bytes, sender: Device) = family.forked(sender)

            override suspend fun failed(what: String, error: Throwable) {
                failed.add(what)
            }
        }
        again.catchUp() // as at every start and every new stream
        assertEquals(listOf("catching up a circle's log"), failed, "the app's log gets a line; FamilyEvents.failed does no more")

        val here = Fix(again.clock.now().toLong(), 436_532_000L, -793_832_000L, 10L, null, null, null)
        val uploads = t.server.uploads.size
        assertFalse(family.startSos(here), "the SOS didn't go")
        assertFalse(family.checkIn(here, null), "nor a check-in")
        assertEquals(uploads, t.server.uploads.size)
        family.refresh()
        val ui = family.ui.value
        assertTrue(ui.mySos != null && !ui.mySosSent)
        assertTrue(ui.cutBack && ui.stopped, "the screens say this phone has stopped sending")
        assertNull(ui.forkedBy)
    }

    /**
     * Send again lets the head through, whichever device names it: in a family of three or more,
     * the other devices on the hidden part name the same head, and the person's check was about
     * that change. A later head stops the phone again.
     */
    @Test
    fun sendAgainHoldsForTheHeadWhoeverNamesIt() = runBlocking<Unit> {
        val t = two(p)
        val c = third(t)
        val family = Family(Host(t.a, t.storage))
        val alerts = ArrayList<Alert>()
        family.onAlert = { alerts.add(it) }
        t.a.listener = object : ClientListener {
            override suspend fun forked(circleId: Bytes, sender: Device) = family.forked(sender)
        }
        val hidden = keyUpdate(t, t.b)
        t.server.serve = t.server.entries.size
        t.server.entries.add(hidden)
        val head = LogEntry.hash(p, hidden)

        t.a.receive(envelopeFrom(t, t.b, head, 1UL))
        assertNotNull(family.ui.value.forkedBy)
        family.sendAgain()
        assertNull(family.ui.value.forkedBy)
        assertNotNull(t.a.send(t.circle, Payloads.heartbeat(t.a.clock.now(), emptyList())))

        t.a.receive(envelopeFrom(t, c, head, 1UL)) // C's phone, on the same head
        assertNull(family.ui.value.forkedBy, "not stopped again")
        assertNotNull(t.a.send(t.circle, Payloads.heartbeat(t.a.clock.now(), emptyList())))
        assertEquals(1, alerts.count { it.kind == AlertKind.FORKED }, "and no second alert")

        // Another change the server hides does stop it.
        val later = keyUpdate(t, c, on = t.a).let { raw ->
            t.server.entries.add(raw)
            LogEntry.hash(p, raw)
        }
        t.a.receive(envelopeFrom(t, c, later, 2UL))
        assertNotNull(family.ui.value.forkedBy, "a later head stops it again")
        assertFailsWith<ForkedException> { t.a.send(t.circle, Payloads.heartbeat(t.a.clock.now(), emptyList())) }
    }

    /**
     * After Send again, what the named device sends on the hidden head is still dropped (§7.6
     * step 7): the dialog says so. Nothing marks it again.
     */
    @Test
    fun afterSendAgainTheNamedDevicesEnvelopesAreStillDropped() = runBlocking<Unit> {
        val t = two(p)
        val hidden = keyUpdate(t, t.b)
        t.server.serve = t.server.entries.size
        t.server.entries.add(hidden)
        val head = LogEntry.hash(p, hidden)
        t.a.receive(envelopeFrom(t, t.b, head, 1UL))
        t.a.sendAgain(t.circle)
        assertNull(t.a.forkedBy(t.circle))
        val before = t.saw.delivered.size
        for (i in 2..5) t.a.receive(envelopeFrom(t, t.b, head, i.toULong()))
        assertEquals(before, t.saw.delivered.size, "none of B's four envelopes was delivered")
        assertNull(t.a.forkedBy(t.circle), "and nothing marks it")
        assertEquals(1, t.saw.forked.size)
    }

    /**
     * At load, a frame that only parses as an entry at a seq the log already holds is damage, not
     * a second history: it names no one and marks no fork. Here it is entry 1 with its last byte
     * changed, as a damaged file could hold.
     */
    @Test
    fun aFrameThatOnlyParsesMarksNoForkAtLoad() = runBlocking<Unit> {
        val t = two(p)
        val entries = t.a.entries(t.circle)
        val damaged = entries[1].copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
        t.storage.append(Names.log(t.circle), frames(damaged))
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        val saw = Seen()
        again.listener = saw
        assertNull(again.forkedBy(t.circle), "no fork, by an entry no one signed")
        assertNotNull(again.send(t.circle, Payloads.heartbeat(again.clock.now(), emptyList())))
        assertFalse(saw.forked.isNotEmpty())
    }
}
