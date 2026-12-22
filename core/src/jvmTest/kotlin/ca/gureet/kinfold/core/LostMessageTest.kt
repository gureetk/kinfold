// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.ForkedException
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.NotKeptException
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.PendingRecord
import ca.gureet.kinfold.core.client.PendingRecords
import ca.gureet.kinfold.core.client.Replay
import ca.gureet.kinfold.core.client.SentAs
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.Why
import ca.gureet.kinfold.core.client.framesLenient
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The server gives a message once. When a step after that fails on this phone's side, the message
 * is kept and tried again, by this run of the app or the next, and handed over once, by one of the
 * processes that share the phone's files (PROTOCOL.md §7.6). And while the server hides a change
 * to the family, the phone goes on knowing which (§7.7).
 */
class LostMessageTest {
    private val p = Primitives(platformCrypto())

    /** How far A's wall clock has been moved on, to let a wait pass. */
    @Volatile
    private var ahead = 0L
    private val wall = { System.currentTimeMillis() + ahead }

    /** An inbox that gives what is past the cursor, as the real one does, and a log that fails while [failLog] says so. */
    private class Net(server: LyingServer) {
        val inbox = ArrayList<ByteArray>()
        var failLog = 0
        var logGets = 0

        /** Each cursor a client came with. */
        val since = ArrayList<Int>()

        init {
            server.before = before@{ path, request ->
                if (path.startsWith("/v1/inbox")) {
                    val from = Regex("since=(\\d+)").find(path)?.groupValues?.get(1)?.toInt() ?: 0
                    since.add(from)
                    return@before HttpResponse(200, mapOf("Kinfold-Time" to System.currentTimeMillis().toString(), "Kinfold-Cursor" to inbox.size.toString()), frames(*inbox.drop(from).toTypedArray()))
                }
                if (request.method == "GET" && path.contains("/log")) {
                    logGets++
                    if (failLog > 0) {
                        failLog--
                        throw TransportException("the connection dropped")
                    }
                }
                null
            }
        }
    }

    /** The app: what it was handed, unless it [fails]. */
    private class App(var fails: Int = 0) : ClientListener {
        val got = ArrayList<Delivery>()
        val refused = ArrayList<Reason>()
        val failed = ArrayList<String>()
        var tries = 0

        override suspend fun delivered(delivery: Delivery) {
            tries++
            if (fails > 0) {
                fails--
                throw IllegalStateException("the app can't act on it now")
            }
            got.add(delivery)
        }

        override suspend fun refused(circleId: Bytes?, reason: Reason, sender: ca.gureet.kinfold.core.log.Device?) {
            refused.add(reason)
        }

        override suspend fun failed(what: String, error: Throwable) {
            failed.add("$what: $error")
        }
    }

    /** What the server delivers of an envelope from B on [head], its [payload] a heartbeat unless one is given. */
    private suspend fun fromB(t: Two, head: Bytes, seq: ULong, payload: Json.Obj? = null): ByteArray {
        val st = t.a.state(t.circle)!!
        val now = t.a.clock.now()
        val env = Envelope.seal(
            p, t.b.signing, EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, seq, now, 86_400L, head),
            listOf(st.device(t.a.keys.deviceId)!!), (payload ?: Payloads.heartbeat(now, emptyList())).encode(), st.device(t.b.deviceId)!!.pq,
        )
        return encode {
            u64(now)
            bytes(Envelope.copyFor(env, t.a.keys.deviceId)!!)
        }
    }

    /** B renews its key, as every phone does each week, on top of [after] or the log's end: the entry, which the server may have or not. */
    private suspend fun renewal(t: Two, after: ByteArray = t.server.entries.last(), seq: Int = t.server.entries.size): ByteArray {
        val now = t.a.clock.now()
        return LogEntry.build(
            p, t.b.signing,
            EntryHeader(Protocol.VERSION, Protocol.SUITE, EntryType.UPDATE_KEY.code, t.circle, seq.toULong(), LogEntry.hash(p, after), now, t.b.deviceId, t.a.state(t.circle)!!.epoch),
            Body.UpdateKey(t.b.rotated(p, now).bundle).encode(),
        )
    }

    private suspend fun loaded(t: Two, storage: Storage = t.storage, app: ClientListener = App()): Client {
        val c = assertNotNull(Client.load(p, t.server, storage, wall = wall))
        c.listener = app
        c.login()
        return c
    }

    private fun pending(t: Two, storage: Storage = t.storage): List<PendingRecord> =
        storage.read(Names.pending(t.circle))?.let { raw -> framesLenient(raw).map { assertNotNull(PendingRecord.decode(it)) } } ?: emptyList()

    private suspend fun until(what: String, done: suspend () -> Boolean) {
        repeat(400) {
            if (done()) return
            kotlinx.coroutines.delay(10)
        }
        throw AssertionError("never came: $what")
    }

    // ---- the log can't be fetched ----

    @Test
    fun aMessageOutlivesOneFailedRequest() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val app = App()
        val a = loaded(t, app = app)
        val entry = renewal(t)
        t.server.entries.add(entry)
        net.inbox.add(fromB(t, LogEntry.hash(p, entry), 1UL))

        // A push wakes the phone, which fetches its inbox; the request for the log, which comes next, drops.
        net.failLog = 1
        assertEquals(1, a.fetchInbox())
        assertEquals(0, app.got.size)
        assertEquals(Why.LOG, pending(t).single().why)
        assertNull(a.forkedBy(t.circle), "a request that failed shows nothing")

        // The next fetch of the log that works brings it, whatever it was for.
        a.sync(t.circle)
        until("the message") { app.got.size == 1 }
        until("the end of it") { pending(t).isEmpty() }

        // Once: not by the next fetch, nor when the server gives it again, nor after a restart.
        assertEquals(0, a.fetchInbox())
        a.receive(net.inbox.single())
        val later = App()
        loaded(t, app = later).receive(net.inbox.single())
        assertEquals(1, app.got.size)
        assertEquals(0, later.got.size)
        assertEquals(listOf(Reason.REPLAY), later.refused)
    }

    @Test
    fun theNextRunOfTheAppTriesAgain() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val a = loaded(t)
        val entry = renewal(t)
        t.server.entries.add(entry)
        net.inbox.add(fromB(t, LogEntry.hash(p, entry), 1UL))
        net.failLog = 1
        a.fetchInbox()

        val app = App()
        val again = loaded(t, app = app)
        again.catchUp()
        until("the message") { app.got.size == 1 }
        assertEquals(0, again.fetchInbox(), "the server doesn't give it again")
    }

    /** The wait doubles with each failure, and a wait that is up needs no other reason to try. */
    @Test
    fun aLogThatKeepsFailingIsAskedForLessAndLess() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val app = App()
        val a = loaded(t, app = app)
        val entry = renewal(t)
        t.server.entries.add(entry)
        net.inbox.add(fromB(t, LogEntry.hash(p, entry), 1UL))
        net.failLog = Int.MAX_VALUE
        a.fetchInbox()
        val asked = net.logGets
        a.fetchInbox()
        assertEquals(asked, net.logGets, "not before its time")
        var gets = 0
        // Half an hour, looked at every second.
        repeat(1_800) {
            ahead += 1_000
            val before = net.logGets
            a.retryPending()
            gets += net.logGets - before
        }
        assertEquals(8, gets, "after 5 s, 10 s, 20 s and so on")
        net.failLog = 0
        ahead += 3_600_000
        a.fetchInbox()
        assertEquals(1, app.got.size)
    }

    /** One message whose log can't be had holds up no other, and no more than one request is made for all that wait. */
    @Test
    fun oneThatWaitsHoldsUpNoOther() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val app = App()
        val a = loaded(t, app = app)
        val head = a.state(t.circle)!!.head
        val entry = renewal(t)
        t.server.entries.add(entry)
        for (i in 1..5) net.inbox.add(fromB(t, LogEntry.hash(p, entry), i.toULong()))
        net.inbox.add(fromB(t, head, 6UL))
        net.failLog = 5
        a.fetchInbox()
        assertEquals(listOf(6UL), app.got.map { it.seq })
        assertEquals(5, pending(t).size)
        val gets = net.logGets
        ahead += 6_000
        a.retryPending()
        assertEquals(1, net.logGets - gets)
        assertEquals(listOf(6UL, 1UL, 2UL, 3UL, 4UL, 5UL), app.got.map { it.seq })
        assertTrue(pending(t).isEmpty())
    }

    /** What the message proves isn't lost either: once the server answers and still lacks the head, it hides something. */
    @Test
    fun aHiddenChangeShowsOnceTheServerAnswers() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val app = App()
        val a = loaded(t, app = app)
        net.inbox.add(fromB(t, LogEntry.hash(p, renewal(t)), 1UL))
        net.failLog = 1
        a.fetchInbox()
        assertNull(a.forkedBy(t.circle))
        a.sync(t.circle)
        until("the mark") { a.forkedBy(t.circle) == t.b.deviceId }
        until("the refusal") { app.refused == listOf(Reason.UNKNOWN_LOG_HEAD) }
        assertTrue(pending(t).isEmpty())
    }

    // ---- the app can't act on it ----

    @Test
    fun aMessageTheAppFailedOnComesAgain() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val app = App(fails = 2)
        val a = loaded(t, app = app)
        net.inbox.add(fromB(t, a.state(t.circle)!!.head, 1UL))
        a.fetchInbox()
        assertEquals(1, app.tries)
        assertEquals(Why.HAND_OVER, pending(t).single().why)

        // Not at once, however often the server gives it again.
        repeat(20) { a.receiveSafely(net.inbox.single()) }
        a.fetchInbox()
        assertEquals(1, app.tries)
        // After a minute, and then after two.
        ahead += 61_000
        a.fetchInbox()
        assertEquals(2, app.tries)
        ahead += 61_000
        a.fetchInbox()
        assertEquals(2, app.tries)
        ahead += 61_000
        a.fetchInbox()
        assertEquals(1, app.got.size)
        assertTrue(pending(t).isEmpty())
        a.receive(net.inbox.single())
        assertEquals(1, app.got.size)
        assertEquals(listOf(Reason.REPLAY), app.refused)
    }

    /** Stopping isn't failing: a message whose handling was cancelled is due at once. */
    @Test
    fun aMessageCutShortIsDueAtOnce() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val began = CompletableDeferred<Unit>()
        val a = loaded(
            t,
            app = object : ClientListener {
                override suspend fun delivered(delivery: Delivery) {
                    began.complete(Unit)
                    CompletableDeferred<Unit>().await()
                }
            },
        )
        val record = fromB(t, a.state(t.circle)!!.head, 1UL)
        val job = launch(Dispatchers.Default) { a.receive(record) }
        began.await()
        job.cancelAndJoin()
        val app = App()
        a.listener = app
        a.retryPending()
        assertEquals(1, app.got.size)
    }

    /** An envelope that passed the day of §7.6 step 11 when it came isn't a downgrade because it waited here. */
    @Test
    fun theDayIsJudgedByWhenItCame() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val app = App(fails = 1)
        val a = loaded(t, app = app)
        val record = fromB(t, a.state(t.circle)!!.head, 1UL)
        runCatching { a.receive(record) }
        val passed = assertNotNull(pending(t).single().passedAt)
        assertTrue(passed in (wall() - 60_000).toULong()..wall().toULong())
        // Another failure two days on doesn't move it.
        app.fails = 1
        ahead += 2 * 86_400_000L
        a.retryPending()
        assertEquals(passed, pending(t).single().passedAt)
    }

    // ---- a full disk ----

    /** Files that can't grow while [full]. */
    private class Disk(private val inner: Storage) : Storage by inner {
        var full = false

        private fun check() {
            if (full) throw IllegalStateException("no space left on the device")
        }

        override fun write(name: String, data: ByteArray) {
            check()
            inner.write(name, data)
        }

        override fun append(name: String, data: ByteArray) {
            check()
            inner.append(name, data)
        }

        override fun update(name: String, change: (ByteArray?) -> ByteArray?) {
            change(read(name))?.let { write(name, it) }
        }
    }

    /** A message that can be neither handled nor kept stays on the server: the cursor doesn't pass it. */
    @Test
    fun aFullDiskLeavesTheMessageOnTheServer() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val app = App()
        val disk = Disk(t.storage)
        val a = loaded(t, storage = disk, app = app)
        val head = a.state(t.circle)!!.head
        net.inbox.add(fromB(t, head, 1UL))
        a.fetchInbox()
        assertEquals("1", a.cursor())

        net.inbox.add(fromB(t, head, 2UL))
        disk.full = true
        assertFailsWith<NotKeptException> { a.fetchInbox() }
        assertEquals("1", a.cursor())
        assertEquals(1, app.got.size)
        disk.full = false
        a.fetchInbox()
        assertEquals("2", a.cursor())
        assertEquals(listOf(1UL, 2UL), app.got.map { it.seq })
    }

    /** One handed over just before the disk filled is remembered, and written down once there is room. */
    @Test
    fun aFullDiskAfterwardsHandsNothingOverTwice() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val net = Net(t.server)
        val disk = Disk(t.storage)
        var got = 0
        val a = loaded(
            t, storage = disk,
            app = object : ClientListener {
                override suspend fun delivered(delivery: Delivery) {
                    got++
                    disk.full = true
                }
            },
        )
        net.inbox.add(fromB(t, a.state(t.circle)!!.head, 1UL))
        assertFailsWith<NotKeptException> { a.fetchInbox() }
        disk.full = false
        a.fetchInbox()
        assertEquals(1, got)
        assertTrue(pending(t).isEmpty())
        val later = App()
        loaded(t, app = later).receive(net.inbox.single())
        assertEquals(0, later.got.size)
    }

    // ---- held for a secret ----

    /** A teen's request to pause needs roles, which a phone without the family's secrets can't tell. */
    @Test
    fun aHeldMessageOutlivesARestart() = runBlocking<Unit> {
        val t = two(p, teenForMs = 30 * 86_400_000L, wall = wall)
        val net = Net(t.server)
        val secrets = t.a.secrets(t.circle)
        val head = t.a.state(t.circle)!!.head
        val now = t.a.clock.now()
        val ask = fromB(t, head, 1UL, Payloads.pauseRequest(Bytes.of(p.random(8)), 1, now, now + 3_600_000UL))
        t.storage.delete(Names.secrets(t.circle))
        val a = loaded(t)
        assertNotNull(a.state(t.circle)!!.privateUnknownFrom)
        // However often the server repeats it, it is there once.
        repeat(50) { net.inbox.add(ask) }
        a.fetchInbox()
        val held = pending(t).single()
        assertEquals(Why.HELD, held.why)
        assertNotNull(held.passedAt)

        val app = App()
        val again = loaded(t, app = app)
        net.inbox.add(fromB(t, head, 2UL, assertNotNull(Payloads.refresh(secrets, secrets.keys, head))))
        again.fetchInbox()
        assertNull(again.state(t.circle)!!.privateUnknownFrom)
        assertEquals(setOf("pause_req", "refresh"), app.got.map { it.payload.string("t") }.toSet())
        assertEquals(2, app.got.size)
        assertTrue(pending(t).isEmpty(), "nothing waits any more")
    }

    // ---- two processes on the same files ----

    /** An iPhone's app and its push extension often get the same record. Whoever comes second passes it over. */
    @Test
    fun whatOneProcessTookTheOtherDoesNot() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val one = App()
        val app = loaded(t, app = one)
        val two = App()
        val extension = loaded(t, app = two)
        val head = app.state(t.circle)!!.head
        for (i in 1..6) {
            val record = fromB(t, head, i.toULong())
            val (first, second) = if (i % 2 == 0) app to extension else extension to app
            first.receive(record)
            second.receive(record)
        }
        assertEquals(listOf(2UL, 4UL, 6UL), one.got.map { it.seq })
        assertEquals(listOf(1UL, 3UL, 5UL), two.got.map { it.seq })
        assertTrue((one.refused + two.refused).all { it == Reason.REPLAY })
    }

    @Test
    fun oneProcessLeavesAloneWhatTheOtherHasInHand() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val one = App()
        val app = loaded(t, app = one)
        val began = CompletableDeferred<Unit>()
        val end = CompletableDeferred<Unit>()
        val extension = loaded(
            t,
            app = object : ClientListener {
                override suspend fun delivered(delivery: Delivery) {
                    began.complete(Unit)
                    end.await()
                    throw IllegalStateException("and then it fails")
                }
            },
        )
        val record = fromB(t, app.state(t.circle)!!.head, 1UL)
        val theirs = async(Dispatchers.Default) { runCatching { extension.receive(record) } }
        began.await()
        repeat(3) { app.receive(record) }
        app.retryPending()
        assertEquals(0, one.tries, "in the extension's hands")
        end.complete(Unit)
        assertTrue(theirs.await().isFailure)
        ahead += 61_000
        app.retryPending()
        assertEquals(1, one.got.size)
    }

    /** A process stopped halfway, as iOS stops an extension, leaves its message to the other after a minute. */
    @Test
    fun whatAStoppedProcessHadInHandIsTriedAgain() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val one = App()
        val app = loaded(t, app = one)
        val began = CompletableDeferred<Unit>()
        val extension = loaded(
            t,
            app = object : ClientListener {
                override suspend fun delivered(delivery: Delivery) {
                    began.complete(Unit)
                    CompletableDeferred<Unit>().await()
                }
            },
        )
        val record = fromB(t, app.state(t.circle)!!.head, 1UL)
        val stopped = launch(Dispatchers.Default) { extension.receive(record) }
        began.await()
        val asItLeftIt = assertNotNull(t.storage.read(Names.pending(t.circle)))
        stopped.cancelAndJoin()
        t.storage.write(Names.pending(t.circle), asItLeftIt)
        app.retryPending()
        assertEquals(0, one.tries)
        ahead += 61_000
        app.retryPending()
        assertEquals(1, one.got.size)
    }

    /** The replay record as another process adds to it, and as one that starts leaves out its oldest pairs. */
    @Test
    fun theReplayRecordFollowsItsFile() {
        val files = MemoryStorage()
        val name = "replay-00"
        val now = 100UL * 86_400_000UL
        val device = Bytes.of(ByteArray(16) { 1 })
        val one = Replay()
        val two = Replay()
        for (i in 1..10) one.add(device, i.toULong(), if (i <= 4) now - 40UL * 86_400_000UL else now)
        one.write(files, name)
        two.catchUp(files, name)
        assertTrue((1..10).all { two.contains(device, it.toULong()) })
        one.add(device, 11UL, now)
        one.write(files, name)
        assertFalse(two.contains(device, 11UL))
        two.catchUp(files, name)
        assertTrue(two.contains(device, 11UL))
        // A third starts, leaves out the four that are too old, and adds more than that.
        val three = Replay()
        three.load(files, name, now)
        assertFalse(three.contains(device, 4UL))
        for (i in 12..20) three.add(device, i.toULong(), now)
        three.write(files, name)
        one.catchUp(files, name)
        assertTrue((1..20).all { one.contains(device, it.toULong()) })
        assertEquals(16 * 32, files.read(name)!!.size)
    }

    // ---- limits ----

    @Test
    fun oneDeviceCannotPushOutTheOthersMessages() {
        val files = MemoryStorage()
        val circle = Bytes.of(ByteArray(16) { 9 })
        val kept = PendingRecords(files, Bytes.of(ByteArray(8) { 1 }))
        fun device(n: Int) = Bytes.of(ByteArray(16) { n.toByte() })
        fun record(from: Bytes, seq: ULong, size: Int = 100) = encode {
            u64(1UL)
            bytes(EnvelopeHeader(EnvelopeHeader.CIRCLE, circle, from, seq, 1UL, 1L, Bytes.zero(32)).encode())
            vec32(ByteArray(0))
            vec32(ByteArray(size))
            bytes(ByteArray(64))
        }
        fun keep(from: Bytes, seq: ULong, size: Int = 100) = kept.keep(circle, SentAs(from, seq), record(from, seq, size), Why.HELD, seq)

        keep(device(1), 1UL)
        for (i in 1..300) keep(device(2), i.toULong())
        assertEquals(1, kept.of(circle).count { it.sentAs.sender == device(1) })
        assertEquals((237..300).map { it.toULong() }, kept.of(circle).filter { it.sentAs.sender == device(2) }.map { it.sentAs.seq })
        // The same envelope is there once.
        repeat(5) { keep(device(2), 300UL) }
        assertEquals(65, kept.of(circle).size)
        // Twelve such devices: the oldest of all go first, and no more than 512 stay.
        for (d in 3..12) for (i in 1..64) keep(device(d), i.toULong())
        assertEquals(PendingRecords.MAX_RECORDS, kept.of(circle).size)
        assertEquals(0, kept.of(circle).count { it.sentAs.sender in setOf(device(1), device(2)) })
        // And no more than 2 MiB, 512 KiB of it one device's.
        for (d in 20..24) for (i in 1..10) keep(device(d), i.toULong(), 80_000)
        assertTrue(kept.of(circle).groupBy { it.sentAs.sender }.values.all { all -> all.sumOf { it.record.size } <= PendingRecords.MAX_BYTES_OF_SENDER })
        assertTrue(kept.of(circle).sumOf { it.record.size } <= PendingRecords.MAX_BYTES)
        assertEquals(6, kept.of(circle).count { it.sentAs.sender == device(24) })
    }

    // ---- leaving and coming back ----

    @Test
    fun aFamilyLeftAndJoinedAgainRepeatsNothing() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val app = App()
        val a = loaded(t, app = app)
        val record = fromB(t, a.state(t.circle)!!.head, 1UL)
        val other = fromB(t, a.state(t.circle)!!.head, 2UL)
        a.receive(record)
        assertEquals(1, app.got.size)
        val secrets = a.secrets(t.circle)
        assertTrue(a.dropCircle(t.circle))
        assertNull(t.storage.read(Names.pending(t.circle)))
        val again = App()
        val b = loaded(t, app = again)
        b.addCircle(t.circle, secrets, t.server.entries.toList())
        b.receive(record)
        assertEquals(0, again.got.size)
        assertEquals(listOf(Reason.REPLAY), again.refused)
        b.receive(other)
        assertEquals(1, again.got.size)

        // Left for good, the record goes once nothing in it could be repeated.
        b.dropCircle(t.circle)
        loaded(t)
        assertNotNull(t.storage.read(Names.replay(t.circle)))
        val clock = assertNotNull(t.storage.read(Names.CLOCK))
        t.storage.write(Names.CLOCK, encode {
            u64((System.currentTimeMillis() + 33 * 86_400_000L).toULong())
            u64((System.currentTimeMillis() + 33 * 86_400_000L).toULong())
            u64(0UL)
        })
        assertNotNull(Client.load(p, t.server, t.storage, wall = wall))
        assertNull(t.storage.read(Names.replay(t.circle)))
        assertEquals(0, t.storage.read(Names.LEFT)!!.size)
        t.storage.write(Names.CLOCK, clock)
    }

    // ---- more than one hidden change (§7.7) ----

    @Test
    fun theMarkStaysWhileOneChangeIsHidden() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val a = loaded(t)
        val first = renewal(t)
        val second = renewal(t, after = first, seq = t.server.entries.size + 1)
        a.receive(fromB(t, LogEntry.hash(p, first), 1UL))
        a.receive(fromB(t, LogEntry.hash(p, second), 2UL))
        assertEquals(t.b.deviceId, a.forkedBy(t.circle))

        // The server shows the first alone: the second is hidden still.
        t.server.entries.add(first)
        a.sync(t.circle)
        assertEquals(t.b.deviceId, a.forkedBy(t.circle))
        assertFailsWith<ForkedException> { a.send(t.circle, Payloads.heartbeat(a.clock.now(), emptyList())) }
        assertEquals(t.b.deviceId, loaded(t).forkedBy(t.circle), "after a restart too")
        t.server.entries.add(second)
        a.sync(t.circle)
        assertNull(a.forkedBy(t.circle))
        a.send(t.circle, Payloads.heartbeat(a.clock.now(), emptyList()))
    }

    /** A mark that one process of the phone set, or its person lifted in the app, holds for the others. */
    @Test
    fun everyProcessHeedsTheMark() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val app = loaded(t)
        val extension = loaded(t)
        val hidden = LogEntry.hash(p, renewal(t))
        extension.receive(fromB(t, hidden, 1UL))
        assertFailsWith<ForkedException> { app.send(t.circle, Payloads.heartbeat(app.clock.now(), emptyList())) }
        assertEquals(t.b.deviceId, app.forkedBy(t.circle))
        app.sendAgain(t.circle)
        extension.send(t.circle, Payloads.heartbeat(app.clock.now(), emptyList()))
        extension.receive(fromB(t, hidden, 2UL))
        assertNull(extension.forkedBy(t.circle), "let through in the app")
    }

    /** However many heads one device names, the newest few are kept. */
    @Test
    fun onlySoManyHiddenHeadsAreKept() = runBlocking<Unit> {
        val t = two(p, wall = wall)
        val a = loaded(t)
        for (i in 1..12) a.receive(fromB(t, Bytes.of(p.random(32)), i.toULong()))
        assertEquals(8 * 48, t.storage.read(Names.forked(t.circle))!!.size)
        a.sendAgain(t.circle)
        assertNull(a.forkedBy(t.circle))
    }
}
