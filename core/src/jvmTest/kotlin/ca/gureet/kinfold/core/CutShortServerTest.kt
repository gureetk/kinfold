// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.Home
import ca.gureet.kinfold.core.app.Platform
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.JoinAsk
import ca.gureet.kinfold.core.client.Joined
import ca.gureet.kinfold.core.client.KitLeft
import ca.gureet.kinfold.core.client.LinkAsk
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.PendingInvite
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmKit
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.decline
import ca.gureet.kinfold.core.client.finishAdding
import ca.gureet.kinfold.core.client.finishAdmitting
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.kitLeft
import ca.gureet.kinfold.core.client.makeRecoveryKit
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.pendingInvites
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.removeRecoveryDevice
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Letting someone in (PROTOCOL.md §9.2), adding one's own phone (§10.3) and making a recovery kit
 * (§10.4) take several requests. Against a real server: one that fails, or an app that is stopped
 * between two of them, leaves nobody half in, and no kit that nobody knows is lost.
 */
class CutShortServerTest {
    private val p = Primitives(platformCrypto())

    // ---- letting someone in ----

    /** The welcome never leaves, the answer to the log entry is lost, or the answer to the result: tapping again goes on from there. */
    @Test
    fun lettingSomeoneInAgainAfterAFailedRequest() = withServer { transport, code ->
        for (fails in listOf(Fails.before("/envelopes"), Fails.after("/log"), Fails.after("/result"))) {
            val net = Net(transport)
            val a = Client.setUp(p, net, MemoryStorage(), code())
            val circle = a.createCircle("Home")
            val b = asking(transport, a, circle)
            net.fails = fails
            assertFailsWith<TransportException>("$fails") { a.admit(b.pending, b.ask) }
            assertNull(net.fails, "$fails: the request came")

            assertEquals(b.phone.keys.deviceId, a.admit(b.pending, b.ask).deviceId)
            assertEquals(circle, b.joining.await().getOrThrow().circleId, "$fails")
            assertEquals(1, a.entries(circle).count { LogEntry.parse(it).header.typeCode == EntryType.ADD_MEMBER.code }, "$fails: one entry")
            assertEquals(emptyList(), a.pendingInvites())
        }
    }

    /** The app is stopped once the entry is in: the next one, which has no request to show any more, finishes by itself. */
    @Test
    fun anAppStoppedHalfWayLetsThemInAtTheNextStart() = withServer { transport, code ->
        val net = Net(transport)
        val storage = MemoryStorage()
        val a = Client.setUp(p, net, storage, code())
        val circle = a.createCircle("Home")
        val b = asking(transport, a, circle)
        net.fails = Fails.stopped("/envelopes")
        assertFailsWith<CancellationException> { a.admit(b.pending, b.ask) }

        val again = loaded(transport, storage)
        val pending = again.pendingInvites().single()
        assertEquals(emptyList(), again.joinAsks(pending))
        assertEquals(b.phone.keys.accountId, assertNotNull(again.finishAdmitting(pending)).accountId)
        assertEquals(circle, b.joining.await().getOrThrow().circleId)
        assertEquals(emptyList(), again.pendingInvites())
    }

    /** The same in the app: what it shows stays while the network is gone, and nobody has to tap again. */
    @Test
    fun theAppFinishesByItself() = withServer { transport, code ->
        val net = Net(transport)
        val storage = MemoryStorage()
        val phone = Phone(storage)
        val home = Home(p, net, storage, phone, phone)
        val a = home.setUp(code())
        val circle = home.family.create(a, "Alex", "Home")
        val pending = assertNotNull(home.family.invite())
        val b = asking(transport, a, circle, pending)
        val ask = home.family.pollAsks().single()
        net.fails = Fails.before("/envelopes")
        assertFailsWith<TransportException> { home.family.allow(ask) }
        assertEquals(listOf(b.phone.keys.deviceId), home.family.ui.value.asks.map { it.ask.deviceId }, "still there to tap")

        net.down = true
        home.family.pollAsks()
        assertEquals(listOf(b.phone.keys.deviceId), home.family.ui.value.asks.map { it.ask.deviceId }, "nothing is known to have changed")
        net.down = false
        assertEquals(emptyList(), home.family.pollAsks())
        assertEquals(circle, b.joining.await().getOrThrow().circleId)
        assertEquals("B", home.family.nameOf(b.phone.keys.accountId))
        assertNull(home.family.ui.value.invite)
    }

    /** Declining someone a failed try left in the log takes them out of it, and tells their phone. */
    @Test
    fun decliningTakesOutWhoWasHalfIn() = withServer { transport, code ->
        for (fails in listOf(Fails.before("/envelopes"), Fails.after("/log"))) {
            val net = Net(transport)
            val a = Client.setUp(p, net, MemoryStorage(), code())
            val circle = a.createCircle("Home")
            val b = asking(transport, a, circle)
            net.fails = fails
            assertFailsWith<TransportException>("$fails") { a.admit(b.pending, b.ask) }

            val before = a.state(circle)!!.epoch
            a.decline(b.pending)
            val st = a.state(circle)!!
            assertEquals(setOf(a.keys.accountId), st.members.keys.toSet(), "$fails")
            assertTrue(st.epoch > before, "$fails: a new epoch, as for anyone taken out")
            assertTrue("declined" in assertIs<ClientException>(b.joining.await().exceptionOrNull()).message!!)
            assertEquals(emptyList(), a.pendingInvites())
            // The invite is used up either way.
            assertFailsWith<ClientException> { a.admit(b.pending, b.ask) }
        }

        // Their phone had the result already, and its answer was lost here: they are out all the same.
        val net = Net(transport)
        val a = Client.setUp(p, net, MemoryStorage(), code())
        val circle = a.createCircle("Home")
        val b = asking(transport, a, circle)
        net.fails = Fails.after("/result")
        assertFailsWith<TransportException> { a.admit(b.pending, b.ask) }
        b.joining.await().getOrThrow()
        a.decline(b.pending)
        assertEquals(setOf(a.keys.accountId), a.state(circle)!!.members.keys.toSet())
        assertEquals(emptyList(), a.pendingInvites())
    }

    /** Someone taken out since, and let in with another invite, gets nothing more by the first. */
    @Test
    fun anInviteWhosePersonWasTakenOutIsOver() = withServer { transport, code ->
        val net = Net(transport)
        val a = Client.setUp(p, net, MemoryStorage(), code())
        val circle = a.createCircle("Home")
        val b = asking(transport, a, circle)
        net.fails = Fails.before("/envelopes")
        assertFailsWith<TransportException> { a.admit(b.pending, b.ask) }
        a.removeMember(circle, b.phone.keys.accountId)
        assertNull(a.finishAdmitting(b.pending))
        b.joining.cancel()

        val second = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(second.code)
        val joining = async { b.phone.join(invite, "B", timeoutMs = 60_000) }
        while (a.joinAsks(second).isEmpty()) delay(100)
        a.admit(second)
        joining.await()
        assertNull(a.finishAdmitting(b.pending))
        a.decline(b.pending)
        assertTrue(b.phone.keys.accountId in a.state(circle)!!.members, "declining the first invite leaves them in")
    }

    /** An invite that has ended goes, and its secret with it, but not while someone let in with it waits for the rest. */
    @Test
    fun anInviteIsForgottenADayAfterItsEnd() = withServer { transport, code ->
        val net = Net(transport)
        val storage = MemoryStorage()
        val a = Client.setUp(p, net, storage, code())
        val circle = a.createCircle("Home")
        val now = a.clock.now()
        fun ended(pending: PendingInvite, at: ULong) = with(pending.invite) {
            val same = Invite(serverUrl, serverKey, circleId, secret, inviterIkPub, at, regToken, termsSalt, termsBytes, circleName, inviterName, guardianNames)
            storage.write(Names.invite(pending.inviteId), same.encode())
        }
        fun kept(pending: PendingInvite) = storage.read(Names.invite(pending.inviteId)) != null
        val open = a.invite(circle, "Home", "A")
        val justEnded = a.invite(circle, "Home", "A").also { ended(it, now - 60_000uL) }
        val old = a.invite(circle, "Home", "A").also { ended(it, now - 90_000_000uL) }
        val unreadable = a.invite(circle, "Home", "A").also { storage.write(Names.invite(it.inviteId), byteArrayOf(9, 9)) }
        val b = asking(transport, a, circle)
        net.fails = Fails.before("/envelopes")
        assertFailsWith<TransportException> { a.admit(b.pending, b.ask) }
        ended(b.pending, now - 90_000_000uL)

        assertEquals(setOf(open.inviteId, b.pending.inviteId), a.pendingInvites().map { it.inviteId }.toSet())
        assertEquals(listOf(true, true, false, false, true), listOf(open, justEnded, old, unreadable, b.pending).map(::kept))
        // They are let in the rest of the way, and then that invite goes too.
        assertNotNull(a.finishAdmitting(a.pendingInvites().last()))
        b.joining.await().getOrThrow()
        assertEquals(listOf(open.inviteId), a.pendingInvites().map { it.inviteId })
        assertEquals(false, kept(b.pending))
    }

    // ---- making a recovery kit ----

    /** A kit is in the family before anyone sees its code, and the one before it is out: whatever stops in between is told until someone has a kit. */
    @Test
    fun aKitNobodyHasIsNoticed() = withServer { transport, code ->
        val storage = MemoryStorage()
        val net = Net(transport)
        val first = Client.setUp(p, net, storage, code())
        val circle = first.createCircle("Home")

        // Nothing was there and nothing is: the error on the screen says it all.
        net.fails = Fails.before("/devices")
        assertFailsWith<TransportException> { first.makeRecoveryKit() }
        assertNull(first.kitLeft())

        // The app is stopped with the kit in, and the next one knows.
        net.fails = Fails.stoppedAfter("/log")
        assertFailsWith<CancellationException> { first.makeRecoveryKit() }
        val a = loaded(net, storage)
        assertEquals(KitLeft.UNSEEN, a.kitLeft())

        // Trying again without a connection changes nothing about that.
        net.fails = Fails.before("/log")
        assertFailsWith<TransportException> { a.makeRecoveryKit() }
        assertEquals(KitLeft.UNSEEN, a.kitLeft())

        // The old one goes, and the new one doesn't get there.
        net.fails = Fails.before("/devices")
        assertFailsWith<TransportException> { a.makeRecoveryKit() }
        assertNull(a.kitLeft(), "nobody had the one that is gone")

        // A new one: nobody has it until they say so.
        a.makeRecoveryKit()
        assertEquals(KitLeft.UNSEEN, a.kitLeft())
        a.confirmKit()
        assertNull(a.kitLeft())
        assertNull(storage.read(Names.KIT_BEGUN))

        // One they have stays good while the first request of a new one fails, and is missed once it is out.
        net.fails = Fails.before("/log")
        assertFailsWith<TransportException> { a.makeRecoveryKit() }
        assertNull(a.kitLeft())
        net.fails = Fails.before("/devices")
        assertFailsWith<TransportException> { a.makeRecoveryKit() }
        assertEquals(KitLeft.GONE, a.kitLeft())
        a.makeRecoveryKit()
        assertEquals(KitLeft.UNSEEN, a.kitLeft())
        assertEquals(1, a.state(circle)!!.members[a.keys.accountId]!!.devices.values.count { it.kind == DeviceKind.RECOVERY })

        // Taking it out settles it too.
        a.removeRecoveryDevice(keepTrying = true)
        assertNull(a.kitLeft())
        assertNull(storage.read(Names.KIT_BEGUN))
    }

    // ---- adding one's own phone ----

    /** Stopped before the new phone's answer went out: the next start takes out what nobody holds. */
    @Test
    fun aPhoneThatNeverGotItsAnswerIsTakenOut() = withServer { transport, code ->
        for (fails in listOf(Fails.stopped("/log"), Fails.stoppedAfter("/log"), Fails.stopped("/response"))) {
            val storage = MemoryStorage()
            val net = Net(transport)
            val a = Client.setUp(p, net, storage, code())
            val circle = a.createCircle("Home")
            val linking = linking(transport, a)
            net.fails = fails
            assertFailsWith<CancellationException>("$fails") { a.confirmLink(linking.ask) }

            val again = loaded(transport, storage)
            assertEquals(2, again.registered(), "$fails: half in")
            again.finishAdding()
            assertEquals(setOf(a.keys.deviceId), again.phones(circle), "$fails")
            assertEquals(1, again.registered(), "$fails")
            assertNull(storage.read(Names.ADDING), "$fails")
            linking.finishing.cancel()

            // And the account takes another.
            val next = linking(transport, again)
            again.confirmLink(next.ask)
            assertEquals(setOf(a.keys.deviceId, assertNotNull(next.finishing.await()).keys.deviceId), again.phones(circle))
            assertNull(storage.read(Names.ADDING))
        }
    }

    /** Stopped once the answer was on the server: the new phone has it, and stays. */
    @Test
    fun aPhoneThatGotItsAnswerStays() = withServer { transport, code ->
        val storage = MemoryStorage()
        val net = Net(transport)
        val a = Client.setUp(p, net, storage, code())
        val circle = a.createCircle("Home")
        val linking = linking(transport, a)
        net.fails = Fails.stoppedAfter("/response")
        assertFailsWith<CancellationException> { a.confirmLink(linking.ask) }
        val added = assertNotNull(linking.finishing.await())
        val kept = assertNotNull(storage.read(Names.ADDING))

        // While the server has the answer, that settles it; once it has none, that the phone has logged in.
        for (gone in listOf(false, true)) {
            storage.write(Names.ADDING, kept)
            val again = loaded(Net(transport).apply { mailboxGone = gone }, storage)
            again.finishAdding()
            assertEquals(setOf(a.keys.deviceId, added.keys.deviceId), again.phones(circle), "mailbox gone: $gone")
            assertNull(storage.read(Names.ADDING))
        }
    }

    /** Stopped while the answer was on its way, and found only after the mailbox ended: the phone has a day to turn up. */
    @Test
    fun aPhoneThatMayHaveItsAnswerHasADay() = withServer { transport, code ->
        val storage = MemoryStorage()
        val net = Net(transport)
        val a = Client.setUp(p, net, storage, code())
        val circle = a.createCircle("Home")
        val linking = linking(transport, a)
        net.fails = Fails.stopped("/response")
        assertFailsWith<CancellationException> { a.confirmLink(linking.ask) }
        linking.finishing.cancel()

        val again = loaded(Net(transport).apply { mailboxGone = true }, storage)
        again.finishAdding()
        assertEquals(2, again.phones(circle).size)
        // The note's third field is when the code ran out: long ago.
        val note = assertNotNull(storage.read(Names.ADDING))
        val until = 4 + 16 + 16
        note.fill(0, until, until + 8)
        storage.write(Names.ADDING, note)
        again.finishAdding()
        assertEquals(setOf(a.keys.deviceId), again.phones(circle))
        assertEquals(1, again.registered())
        assertNull(storage.read(Names.ADDING))
    }

    /** A request that fails with the app still running: the phone is out at once, or as soon as the network is back. */
    @Test
    fun aPhoneWhoseAnswerFailedIsTakenOut() = withServer { transport, code ->
        for (down in listOf(false, true)) {
            val storage = MemoryStorage()
            val net = Net(transport)
            val a = Client.setUp(p, net, storage, code())
            val circle = a.createCircle("Home")
            val linking = linking(transport, a)
            net.fails = Fails.before("/response")
            net.downAfter = down
            assertFailsWith<TransportException> { a.confirmLink(linking.ask) }
            linking.finishing.cancel()
            if (down) {
                assertNotNull(storage.read(Names.ADDING))
                net.down = false
                a.finishAdding()
            }
            assertEquals(setOf(a.keys.deviceId), a.phones(circle))
            assertEquals(1, a.registered())
            assertNull(storage.read(Names.ADDING))
        }
    }

    // ---- helpers ----

    private fun withServer(block: suspend CoroutineScope.(Transport, code: () -> String) -> Unit) {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking {
            withTimeout(150_000) {
                block(server.transport) { assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value) }
            }
        }
    }

    /** Someone's phone that has asked to join and waits for the answer. */
    private class Asking(val phone: Client, val pending: PendingInvite, val ask: JoinAsk, val joining: Deferred<Result<Joined>>)

    private suspend fun CoroutineScope.asking(transport: Transport, by: Client, circle: Bytes, made: PendingInvite? = null): Asking {
        val pending = made ?: by.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val phone = Client.forInvite(p, transport, MemoryStorage(), invite)
        val joining = async { runCatching { phone.join(invite, "B", timeoutMs = 60_000) } }
        while (true) {
            by.joinAsks(pending).firstOrNull()?.let { return Asking(phone, pending, it, joining) }
            delay(100)
        }
    }

    /** A new phone that has scanned the code of [by] and waits for its answer. */
    private class Linking(val ask: LinkAsk, val finishing: Deferred<Client?>)

    private suspend fun CoroutineScope.linking(transport: Transport, by: Client): Linking {
        val offer = by.offerLink()
        val starting = async { DeviceLink.start(p, transport, MemoryStorage(), offer.qr, "Phone", DeviceKind.PHONE) }
        val ask = assertNotNull(by.awaitLinkAsk(offer))
        val link = starting.await()
        return Linking(ask, async { link.finish() })
    }

    /** The app started again on what the one before kept. */
    private suspend fun loaded(transport: Transport, storage: Storage): Client = assertNotNull(Client.load(p, transport, storage)).also {
        it.login()
        for (id in it.circles()) it.sync(id)
    }

    private suspend fun Client.registered(): Int = authed { api.devices() }.size

    /** This account's phones in [circle]. */
    private suspend fun Client.phones(circle: Bytes): Set<Bytes> = state(circle)!!.members[keys.accountId]!!.devices.keys.toSet()

    /** The next request to a path that ends in [path] fails: on its way out, or with its answer lost, by a dropped connection or by the app being stopped. */
    private data class Fails(val path: String, val answered: Boolean, val stopped: Boolean) {
        companion object {
            fun before(path: String) = Fails(path, answered = false, stopped = false)
            fun after(path: String) = Fails(path, answered = true, stopped = false)
            fun stopped(path: String) = Fails(path, answered = false, stopped = true)
            fun stoppedAfter(path: String) = Fails(path, answered = true, stopped = true)
        }
    }

    private class Net(private val inner: Transport) : Transport by inner {
        @Volatile
        var fails: Fails? = null

        /** Nothing gets through. */
        @Volatile
        var down = false

        /** The request that [fails] is the last one to get anywhere. */
        @Volatile
        var downAfter = false

        /** The server has forgotten every link's answer. */
        @Volatile
        var mailboxGone = false

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            if (down) throw TransportException("no connection")
            if (mailboxGone && request.method == "GET" && "/v1/links/" in request.url) return HttpResponse(410, emptyMap(), """{"error":"gone"}""".encodeToByteArray())
            val f = fails?.takeIf { request.method != "GET" && request.url.endsWith(it.path) } ?: return inner.exchange(request)
            fails = null
            down = downAfter
            if (f.answered) inner.exchange(request)
            throw if (f.stopped) CancellationException("the app was stopped") else TransportException("the connection dropped")
        }
    }

    private class Phone(private val storage: Storage) : Platform, FamilyHooks {
        override fun hasDevice(): Boolean = storage.read(Names.DEVICE) != null
        override fun deviceName(): String = "Test phone"
        override var watchConsent: Boolean? = null
        override fun log(event: String, fields: List<Pair<String, Any?>>) {}
        override fun timeOfDay(ms: Long): String = "noon"
        override fun wallMs(): Long = wallMillis()
        override fun sharing(): Boolean = true
        override fun live(forMs: Long, everyMs: Long) {}
        override fun silenceAlert(id: Int, title: String, text: String) {}
        override fun alert(alert: Alert) {}
        override fun joinRequest(name: String) {}
        override fun stream(change: StreamChange) {}
    }
}
