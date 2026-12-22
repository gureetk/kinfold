// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.KitMovedException
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Recovered
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.WaitingException
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.createShare
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.kitIsOld
import ca.gureet.kinfold.core.client.leave
import ca.gureet.kinfold.core.client.lookIntoKit
import ca.gureet.kinfold.core.client.makeRecoveryKit
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.recover
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.requirePostQuantum
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.client.rotateIdentity
import ca.gureet.kinfold.core.client.setAdmin
import ca.gureet.kinfold.core.client.stopWaiting
import ca.gureet.kinfold.core.client.waitingFor
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A phone recovered with a kit and the log its server chooses to show it (PROTOCOL.md §10.4),
 * against a real server. A backup restored and served as if it were current stands for a server
 * that leaves out the newest entries: with it, the log ends before someone was removed, before
 * the person left a family, or before the family required post-quantum encryption.
 */
class RecoveryWaitServerTest {
    private val p = Primitives(platformCrypto())
    private val pq = Primitives(TestXWingCrypto(platformCrypto()))

    @Test
    fun anOldListReachesNobodyWhoWasTakenOut() = withServer(restores = true) { s ->
        val a = Client.setUp(p, s.transport, MemoryStorage(), s.code())
        val home = a.createCircle("Home")
        val b = joined(s.transport, a, home, "B")
        val disk = Disk()
        val c = joined(s.transport, a, home, "C", disk)
        val kit = a.makeRecoveryKit()
        for (m in listOf(b, c)) m.catchUp(home)
        val kept = disk.copy()
        val before = s.backup()
        a.removeMember(home, c.keys.accountId)
        b.catchUp(home)

        // A's phone is lost, and the server serves the family as it was with C in it.
        s.serve(before)
        val storage = Disk()
        val heard = Heard()
        val phone = recoverWaiting(s.transport, storage, kit.code, othersLost = true, listener = heard).client
        assertTrue(c.keys.accountId in phone.state(home)!!.members, "the old list")
        assertNull(phone.state(home)!!.device(a.keys.deviceId), "the lost phone is taken out all the same")
        assertEquals(setOf(b.keys.accountId, c.keys.accountId), phone.waitingFor(home)?.accounts)

        // Nothing that says anything goes, and no entry but a removal.
        assertFailsWith<WaitingException> { phone.send(home, phone.position()) }
        assertFailsWith<WaitingException> { phone.send(home, profile("A")) }
        assertFailsWith<WaitingException> { phone.send(home, profile("A"), to = listOf(b.keys.deviceId)) }
        assertFailsWith<WaitingException> { phone.writeObject(home, Payloads.place(p, phone.keys.accountId, Bytes.of(ByteArray(16)), "Home", 492_827_000, -1_231_207_000, 150)) }
        assertFailsWith<WaitingException> { phone.createShare(3_600_000) }
        assertFailsWith<WaitingException> { phone.invite(home, "Home", "A") }
        assertFailsWith<WaitingException> { phone.offerLink() }
        assertFailsWith<WaitingException> { phone.makeRecoveryKit() }
        assertFailsWith<WaitingException> { phone.rotateIdentity() }
        assertFailsWith<WaitingException> { phone.setAdmin(home, b.keys.accountId, true) }
        // An SOS does.
        phone.send(home, phone.sos("start"), wake = Wake.NOTIFY)

        // C's phone, which has held the old list all along, agrees with it, and that isn't enough.
        val c2 = assertNotNull(Client.load(p, s.transport, kept))
        c2.catchUp(home)
        c2.send(home, profile("C"))
        phone.hears { waitingFor(home)?.accounts == setOf(b.keys.accountId) }
        assertEquals(listOf(false), heard.confirmed)
        assertFailsWith<WaitingException> { phone.send(home, phone.position()) }

        // Nor does a restart, taking someone out, or the phone of B, which knows that C was taken out.
        val again = assertNotNull(Client.load(p, s.transport, storage.copy()))
        assertEquals(setOf(b.keys.accountId), again.waitingFor(home)?.accounts)
        assertFailsWith<WaitingException> { again.send(home, again.position()) }
        runCatching { b.sync(home) }
        assertTrue(runCatching { b.send(home, profile("B")) }.isFailure, "B's phone sends nothing on that list")
        phone.removeMember(home, c.keys.accountId)
        phone.removeMember(home, b.keys.accountId)
        assertEquals(setOf(b.keys.accountId), phone.waitingFor(home)?.accounts, "B was taken out unheard")
        assertFailsWith<WaitingException> { phone.send(home, phone.position()) }

        // Its person says to go ahead.
        phone.stopWaiting(home)
        assertNull(phone.waitingFor(home))
        phone.send(home, phone.position())
    }

    @Test
    fun aFamilyTheyLeftShowsAndCanBeLeftOut() = withServer(restores = true) { s ->
        val a = Client.setUp(p, s.transport, MemoryStorage(), s.code())
        val home = a.createCircle("Home")
        val b = joined(s.transport, a, home, "B")
        val other = b.createCircle("Other")
        letIn(b, other, a)
        val kit = a.makeRecoveryKit()
        assertFalse(a.kitIsOld(home))
        val before = s.backup()
        a.leave(other)
        assertTrue(a.kitIsOld(home), "a new kit no longer opens the family they left")

        s.serve(before)
        val look = Client.lookIntoKit(p, s.transport, Disk(), kit.code)
        assertEquals(setOf(home, other), look.families.map { it.circleId }.toSet())
        assertEquals(0, look.missed)
        val storage = Disk()
        val r = Client.recover(p, s.transport, storage, look, othersLost = true, only = listOf(home))
        assertEquals(listOf(home), r.circles)
        assertNull(r.client.state(other))
        val then = Client.lookIntoKit(p, s.transport, Disk(), kit.code).families.single { it.circleId == other }
        assertEquals(look.families.single { it.circleId == other }.head, then.head, "nothing was written to it")
    }

    @Test
    fun anOldListFromBeforePostQuantumGetsNothingToRead() = withServer(restores = true) { s ->
        val aDisk = Disk()
        val bDisk = Disk()
        val old = Primitives(ClassicalCrypto(platformCrypto()))
        val a = Client.setUp(old, s.transport, aDisk, s.code())
        val home = a.createCircle("Home")
        val b = joined(s.transport, a, home, "B", bDisk, old)
        val kit = a.makeRecoveryKit()
        b.catchUp(home)
        val before = s.backup()

        // Both phones gain X-Wing, and the family requires it.
        val a2 = assertNotNull(Client.load(pq, s.transport, aDisk)).apply { start(); renewKeys() }
        val b2 = assertNotNull(Client.load(pq, s.transport, bDisk)).apply { start(); renewKeys() }
        a2.sync(home)
        a2.requirePostQuantum(home)
        b2.catchUp(home)
        assertTrue(requiresPostQuantum(a2.state(home)!!))
        assertTrue(a2.kitIsOld(home), "a new kit no longer shows the family as it was without it")

        s.serve(before)
        val phone = recoverWaiting(s.transport, Disk(), kit.code, othersLost = true, by = pq).client
        assertFalse(requiresPostQuantum(phone.state(home)!!), "the old list")
        assertFailsWith<WaitingException> { phone.send(home, phone.position()) }
        assertTrue(runCatching { b2.sync(home); b2.send(home, profile("B")) }.isFailure)
        phone.catchUp(home)
        assertEquals(setOf(b.keys.accountId), phone.waitingFor(home)?.accounts)
    }

    @Test
    fun anOrdinaryRecoveryWaitsForEveryoneIncludingOnesOwnPhones() = withServer { s ->
        val a = Client.setUp(p, s.transport, MemoryStorage(), s.code())
        val home = a.createCircle("Home")
        val b = joined(s.transport, a, home, "B")
        val c = joined(s.transport, a, home, "C")
        val tablet = linked(s.transport, a)
        val kit = a.makeRecoveryKit()

        val heard = Heard()
        val phone = recoverWaiting(s.transport, Disk(), kit.code, othersLost = false, listener = heard).client
        assertEquals(setOf(b.keys.accountId, c.keys.accountId), phone.waitingFor(home)?.accounts)
        assertEquals(setOf(a.keys.deviceId, tablet.keys.deviceId), phone.waitingFor(home)?.devices)
        for (m in listOf(b, c, tablet, a)) {
            assertFailsWith<WaitingException> { phone.send(home, phone.position()) }
            m.catchUp(home)
            // What a phone that waits itself could say counts for nothing.
            m.send(home, m.sos("start"), wake = Wake.NOTIFY)
            m.send(home, m.position())
            val last = m === a
            phone.hears { waitingFor(home)?.let { w -> !last && m.keys.accountId !in w.accounts && m.keys.deviceId !in w.devices } ?: last }
        }
        assertEquals(listOf(false, false, false, true), heard.confirmed)
        phone.send(home, phone.position())
        phone.makeRecoveryKit()
    }

    @Test
    fun twoWhoRecoverTogetherDoNotFreeEachOther() = withServer { s ->
        val a = Client.setUp(p, s.transport, MemoryStorage(), s.code())
        val home = a.createCircle("Home")
        val b = joined(s.transport, a, home, "B")
        val aKit = a.makeRecoveryKit()
        val bKit = b.makeRecoveryKit()
        val a2 = recoverWaiting(s.transport, Disk(), aKit.code, othersLost = true).client
        val b2 = recoverWaiting(s.transport, Disk(), bKit.code, othersLost = true).client
        a2.sync(home)

        // Each asked for secrets, wrote to the log and starts an SOS: all a waiting phone does.
        a2.send(home, a2.sos("start"), wake = Wake.NOTIFY)
        b2.send(home, b2.sos("start"), wake = Wake.NOTIFY)
        for (m in listOf(a2, b2, a2)) m.catchUp(home)
        assertEquals(setOf(b.keys.accountId), a2.waitingFor(home)?.accounts)
        assertEquals(setOf(a.keys.accountId), b2.waitingFor(home)?.accounts)

        // One of them goes ahead, and what it sends then counts for the other.
        a2.stopWaiting(home)
        a2.send(home, a2.position())
        b2.hears { waitingFor(home) == null }
        b2.send(home, b2.position())
    }

    @Test
    fun aFamilyThatMovedIsShownAgain() = withServer { s ->
        val a = Client.setUp(p, s.transport, MemoryStorage(), s.code())
        val home = a.createCircle("Home")
        val b = joined(s.transport, a, home, "B")
        val kit = a.makeRecoveryKit()
        val storage = Disk()
        val look = Client.lookIntoKit(p, s.transport, storage, kit.code)
        assertNull(storage.read(Names.DEVICE), "looking keeps nothing")
        val family = look.families.single()
        assertEquals(listOf(true, false), family.people.map { it.isMe })
        assertEquals(listOf(true, false), family.people.map { it.admin })
        assertEquals(listOf(DeviceKind.PHONE), family.myDevices.map { it.kind })
        assertNotNull(family.iWroteAt)

        b.catchUp(home)
        b.leave(home)
        assertFailsWith<KitMovedException> { Client.recover(p, s.transport, storage, look, othersLost = true) }
        assertNull(storage.read(Names.DEVICE), "nor does stopping there")
        a.sync(home)
        assertEquals(1, a.state(home)!!.members[a.keys.accountId]!!.devices.values.count { it.kind.isPhoneOrTablet })

        val now = Client.lookIntoKit(p, s.transport, storage, kit.code)
        assertEquals(1, now.families.single().people.size)
        val r = Client.recover(p, s.transport, storage, now, othersLost = true)
        assertNull(r.client.waitingFor(home), "nobody is left to wait for")
        r.client.send(home, r.client.position())
    }

    @Test
    fun aKitIsDueForReplacingOnceSomeoneWasTakenOut() = withServer { s ->
        val a = Client.setUp(p, s.transport, MemoryStorage(), s.code())
        val home = a.createCircle("Home")
        val b = joined(s.transport, a, home, "B")
        assertFalse(a.kitIsOld(home), "there is no kit")
        a.makeRecoveryKit()
        assertFalse(a.kitIsOld(home))
        a.removeMember(home, b.keys.accountId)
        assertTrue(a.kitIsOld(home))
        a.makeRecoveryKit()
        assertFalse(a.kitIsOld(home))
    }

    // ---- helpers ----

    private class Server(val transport: Transport, val code: () -> String, val backup: () -> String, val serve: (String) -> Unit)

    private fun withServer(restores: Boolean = false, block: suspend CoroutineScope.(Server) -> Unit) {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        val restore = server.restore
        if (restores && restore == null) return skip("no script to restart the server")
        val s = Server(
            server.transport,
            { assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value) },
            { server.backup!!() },
            // Served as if it were current, not as a server that says it is being repaired.
            { file ->
                restore!!(file)
                admin(listOf("repair", "end"))
            },
        )
        try {
            blocking { withTimeout(150_000) { block(s) } }
        } finally {
            if (restores) runCatching { admin(listOf("repair", "end")) }
        }
    }

    /** Looks into the kit and joins every family it opens, as a person does, and leaves the phone waiting. */
    private suspend fun recoverWaiting(
        transport: Transport,
        storage: Storage,
        kit: String,
        othersLost: Boolean,
        listener: ClientListener = ClientListener.NONE,
        by: Primitives = p,
    ): Recovered = Client.recover(by, transport, storage, Client.lookIntoKit(by, transport, storage, kit), othersLost, listener = listener)

    private suspend fun CoroutineScope.joined(transport: Transport, a: Client, circle: Bytes, name: String, storage: Storage = MemoryStorage(), by: Primitives = p): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(by, transport, storage, invite)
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

    /** [a] lets [d], who has an account already, into [circle]. */
    private suspend fun CoroutineScope.letIn(a: Client, circle: Bytes, d: Client) {
        val pending = a.invite(circle, "Other", "B")
        val joining = async { d.join(Invite.fromCode(pending.code), "A", timeoutMs = 60_000) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        a.admit(pending, asks.single())
        assertEquals(circle, joining.await().circleId)
    }

    private suspend fun CoroutineScope.linked(transport: Transport, a: Client): Client {
        val offer = a.offerLink()
        val starting = async { DeviceLink.start(p, transport, MemoryStorage(), offer.qr, "Tablet", DeviceKind.TABLET) }
        val ask = assertNotNull(a.awaitLinkAsk(offer))
        val link = starting.await()
        val finishing = async { link.finish() }
        a.confirmLink(ask)
        return assertNotNull(finishing.await())
    }

    private suspend fun Client.catchUp(circle: Bytes) {
        sync(circle)
        fetchInbox()
    }

    /** Reads the inbox until [so], for as long as the test lasts. */
    private suspend fun Client.hears(so: suspend Client.() -> Boolean) {
        while (!so()) if (fetchInbox() == 0) delay(200)
    }

    private fun Client.position() = Payloads.loc(clock.now(), 492_827_000, -1_231_207_000, 10)

    private fun Client.sos(state: String) = Payloads.sos(clock.now(), state, 492_827_000, -1_231_207_000, 10)

    private fun profile(name: String) = Json.Obj(linkedMapOf("t" to Json.Str("profile"), "name" to Json.Str(name)))

    private class Heard : ClientListener {
        val confirmed = ArrayList<Boolean>()

        override suspend fun confirmed(circleId: Bytes, over: Boolean) {
            confirmed.add(over)
        }
    }

    /** Storage whose content can be copied: a phone kept as it was. */
    private class Disk(private val files: HashMap<String, ByteArray> = HashMap()) : Storage {
        override fun read(name: String): ByteArray? = files[name]?.copyOf()

        override fun write(name: String, data: ByteArray) {
            files[name] = data.copyOf()
        }

        override fun append(name: String, data: ByteArray) = write(name, (files[name] ?: ByteArray(0)) + data)

        override fun delete(name: String) {
            files.remove(name)
        }

        fun copy() = Disk(HashMap(files.mapValues { it.value.copyOf() }))
    }
}
