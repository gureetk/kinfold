// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.finishRotation
import ca.gureet.kinfold.core.client.hasRecoveryDevice
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.makeRecoveryKit
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.recover
import ca.gureet.kinfold.core.client.rotateHere
import ca.gureet.kinfold.core.client.rotateIdentity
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
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Linking a phone or tablet to an account and recovering one with a kit (PROTOCOL.md §10), with a
 * real server; only on the JVM, which can ask the server for a setup code of its own.
 *
 * A founds a circle, which B joins. A's phone shows a link code and a tablet reads it: both screens
 * show the same six digits, A confirms, and the tablet is A's, in the circle, with its secrets,
 * reading what B sends. Then A makes a recovery kit and founds a second circle, which gets the
 * recovery device too. A's phones are lost: a new phone recovers with the kit, takes them out of
 * both circles, which starts a new epoch since A is an admin, gets the older secrets from B's
 * answer to its refresh request, and reads what B sends. A new kit replaces the old one, which
 * then opens nothing.
 */
class DevicesServerTest {
    private class Inbox : ClientListener {
        val got = ArrayList<Json.Obj>()

        override suspend fun delivered(delivery: Delivery) {
            got.add(delivery.payload)
        }
    }

    @Test
    fun linkAndRecover() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { run(server.transport, admin) } }
    }

    private suspend fun CoroutineScope.run(transport: Transport, admin: (List<String>) -> String) {
        val p = Primitives(platformCrypto())
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(p, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(p, transport, a, circle)
        val bInbox = Inbox()
        b.listener = bInbox

        // ---- a tablet linked from A's phone (§10.2) ----
        val offer = a.offerLink()
        val starting = async { DeviceLink.start(p, transport, MemoryStorage(), offer.qr, "A's tablet", DeviceKind.TABLET) }
        val ask = assertNotNull(a.awaitLinkAsk(offer))
        val link = starting.await()
        assertEquals(link.code, ask.code, "both screens show the same digits")
        assertEquals("A's tablet", ask.name)
        assertEquals(DeviceKind.TABLET, ask.kind)
        val finishing = async { link.finish() }
        a.confirmLink(ask)
        val tablet = assertNotNull(finishing.await())
        assertEquals(a.keys.accountId, tablet.keys.accountId)
        assertEquals(listOf(circle), tablet.circles())
        assertNotNull(tablet.state(circle)!!.device(tablet.keys.deviceId))
        assertTrue(tablet.state(circle)!!.epoch in tablet.secrets(circle), "the tablet holds the current epoch's secret")
        val tabletInbox = Inbox()
        tablet.listener = tabletInbox
        b.sync(circle)
        b.send(circle, b.checkIn("from B"))
        assertTrue(waitFor(tablet, tabletInbox) { it.string("note") == "from B" }, "the tablet reads what B sends")

        // ---- a recovery kit, and a circle founded after it (§10.4) ----
        val kit = a.makeRecoveryKit()
        assertTrue(a.hasRecoveryDevice(circle))
        val second = a.createCircle("Second")
        assertTrue(a.hasRecoveryDevice(second), "a circle founded later gets the recovery device too")
        val oldPhone = a.keys.deviceId

        // ---- A's phone and tablet are lost ----
        val recovered = Client.recover(p, transport, MemoryStorage(), kit.code, othersLost = true)
        val phone = recovered.client
        assertEquals(setOf(circle, second), recovered.circles.toSet())
        assertTrue(recovered.missed.isEmpty())
        assertEquals(a.keys.accountId, phone.keys.accountId)
        for (id in listOf(circle, second)) {
            val st = phone.state(id)!!
            assertNotNull(st.device(phone.keys.deviceId))
            assertNull(st.device(oldPhone), "the lost phone is out")
            assertNull(st.device(tablet.keys.deviceId), "the lost tablet is out")
            assertTrue(st.epoch in phone.secrets(id), "the removal's new epoch is wrapped to the new phone")
        }
        // The circle's older epochs come from B's answer to the refresh request.
        val phoneInbox = Inbox()
        phone.listener = phoneInbox
        b.fetchInbox()
        withTimeout(WAIT_MS) {
            while ((0..phone.state(circle)!!.epoch).any { it !in phone.secrets(circle) }) if (phone.fetchInbox() == 0) { b.fetchInbox(); delay(200) }
        }
        b.sync(circle)
        b.send(circle, b.checkIn("after"))
        assertTrue(waitFor(phone, phoneInbox) { it.string("note") == "after" }, "the recovered phone reads what B sends")

        // ---- a new kit replaces the old one ----
        val oldRecovery = phone.state(circle)!!.members[phone.keys.accountId]!!.devices.values.single { it.kind == DeviceKind.RECOVERY }.id
        val newKit = phone.makeRecoveryKit()
        val nowRecovery = phone.state(circle)!!.members[phone.keys.accountId]!!.devices.values.single { it.kind == DeviceKind.RECOVERY }.id
        assertNotEquals(oldRecovery, nowRecovery)
        assertNotEquals(kit.code, newKit.code)
        assertFailsWith<ClientException> { Client.recover(p, transport, MemoryStorage(), kit.code, othersLost = false) }
        assertFalse(phone.circles().isEmpty())
    }

    @Test
    fun replaceTheIdentityKey() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { rotate(server.transport, admin) } }
    }

    /**
     * §4.3 and §6.4 `ROTATE_IDENTITY`: A, in two circles with B and with a tablet, replaces the
     * identity key. Both circles show the new key, the tablet takes it from A's `ik`, and the kit
     * made before is gone. A phone linked afterwards and a phone recovered with a new kit get the
     * chain. Then the tablet rotates twice without telling anyone, as a rotation that stopped half
     * way, and finishes from its chain: both circles take both links, and A's phone the new key.
     */
    private suspend fun CoroutineScope.rotate(transport: Transport, admin: (List<String>) -> String) {
        val p = Primitives(platformCrypto())
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(p, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val second = a.createCircle("Second")
        val b = joined(p, transport, a, circle)
        val tablet = linked(p, transport, a, "A's tablet", DeviceKind.TABLET)
        val oldKit = a.makeRecoveryKit()
        val account = a.keys.accountId
        val firstIk = Bytes.of(a.keys.identity.publicKey)

        // ---- A replaces the key ----
        val r = a.rotateIdentity()
        assertEquals(setOf(circle, second), r.caughtUp.toSet())
        assertTrue(r.failed.isEmpty())
        val newIk = Bytes.of(a.keys.identity.publicKey)
        assertNotEquals(firstIk, newIk)
        assertEquals(account, a.keys.accountId, "the account keeps its ID")
        assertEquals(newIk, a.keys.cert.ikPub, "this phone's certificate is under the new key")
        assertEquals(listOf(firstIk), a.keys.chain.links.map { it.oldIkPub })
        b.sync(circle)
        assertEquals(newIk, b.state(circle)!!.members[account]!!.ikPub, "B's log shows the new key")
        assertEquals(newIk, a.state(second)!!.members[account]!!.ikPub)
        withTimeout(WAIT_MS) { while (Bytes.of(tablet.keys.identity.publicKey) != newIk) if (tablet.fetchInbox() == 0) delay(200) }
        assertEquals(1, tablet.keys.chain.links.size, "the tablet has the chain")
        assertEquals(newIk, tablet.keys.cert.ikPub)
        assertFalse(a.hasRecoveryDevice(circle), "the kit under the old key is gone")
        assertFailsWith<ClientException> { Client.recover(p, transport, MemoryStorage(), oldKit.code, othersLost = false) }

        // ---- a phone linked afterwards, and a kit made afterwards ----
        val phone = linked(p, transport, a, "A's new phone", DeviceKind.PHONE)
        assertEquals(account, phone.keys.accountId)
        assertEquals(newIk, Bytes.of(phone.keys.identity.publicKey))
        assertEquals(1, phone.keys.chain.links.size)
        assertEquals(setOf(circle, second), phone.circles().toSet())
        val kit = a.makeRecoveryKit()
        val recovered = Client.recover(p, transport, MemoryStorage(), kit.code, othersLost = false)
        assertEquals(setOf(circle, second), recovered.circles.toSet())
        assertEquals(account, recovered.client.keys.accountId)
        assertEquals(1, recovered.client.keys.chain.links.size)

        // ---- two rotations that reached no circle, finished from the chain ----
        repeat(2) { tablet.rotateHere() }
        val latest = Bytes.of(tablet.keys.identity.publicKey)
        assertEquals(newIk, tablet.state(circle)!!.members[account]!!.ikPub, "nothing went up yet")
        val done = tablet.finishRotation()
        assertEquals(setOf(circle, second), done.caughtUp.toSet())
        assertFalse(done.serverBehind)
        b.sync(circle)
        assertEquals(latest, b.state(circle)!!.members[account]!!.ikPub, "both links went up, in order")
        assertTrue(tablet.finishRotation().caughtUp.isEmpty(), "nothing more to do")
        withTimeout(WAIT_MS) { while (Bytes.of(a.keys.identity.publicKey) != latest) if (a.fetchInbox() == 0) delay(200) }
        assertEquals(3, a.keys.chain.links.size)
        // The server has every link: a phone linked now registers under the latest key.
        val third = linked(p, transport, a, "A's third phone", DeviceKind.PHONE)
        assertEquals(latest, Bytes.of(third.keys.identity.publicKey))
    }

    private suspend fun CoroutineScope.linked(p: Primitives, transport: Transport, a: Client, name: String, kind: DeviceKind): Client {
        val offer = a.offerLink()
        val starting = async { DeviceLink.start(p, transport, MemoryStorage(), offer.qr, name, kind) }
        val ask = assertNotNull(a.awaitLinkAsk(offer))
        val link = starting.await()
        val finishing = async { link.finish() }
        a.confirmLink(ask)
        return assertNotNull(finishing.await())
    }

    private fun Client.checkIn(note: String): Json.Obj = Payloads.checkIn(clock.now(), 435_000_000, -805_000_000, 10, note)

    private suspend fun waitFor(c: Client, inbox: Inbox, match: (Json.Obj) -> Boolean): Boolean {
        withTimeout(WAIT_MS) {
            while (inbox.got.none(match)) if (c.fetchInbox() == 0) delay(200)
        }
        return true
    }

    private suspend fun CoroutineScope.joined(p: Primitives, transport: Transport, a: Client, circle: Bytes): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, MemoryStorage(), invite)
        val joining = async { d.join(invite, "B", timeoutMs = 60_000) }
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
    }
}
