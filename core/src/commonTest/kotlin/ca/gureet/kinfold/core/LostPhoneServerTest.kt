// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.Home
import ca.gureet.kinfold.core.app.KeyWords
import ca.gureet.kinfold.core.app.Platform
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.DeviceStillInException
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.finishRotation
import ca.gureet.kinfold.core.client.hasRecoveryDevice
import ca.gureet.kinfold.core.client.makeRecoveryKit
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.recover
import ca.gureet.kinfold.core.client.removeLost
import ca.gureet.kinfold.core.client.rotateHere
import ca.gureet.kinfold.core.client.rotateIdentity
import ca.gureet.kinfold.core.client.takeOut
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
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
 * Lost phones that are slow to leave, and recoveries and links that are cut short (PROTOCOL.md
 * §4.3, §10), against a real server: the account's new key goes only to phones its person still
 * has, what couldn't be taken out is tried again until it is gone, and a phone that stopped half
 * way can start again.
 */
class LostPhoneServerTest {
    private val p = Primitives(platformCrypto())

    @Test
    fun aLostPhoneStillInTheFamilyNeverGetsTheNewKey() = withServer { transport, code ->
        val lost = Client.setUp(p, transport, MemoryStorage(), code())
        val circle = lost.createCircle("Home")
        val tablet = linked(transport, lost, "Tablet")
        val kit = lost.makeRecoveryKit()

        // The new phone is in, but the server takes none of its removals.
        val net = Net(transport).apply { drop = EntryType.REMOVE_DEVICE }
        val r = Client.recover(p, net, MemoryStorage(), kit.code, othersLost = true)
        val phone = r.client
        assertFalse(r.lostOut)
        assertNotNull(phone.state(circle)!!.device(lost.keys.deviceId))
        val oldKey = Bytes.of(phone.keys.identityPub)
        assertFailsWith<DeviceStillInException> { phone.rotateIdentity() }
        assertEquals(oldKey, Bytes.of(phone.keys.identityPub), "nothing was replaced")

        // It goes through: the lost devices leave the family and the server, and then the key can be replaced.
        net.drop = null
        assertTrue(phone.removeLost())
        assertNull(phone.storageRead(Names.LOST))
        for (d in listOf(lost, tablet)) {
            assertNull(phone.state(circle)!!.device(d.keys.deviceId))
            assertFalse(d.keys.deviceId in phone.registered(), "off the server too")
        }
        phone.rotateIdentity()
        assertNotEquals(oldKey, Bytes.of(phone.keys.identityPub))
        for (d in listOf(lost, tablet)) {
            runCatching { d.fetchInbox() }
            assertEquals(oldKey, Bytes.of(d.keys.identityPub), "a lost phone has the old key alone")
        }
    }

    @Test
    fun aRemovalThatWaitsHoldsTheKeyBack() = withServer { transport, code ->
        val net = Net(transport)
        val a = Client.setUp(p, net, MemoryStorage(), code())
        val circle = a.createCircle("Home")
        val kept = linked(transport, a, "Tablet")
        val sold = linked(transport, a, "Old phone")
        val oldKey = Bytes.of(a.keys.identityPub)

        // The key is replaced here first, so it is owed to the others when the removal fails.
        a.rotateHere().fill(0)
        net.drop = EntryType.REMOVE_DEVICE
        assertFailsWith<TransportException> { a.takeOut(sold.keys.deviceId) }
        assertEquals(listOf(circle), a.finishRotation().caughtUp, "the family takes the new key at once")
        assertNotNull(a.storageRead(Names.IDENTITY_OWED), "and the other phones wait for it")
        for (d in listOf(kept, sold)) {
            d.fetchInbox()
            assertEquals(oldKey, Bytes.of(d.keys.identityPub))
        }
        assertFailsWith<DeviceStillInException> { a.rotateIdentity() }

        // Once the sold phone is out, the tablet gets the key, and the sold phone doesn't.
        net.drop = null
        assertTrue(a.removeLost())
        a.finishRotation()
        withTimeout(WAIT_MS) { while (Bytes.of(kept.keys.identityPub) != Bytes.of(a.keys.identityPub)) if (kept.fetchInbox() == 0) delay(200) }
        runCatching { sold.fetchInbox() }
        assertEquals(oldKey, Bytes.of(sold.keys.identityPub))
        assertFalse(sold.keys.deviceId in a.registered())
    }

    @Test
    fun theOldKitGoesOnALaterRound() = withServer { transport, code ->
        val net = Net(transport)
        val storage = MemoryStorage()
        val phone = Phone(storage)
        val home = Home(p, net, storage, phone, phone)
        val a = home.setUp(code())
        home.family.create(a, "A", "Home")
        val circle = a.circles().single()
        a.makeRecoveryKit()

        // The key is replaced, and taking the old kit out fails: the screens say that it is still in.
        net.drop = EntryType.REMOVE_DEVICE
        home.family.rotateIdentity()
        assertTrue(a.hasRecoveryDevice(circle))
        fun kit() = home.family.ui.value.myDevices.single { it.kind == DeviceKind.RECOVERY }
        assertTrue(kit().leaving)
        assertTrue("still in the family" in KeyWords.leaving(kit())!!)
        assertNull(KeyWords.waits(home.family.ui.value), "a kit holds no key back")
        home.family.maintain("test")
        assertTrue(a.hasRecoveryDevice(circle), "it still can't")

        // The next round that works takes it out, and off the server.
        net.drop = null
        home.family.maintain("test")
        assertFalse(a.hasRecoveryDevice(circle))
        assertNull(a.storageRead(Names.LOST))
        assertEquals(setOf(a.keys.deviceId), a.registered())

        // A kit made since stays.
        a.makeRecoveryKit()
        home.family.maintain("test")
        assertTrue(a.hasRecoveryDevice(circle))
        assertFalse(kit().leaving)
    }

    @Test
    fun aRecoveryKilledAnywhereCanStartAgain() = withServer { transport, code ->
        val first = Client.setUp(p, transport, MemoryStorage(), code())
        val circle = first.createCircle("Home")
        var kit = first.makeRecoveryKit()

        // The disk after each write and each request of a recovery, as if the app were killed there.
        val disk = Disk()
        val left = ArrayList<Disk>()
        disk.written = { left.add(disk.copy()) }
        val net = Net(transport).apply { done = { left.add(disk.copy()) } }
        val r = Client.recover(p, net, disk, kit.code, othersLost = false) { net.done = null; disk.written = null }
        val halves = left.filter { it.names().isNotEmpty() && it.read(Names.SERVER) == null }.distinctBy { it.names() }
        assertTrue(halves.any { it.read(Names.DEVICE) != null && it.read(Names.CIRCLES) == null })
        assertTrue(halves.any { it.read(Names.LOST) != null || it.read(Names.CIRCLES) != null })

        for ((i, h) in halves.withIndex()) {
            // Each try logs in twice as the kit's device, which the server allows 10 times a minute.
            if (i % 4 == 3) kit = first.makeRecoveryKit()
            val phone = Phone(h)
            assertFalse(phone.hasDevice(), "${h.names()} is no phone yet")
            val home = Home(p, transport, h, phone, phone)
            assertNull(home.loadClient())
            val again = home.recover(home.lookIntoKit(kit.code), othersLost = false, DeviceKind.PHONE).client
            assertTrue(phone.hasDevice())
            // What the try before left in the family is out, though the person has lost nothing.
            assertEquals(setOf(first.keys.deviceId), again.others(circle))
            assertFalse(r.client.keys.deviceId in again.registered())
            assertNull(h.read(Names.HALF_ADDED))
            again.takeOutSelfFor(first)
        }
    }

    @Test
    fun aRecoveryCutShortCanLinkOrSetUp() = withServer { transport, code ->
        val first = Client.setUp(p, transport, MemoryStorage(), code())
        val circle = first.createCircle("Home")
        val kit = first.makeRecoveryKit()

        // It fails between adding the phone to the family and keeping it.
        fun cut(disk: Disk): Net = Net(transport).apply { done = { type -> if (type == EntryType.ADD_DEVICE.code) throw TransportException("the connection dropped") } }
        val disk = Disk()
        assertFailsWith<TransportException> { Client.recover(p, cut(disk), disk, kit.code, othersLost = false) }
        first.sync(circle)
        val half = first.others(circle).single()
        assertEquals(listOf(Names.HALF_ADDED), disk.names())

        // Added from the other phone instead: the half-added device leaves on the first round.
        val linked = linked(transport, first, "Phone", disk)
        assertTrue(linked.removeLost())
        first.sync(circle)
        assertEquals(setOf(linked.keys.deviceId), first.others(circle))
        assertFalse(half in first.registered())

        // As a phone of its own account, it has nothing to take out of this one.
        val other = Disk()
        assertFailsWith<TransportException> { Client.recover(p, cut(other), other, kit.code, othersLost = false) }
        val fresh = Phone(other).let { Home(p, transport, other, it, it) }.setUp(code())
        assertNotEquals(first.keys.accountId, fresh.keys.accountId)
        assertNull(other.read(Names.HALF_ADDED))
    }

    @Test
    fun aLinkCutShortLeavesNothingBehind() = withServer { transport, code ->
        val a = Client.setUp(p, transport, MemoryStorage(), code())
        val circle = a.createCircle("Home")

        // The new phone stops waiting just as the other adds it.
        val disk = Disk()
        val offer = a.offerLink()
        val starting = async { DeviceLink.start(p, transport, disk, offer.qr, "Phone", DeviceKind.PHONE) }
        val ask = assertNotNull(a.awaitLinkAsk(offer))
        starting.await()
        a.confirmLink(ask)
        val half = a.others(circle).single()

        val phone = linked(transport, a, "Phone", disk)
        assertTrue(phone.removeLost())
        a.sync(circle)
        assertEquals(setOf(phone.keys.deviceId), a.others(circle))
        assertFalse(half in a.registered())
        assertNull(disk.read(Names.HALF_ADDED))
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

    private suspend fun CoroutineScope.linked(transport: Transport, a: Client, name: String, storage: Storage = MemoryStorage()): Client {
        val offer = a.offerLink()
        val starting = async { DeviceLink.start(p, transport, storage, offer.qr, name, DeviceKind.PHONE) }
        val ask = assertNotNull(a.awaitLinkAsk(offer))
        val link = starting.await()
        val finishing = async { link.finish() }
        a.confirmLink(ask)
        return assertNotNull(finishing.await())
    }

    private suspend fun Client.registered(): Set<Bytes> = authed { api.devices() }.map { it.deviceId }.toSet()

    /** The account's other phones in [circle]. */
    private suspend fun Client.others(circle: Bytes): Set<Bytes> =
        state(circle)!!.members[keys.accountId]!!.devices.values.filter { it.kind.isPhoneOrTablet && it.id != keys.deviceId }.map { it.id }.toSet()

    /** [first] takes this phone out, so that the account has room for the next try. */
    private suspend fun Client.takeOutSelfFor(first: Client) {
        for (id in first.circles()) first.sync(id)
        first.takeOut(keys.deviceId)
    }

    private class MemoryStorage : Disk()

    /** A disk whose content can be copied at any moment, as a kill at that moment leaves it. */
    private open class Disk(private val files: HashMap<String, ByteArray> = HashMap()) : Storage {
        var written: (() -> Unit)? = null

        override fun read(name: String): ByteArray? = files[name]?.copyOf()

        override fun write(name: String, data: ByteArray) {
            files[name] = data.copyOf()
            written?.invoke()
        }

        override fun append(name: String, data: ByteArray) = write(name, (files[name] ?: ByteArray(0)) + data)

        override fun delete(name: String) {
            files.remove(name)
            written?.invoke()
        }

        fun copy() = Disk(HashMap(files.mapValues { it.value.copyOf() }))

        fun names() = files.keys.sorted()
    }

    /** Loses each log entry of the kind [drop] on its way out, and calls [done] with the kind of each other request's entry, once the server answered. */
    private class Net(private val inner: Transport) : Transport by inner {
        @kotlin.concurrent.Volatile
        var drop: EntryType? = null

        @kotlin.concurrent.Volatile
        var done: ((Int?) -> Unit)? = null

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val body = request.body
            val type = if (request.method == "POST" && request.url.endsWith("/log") && body != null) LogEntry.parse(body).header.typeCode else null
            if (type != null && type == drop?.code) throw TransportException("no connection")
            return inner.exchange(request).also { done?.invoke(type) }
        }
    }

    /** An app around [storage] that says whether a phone is set up as the real ones do. */
    private class Phone(private val storage: Storage) : Platform, FamilyHooks {
        override fun hasDevice(): Boolean = storage.read(Names.DEVICE) != null && storage.read(Names.SERVER) != null
        override fun deviceName(): String = "Test phone"
        override var watchConsent: Boolean? = null
        override fun log(event: String, fields: List<Pair<String, Any?>>) {}
        override fun timeOfDay(ms: Long): String = "noon"
        override fun wallMs(): Long = ca.gureet.kinfold.core.client.wallMillis()
        override fun sharing(): Boolean = true
        override fun live(forMs: Long, everyMs: Long) {}
        override fun silenceAlert(id: Int, title: String, text: String) {}
        override fun alert(alert: Alert) {}
        override fun joinRequest(name: String) {}
        override fun stream(change: StreamChange) {}
    }

    private companion object {
        const val WAIT_MS = 30_000L
    }
}
