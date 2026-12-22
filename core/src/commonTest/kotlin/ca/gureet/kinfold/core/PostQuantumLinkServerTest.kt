// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Linking where a phone has lost post-quantum support (PROTOCOL.md §4.4, §10.3), with a real
 * server; only on the JVM. Its platform has no X-Wing, so devices that have one use
 * [TestXWingCrypto], and losing it is a platform whose X-Wing fails the self-test
 * ([BrokenXWingCrypto]).
 */
class PostQuantumLinkServerTest {
    /** What a new device's client told about the device that linked it. */
    private class Told : ClientListener {
        val linkedWithout = ArrayList<Device>()
        val failures = ArrayList<String>()

        override suspend fun linkedWithoutPostQuantum(sender: Device) {
            linkedWithout.add(sender)
        }

        override suspend fun failed(what: String, error: Throwable) {
            failures.add(what)
        }
    }

    private val pq get() = Primitives(TestXWingCrypto(platformCrypto()))

    @Test
    fun aPhoneThatLostXWingLinksOnlyClassicalDevices() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { refuses(server.transport, admin) } }
    }

    /**
     * A's phone has an X-Wing key in the family's log, and then its system fails the self-test.
     * A tablet with an X-Wing key asks to be added: A's phone refuses, before it asks for the
     * identity key or registers anything, since the identity key and every epoch secret would go
     * with X25519 alone. A tablet without X-Wing is added as ever, once A agrees that the family
     * stops requiring post-quantum encryption (§16.7).
     */
    private suspend fun CoroutineScope.refuses(transport: Transport, admin: (List<String>) -> String) {
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val aStorage = MemoryStorage()
        val first = Client.setUp(pq, transport, aStorage, code)
        assertTrue(first.keys.bundle.pq)
        val circle = first.createCircle("Home")
        val a = assertNotNull(Client.load(Primitives(BrokenXWingCrypto(platformCrypto())), transport, aStorage))
        a.start()
        assertEquals(PostQuantum.LOST, a.postQuantum())

        val offer = a.offerLink()
        val starting = async { DeviceLink.start(pq, transport, MemoryStorage(), offer.qr, "A's tablet", DeviceKind.TABLET) }
        val ask = assertNotNull(a.awaitLinkAsk(offer))
        starting.await()
        val refused = assertFailsWith<PostQuantumLostException> { a.confirmLink(ask) }
        assertEquals(PostQuantumLostException.LINKING, refused.message)
        a.sync(circle)
        assertEquals(1, a.state(circle)!!.members.getValue(a.keys.accountId).devices.size, "nothing was added")

        val second = a.offerLink()
        val told = Told()
        val classical = async { DeviceLink.start(Primitives(ClassicalCrypto(platformCrypto())), transport, MemoryStorage(), second.qr, "A's old tablet", DeviceKind.TABLET) }
        val ask2 = assertNotNull(a.awaitLinkAsk(second))
        val link = classical.await()
        val finishing = async { link.finish(told) }
        // The family requires post-quantum encryption from its founding: A, its admin, agrees to stop requiring it.
        a.confirmLink(ask2, allowOlder = true)
        val tablet = assertNotNull(finishing.await())
        assertFalse(tablet.keys.bundle.pq)
        assertNotNull(tablet.state(circle)!!.device(tablet.keys.deviceId))
        assertTrue(told.linkedWithout.isEmpty(), "a classical device expects a classical answer")
    }

    @Test
    fun aPhoneLinkedWithoutXWingIsTold() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { told(server.transport, admin) } }
    }

    /**
     * A phone whose X-Wing key is in the family's log answers a tablet that has one with suite
     * 0x0001, as a phone from before §10.3 said it mustn't did: here A's phone runs with its keys
     * from before it gained X-Wing, on a system without it. The tablet keeps what it got, which
     * protected nothing more by being refused, and its person is told, naming A's phone. A link
     * with X-Wing on both sides tells nobody anything.
     */
    private suspend fun CoroutineScope.told(transport: Transport, admin: (List<String>) -> String) {
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val classical = Primitives(ClassicalCrypto(platformCrypto()))
        val aStorage = MemoryStorage()
        val first = Client.setUp(classical, transport, aStorage, code)
        val circle = first.createCircle("Home")
        val before = assertNotNull(aStorage.read(Names.DEVICE))
        val gained = assertNotNull(Client.load(pq, transport, aStorage))
        gained.start()
        assertTrue(gained.renewKeys().rotated)
        assertTrue(gained.state(circle)!!.device(gained.keys.deviceId)!!.pq)

        // With X-Wing on both sides: suite 0x0002, and nothing to tell.
        val quiet = Told()
        assertNotNull(linked(gained, transport, quiet, "A's tablet"))
        assertTrue(quiet.linkedWithout.isEmpty())

        aStorage.write(Names.DEVICE, before)
        val a = assertNotNull(Client.load(classical, transport, aStorage))
        a.start()
        assertFalse(a.keys.bundle.pq)
        val told = Told()
        val host = Host(MemoryStorage())
        val family = Family(host)
        val shown = ArrayList<Alert>()
        family.onAlert = { shown.add(it) }
        val listener = object : ClientListener by told {
            override suspend fun linkedWithoutPostQuantum(sender: Device) {
                told.linkedWithoutPostQuantum(sender)
                family.linkedWithoutPostQuantum(sender)
            }
        }
        val tablet = assertNotNull(linked(a, transport, listener, "A's other tablet") { host.client = it })
        assertTrue(tablet.keys.bundle.pq)
        assertEquals(listOf(a.keys.deviceId), told.linkedWithout.map { it.id })
        assertTrue(tablet.state(circle)!!.epoch in tablet.secrets(circle), "it keeps what it got")
        val alert = shown.single()
        assertEquals(AlertKind.MY_DEVICE, alert.kind)
        assertEquals("This phone was added without post-quantum encryption", alert.title)
        assertTrue("can no longer use post-quantum encryption" in alert.text, alert.text)
        assertFalse("will stop" in alert.text, alert.text)
    }

    @Test
    fun aLinkedPhoneThatCantReadItsKeyBackSaysSo() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { unkept(server.transport, admin) } }
    }

    /**
     * A tablet being linked sends its X-Wing key before it has a record to keep it in (§4.4,
     * §10.2). Once it has stored its keys it reads them back, and here they don't come back: it
     * has lost support from the start, and says so.
     */
    private suspend fun CoroutineScope.unkept(transport: Transport, admin: (List<String>) -> String) {
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        a.createCircle("Home")
        val told = Told()
        val storage = Unreadable(MemoryStorage())
        val tablet = assertNotNull(linked(a, transport, told, "A's tablet", storage, Primitives(TestXWingCrypto(platformCrypto()))))
        assertTrue(tablet.keys.bundle.pq)
        assertEquals(PostQuantum.LOST, tablet.postQuantum())
        assertTrue("keeping the device's post-quantum key" in told.failures, told.failures.toString())
    }

    /** [inner], whose device record can't be read once it is written, as storage that doesn't keep it. */
    private class Unreadable(private val inner: Storage) : Storage by inner {
        private var written = false

        override fun write(name: String, data: ByteArray) {
            inner.write(name, data)
            if (name == Names.DEVICE) written = true
        }

        override fun read(name: String): ByteArray? {
            if (name == Names.DEVICE && written) throw IllegalStateException("can't open $name")
            return inner.read(name)
        }
    }

    /** A tablet with X-Wing, linked by [by]. */
    private suspend fun CoroutineScope.linked(
        by: Client,
        transport: Transport,
        listener: ClientListener,
        name: String,
        storage: Storage = MemoryStorage(),
        p: Primitives = pq,
        adopted: (Client) -> Unit = {},
    ): Client? {
        val offer = by.offerLink()
        val starting = async { DeviceLink.start(p, transport, storage, offer.qr, name, DeviceKind.TABLET) }
        val ask = assertNotNull(by.awaitLinkAsk(offer))
        val link = starting.await()
        val finishing = async { link.finish(listener) { adopted(it) } }
        by.confirmLink(ask)
        return finishing.await()
    }

    /** The family's host on the new tablet, which has a client once it is adopted. */
    private class Host(override val storage: Storage) : FamilyHost {
        var client: Client? = null

        override suspend fun client(): Client? = client

        override fun hasDevice(): Boolean = client != null

        override fun deviceName(): String = "Test tablet"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = client?.clock?.now() ?: 0UL

        override fun timeOfDay(ms: Long): String = "noon"
    }
}
