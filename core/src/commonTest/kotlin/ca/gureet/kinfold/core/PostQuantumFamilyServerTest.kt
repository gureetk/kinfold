// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.allowOlderDevices
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.requirePostQuantum
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.client.setOptions
import ca.gureet.kinfold.core.client.withoutPostQuantum
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.log.Options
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
 * How a family comes to require post-quantum encryption, and stays so (PROTOCOL.md §16.7), with a
 * real server; only on the JVM, whose phones with X-Wing use [TestXWingCrypto].
 *
 * A switch for web browsers, shown from a copy of the family from before an admin's phone set bit
 * 3, leaves bit 3 set. A phone that has lost X-Wing doesn't set it.
 */
class PostQuantumFamilyServerTest {
    private val pq get() = Primitives(TestXWingCrypto(platformCrypto()))

    @Test
    fun aSwitchFromAnOldCopyLeavesBitThreeSet() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B", asAdmin = true)

        // Bit 3 clear, every device with X-Wing: B's phone sees the family so.
        assertTrue(a.allowOlderDevices(circle))
        b.sync(circle)
        assertFalse(requiresPostQuantum(b.state(circle)!!))

        // A's phone requires it again; B's phone hasn't heard, and its person turns web browsers on.
        assertTrue(a.requirePostQuantum(circle))
        assertFalse(requiresPostQuantum(b.state(circle)!!), "B's copy is from before")
        val family = Family(Host(MemoryStorage()).also { it.client = b })
        family.allowWebDevices(true)
        a.sync(circle)
        assertEquals(Options.PQ_ONLY or Options.WEB, a.state(circle)!!.options, "the switch changed its own bit only")
        family.allowWebDevices(false)
        a.sync(circle)
        assertEquals(Options.PQ_ONLY, a.state(circle)!!.options)

        // Only letting an older device in clears bit 3: asked anywhere else, the client refuses.
        assertFailsWith<IllegalArgumentException> { b.setOptions(circle, clear = Options.PQ_ONLY) }
        b.sync(circle)
        assertTrue(requiresPostQuantum(b.state(circle)!!))
    }

    @Test
    fun aPhoneThatLostXWingDoesntRequireIt() = withServer { transport, code ->
        val storage = MemoryStorage()
        val first = Client.setUp(pq, transport, storage, code)
        val circle = first.createCircle("Home")
        assertTrue(first.allowOlderDevices(circle))
        assertTrue(withoutPostQuantum(first.state(circle)!!).isEmpty())

        // Every device has an X-Wing key and bit 3 is clear, but this admin's phone has lost X-Wing:
        // it would set bit 3 and then fail to write the new epoch. It leaves it, and so does its app.
        val a = assertNotNull(Client.load(Primitives(BrokenXWingCrypto(platformCrypto())), transport, storage))
        a.start()
        assertEquals(PostQuantum.LOST, a.postQuantum())
        val head = a.state(circle)!!.head
        assertFalse(a.requirePostQuantum(circle))
        val family = Family(Host(MemoryStorage()).also { it.client = a })
        family.rekeyWithinMs = 0
        family.maintain("test")
        assertNull(family.requiring, "no job to require it")
        a.sync(circle)
        assertEquals(head, a.state(circle)!!.head, "nothing was written")
        assertFalse(a.state(circle)!!.rekeyPending)
    }

    // ---- helpers ----

    private fun withServer(body: suspend CoroutineScope.(Transport, String) -> Unit) {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking {
            withTimeout(150_000) {
                val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
                body(server.transport, code)
            }
        }
    }

    /** [name], with X-Wing where [p] has it, let into [circle] by [a]. */
    private suspend fun CoroutineScope.joined(p: Primitives, transport: Transport, a: Client, circle: Bytes, name: String, asAdmin: Boolean = false): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, MemoryStorage(), invite)
        val joining = async { d.join(invite, name, timeoutMs = 60_000) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        a.admit(pending, asks.single(), asAdmin = asAdmin)
        assertEquals(circle, joining.await().circleId)
        return d
    }

    /** A family's host around a client the test makes. */
    private class Host(override val storage: Storage) : FamilyHost {
        var client: Client? = null

        override suspend fun client(): Client? = client

        override fun hasDevice(): Boolean = client != null

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = client?.clock?.now() ?: 0UL

        override fun timeOfDay(ms: Long): String = "noon"
    }
}
