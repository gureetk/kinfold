// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A device counts its envelopes in each circle apart (PROTOCOL.md §7.1), so that no circle learns
 * how much it sends in another: with a real server; only on the JVM, which can ask the server for
 * a setup code of its own.
 */
class EnvelopeNumbersServerTest {
    private class Inbox : ClientListener {
        val got = ArrayList<Pair<Bytes, ULong>>()

        override suspend fun delivered(delivery: Delivery) {
            if (delivery.payload.string("t") == "checkin") got.add(delivery.circleId to delivery.seq)
        }
    }

    @Test
    fun eachCircleHasNumbersOfItsOwn() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking { withTimeout(150_000) { run(server.transport, admin) } }
    }

    private suspend fun CoroutineScope.run(transport: Transport, admin: (List<String>) -> String) {
        val p = Primitives(platformCrypto())
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(p, transport, MemoryStorage(), code)
        val home = a.createCircle("Home")
        val storage = MemoryStorage()
        val b = letIn(a, home) { Client.forInvite(p, transport, storage, it) }
        val second = b.createCircle("Second")
        letIn(b, second) { a }
        val inbox = Inbox()
        a.listener = inbox

        /** [by] checks in [times] times in [circle]: the numbers A got its check-ins with. */
        suspend fun numbers(by: Client, circle: Bytes, times: Int): List<ULong> {
            inbox.got.clear()
            a.sync(circle)
            by.sync(circle)
            repeat(times) { by.send(circle, Payloads.checkIn(by.clock.now(), 435_000_000, -805_000_000, 10, "here")) }
            withTimeout(WAIT_MS) { while (inbox.got.count { it.first == circle } < times) a.fetchInbox() }
            return inbox.got.filter { it.first == circle }.map { it.second }
        }

        val first = numbers(b, home, 3)
        assertEquals(listOf(0UL, 1UL, 2UL), first.map { it - first.first() })
        val other = numbers(b, second, 2)
        assertEquals(listOf(first.last() + 1UL), numbers(b, home, 1), "what went to the second circle counts there alone")
        assertEquals(listOf(other.last() + 1UL), numbers(b, second, 1))
        assertNull(storage.read(Names.SEQ))

        // A circle left and joined again goes on from where it was: the others still hold those numbers.
        val secrets = b.secrets(home)
        val entries = b.entries(home)
        assertTrue(b.dropCircle(home))
        b.addCircle(home, secrets, entries)
        assertEquals(listOf(first.last() + 2UL), numbers(b, home, 1))

        // A device that counted over all its circles until now goes on in each from there.
        for (id in listOf(home, second)) storage.delete(Names.seq(id))
        storage.write(Names.SEQ, encode { u64(500UL) })
        val updated = assertNotNull(Client.load(p, transport, storage))
        updated.login()
        assertEquals(listOf(500UL, 501UL), numbers(updated, home, 2))
        assertEquals(listOf(500UL), numbers(updated, second, 1))
        assertEquals(listOf(502UL), numbers(updated, home, 1))
    }

    /** Lets the phone that [joiner] gives for the invite into [circle]. */
    private suspend fun CoroutineScope.letIn(by: Client, circle: Bytes, joiner: suspend (Invite) -> Client): Client {
        val pending = by.invite(circle, "Family", "A")
        val invite = Invite.fromCode(pending.code)
        val phone = joiner(invite)
        val joining = async { phone.join(invite, "B", timeoutMs = 60_000) }
        var asks = by.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = by.joinAsks(pending)
        }
        by.admit(pending, asks.single())
        assertEquals(circle, joining.await().circleId)
        return phone
    }

    private companion object {
        const val WAIT_MS = 30_000L
    }
}
