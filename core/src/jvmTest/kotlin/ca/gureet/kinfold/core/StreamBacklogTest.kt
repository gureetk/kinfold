// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.WebSocketClosed
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Invite
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A server sends everything a phone's inbox holds as soon as its stream opens (API.md §7), while
 * the client is still catching up each circle's log. A backlog longer than the socket's queue
 * waits for the client instead of closing the stream: all of it comes through, on one connection,
 * and the cursor moves.
 */
class StreamBacklogTest {
    private class Saw : ClientListener {
        val heard = AtomicInteger()
        val opened = AtomicInteger()
        val closes: MutableList<Int> = Collections.synchronizedList(ArrayList())

        override suspend fun delivered(delivery: Delivery) {
            if (delivery.payload.string("t") == "hb") heard.incrementAndGet()
        }

        override suspend fun stream(change: StreamChange) {
            when (change) {
                is StreamChange.Connected -> opened.incrementAndGet()
                is StreamChange.Disconnected -> closes.add(change.code)
                is StreamChange.Stopped -> closes.add(change.code)
            }
        }
    }

    @Test
    fun aBacklogLongerThanTheQueueComesThrough() = blocking {
        val server = testServer() ?: return@blocking skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return@blocking skip("no admin socket")
        // Only so that the test fills an inbox quickly; by default each device may send 20 a minute.
        admin(listOf("limits", "set", "envelopes_per_minute", "1000"))
        try {
            val p = Primitives(platformCrypto())
            // A setup code of its own: the one the script passes is spent by whichever test runs first.
            val setup = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
            val a = Client.setUp(p, server.transport, MemoryStorage(), setup)
            val circle = a.createCircle("Family")
            val pending = a.invite(circle, "Family", "A")
            val invite = Invite.fromCode(pending.code)
            val b = Client.forInvite(p, server.transport, MemoryStorage(), invite)
            val saw = Saw()
            b.listener = saw
            val joining = async { b.join(invite, "B", timeoutMs = 60_000) }
            var asks = a.joinAsks(pending)
            while (asks.isEmpty()) {
                delay(200)
                asks = a.joinAsks(pending)
            }
            a.admit(pending, asks.single())
            joining.await()

            // B has no stream while A sends: what a phone finds after a while offline.
            repeat(BACKLOG) { a.send(circle, Payloads.heartbeat(a.clock.now(), listOf("sharing"))) }
            val cursor = b.cursor()
            val stream = launch { b.runStream(pingIntervalMs = 2_000) }
            val until = System.currentTimeMillis() + WATCH_MS
            while (saw.heard.get() < BACKLOG && System.currentTimeMillis() < until) delay(200)
            stream.cancel()

            assertEquals(BACKLOG, saw.heard.get(), "the whole backlog came through")
            assertEquals(1, saw.opened.get(), "on one connection")
            assertTrue(WebSocketClosed.TOO_BIG !in saw.closes && 1008 !in saw.closes, "closes: ${saw.closes}")
            assertTrue(b.cursor() != cursor, "the cursor moved")
        } finally {
            admin(listOf("limits", "reset", "envelopes_per_minute"))
        }
    }

    private companion object {
        const val BACKLOG = 3 * 64
        const val WATCH_MS = 30_000L
    }
}
