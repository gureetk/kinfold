// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.client.Backlog
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.PendingInvite
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** What the screens show, while the phone works it out anew and something changes meanwhile. */
class ScreenStateTest {
    private val p = Primitives(platformCrypto())

    private suspend fun phone(): FamilyPhone = FamilyPhone(p, two(p)).also { it.family.refresh() }

    /** A message from B, as the server delivers it to A. */
    private suspend fun fromB(t: Two, seq: Int, payload: Json.Obj): ByteArray {
        val st = t.a.state(t.circle)!!
        val now = t.a.clock.now()
        val env = Envelope.seal(
            p, t.b.signing, EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, seq.toULong(), now, 3_600L, st.head),
            listOf(st.device(t.a.keys.deviceId)!!), payload.encode(), st.device(t.b.deviceId)!!.pq,
        )
        return encode {
            u64(now)
            bytes(Envelope.copyFor(env, t.a.keys.deviceId)!!)
        }
    }

    private suspend fun chats(t: Two, n: Int): List<ByteArray> =
        (1..n).map { fromB(t, it, Payloads.chat(Bytes.of(ByteArray(8) { b -> if (b == 0) it.toByte() else 7 }), "message $it", null)) }

    /** The person closes an invite at any moment of a refresh: its code never comes back onto the screen. */
    @Test
    fun aRefreshUndoesNothing() = runBlocking<Unit> {
        val a = phone()
        val pending: PendingInvite = a.t.a.invite(a.t.circle, "Family", "A")
        val started = System.nanoTime()
        repeat(20) { a.family.refresh() }
        val one = (System.nanoTime() - started) / 20
        repeat(2_000) {
            a.family.screen.showInvite(pending)
            coroutineScope {
                launch(Dispatchers.Default) { a.family.refresh() }
                val until = System.nanoTime() + Random.nextLong(one * 3 / 2)
                while (System.nanoTime() < until) Thread.onSpinWait()
                a.family.closeInvite()
            }
            assertEquals(null, a.family.ui.value.invite, "round $it")
        }
    }

    /** Whoever changes something and refreshes finds it on the screen, however many do so at once, and they share refreshes. */
    @Test
    fun aRefreshShowsWhatChangedBeforeIt() = runBlocking<Unit> {
        val a = phone()
        val before = a.family.screen.begun
        withContext(Dispatchers.Default) {
            (1..150).map { n ->
                async {
                    a.family.addAlert(AlertKind.FAMILY, null, "alert $n", "")
                    a.family.refresh()
                    assertTrue(a.family.ui.value.alerts.any { it.title == "alert $n" }, "alert $n")
                }
            }.awaitAll()
        }
        assertTrue(a.family.screen.begun - before < 300, "each of ${a.family.screen.begun - before} refreshes was someone's own")
    }

    /** A refresh cut short, as with the screen that asked for it, counts for none: the next one works everything out. */
    @Test
    fun aRefreshThatWasCutShortDoesntCount() = runBlocking<Unit> {
        val a = phone()
        repeat(200) { n ->
            a.family.lock.withLock { a.family.rec.myName = "A$n" }
            coroutineScope {
                val cut = launch(Dispatchers.Default) { a.family.refresh() }
                if (n % 2 == 0) Thread.sleep(0, Random.nextInt(300_000))
                val whole = async(Dispatchers.Default) {
                    a.family.refresh()
                    a.family.ui.value.myName
                }
                cut.cancel()
                assertEquals("A$n", whole.await())
            }
        }
    }

    /** Forty messages that waited are on the screen once they are in, and not worked out forty times. */
    @Test
    fun whatWaitedIsShownTogether() = runBlocking<Unit> {
        val a = phone()
        a.t.a.login()
        a.t.server.inbox.addAll(chats(a.t, 40))
        val before = a.family.screen.begun
        a.t.a.fetchInbox()
        assertEquals((1..40).map { "message $it" }, a.family.ui.value.chat.map { it.text })
        val times = a.family.screen.begun - before
        assertTrue(times < 10, "$times refreshes")
    }

    /** What came in before the connection broke off is shown too, a moment later. */
    @Test
    fun whatCameBeforeABreakIsShownSoon() = runBlocking<Unit> {
        val a = phone()
        a.t.a.login()
        a.t.server.inbox.addAll(chats(a.t, 3))
        // Taken in as part of what waited, with no end to it.
        withContext(Backlog) { a.t.server.inbox.forEach { a.t.a.receive(it) } }
        withTimeout(10_000) { while (a.family.ui.value.chat.size < 3) delay(20) }
    }
}
