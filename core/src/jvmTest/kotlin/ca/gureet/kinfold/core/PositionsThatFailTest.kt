// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.Fix
import ca.gureet.kinfold.core.app.FixDetails
import ca.gureet.kinfold.core.app.FixSent
import ca.gureet.kinfold.core.app.Home
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.app.Seen as Position
import ca.gureet.kinfold.core.app.TestPhone
import ca.gureet.kinfold.core.app.sendFix
import ca.gureet.kinfold.core.app.sendHeartbeat
import ca.gureet.kinfold.core.app.sharingStopped
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.payload.Json
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** What becomes of a position whose upload fails: it goes later, in its order, and never where it may not (PROTOCOL.md §8.3, §8.4). */
class PositionsThatFailTest {
    private val p = Primitives(platformCrypto())
    private val home = 492_830_000L
    private val none = FixDetails(null, null, null, false)

    /** How far time is ahead of the computer's; the phone's elapsed clock reads the same. */
    private var ahead = 0L

    private inner class Phone(val t: Two) {
        val app = TestPhone()
        val home = Home(p, t.server, MemoryStorage(), app, app).also { it.load = { t.a } }

        fun pass(ms: Long) {
            ahead += ms
            t.server.skew = ahead
        }

        fun offline() {
            t.server.before = { path, _ -> if (path.endsWith("/envelopes") || "/shares" in path) throw TransportException("no connection", unsent = true) else null }
        }

        fun online() {
            t.server.before = { _, _ -> null }
        }

        fun fix(latE7: Long) = Fix(ahead, latE7, -1_231_207_000, 10, null)

        suspend fun send(latE7: Long, vararg prev: Fix): FixSent = home.sendFix(fix(latE7), prev.toList(), ahead, none, "test")

        /** The positions that went up from number [from] on: how precisely, and where. */
        suspend fun positions(from: Int): List<Pair<String?, Long?>> = t.sent(p, from).filter { it.first == "loc" }.map { it.second.string("prec") to it.second.long("lat") }

        /** The phone reaches its server and reads its inbox, and what it does then is done. */
        suspend fun reaches() {
            t.a.fetchInbox()
            delay(300)
        }
    }

    private suspend fun phone(): Phone = Phone(two(p, monotonic = { System.nanoTime() / 1_000_000 + ahead })).also {
        it.t.a.login()
        it.home.loadClient()
        it.home.family.started(it.t.a)
    }

    @Test
    fun anApproximateOneGivesItsTurnBack() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.home.family.setPrecision(Precision.APPROX))
        a.send(home)
        a.pass(6 * 60_000)
        var n = a.t.server.uploads.size
        // Without a connection nothing left the phone: the next fix goes in its place.
        a.offline()
        assertFalse(a.send(home).sent)
        assertFalse(a.send(home).sent)
        a.online()
        assertTrue(a.send(home).sent, "it doesn't wait 15 minutes")
        assertEquals(listOf<Pair<String?, Long?>>("approx" to 492_900_000L), a.positions(n))
        n = a.t.server.uploads.size
        a.pass(14 * 60_000)
        assertFalse(a.send(home).sent, "and the next one does")
        a.pass(2 * 60_000)
        // The server took this one, as far as the phone can tell: its turn is used.
        a.t.server.before = { path, _ -> if (path.endsWith("/envelopes")) throw TransportException("no answer in time") else null }
        assertFalse(a.send(home).sent)
        a.online()
        a.pass(60_000)
        assertFalse(a.send(home).sent)
        a.reaches()
        assertEquals(emptyList(), a.positions(n), "the family's server never gets two in 15 minutes")
        a.pass(15 * 60_000)
        assertTrue(a.send(home).sent)
    }

    @Test
    fun aPhoneThatCameToRestWithoutSignal() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.send(home).sent)
        var n = a.t.server.uploads.size
        a.offline()
        a.pass(60_000)
        a.send(home + 1_000)
        a.pass(60_000)
        // Here its engine stops, and gives no other fix until the phone moves.
        assertEquals(1, a.send(home + 2_000).waiting.size)
        a.online()
        a.pass(5 * 60_000)
        a.reaches()
        assertEquals(listOf<Pair<String?, Long?>>("exact" to home + 2_000), a.positions(n), "the family sees where it is once it reaches the server")
        a.reaches()
        assertTrue(a.home.sendHeartbeat(null, "quiet", "test"))
        assertEquals(1, a.positions(n).size, "once")

        // Or with the next heartbeat, on a phone that keeps no connection.
        n = a.t.server.uploads.size
        a.offline()
        a.send(home + 3_000)
        a.online()
        a.pass(60_000)
        assertTrue(a.home.sendHeartbeat(null, "quiet", "test"))
        assertEquals(listOf("loc", "hb"), a.t.sent(p, n).map { it.first })
    }

    @Test
    fun anOlderOneNeverGoesAfterANewer() = runBlocking<Unit> {
        val a = phone()
        a.offline()
        a.send(home)
        a.online()
        a.pass(60_000)
        val n = a.t.server.uploads.size
        assertTrue(a.send(home + 5_000, a.fix(home + 4_000)).sent)
        a.reaches()
        assertEquals(listOf<Pair<String?, Long?>>("exact" to home + 5_000), a.positions(n))
    }

    @Test
    fun noneGoesOnceThePersonStopsSharing() = runBlocking<Unit> {
        val a = phone()
        a.offline()
        a.send(home)
        a.online()
        val n = a.t.server.uploads.size
        assertTrue(a.home.sharingStopped("test"))
        a.reaches()
        assertEquals(emptyList(), a.positions(n))

        // Nor one from before a pause.
        a.offline()
        a.send(home)
        a.online()
        a.home.family.setPrecision(Precision.PAUSED)
        a.reaches()
        a.pass(60_000)
        a.home.family.setPrecision(Precision.EXACT)
        a.reaches()
        assertEquals(emptyList(), a.positions(n))
    }

    @Test
    fun anSosKeepsTheEarlierOnesForLater() = runBlocking<Unit> {
        val a = phone()
        val before = listOf(a.fix(home), a.fix(home + 1_000))
        a.pass(60_000)
        val at = Position(a.home.now().toLong(), home, -1_231_207_000, 10, null, null, null)
        assertTrue(a.home.family.startSos(at))
        a.pass(Family.SOS_EVERY_MS)
        val done = a.send(home + 2_000, *before.toTypedArray())
        assertTrue(done.sent)
        assertEquals(before, done.waiting, "an sos has no room for them")
        a.pass(10_000)
        assertTrue(a.home.family.endSos())
        a.pass(10_000)
        val n = a.t.server.uploads.size
        assertEquals(emptyList(), a.send(home + 3_000, *done.waiting.toTypedArray()).waiting)
        val prev = a.t.sent(p, n).single { it.first == "loc" }.second.fields["prev"] as Json.Arr
        assertEquals(2, prev.items.size)
    }
}
