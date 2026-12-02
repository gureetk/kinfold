// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ServerStatus
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.TransportException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** When a phone warns that it can't reach its server, and how the server's health reads for its operators. */
class ReachTest {
    private var elapsed = 1_000_000L
    private var wall = 1_800_000_000_000L
    private val reach = Reach({ "T$it" }, { elapsed }, { wall })

    private fun pass(ms: Long) {
        elapsed += ms
        wall += ms
    }

    private val lost = StreamChange.Disconnected(1006, 1_000)

    @Test
    fun warnsOnlyAfterFiveMinutesOfFailing() {
        assertNull(reach.warning())
        reach.stream(StreamChange.Connected)
        val downAt = wall
        reach.stream(lost)
        assertNull(reach.warning(), "a stream drops for a moment when the phone changes networks")
        pass(Reach.WARN_AFTER_MS - 1)
        reach.stream(lost)
        assertNull(reach.warning())
        pass(1)
        val w = reach.warning()!!
        assertEquals(ReachTrouble.NO_ANSWER, w.trouble)
        assertEquals(downAt, w.sinceMs, "it counts from the first failure")
        assertEquals("Can't reach your server", w.title)
        assertTrue("since T$downAt" in w.text, w.text)
        reach.stream(StreamChange.Connected)
        assertNull(reach.warning())
    }

    @Test
    fun aShortDropStartsTheCountAgain() {
        reach.stream(lost)
        pass(4 * 60_000)
        reach.stream(StreamChange.Connected)
        pass(60_000)
        reach.stream(lost)
        pass(4 * 60_000)
        assertNull(reach.warning())
    }

    @Test
    fun tellsWhyFromWhatTheServerAnswered() {
        reach.stream(StreamChange.Disconnected(1006, 1_000, refused = 503))
        pass(Reach.WARN_AFTER_MS)
        assertEquals(ReachTrouble.NOT_SERVING, reach.warning()!!.trouble)
        reach.stream(StreamChange.Disconnected(4401, 1_000, refused = 401))
        assertEquals(ReachTrouble.TURNED_AWAY, reach.warning()!!.trouble, "the latest failure says why")
        reach.failed(TransportException("no route"))
        assertEquals(ReachTrouble.NO_ANSWER, reach.warning()!!.trouble)
        reach.failed(ApiException(503, "unavailable", ""))
        assertEquals(ReachTrouble.NOT_SERVING, reach.warning()!!.trouble)
        reach.failed(ApiException(401, "unauthorized", ""))
        assertEquals(ReachTrouble.TURNED_AWAY, reach.warning()!!.trouble)
        reach.failed(ClientException("the server's answer (discovery) is malformed"))
        assertEquals(ReachTrouble.NOT_SERVING, reach.warning()!!.trouble)
        reach.failed(ProtocolException(Reason.BAD_SIGNATURE))
        assertEquals(ReachTrouble.NOT_SERVING, reach.warning()!!.trouble, "a server whose identity doesn't check out")
    }

    @Test
    fun beingAskedToWaitIsNoFailure() {
        reach.stream(StreamChange.Disconnected(4429, 60_000))
        reach.stream(StreamChange.Disconnected(1006, 60_000, refused = 429))
        reach.failed(ApiException(429, "rate_limited", "", retryAfterS = 60))
        pass(Reach.WARN_AFTER_MS)
        assertNull(reach.warning())
    }

    @Test
    fun tooOldIsSaidAtOnce() {
        reach.stream(StreamChange.Stopped(4426))
        assertEquals(ReachTrouble.TOO_OLD, reach.warning()!!.trouble)
        assertEquals("Update Kinfold", reach.warning()!!.title)
        val r = Reach({ "" }, { elapsed }, { wall })
        r.failed(ApiException(426, "update_required", "", apiMin = 2))
        assertEquals(ReachTrouble.TOO_OLD, r.warning()!!.trouble)
    }

    @Test
    fun noWarningWhileNotTryingButTheCountKeepsItsStart() {
        val downAt = wall
        reach.stream(lost)
        reach.idle()
        pass(3_600_000)
        assertNull(reach.warning(), "the app stopped trying")
        reach.stream(StreamChange.Stopped(4409))
        assertNull(reach.warning(), "replaced by another connection: nothing wrong with the server")
        reach.failed(TransportException("no route"))
        assertEquals(downAt, reach.warning()!!.sinceMs, "a phone put away while the server was down says so at its first try")
    }

    @Test
    fun saysForHowLongAfterTwelveHours() {
        reach.stream(lost)
        pass(14 * 3_600_000L)
        reach.stream(lost)
        assertTrue("for 14 hours" in reach.warning()!!.text, reach.warning()!!.text)
        pass(2 * 86_400_000L)
        assertTrue("for 2 days" in reach.warning()!!.text, reach.warning()!!.text)
    }

    @Test
    fun readsTheServersHealth() {
        val now = 1_800_000_000_000L
        val fine = ServerHealth.lines(ServerStatus(3 * 86_400_000L + 5, true, false, 12_345_678_901, (now - 3_600_000).toULong()), now)
        assertEquals(
            listOf("Running for: 3 days", "Clock: Synchronized", "Free disk: 12.3 GB", "Last backup: 1 hour ago"),
            fine.map { "${it.label}: ${it.value}" },
        )
        assertFalse(fine.any { it.warn })

        val worrying = ServerHealth.lines(ServerStatus(90_000, false, true, 850_400_000, (now - 37 * 3_600_000L).toULong()), now)
        assertEquals(
            listOf("Running for: 1 minute", "Clock: Not synchronized", "Free disk: 850 MB", "Last backup: 37 hours ago", "Repair mode: On, while phones restore what the backup lacked"),
            worrying.map { "${it.label}: ${it.value}" },
        )
        assertEquals(listOf(false, true, true, true, true), worrying.map { it.warn })

        val unknown = ServerHealth.lines(ServerStatus(null, null, null, null, null), now)
        assertEquals(listOf("Unknown", "Unknown", "Unknown", "None yet"), unknown.map { it.value })
        assertEquals(listOf(false, false, false, true), unknown.map { it.warn }, "no backup yet is worth knowing")
    }
}
