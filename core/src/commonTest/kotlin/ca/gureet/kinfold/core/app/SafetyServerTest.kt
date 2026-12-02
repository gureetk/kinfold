// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.TestServer
import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.platformCrypto
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.skip
import ca.gureet.kinfold.core.testServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.TimeSource

/**
 * Check-ins, SOS and precision between two phones' cores through a real server, as the apps use
 * them: what one phone sends reaches the other's family, alerts list and notifications. The family
 * is its own, from the server's spare setup code, since the client test spends the first. Skipped
 * without them (`core/test-with-server.sh` starts the server and makes both).
 */
class SafetyServerTest {
    private class Phone(name: String) : Platform, FamilyHooks {
        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            lines = lines + LogLines.format(0UL, event, fields)
        }

        override fun timeOfDay(ms: Long): String = "noon"

        override fun wallMs(): Long = wall.elapsedNow().inWholeMilliseconds + 1_800_000_000_000L

        override fun sharing(): Boolean = true

        override fun live(forMs: Long) {}

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun alert(alert: Alert) {
            notified = notified + alert
        }

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {
            if (change == StreamChange.Connected) connected = true
        }

        // Written from the clients' coroutines, read from the test's.
        @kotlin.concurrent.Volatile
        var lines: List<String> = emptyList()

        @kotlin.concurrent.Volatile
        var notified: List<Alert> = emptyList()

        @kotlin.concurrent.Volatile
        var connected = false
        private val wall = TimeSource.Monotonic.markNow()
        val myName = name
    }

    @Test
    fun checkInsAndSosReachTheFamily() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val code = server.spareSetupCode ?: return skip("no spare setup code: core/test-with-server.sh makes one for the JVM")
        blocking { withTimeout(120_000) { run(server, code) } }
    }

    private suspend fun CoroutineScope.run(server: TestServer, setupCode: String) {
        val p = Primitives(platformCrypto())
        val alex = Phone("Alex")
        val maya = Phone("Maya")
        val a = Home(p, server.transport, MemoryStorage(), alex, alex)
        val m = Home(p, server.transport, MemoryStorage(), maya, maya)

        // Alex founds the family and invites Maya, who joins.
        val ac = a.setUp(setupCode)
        a.family.create(ac, alex.myName, "Family")
        val pending = a.family.invite() ?: error("no invite")
        val invite = Invite.fromCode(pending.code)
        m.family.setMyName(maya.myName)
        val mc = m.forInvite(invite)
        m.family.joining = true
        val joining = async { mc.join(invite, maya.myName, timeoutMs = 60_000) }
        var asks = a.family.pollAsks()
        while (asks.isEmpty()) {
            delay(200)
            asks = a.family.pollAsks()
        }
        a.family.allow(asks.single())
        joining.await()
        m.family.joining = false
        m.family.started(mc)
        val streams = listOf(launch { ac.runStream(pingIntervalMs = 2_000) }, launch { mc.runStream(pingIntervalMs = 2_000) })
        until { alex.connected && maya.connected }
        // Each knows the other's name once their profiles have arrived.
        until { m.family.ui.value.people.any { !it.isMe && it.name == "Alex" } && a.family.ui.value.people.any { !it.isMe && it.name == "Maya" } }

        fun here(lat: Long) = Seen(a.now().toLong(), lat, -1_231_207_000, 12, null, null, null)

        // A check-in with a note: listed and notified on Maya's phone, with Alex's position.
        assertTrue(a.family.checkIn(here(492_827_000), "  At the library \u0007 "))
        val checkIn = m.family.ui.first { s -> s.alerts.any { it.kind == AlertKind.CHECK_IN } }.alerts.first { it.kind == AlertKind.CHECK_IN }
        assertEquals("Alex checked in", checkIn.title)
        assertEquals("At the library", checkIn.text)
        assertEquals(AlertKind.CHECK_IN, maya.notified.single().kind)
        assertEquals(492_827_000L, alexOn(m).seen?.latE7)

        // An SOS: Maya sees it on Alex's row, gets an urgent notification, and Alex's phone knows
        // the server has it.
        assertTrue(a.family.startSos(here(492_828_000)))
        assertTrue(a.family.ui.value.mySos != null)
        assertTrue(a.family.ui.value.mySosSent)
        until { alexOn(m).sos != null }
        assertEquals(492_828_000L, alexOn(m).sos?.latE7)
        val sos = maya.notified.last()
        assertEquals(AlertKind.SOS, sos.kind)
        assertTrue(sos.kind.urgent)
        assertEquals("SOS from Alex", sos.title)

        // Its end replaces the SOS notification, and Alex's row is calm again.
        assertTrue(a.family.endSos())
        assertEquals(null, a.family.ui.value.mySos)
        until { alexOn(m).sos == null }
        val ended = maya.notified.last()
        assertEquals(AlertKind.SOS_ENDED, ended.kind)
        assertEquals(sos.tag, ended.tag)

        // Approximate sharing reaches Maya as a heartbeat flag and a line in the list, without a
        // notification, once she knew Alex shared exactly.
        assertTrue(a.sendHeartbeat(Battery(90, true), "test", "test"))
        until { alexOn(m).sharing == "sharing" }
        val notifiedBefore = maya.notified.size
        assertTrue(a.family.setPrecision(Precision.APPROX, Battery(80, false)))
        until { alexOn(m).sharing == "approx" }
        until { m.family.ui.value.alerts.any { it.kind == AlertKind.PAUSED } }
        assertEquals("Alex shares an approximate location", m.family.ui.value.alerts.first { it.kind == AlertKind.PAUSED }.title)
        assertEquals(80, alexOn(m).battery)
        assertEquals(notifiedBefore, maya.notified.size)

        // Back to exact: listed again.
        assertTrue(a.family.setPrecision(Precision.EXACT))
        until { alexOn(m).sharing == "sharing" }
        until { m.family.ui.value.alerts.any { it.kind == AlertKind.RESUMED } }

        // Maya opens the list: nothing unseen.
        assertTrue(m.family.ui.value.unseenAlerts >= 4)
        m.family.alertsSeen()
        assertEquals(0, m.family.ui.value.unseenAlerts)

        // Neither phone's log holds a coordinate or the note.
        for (line in alex.lines + maya.lines) {
            assertTrue(listOf("library", "492827", "492828", "1231207").none { it in line }, line)
        }
        streams.forEach { it.cancelAndJoin() }
    }

    private fun alexOn(m: Home): Person = m.family.ui.value.people.first { it.name == "Alex" }

    private suspend fun until(condition: () -> Boolean) {
        while (!condition()) delay(100)
    }
}
