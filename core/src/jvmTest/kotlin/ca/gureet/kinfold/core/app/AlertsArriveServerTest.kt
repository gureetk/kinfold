// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.app.TwoHomes.Companion.until
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.identity.DeviceKind
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * What a phone tells its family for their safety reaches them, and leaves them believing what is
 * so, when the server's limits are used up, the connection is gone or an answer gets lost: an SOS,
 * safe walks, that sharing is off, arrivals (PROTOCOL.md §8.2). Between two phones' cores, through
 * a real server.
 */
class AlertsArriveServerTest {
    private fun TestPhone.rang(vararg kinds: AlertKind) = notified.count { it.kind in kinds }

    @Test
    fun anSosPastTheHoursWakeUps() = twoHomes { t ->
        t.limited("wake_notify", 3) {
            for (i in 1..4) assertTrue(t.a.family.chat.send("message $i"))
            assertTrue(t.a.family.startSos(t.here()))
            assertTrue(t.a.family.ui.value.mySosUnwoken)
            until("Maya sees the SOS") { t.alexOnMaya().sos != null }
            assertEquals(1, t.maya.rang(AlertKind.SOS))
            assertTrue(t.a.family.checkIn(t.here(), null))
            assertTrue(t.a.family.walks.start(30, null, null))
            assertTrue(t.a.family.endSos())
            until("Maya sees its end") { t.alexOnMaya().sos == null }
        }
    }

    /** The welcome that lets a new phone in asks for a wake-up too. */
    @Test
    fun someoneJoinsPastTheHoursWakeUps() = twoHomes { t ->
        t.limited("wake_notify", 3) {
            for (i in 1..4) assertTrue(t.a.family.chat.send("message $i"))
            val sam = TestPhone()
            joined(t.a, Home(t.p, t.server.transport, MemoryStorage(), sam, sam), "Sam")
            until("Sam is in the family") { t.a.family.ui.value.people.any { it.name == "Sam" } }
        }
    }

    /** The phone's own person may have said on another device what overtakes an end it still owes. */
    @Test
    fun anSosFromAnotherDeviceIsntEndedByAnOlderEnd() = twoHomes { t ->
        val tab = TestPhone()
        val tablet = Home(t.p, t.server.transport, MemoryStorage(), tab, tab)
        val offer = t.ac.offerLink()
        val starting = async { tablet.startLink(offer.qr, DeviceKind.TABLET) }
        val ask = assertNotNull(t.ac.awaitLinkAsk(offer))
        val link = starting.await()
        val finishing = async { tablet.finishLink(link) }
        t.ac.confirmLink(ask)
        tablet.family.started(assertNotNull(finishing.await()))

        assertTrue(t.a.family.startSos(t.here()))
        until("Maya sees the phone's SOS") { t.alexOnMaya().sos != null }
        t.net.down = true
        assertFalse(t.a.family.endSos())
        delay(20)
        assertTrue(tablet.family.startSos(t.here(492_830_000)))
        until("Maya sees the tablet's") { t.alexOnMaya().sos?.position?.latE7 == 492_830_000L }
        t.net.down = false
        t.ac.fetchInbox()
        t.a.family.checkDeadlines()
        until("the end is owed no longer") { !t.a.family.ui.value.mySosEndOwed }
        assertTrue(t.a.family.chat.send("Here"))
        until("Maya has what came after") { t.m.family.ui.value.chat.isNotEmpty() }
        assertNotNull(t.alexOnMaya().sos, "the tablet's SOS goes on")
    }

    @Test
    fun aWalkStartedWhileTheEndOfTheLastIsOwed() = twoHomes { t ->
        assertTrue(t.a.family.walks.start(30, null, "to the station"))
        until("Maya sees the walk") { t.m.family.ui.value.walks.isNotEmpty() }
        t.net.down = true
        assertFalse(t.a.family.walks.end())
        assertNull(t.a.family.ui.value.myWalk)
        t.net.down = false
        assertTrue(t.a.family.walks.start(45, null, "home from the station"))
        until("Maya sees the next") { t.m.family.ui.value.walks.firstOrNull()?.note == "home from the station" }
        t.a.family.checkDeadlines()
        assertTrue(t.a.family.chat.send("On my way"))
        until("Maya has what came after") { t.m.family.ui.value.chat.isNotEmpty() }
        assertEquals("home from the station", t.m.family.ui.value.walks.single().note)
        assertEquals("home from the station", t.a.family.ui.value.myWalk?.note)
        assertEquals(1, t.m.family.ui.value.deadlines.size)
    }

    /** Alex is told that the walk couldn't start, so Maya mustn't wait for its end. */
    @Test
    fun aWalkWhoseStartLostItsAnswer() = twoHomes { t ->
        t.net.breaksNext = true
        assertFalse(t.a.family.walks.start(30, null, null))
        assertNull(t.a.family.ui.value.myWalk)
        until("Maya hears of a walk") { t.maya.rang(AlertKind.WALK) == 1 }
        t.net.down = false
        t.a.family.checkDeadlines()
        until("Maya's phone has its end") { t.m.family.ui.value.walks.isEmpty() }
        assertEquals(0, t.maya.rang(AlertKind.WALK_LATE))
    }

    /** More time for a walk whose answer got lost: the phone goes on with the old end, and so does Maya's. */
    @Test
    fun moreTimeWhoseAnswerGotLost() = twoHomes { t ->
        assertTrue(t.a.family.walks.start(30, null, null))
        val until = t.a.family.ui.value.myWalk!!.untilMs
        until("Maya sees the walk") { t.m.family.ui.value.walks.isNotEmpty() }
        delay(5)
        t.net.breaksNext = true
        assertFalse(t.a.family.walks.extend(15))
        assertEquals(until, t.a.family.ui.value.myWalk?.untilMs)
        until("Maya sees the later end") { t.m.family.ui.value.walks.single().untilMs > until }
        t.net.down = false
        t.a.family.checkDeadlines()
        until("Maya sees the first again") { t.m.family.ui.value.walks.single().untilMs == until }
    }

    @Test
    fun sharingTurnedOffWithoutAConnection() = twoHomes { t ->
        assertTrue(t.a.sendHeartbeat(Battery(80, false), "test", "test"))
        t.net.down = true
        assertFalse(t.a.sharingStopped("test"))
        t.net.down = false
        // Nothing is shared any more, but the phone still looks in on its rounds.
        t.a.family.checkDeadlines()
        until("Maya is told") { t.m.family.ui.value.alerts.any { it.title == "Alex turned sharing off" } }
        // Only the last word counts.
        t.net.down = true
        assertFalse(t.a.sharingStopped("test"))
        assertFalse(t.a.sharingResumed("test"))
        t.net.down = false
        t.a.family.checkDeadlines()
        until("Maya is told of that") { t.m.family.ui.value.alerts.any { it.title == "Alex turned sharing on again" } }
        assertEquals(2, t.alex.lines.count { "\"owed\"" in it && "\"sent\"" in it })
    }

    /** A phone that was off for a night doesn't ring for each thing it missed, but lists them. */
    @Test
    fun oldNewsDoesntRing() = twoHomes { t ->
        val id = t.ac.circles().first()
        for (h in listOf(20, 18, 12, 9)) {
            t.ac.send(id, Payloads.event(t.ac.clock.now() - h.toULong() * 3_600_000UL, if (h % 6 == 2) "arrive" else "leave", null), wake = Wake.NOTIFY)
        }
        t.ac.send(id, Payloads.event(t.ac.clock.now(), "arrive", null), wake = Wake.NOTIFY)
        until("all are listed") { t.m.family.ui.value.alerts.count { it.kind == AlertKind.PLACE } == 5 }
        assertEquals(1, t.maya.rang(AlertKind.PLACE), "the one of now rings")
        assertTrue(t.m.family.ui.value.alerts.filter { it.kind == AlertKind.PLACE }.any { "20 hours ago" in it.text })
    }

    /** One that the server has, though the phone doesn't know: it goes again, and Maya hears of it once. */
    @Test
    fun anArrivalWhoseAnswerGotLost() = twoHomes { t ->
        assertNotNull(t.a.family.places.add("School", 492_827_000, -1_231_207_000, 150))
        t.a.family.mine(t.here(493_827_000))
        t.net.breaksNext = true
        t.a.family.mine(t.here())
        until("Maya is told") { t.maya.rang(AlertKind.PLACE) == 1 }
        t.net.down = false
        t.a.family.checkDeadlines()
        until("it went again") { t.maya.lines.any { "\"repeated\"" in it } }
        assertEquals(1, t.maya.rang(AlertKind.PLACE))
        t.a.family.checkDeadlines()
        delay(300)
        assertEquals(1, t.maya.lines.count { "\"repeated\"" in it }, "and then no more")
    }
}
