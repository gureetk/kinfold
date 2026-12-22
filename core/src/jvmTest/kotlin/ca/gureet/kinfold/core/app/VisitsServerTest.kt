// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.app.TwoHomes.Companion.until
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.rendezvous.Invite
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A phone that keeps no connection, because its person doesn't share: what waited for it at the
 * server rings when it next visits, and what it owes its family goes before it closes the
 * connection again ([Home.finishVisit]). Between two phones' cores, through a real server.
 */
class VisitsServerTest {
    /** What the Android app does when its alarm comes: the stream, all that waited, and the stream closed again. */
    private suspend fun CoroutineScope.visit(t: TwoHomes) {
        t.alex.caughtUp = false
        val stream = launch { t.ac.runStream() }
        until("Alex's phone has what waited") { t.alex.caughtUp }
        t.a.finishVisit()
        stream.cancelAndJoin()
    }

    @Test
    fun whatWaitedRings() = twoHomes { t ->
        val here = t.here()
        t.mc.send(t.mc.circles().single(), Payloads.sos(here.ts.toULong(), "start", here.latE7, here.lonE7, here.accM, null))
        assertTrue(t.m.family.chat.send("Are you near?"))
        assertTrue(t.alex.notified.isEmpty())
        visit(t)
        assertEquals(setOf(AlertKind.SOS, AlertKind.CHAT), t.alex.notified.map { it.kind }.toSet())
        visit(t)
        assertEquals(2, t.alex.notified.size, "each rings once")
    }

    @Test
    fun whatThePhoneOwesGoesBeforeItCloses() = twoHomes { t ->
        assertTrue(t.a.family.startSos(t.here()))
        until("Maya sees the SOS") { t.alexOnMaya().sos != null }
        t.net.down = true
        assertFalse(t.a.family.endSos())
        t.net.down = false
        visit(t)
        assertFalse(t.a.family.ui.value.mySosEndOwed)
        until("Maya sees its end") { t.alexOnMaya().sos == null }
    }

    /** The server tells only an open stream that someone asks to join. */
    @Test
    fun someoneWhoAsksToJoin() = twoHomes { t ->
        val invite = Invite.fromCode(t.a.family.invite()!!.code)
        visit(t)
        assertEquals(emptyList(), t.alex.asked)
        val sam = TestPhone()
        val home = Home(t.p, t.server.transport, MemoryStorage(), sam, sam)
        home.family.setMyName("Sam")
        val c = home.forInvite(invite)
        val joining = async { c.join(invite, "Sam", timeoutMs = 30_000) }
        while (t.alex.asked.isEmpty()) visit(t)
        visit(t)
        assertEquals(listOf("Sam"), t.alex.asked, "told once")
        joining.cancelAndJoin()
    }
}
