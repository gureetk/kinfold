// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Chat
import ca.gureet.kinfold.core.app.ChatFiles
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.History
import ca.gureet.kinfold.core.app.KeptFiles
import ca.gureet.kinfold.core.app.TeenRules
import ca.gureet.kinfold.core.app.Units
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.log.Window
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What a phone keeps when its person leaves the family, and what it forgets. */
class LeavingTest {
    @Test
    fun whatThePersonChoseStaysAndTheFamilyGoes() = runBlocking<Unit> {
        val p = Primitives(platformCrypto())
        val a = FamilyPhone(p, two(p))
        val f = a.family
        a.t.a.login()
        f.setMyName("Asha")
        f.setHideNames(true)
        f.setUnits(Units.IMPERIAL)
        assertTrue(f.setHistoryDays(3))
        assertTrue(f.setSchedule(listOf(Window(TeenRules.APPROX, 31, 540, 1020)), "America/Vancouver"))
        f.drives.setSharing(share = true, phone = true)
        f.places.setSharing(arrivals = false, whileApprox = true)
        f.chat.send("hello")
        val last = f.addAlert(AlertKind.BATTERY, a.t.b.accountId, "Bo's phone is low", "").id
        // A file that was put aside is about the family too.
        val aside = listOf(Family.FILE, Chat.FILE, ChatFiles.OLDER, History.INDEX).map { it + KeptFiles.ASIDE }
        for (name in aside) a.storage.write(name, byteArrayOf(1))
        val before = f.ui.value

        f.remove(a.t.b.accountId)
        f.leave()
        for (st in listOf(f, a.startedAgain().family).map { it.refresh(); it.ui.value }) {
            assertNull(st.circleId)
            assertEquals(listOf("Asha", true, Units.IMPERIAL, 3), listOf(st.myName, st.hideNames, st.units, st.historyDays))
            assertEquals("America/Vancouver", st.scheduleTz)
            assertEquals(before.schedule.map { it.days }, st.schedule.map { it.days })
            assertEquals(before.scheduledUntil == null, st.scheduledUntil == null)
            assertEquals(before.driveSharing, st.driveSharing)
            assertEquals(false to true, st.placeArrivals to st.placeArrivalsWhileApprox)
            assertEquals(0, st.chat.size + st.alerts.size + st.people.size)
        }
        for (name in aside) assertNull(a.storage.read(name), name)
        assertTrue(f.addAlert(AlertKind.FAMILY, null, "the next one", "").id > last, "no two alerts share a number")
    }
}
