// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.log.Window
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** An adult's own schedule for how they share (plan §5): windows that pause or coarsen by themselves. */
class SchedulesTest {
    private val pause = TeenRules.PAUSE
    private val approx = TeenRules.APPROX

    /** Monday 11 January 2027, 00:00 UTC. */
    private val monday = 1_799_625_600_000L
    private fun at(day: Int, h: Int, m: Int = 0) = monday + day * 86_400_000L + (h * 60 + m) * 60_000L

    @Test
    fun overnightIsTwoWindows() {
        fun parts(ws: List<Window>) = ws.map { listOf(it.kind, it.days, it.startMin, it.endMin) }
        assertEquals(listOf(listOf(pause, 31, 1320, 1440), listOf(pause, 62, 0, 420)), parts(Schedules.windows(pause, 31, 22 * 60, 7 * 60)))
        // Sunday night runs into Monday.
        assertEquals(listOf(listOf(pause, 64, 1320, 1440), listOf(pause, 1, 0, 420)), parts(Schedules.windows(pause, 64, 22 * 60, 7 * 60)))
        // Ending at midnight is one window; so is an ordinary one.
        assertEquals(listOf(listOf(approx, 31, 1320, 1440)), parts(Schedules.windows(approx, 31, 22 * 60, 0)))
        assertEquals(listOf(listOf(approx, 31, 540, 1020)), parts(Schedules.windows(approx, 31, 9 * 60, 17 * 60)))
        assertFalse(Schedules.isValid(Schedules.windows(pause, 127, 0, 60), ""), "a schedule needs a zone")
        assertTrue(Schedules.isValid(emptyList(), ""))
    }

    @Test
    fun anOvernightTimeReadsAsOneLine() {
        val night = Schedules.windows(pause, 31, 22 * 60, 7 * 60)
        val work = Schedules.windows(approx, 31, 9 * 60, 17 * 60)
        val late = Schedules.windows(approx, 96, 22 * 60, 24 * 60)
        val all = work + night + late
        val entries = Schedules.entries(all)
        assertEquals(
            listOf("Mon–Fri 09:00–17:00: approximate", "Mon–Fri 22:00–07:00 next day: paused", "Sat, Sun 22:00–24:00: approximate"),
            entries.map { it.text },
        )
        assertEquals(listOf(1, 2), entries[1].parts)
        assertEquals(work + late, Schedules.without(all, entries[1]))
        // Two windows that only look alike stay apart.
        val apart = listOf(Window(pause, 1, 1320, 1440), Window(pause, 4, 0, 420))
        assertEquals(2, Schedules.entries(apart).size)
    }

    @Test
    fun windowsApplyByThemselvesUntilThePersonChooses() {
        // Paused every night from 22:00 to 07:00, approximate on weekdays 09:00 to 17:00, in UTC.
        val ws = Schedules.windows(pause, 127, 22 * 60, 7 * 60) + Schedules.windows(approx, 31, 9 * 60, 17 * 60)
        fun e(choice: Precision, choiceAt: Long, now: Long) = Schedules.effective(ws, "UTC", choice, choiceAt, now)

        val night = e(Precision.EXACT, 0, at(0, 23))
        assertEquals(Precision.PAUSED, night.precision)
        assertEquals(at(1, 7), night.until, "through midnight, as one window")
        assertEquals(Precision.APPROX, e(Precision.EXACT, 0, at(1, 10)).precision)
        assertEquals(Precision.EXACT, e(Precision.EXACT, 0, at(1, 18)).precision)
        assertNull(e(Precision.EXACT, 0, at(1, 18)).until)
        // Saturday has no approximate window.
        assertEquals(Precision.EXACT, e(Precision.EXACT, 0, at(5, 10)).precision)

        // Choosing exact at 23:30 holds through that night, and the next night pauses again.
        assertEquals(Precision.EXACT, e(Precision.EXACT, at(0, 23, 30), at(1, 1)).precision)
        assertEquals(Precision.PAUSED, e(Precision.EXACT, at(0, 23, 30), at(1, 22, 30)).precision)
        // Outside the windows, the person's own choice.
        assertEquals(Precision.APPROX, e(Precision.APPROX, at(0, 12), at(1, 18)).precision)
        // Unknown zone: no window opens.
        assertEquals(Precision.EXACT, Schedules.effective(ws, "Not/AZone", Precision.EXACT, 0, at(0, 23)).precision)
    }

    @Test
    fun aFamilyKeepsItsSchedule() = blocking {
        var now = at(0, 23)
        val host = object : FamilyHost {
            override val storage: Storage = MemoryStorage()

            override suspend fun client(): Client? = null

            override fun hasDevice(): Boolean = false

            override fun deviceName(): String = "Test phone"

            override var watchConsent: Boolean? = null

            override fun log(event: String, fields: List<Pair<String, Any?>>) {}

            override fun now(): ULong = now.toULong()

            override fun timeOfDay(ms: Long): String = "noon"
        }
        val family = Family(host)
        assertFalse(family.setSchedule(listOf(Window(pause, 0, 0, 60)), "UTC"), "a window needs a day")
        assertTrue(family.setSchedule(Schedules.windows(pause, 127, 22 * 60, 7 * 60), "UTC"))
        assertEquals(Precision.PAUSED, family.teens.sharingNow().precision)
        assertEquals(Precision.PAUSED, family.ui.value.precision)
        assertEquals(at(1, 7), family.ui.value.scheduledUntil)

        // The person shares exactly after all: their choice stands for the night.
        assertTrue(family.setPrecision(Precision.EXACT))
        assertEquals(Precision.EXACT, family.teens.sharingNow().precision)
        assertNull(family.ui.value.scheduledUntil)
        family.flush()

        // The next night, after a restart, the schedule pauses the phone again.
        now = at(1, 23)
        val again = Family(host)
        again.refresh()
        assertEquals(2, again.ui.value.schedule.size)
        assertEquals("UTC", again.ui.value.scheduleTz)
        assertEquals(Precision.PAUSED, again.teens.sharingNow().precision)
        assertTrue(again.setSchedule(emptyList(), ""))
        assertEquals(Precision.EXACT, again.teens.sharingNow().precision)
    }
}
