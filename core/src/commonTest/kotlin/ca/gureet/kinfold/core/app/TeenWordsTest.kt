// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** A teen's rules in the words both apps show (PROTOCOL.md §9: the join screen shows them). */
class TeenWordsTest {
    @Test
    fun daysReadAsRuns() {
        assertEquals("Every day", TeenWords.days(127))
        assertEquals("Mon–Fri", TeenWords.days(31))
        assertEquals("Sat, Sun", TeenWords.days(96))
        assertEquals("Mon, Wed–Fri", TeenWords.days(1 or 4 or 8 or 16))
        assertEquals("Sun", TeenWords.days(64))
    }

    @Test
    fun theDefaultsAndASchedule() {
        assertEquals(
            listOf(
                "Pausing" to "Ask a guardian each time",
                "Approximate location" to "Ask a guardian each time",
                "History kept" to "7 days",
                "If the phone goes quiet" to "Guardians are told after 1 hour",
            ),
            TeenWords.lines(Rules.DEFAULT),
        )
        val rules = Rules(2, 0, 100, 1, 1, 0, "America/Toronto".encodeToByteArray(), listOf(Window(TeenRules.PAUSE, 31, 15 * 60, 18 * 60 + 30), Window(TeenRules.APPROX, 96, 0, 1440)))
        assertEquals(
            listOf(
                "Pausing" to "Ask, or freely during the schedule",
                "Approximate location" to "Not allowed",
                "History kept" to "1 day",
                "If the phone goes quiet" to "No alert",
                "Speed alert" to "Above 100 km/h",
                "Phone use while driving" to "Guardians are told",
                "Mon–Fri 15:00–18:30" to "Pausing allowed",
                "Sat, Sun 00:00–24:00" to "Approximate location allowed",
                "Schedule times" to "America/Toronto",
            ),
            TeenWords.lines(rules),
        )
    }

    /** A limit chosen in miles stays the one the guardian chose, though the rules hold kilometres. */
    @Test
    fun theSpeedsToChooseFromAreRoundInTheirUnits() {
        assertEquals(listOf(0, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150), TeenWords.speeds(Units.METRIC))
        val miles = TeenWords.speeds(Units.IMPERIAL)
        assertEquals(listOf("Off") + (30..90 step 5).map { "$it mph" }, miles.map { TeenWords.speed(it, Units.IMPERIAL) })
        assertEquals("70 mph", TeenWords.speed(Units.IMPERIAL.kmh(70), Units.IMPERIAL))
        // The limit there is stays among them, in whatever units it was chosen.
        assertEquals(113, Units.IMPERIAL.kmh(70))
        assertEquals(listOf(110, 113, 120), TeenWords.speeds(Units.METRIC, now = 113).filter { it in 101..125 })
        for (kmh in miles + TeenWords.speeds(Units.METRIC)) assertTrue(Rules.DEFAULT.withDriveAlerts(kmh, phoneUse = true).isValid)
    }

    @Test
    fun driveAlertsChangeNothingElseInTheRules() {
        val rules = Rules(2, 0, 0, 0, 14, 30, "America/Toronto".encodeToByteArray(), listOf(Window(1, 31, 900, 1080)))
        val with = rules.withDriveAlerts(100, phoneUse = true)
        assertEquals(TeenWords.lines(rules) + listOf("Speed alert" to "Above 100 km/h", "Phone use while driving" to "Guardians are told"), TeenWords.lines(with).sortedBy { it.first in setOf("Speed alert", "Phone use while driving") })
        assertContentEquals(rules.encode(), with.withDriveAlerts(0, phoneUse = false).encode())
    }
}
