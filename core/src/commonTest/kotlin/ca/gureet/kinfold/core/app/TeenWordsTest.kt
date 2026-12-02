// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import kotlin.test.Test
import kotlin.test.assertEquals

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
}
