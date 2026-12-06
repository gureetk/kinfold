// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import java.time.LocalDate
import java.time.ZoneId
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals

/** The end of a link, or of the day that older devices are let in (PROTOCOL.md §16.7): "tomorrow" only for tomorrow. */
class UntilTest {
    private val zone = ZoneId.of("UTC")
    private val today = LocalDate.of(2026, 12, 6)

    private fun until(day: LocalDate): String {
        val ms = day.atTime(15, 40).atZone(zone).toInstant().toEpochMilli()
        return until(ms, zone, today) { "3:40 PM" }
    }

    @Test
    fun todayAndTomorrowAreNamedAndNoOtherDay() {
        assertEquals("3:40 PM", until(today))
        assertEquals("tomorrow, 3:40 PM", until(today.plusDays(1)))
    }

    @Test
    fun aLaterDayIsItsDateInThePhonesLocale() {
        val before = Locale.getDefault()
        try {
            Locale.setDefault(Locale.US)
            assertEquals("Dec 8, 2026, 3:40 PM", until(today.plusDays(2)))
            // Years away, as a clock that was moved could make it, the year says so.
            assertEquals("Dec 6, 2056, 3:40 PM", until(today.plusYears(30)))
            Locale.setDefault(Locale.GERMANY)
            assertEquals("08.12.2026, 3:40 PM", until(today.plusDays(2)))
        } finally {
            Locale.setDefault(before)
        }
    }

    @Test
    fun aDayBeforeTodayIsNotTomorrow() {
        val before = Locale.getDefault()
        try {
            Locale.setDefault(Locale.US)
            assertEquals("Dec 5, 2026, 3:40 PM", until(today.minusDays(1)))
        } finally {
            Locale.setDefault(before)
        }
    }
}
