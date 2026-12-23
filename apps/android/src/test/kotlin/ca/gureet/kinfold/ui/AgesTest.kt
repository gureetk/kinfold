// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import java.time.LocalDate
import java.time.LocalDateTime
import java.time.ZoneId
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class AgesTest {
    private val now = 1_800_000_000_000L

    /** The words change exactly when they are looked at again, and not before. */
    @Test
    fun anAgeIsLookedAtAgainWhenItsWordsChange() {
        for (d in listOf(-90_000L, -60_001L, -60_000L, -1L, 0L, 59_999L, 60_000L, 61_234L, 3_599_999L, 3_600_000L, 7_300_000L, 86_399_999L, 86_400_000L, 200_000_000L)) {
            val lasts = agoLasts(now, now - d)
            assertTrue(lasts > 0, "$d")
            val later = now + lasts
            assertEquals(ago(now, now - d), ago(later - 1, now - d), "$d: too late")
            if (d >= -60_000) assertNotEquals(ago(now, now - d), ago(later, now - d), "$d: too early")
        }
    }

    @Test
    fun aTimeIsSaidAsPeopleWould() {
        val zone = ZoneId.of("America/Vancouver")
        val today = LocalDate.of(2026, 12, 22)
        fun said(day: Int, locale: Locale = Locale.US) =
            whenText(LocalDateTime.of(2026, 12, day, 15, 41).atZone(zone).toInstant().toEpochMilli(), zone, today, { "3:41 PM" }, locale)
        assertEquals("3:41 PM", said(22))
        assertEquals("Yesterday, 3:41 PM", said(21))
        assertEquals("Sun 3:41 PM", said(20))
        assertEquals("Wed 3:41 PM", said(16))
        assertEquals("Dec 15, 2026, 3:41 PM", said(15), "a week ago is the same weekday as today")
        assertEquals("15.12.2026, 3:41 PM", said(15, Locale.GERMANY))
        assertEquals("Dec 23, 2026, 3:41 PM", said(23), "a clock that was ahead")
    }
}
