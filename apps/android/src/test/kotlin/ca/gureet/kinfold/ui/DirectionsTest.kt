// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals

class DirectionsTest {
    @Test
    fun positionOnly() {
        assertEquals("geo:49.282700,-123.120700?q=49.282700,-123.120700", Directions.uri(492_827_000, -1_231_207_000))
        assertEquals("geo:-0.000001,0.000000?q=-0.000001,0.000000", Directions.uri(-10, 0))
    }

    @Test
    fun sameInEveryLocale() {
        val before = Locale.getDefault()
        try {
            Locale.setDefault(Locale.GERMANY) // a decimal comma
            assertEquals("geo:49.282700,-123.120700?q=49.282700,-123.120700", Directions.uri(492_827_000, -1_231_207_000))
        } finally {
            Locale.setDefault(before)
        }
    }
}
