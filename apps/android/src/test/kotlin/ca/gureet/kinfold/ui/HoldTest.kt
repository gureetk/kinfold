// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.unit.IntSize
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** How far a finger may slide while it holds the SOS button. */
class HoldTest {
    private val button = IntSize(400, 400)

    @Test
    fun aFingerThatSlidesALittleStillHolds() {
        assertTrue(holds(Offset(200f, 200f), button))
        assertTrue(holds(Offset(399f, 200f), button))
        // Off the button, by less than its radius of 200.
        assertTrue(holds(Offset(560f, 200f), button))
        assertTrue(holds(Offset(200f, -190f), button))
    }

    @Test
    fun oneThatLeavesDoesNot() {
        assertFalse(holds(Offset(610f, 200f), button))
        assertFalse(holds(Offset(200f, -210f), button))
        // Counted from the circle's middle, not along each side.
        assertFalse(holds(Offset(560f, 560f), button))
    }
}
