// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** How the motion sensor is read during a drive, and when the phone stays awake for it. */
class SensingTest {
    @Test
    fun thePhoneStaysAwakeWhileSomeoneCountsOnIt() {
        assertTrue(Sensing.of(crashes = true, shared = false).awake)
        assertTrue(Sensing.of(crashes = false, shared = true).awake)
        assertFalse(Sensing.of(crashes = false, shared = false).awake)
    }

    @Test
    fun impactsNeedMoreReadings() {
        assertEquals(20_000, Sensing.of(crashes = true, shared = true).everyUs)
        assertEquals(50_000, Sensing.of(crashes = false, shared = true).everyUs)
    }
}
