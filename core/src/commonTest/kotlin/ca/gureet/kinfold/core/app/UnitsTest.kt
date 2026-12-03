// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.log.Rules
import kotlin.test.Test
import kotlin.test.assertEquals

/** Distances and speeds in words, metric or imperial (plan §11), the same on both apps. */
class UnitsTest {
    @Test
    fun metric() {
        val u = Units.METRIC
        assertEquals(listOf("0 m", "12 m", "999 m", "1.0 km", "3.2 km", "99.9 km", "100 km", "120 km"), listOf(0L, 12, 999, 1_000, 3_249, 99_949, 99_950, 120_400).map { u.distance(it) })
        assertEquals("±12 m", u.accuracy(12))
        assertEquals("80 km/h", u.speed(80))
    }

    @Test
    fun imperial() {
        val u = Units.IMPERIAL
        // Feet under a thousand, to the nearest 10 from a hundred; then miles, to a tenth under a hundred.
        assertEquals(
            listOf("0 ft", "39 ft", "490 ft", "990 ft", "0.2 mi", "1.0 mi", "3.1 mi", "99.9 mi", "100 mi"),
            listOf(0L, 12, 150, 302, 304, 1_609, 5_000, 160_773, 160_854).map { u.distance(it) },
        )
        assertEquals("±39 ft", u.accuracy(12))
        assertEquals("50 mph", u.speed(80))
        assertEquals(listOf("Speed alert" to "Above 62 mph"), TeenWords.lines(Rules(1, 1, 100, 0, 7, 60, ByteArray(0), emptyList()), u).filter { it.first == "Speed alert" })
    }

    @Test
    fun theChoiceIsKept() = blocking {
        val host = object : FamilyHost {
            override val storage: Storage = MemoryStorage()

            override suspend fun client(): Client? = null

            override fun hasDevice(): Boolean = false

            override fun deviceName(): String = "Test phone"

            override var watchConsent: Boolean? = null

            override fun log(event: String, fields: List<Pair<String, Any?>>) {}

            override fun now(): ULong = 1_800_000_000_000UL

            override fun timeOfDay(ms: Long): String = "noon"
        }
        val family = Family(host)
        assertEquals(Units.METRIC, family.ui.value.units, "metric by default")
        family.setUnits(Units.IMPERIAL)
        assertEquals(Units.IMPERIAL, family.ui.value.units)
        family.flush()
        val again = Family(host)
        again.refresh()
        assertEquals(Units.IMPERIAL, again.ui.value.units)
    }
}
