// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.math.roundToInt
import kotlin.math.roundToLong

/**
 * How distances and speeds read on the screens (plan §11): metric by default, imperial as the
 * person chooses, the same on both apps. Only the words change: positions, accuracies and radii
 * stay in metres everywhere else, on the wire and in the records.
 */
enum class Units(val wire: String) {
    METRIC("metric"),
    IMPERIAL("imperial"),
    ;

    /**
     * A distance in metres: "450 m", "3.2 km", "120 km"; or "40 ft", "450 ft", "0.3 mi",
     * "3.2 mi", "120 mi". Feet under a thousand, to the nearest 10 from a hundred.
     */
    fun distance(m: Long): String = when (this) {
        METRIC -> when {
            m < 1_000 -> "$m m"
            m < 99_950 -> tenths((m + 50) / 100) + " km"
            else -> "${(m + 500) / 1_000} km"
        }
        IMPERIAL -> {
            val ft = (m / FOOT_M).roundToLong()
            val tenthMiles = (m * 10 / MILE_M).roundToLong()
            when {
                ft < 100 -> "$ft ft"
                ft < 995 -> "${(ft + 5) / 10 * 10} ft"
                tenthMiles < 1_000 -> tenths(tenthMiles) + " mi"
                else -> "${(m / MILE_M).roundToLong()} mi"
            }
        }
    }

    /** How far off a position may be: "±12 m", "±40 ft". */
    fun accuracy(m: Long): String = "±" + distance(m)

    /** A speed in km/h: "80 km/h", "50 mph". */
    fun speed(kmh: Int): String = when (this) {
        METRIC -> "$kmh km/h"
        IMPERIAL -> "${(kmh * 1_000 / MILE_M).roundToLong()} mph"
    }

    /** The speed in km/h that [speed] shows as [n] of these units. */
    fun kmh(n: Int): Int = when (this) {
        METRIC -> n
        IMPERIAL -> (n * MILE_M / 1_000).roundToInt()
    }

    /** The size of an approximate location's area, PROTOCOL.md §8.3's 2 km grid cell. */
    val cellAcross: String
        get() = when (this) {
            METRIC -> "about 2 km across"
            IMPERIAL -> "about a mile and a quarter across"
        }

    companion object {
        private const val FOOT_M = 0.3048
        private const val MILE_M = 1_609.344

        fun of(wire: String?): Units = entries.firstOrNull { it.wire == wire } ?: METRIC

        private fun tenths(n: Long): String = "${n / 10}.${n % 10}"
    }
}
