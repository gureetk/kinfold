// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import platform.Foundation.*

/** From the system's time zone database, as Foundation reads it. */
internal actual fun zoneOffsetSeconds(epochMs: Long, tz: String): Int? {
    val zone = NSTimeZone.timeZoneWithName(tz) ?: return null
    return zone.secondsFromGMTForDate(NSDate.dateWithTimeIntervalSince1970(epochMs / 1000.0)).toInt()
}
