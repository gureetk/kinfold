// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import java.time.DateTimeException
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

/** From java.time's zone rules. A fixed offset such as `+05:00` isn't an IANA zone, so it counts as unknown, as on iOS. */
internal actual fun zoneOffsetSeconds(epochMs: Long, tz: String): Int? = try {
    val zone = ZoneId.of(tz)
    if (zone is ZoneOffset) null else zone.rules.getOffset(Instant.ofEpochMilli(epochMs)).totalSeconds
} catch (_: DateTimeException) {
    null
}
