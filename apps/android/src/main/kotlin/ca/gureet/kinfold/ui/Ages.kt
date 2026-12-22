// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import ca.gureet.kinfold.Kinfold
import kotlinx.coroutines.delay
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

/**
 * "just now", "5 min ago", "3 h ago", "2 days ago". A time more than a minute ahead, as when this
 * phone's clock is behind, is never worded as one gone by.
 */
fun ago(nowMs: Long, thenMs: Long): String {
    val d = nowMs - thenMs
    return when {
        d < -MINUTE -> "at an unclear time"
        d < MINUTE -> "just now"
        d < HOUR -> "${d / MINUTE} min ago"
        d < DAY -> "${d / HOUR} h ago"
        else -> "${d / DAY} days ago"
    }
}

/** How long until [ago] would say something else of [thenMs]. */
internal fun agoLasts(nowMs: Long, thenMs: Long): Long {
    val d = nowMs - thenMs
    return when {
        d < -MINUTE -> -MINUTE - d
        d < MINUTE -> MINUTE - d
        d < HOUR -> MINUTE - d % MINUTE
        d < DAY -> HOUR - d % HOUR
        else -> DAY - d % DAY
    }
}

/** [ago] of [thenMs] by the trusted time that reports carry too (PROTOCOL.md §8.4). It keeps itself up to date, and only when its words change. */
@Composable
fun age(thenMs: Long): String {
    val now by now(thenMs) { agoLasts(it, thenMs) }
    return ago(now, thenMs)
}

/** The trusted time, looked at every [everyMs]. */
@Composable
fun ticking(everyMs: Long): State<Long> = now(everyMs) { everyMs }

/** The trusted time, looked at again after [next] of what it was, while the app is on the screen, and as soon as it is again. */
@Composable
private fun now(key: Long, next: (Long) -> Long): State<Long> {
    val t = remember(key) { mutableLongStateOf(Kinfold.now().toLong()) }
    val owner = LocalLifecycleOwner.current
    LaunchedEffect(key, owner) {
        owner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                t.longValue = Kinfold.now().toLong()
                delay(next(t.longValue).coerceAtLeast(1_000))
            }
        }
    }
    return t
}

/** "3:41 PM" today, "Yesterday, 3:41 PM", "Mon 3:41 PM" in the days before, and a date with the time earlier than that, as the phone writes them. */
internal fun whenText(
    ms: Long,
    zone: ZoneId = ZoneId.systemDefault(),
    today: LocalDate = LocalDate.now(zone),
    timeOfDay: (Long) -> String = Kinfold::timeOfDay,
    locale: Locale = Locale.getDefault(),
): String {
    val day = Instant.ofEpochMilli(ms).atZone(zone).toLocalDate()
    val time = timeOfDay(ms)
    return when {
        day == today -> time
        day == today.minusDays(1) -> "Yesterday, $time"
        // Six days back at most: a week ago is the same weekday as today.
        day < today && day > today.minusDays(7) -> day.format(DateTimeFormatter.ofPattern("EEE", locale)) + " " + time
        else -> day.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale)) + ", " + time
    }
}

private const val MINUTE = 60_000L
private const val HOUR = 3_600_000L
private const val DAY = 86_400_000L
