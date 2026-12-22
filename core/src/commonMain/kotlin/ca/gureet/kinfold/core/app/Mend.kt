// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.ReportTimes

/**
 * Puts right the times this phone keeps that lie ahead of now (PROTOCOL.md §8.4): stamped, or taken
 * from someone's report, while this phone's clock was ahead, or by a version that took any time a
 * report gave. Later times are compared with them, so each would hold back everything newer until
 * real time caught up. Run once in each process, and when a signed time sets the clock back
 * ([Family.mendTimes]).
 *
 * [now] is trusted time, and [wall] the phone's own clock, which no server sets.
 */
internal class Mend(val now: Long, val wall: Long) {
    /** The latest a kept time may be: [ts], or now. For what this phone did or was told, and what it counts from there. */
    fun atMost(ts: Long): Long = minOf(ts, now)

    /**
     * The time of someone's report: [ts], or now. Null for one more than a day ahead, which was
     * never a real time: it is forgotten, so that a false position or SOS doesn't come back as
     * fresh. A day ahead by the phone's own clock too, so that a server that signs an old time
     * doesn't make this phone forget where everyone was.
     */
    fun report(ts: Long): Long? = when {
        ts <= now -> ts
        ts - now > DAY_MS && ts - wall > DAY_MS -> null
        else -> now
    }

    /** [report] for each of [kept], whose time is [of]; [at] gives a copy with another time. Whether any changed. */
    fun <T> reports(kept: MutableMap<String, T>, of: (T) -> Long, at: (T, Long) -> T): Boolean {
        var changed = false
        for ((k, v) in kept.entries.toList()) {
            val ts = of(v)
            when (val t = report(ts)) {
                ts -> continue
                null -> kept.remove(k)
                else -> kept[k] = at(v, t)
            }
            changed = true
        }
        return changed
    }

    /** Forgets when this phone last did something it does only so often, if that lies ahead: it may do it again. */
    fun limits(times: MutableMap<String, Long>): Boolean = times.values.removeAll { it > now }

    /** A payload of this phone's that waits to be sent again: its `ts`, and what goes with it, no later than now (§8.2). */
    fun payload(p: Json.Obj): Json.Obj = ReportTimes.count(p, now.toULong(), 0UL, now.toULong()).payload

    companion object {
        const val DAY_MS = 86_400_000L

        /**
         * Whether to tell of [key] again, last told of in [times], at most once in [everyMs] by the
         * phone's own clock, [wall]; if so, it counts as told. Trusted time would leave the count to
         * the server: one telling dated far ahead, and there was never another. A time ahead of the
         * clock is forgotten for the same reason.
         */
        fun tellAgain(times: MutableMap<String, Long>, key: String, everyMs: Long, wall: Long): Boolean {
            times.values.removeAll { it > wall || wall - it >= everyMs }
            if (key in times) return false
            times[key] = wall
            return true
        }
    }
}
