// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Window

/**
 * An adult's own schedule for how they share (plan §5, "with schedules"): times when their phone
 * pauses or shares approximately by itself, such as every night or during work hours, read in the
 * zone they were set in. The phone keeps it to itself; the family sees only how it shares (§8.4).
 * A teen's rules decide theirs instead ([TeenRules]).
 */
object Schedules {
    /** The most windows a schedule holds, as a teen's rules do (§5.5). */
    const val MAX_WINDOWS = 32

    /** Whether [windows] make a schedule, read in [tz]: each window whole, at most [MAX_WINDOWS], and a zone when there are any. */
    fun isValid(windows: List<Window>, tz: String): Boolean =
        windows.size <= MAX_WINDOWS && windows.all { it.isValid } && (windows.isEmpty() || tz.isNotEmpty())

    /**
     * A window of [kind] on [days] (bit 0 Monday) from [startMin] to [endMin], minutes of the day.
     * One that ends at or before it starts runs overnight: two windows, the second on the
     * following days, which [TeenRules.windowUntil] reads as one.
     */
    fun windows(kind: Int, days: Int, startMin: Int, endMin: Int): List<Window> {
        if (endMin > startMin) return listOf(Window(kind, days, startMin, endMin))
        // Monday's night runs into Tuesday: each day's bit moves up one, Sunday's back to Monday.
        val next = ((days shl 1) or (days shr 6)) and 127
        return listOfNotNull(Window(kind, days, startMin, 1440), Window(kind, next, 0, endMin).takeIf { endMin > 0 })
    }

    /**
     * One line of a schedule as the person set it: an overnight time is one entry over the two
     * windows that make it ([parts], their places in the list).
     */
    data class Entry(val kind: Int, val days: Int, val startMin: Int, val endMin: Int, val parts: List<Int>) {
        /** "Mon–Fri 22:00–07:00 next day: paused". */
        val text: String
            get() = TeenWords.days(days) + " " + TeenWords.clock(startMin) + "–" + TeenWords.clock(endMin) +
                (if (endMin <= startMin) " next day" else "") + ": " + (if (kind == TeenRules.PAUSE) "paused" else "approximate")
    }

    /** The entries of [windows], in order, each overnight pair from [windows] taken as one. */
    fun entries(windows: List<Window>): List<Entry> {
        val out = ArrayList<Entry>()
        var i = 0
        while (i < windows.size) {
            val w = windows[i]
            val n = windows.getOrNull(i + 1)
            val after = n?.let { windows(w.kind, w.days, w.startMin, it.endMin).getOrNull(1) }
            if (n != null && after != null && w.endMin == 1440 && w.startMin > 0 &&
                n.kind == after.kind && n.days == after.days && n.startMin == after.startMin && n.endMin == after.endMin
            ) {
                out.add(Entry(w.kind, w.days, w.startMin, n.endMin, listOf(i, i + 1)))
                i += 2
            } else {
                out.add(Entry(w.kind, w.days, w.startMin, w.endMin, listOf(i)))
                i += 1
            }
        }
        return out
    }

    /** [windows] without [entry]. */
    fun without(windows: List<Window>, entry: Entry): List<Window> = windows.filterIndexed { i, _ -> i !in entry.parts }

    /**
     * How an adult's phone shares at [nowMs], given their last [choice], made at [choiceAt]. A
     * window of the schedule applies from its start by itself, unless the person chose since it
     * opened: then their choice stands until the window comes round again. Pausing ranks above
     * approximate location. Outside the windows, and where the zone is unknown, their choice.
     */
    fun effective(windows: List<Window>, tz: String, choice: Precision, choiceAt: Long, nowMs: Long): TeenRules.Effective {
        for (kind in listOf(TeenRules.PAUSE, TeenRules.APPROX)) {
            val until = TeenRules.windowUntil(windows, tz, kind, nowMs) ?: continue
            if (TeenRules.windowUntil(windows, tz, kind, choiceAt) == until) break
            return TeenRules.Effective(TeenRules.precisionOf(kind), null, until)
        }
        return TeenRules.Effective(choice, null, null)
    }
}
