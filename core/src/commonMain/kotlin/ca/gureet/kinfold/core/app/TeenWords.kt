// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window

/**
 * A teen's rules in words, the same in both apps: on the join screen, which must show them before
 * the teen agrees (PROTOCOL.md §9), and wherever a teen or a guardian reads them. Times of day
 * are the rules' own, in their zone, written 24-hour.
 */
object TeenWords {
    /** What a mode lets the teen do, for pausing ([TeenRules.PAUSE]) or approximate location. */
    fun mode(mode: Int): String = when (mode) {
        0 -> "Not allowed"
        1 -> "Ask a guardian each time"
        else -> "Ask, or freely during the schedule"
    }

    /** The rules as lines of a label and its value, a speed in [units]. */
    fun lines(rules: Rules, units: Units = Units.METRIC): List<Pair<String, String>> = buildList {
        add("Pausing" to mode(rules.pauseMode))
        add("Approximate location" to mode(rules.approxMode))
        add("History kept" to if (rules.historyDays == 1) "1 day" else "${rules.historyDays} days")
        add("If the phone goes quiet" to if (rules.silenceAlertMin == 0) "No alert" else "Guardians are told after ${Family.minutes(rules.silenceAlertMin)}")
        if (rules.speedAlertKmh > 0) add("Speed alert" to "Above ${units.speed(rules.speedAlertKmh)}")
        if (rules.phoneUseAlerts == 1) add("Phone use while driving" to "Guardians are told")
        for (w in rules.schedule) add(window(w) to (if (w.kind == TeenRules.PAUSE) "Pausing" else "Approximate location") + " allowed")
        if (rules.schedule.isNotEmpty()) add("Schedule times" to rules.tzText.ifEmpty { "No time zone" })
    }

    /** Beside the speed a guardian chooses among [speeds]. */
    const val SPEED = "Tell guardians when the phone moves faster than"

    /** Beside the choice to hear of phone use, on or off. */
    const val PHONE_USE = "Tell guardians when the phone is used in a moving car"

    /** What both of these need to work, for the guardian who chooses them. */
    const val DRIVE_ALERTS_NOTE = "The teen sees both in their rules. Neither goes out while they share approximately or have paused."

    /**
     * The speeds to choose a limit from, in km/h as the rules hold it: none (0), then round numbers
     * in [units], with [now], the limit there is, which may have been chosen in others.
     */
    fun speeds(units: Units, now: Int = 0): List<Int> {
        val round = when (units) {
            Units.METRIC -> (50..150 step 10).toList()
            Units.IMPERIAL -> (30..90 step 5).map { units.kmh(it) }
        }
        return (round + 0 + now).distinct().sorted()
    }

    /** One of [speeds] in words. */
    fun speed(kmh: Int, units: Units): String = if (kmh == 0) "Off" else units.speed(kmh)

    /** A window's days and times: "Mon–Fri 15:00–18:00". */
    fun window(w: Window): String = days(w.days) + " " + clock(w.startMin) + "–" + clock(w.endMin)

    /** Days from a bit set, bit 0 Monday: "Every day", "Mon–Fri", "Sat, Sun", "Mon, Wed–Fri". */
    fun days(bits: Int): String {
        if (bits and 127 == 127) return "Every day"
        val runs = ArrayList<IntRange>()
        var d = 0
        while (d < 7) {
            if ((bits shr d) and 1 == 1) {
                var e = d
                while (e + 1 < 7 && (bits shr (e + 1)) and 1 == 1) e++
                runs.add(d..e)
                d = e + 1
            } else {
                d++
            }
        }
        return runs.joinToString(", ") { r ->
            when (r.last - r.first) {
                0 -> DAYS[r.first]
                1 -> DAYS[r.first] + ", " + DAYS[r.last]
                else -> DAYS[r.first] + "–" + DAYS[r.last]
            }
        }
    }

    /** Minutes after midnight as "07:30"; 1440 as "24:00". */
    fun clock(min: Int): String = (min / 60).toString().padStart(2, '0') + ":" + (min % 60).toString().padStart(2, '0')

    /** What an ask is for: "Pause sharing" or "Share an approximate location". */
    fun ask(kind: Int): String = if (kind == TeenRules.PAUSE) "Pause sharing" else "Share an approximate location"

    /** Where an ask stands, for the teen. */
    fun answer(a: PauseAnswer): String = when (a) {
        PauseAnswer.WAITING -> "Waiting for a guardian"
        PauseAnswer.ALLOWED -> "Allowed"
        PauseAnswer.DECLINED -> "Not allowed"
    }

    private val DAYS = listOf("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
}
