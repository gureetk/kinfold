// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Member
import ca.gureet.kinfold.core.log.MemberTerms
import ca.gureet.kinfold.core.log.Pause
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.wire.Bytes

/** How far the IANA zone [tz] is from UTC at [epochMs], in seconds; null if this device doesn't know the zone. */
internal expect fun zoneOffsetSeconds(epochMs: Long, tz: String): Int?

/**
 * What a teen's rules let their phone do, judged as the teen's phone and every guardian's must
 * (PROTOCOL.md §5.5, §8.4): by trusted time, with schedule windows read in the zone the rules
 * name, never the phone's own. Times are milliseconds of trusted time.
 */
object TeenRules {
    /** A stored pause or window that pauses sharing (§5.5 `Window.kind`, `GRANT_PAUSE.kind`). */
    const val PAUSE = 1

    /** One that allows approximate location. */
    const val APPROX = 2

    /** A granted pause lasts at most a day (§6.5 `GRANT_PAUSE`). */
    const val MAX_PAUSE_MS = 86_400_000L

    /** How late a guardian's phone may hear a teen's heartbeat after its pause ended, and still take it as honest: its way through the server. */
    const val GRACE_MS = 2 * 60_000L

    /** How long a heartbeat may wait on the teen's phone before it goes up, and still be judged by the time it says it was made. */
    const val HELD_MS = 10 * 60_000L

    /**
     * Whether a teen invite's [terms] can be agreed to at [nowMs]: a teen's, with 1 to 8 guardians,
     * valid rules and an end still to come. The join screen shows all of these before the teen
     * agrees (§9), so terms it couldn't show in full are refused.
     */
    fun termsOk(terms: MemberTerms, nowMs: Long): Boolean =
        terms.role == Role.TEEN.code && terms.guardians.size in 1..8 && terms.rules.isValid && terms.teenUntil.toLong() > nowMs

    /** [epochMs] in the zone [tz]: the day of the week (0 Monday … 6 Sunday) and the minute of the day. Null if the zone is unknown. */
    fun zoned(epochMs: Long, tz: String): Pair<Int, Int>? {
        if (tz.isEmpty()) return null
        val offset = zoneOffsetSeconds(epochMs, tz) ?: return null
        val local = epochMs.floorDiv(1_000L) + offset
        val days = local.floorDiv(86_400L)
        // 1 January 1970 was a Thursday.
        val weekday = (days + 3).mod(7L).toInt()
        return weekday to (local.mod(86_400L) / 60).toInt()
    }

    /** How the rules treat [kind]: 0 never, 1 ask each time, 2 ask, or freely inside a window. */
    fun mode(rules: Rules, kind: Int): Int = if (kind == PAUSE) rules.pauseMode else rules.approxMode

    /** Whether the teen may ask for [kind] at all. */
    fun mayAsk(rules: Rules, kind: Int): Boolean = mode(rules, kind) != 0

    /** Whether the rules have windows and name a zone this device doesn't know: it treats them as closed, and says so (§8.4 `tz_unknown`). */
    fun zoneUnknown(rules: Rules, nowMs: Long): Boolean = rules.schedule.isNotEmpty() && zoned(nowMs, rules.tzText) == null

    /**
     * When the window of [kind] open at [nowMs] closes, or null if none is open. A window closing
     * at midnight that another opens at the same moment counts as one.
     */
    fun windowUntil(rules: Rules, kind: Int, nowMs: Long): Long? = windowUntil(rules.schedule, rules.tzText, kind, nowMs)

    /** The same for any [schedule] read in the zone [tz], such as an adult's own ([Schedules]). */
    fun windowUntil(schedule: List<Window>, tz: String, kind: Int, nowMs: Long): Long? {
        val windows = schedule.filter { it.kind == kind }
        if (windows.isEmpty()) return null
        val (day, minute) = zoned(nowMs, tz) ?: return null
        fun openAt(d: Int, m: Int) = windows.firstOrNull { (it.days shr d) and 1 == 1 && m >= it.startMin && m < it.endMin }
        var w = openAt(day, minute) ?: return null
        // From the start of this minute: the windows count whole minutes.
        val minuteStart = nowMs - nowMs.mod(60_000L)
        var until = minuteStart + (w.endMin - minute) * 60_000L
        var d = day
        // Through midnight, for at most a week.
        repeat(7) {
            if (w.endMin != 1440) return until
            d = (d + 1) % 7
            w = openAt(d, 0) ?: return until
            until += w.endMin * 60_000L
        }
        return until
    }

    /** Whether a window of [kind] is open at [nowMs]. Closed when the zone is unknown. */
    fun windowOpen(rules: Rules, kind: Int, nowMs: Long): Boolean = windowUntil(rules, kind, nowMs) != null

    /** The stored pause of [kind] in force at [nowMs] (`start ≤ now < end`, §6.5): the one that ends last, with its ID. */
    fun pauseInForce(member: Member, kind: Int, nowMs: Long): Pair<Bytes, Pause>? {
        val now = nowMs.toULong()
        return member.pauses.entries
            .filter { (_, p) -> p.kind == kind && p.start <= now && now < p.end }
            .maxWithOrNull(compareBy<Map.Entry<Bytes, Pause>> { it.value.end }.thenBy { it.key })
            ?.let { it.key to it.value }
    }

    /** Whether the teen may [kind] without asking at [nowMs]: the rules' mode is 2 and a window of that kind is open. */
    fun freeNow(rules: Rules, kind: Int, nowMs: Long): Boolean = mode(rules, kind) == 2 && windowOpen(rules, kind, nowMs)

    /** How a teen's phone shares now: the precision, the granted pause it shares under if any (its heartbeats carry its ID), and until when. */
    class Effective(val precision: Precision, val pauseId: Bytes?, val until: Long?)

    /** The precision a pause or window of [kind] allows. */
    fun precisionOf(kind: Int): Precision = if (kind == PAUSE) Precision.PAUSED else Precision.APPROX

    /**
     * How a teen's phone shares at [nowMs] (§8.4), given the teen's last [choice], made at
     * [choiceAt]. A granted pause in force applies from its start, the teen having asked for it,
     * unless the teen chose since: then their choice applies where the pause allows it, so a teen
     * can share again early. A window under mode 2 applies only to a choice made inside it, and
     * ends with it: the next day's window doesn't pause the phone by itself. Pausing ranks above
     * approximate location, which ranks above exact; what nothing allows is exact. A pause isn't
     * leave to share approximately: a guardian's phone takes each as honest only under its own
     * kind.
     */
    fun effective(member: Member, choice: Precision, choiceAt: Long, nowMs: Long): Effective {
        val rules = member.rules ?: Rules.DEFAULT
        fun granted(kind: Int, wanted: Boolean): Effective? = pauseInForce(member, kind, nowMs)
            ?.takeIf { (_, p) -> choiceAt < p.start.toLong() || wanted }
            ?.let { (id, p) -> Effective(precisionOf(kind), id, p.end.toLong()) }
        fun window(kind: Int, wanted: Boolean): Effective? {
            if (!wanted || mode(rules, kind) != 2) return null
            val until = windowUntil(rules, kind, nowMs) ?: return null
            return if (windowUntil(rules, kind, choiceAt) == until) Effective(precisionOf(kind), null, until) else null
        }
        val pause = choice == Precision.PAUSED
        val approx = choice != Precision.EXACT
        return granted(PAUSE, pause) ?: window(PAUSE, pause) ?: granted(APPROX, approx) ?: window(APPROX, approx)
            ?: Effective(Precision.EXACT, null, null)
    }

    /** Whether a teen choosing [to] at [nowMs] may have it: exact always, the others while a granted pause or an open window of their kind allows them. */
    fun mayChoose(member: Member, to: Precision, nowMs: Long): Boolean =
        to == Precision.EXACT || effective(member, to, nowMs, nowMs).precision == to

    /**
     * Whether a guardian's phone takes a teen's heartbeat or fix saying [precision] as honest
     * (§8.4): exact always; paused or approximate only while a stored pause of that kind is in
     * force, or, under mode 2, a window of that kind is open. It is judged when the server took it
     * ([receivedAt], which the teen's phone can't set) and up to [GRACE_MS] before, for the way
     * through the server; or when the teen's phone says it made it ([ts]), if that was at most
     * [HELD_MS] before the server took it, for a heartbeat that waited for a connection.
     */
    fun honest(member: Member, precision: Precision, receivedAt: Long, ts: Long): Boolean {
        if (precision == Precision.EXACT || member.role != Role.TEEN) return true
        val kind = if (precision == Precision.PAUSED) PAUSE else APPROX
        val rules = member.rules ?: Rules.DEFAULT
        fun allowedAt(t: Long) = pauseInForce(member, kind, t) != null || (mode(rules, kind) == 2 && windowOpen(rules, kind, t))
        if (allowedAt(receivedAt) || allowedAt(receivedAt - GRACE_MS)) return true
        return ts in (receivedAt - HELD_MS)..receivedAt && allowedAt(ts)
    }
}
