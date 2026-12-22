// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import kotlin.math.abs

/**
 * One moment by the three clocks a phone has: trusted time [at] (PROTOCOL.md §8.4), its own wall
 * clock [wall], and the monotonic clock [mono]. The server moves the first, whoever holds the phone
 * the second, and nobody the third, which starts again with each boot: a reading of it means
 * nothing to another process, so it is never kept in a file. Null for a reading that isn't known.
 *
 * What a phone means to tell its person when enough time has passed, such as that a teen's phone
 * went quiet or a walk ran late, it counts by all three from a moment like this and tells once any
 * of them says so (§8.4 *Counting time for the family*): trusted time alone would let a server that
 * holds its clock keep the person from ever hearing.
 */
internal data class Moment(val at: Long, val wall: Long? = null, val mono: Long? = null) {
    /**
     * How long after [earlier] this is, by the clock that says the longest. The wall clock counts
     * [WALL_MARGIN_MS] less, for a phone puts that right by minutes now and then.
     */
    fun since(earlier: Moment): Long {
        var ms = at - earlier.at
        if (mono != null && earlier.mono != null) ms = maxOf(ms, mono - earlier.mono)
        if (wall != null && earlier.wall != null) ms = maxOf(ms, wall - earlier.wall - WALL_MARGIN_MS)
        return ms
    }

    /** How far this is past [until], a trusted time that lay ahead at [from]: once as much has gone by as lay between the two then, by any clock. Below 0 until then. */
    fun past(until: Long, from: Moment): Long = since(from) - (until - from.at)

    /** The moment [ms] before this one, by every clock. */
    fun before(ms: Long): Moment = Moment(at - ms, wall?.let { it - ms }, mono?.let { it - ms })

    /**
     * This moment as it is kept on at [now]: a reading that isn't known, as after a restart, counts
     * from here on with what the other clocks say has passed, and a wall clock that was set back
     * goes on from there too, so that neither loses what was counted before.
     */
    fun kept(now: Moment): Moment {
        val passed = now.since(this).coerceAtLeast(0)
        val setBack = wall != null && now.wall != null && now.wall - wall < passed - WALL_MARGIN_MS
        val w = if (wall == null || setBack) now.wall?.let { it - passed } ?: wall else wall
        val m = mono ?: now.mono?.let { it - passed }
        return if (w == wall && m == mono) this else Moment(at, w, m)
    }

    /** This moment with its trusted time [ms] earlier, as when everything this phone kept moves back with a clock that was ahead ([Mend]). */
    fun back(ms: Long): Moment = if (ms == 0L) this else copy(at = at - ms)

    /**
     * This moment once a signed time has set trusted time back to [now] ([Mend]). Counted from a time
     * that was ahead, what falls due would fall due too early, so the count starts again from now;
     * but only where the wall clock agrees that it is now, or a server that signs old times over and
     * over could start it again without end.
     */
    fun mended(now: Moment): Moment = if (at > now.at && now.wall != null && abs(now.wall - now.at) <= WALL_MARGIN_MS) now else this

    companion object {
        /** What is kept of [m] in a file: not its monotonic reading, which means nothing to the process that reads it. */
        fun toJson(m: Moment?): Json = if (m == null) Json.Null else Json.Arr(listOf(Json.Num(m.at), m.wall?.let { Json.Num(it) } ?: Json.Null))

        /** What [toJson] made. */
        fun of(j: Json?): Moment? {
            val a = (j as? Json.Arr)?.items ?: return null
            return Moment((a.getOrNull(0) as? Json.Num)?.value ?: return null, (a.getOrNull(1) as? Json.Num)?.value)
        }

        /** By how much a phone's wall clock may be put right without counting as time that passed. */
        const val WALL_MARGIN_MS = 10 * 60_000L
    }
}

/**
 * A phone's contact with its server, by its monotonic clock: whether it has been long enough for
 * the phone to have heard what waited for it, so that a guardian's phone that was offline doesn't
 * take its own gap for the teen's (§8.4). Contact is an open stream, or an inbox read to its end.
 * A gap shorter than [GAP_MS] doesn't end it, or a server that closes every stream after a minute
 * would keep the phone from ever judging.
 */
internal class Contact {
    /** When this contact began, and the last sign of it; null and 0 before the first. */
    private var since: Long? = null
    private var last = 0L

    /** Since when something may wait at the server that this phone hasn't read; null once it has read everything. */
    private var unread: Long? = null

    /** Whether a stream opened and hasn't been heard to close. One the app stopped itself says nothing. */
    private var opened = false

    /** The stream opened, or closed or failed to open. */
    fun stream(open: Boolean, at: Long) {
        if (open) {
            reached(at)
            unread = unread ?: at
        } else if (opened) {
            last = at
        }
        opened = open
    }

    /** The phone has read everything the server holds for it. */
    fun caughtUp(at: Long) {
        reached(at)
        unread = null
    }

    private fun reached(at: Long) {
        if (since == null || at - last >= GAP_MS) {
            since = at
            unread = at
        }
        last = at
    }

    /** Whether the phone has been in contact for [SETTLE_MS] at [at], and still is; [open] says whether it has a stream now. */
    fun settled(at: Long, open: Boolean): Boolean {
        if (open && opened) last = at
        val from = since ?: return false
        return at - last < GAP_MS && at - from >= SETTLE_MS && (unread?.let { at - it >= SETTLE_MS } ?: true)
    }

    companion object {
        /** How long contact must last: what waited comes first, and so does a teen's phone that lost the server at the same time. */
        const val SETTLE_MS = 2 * 60_000L

        /** A gap this long ends it. */
        const val GAP_MS = 5 * 60_000L
    }
}
