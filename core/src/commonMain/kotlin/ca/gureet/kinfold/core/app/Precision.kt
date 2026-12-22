// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Approx
import ca.gureet.kinfold.core.payload.PositionE7
import kotlin.math.abs

/**
 * How precisely this phone shares (plan §9, PROTOCOL.md §8.3 and §8.4): exactly, approximately on
 * a 2 km grid, or not at all, with heartbeats that say so. [flag] is the heartbeat's flag.
 */
enum class Precision(val wire: String, val flag: String) {
    EXACT("exact", "sharing"),
    APPROX("approx", "approx"),
    PAUSED("paused", "paused"),
    ;

    companion object {
        fun of(wire: String?): Precision = entries.firstOrNull { it.wire == wire } ?: EXACT
    }
}

/**
 * The rules of PROTOCOL.md §8.3 for a phone that shares approximately, which a grid alone doesn't
 * keep: a `loc` at most every 15 minutes, and a new cell reported only after the phone has been
 * inside it for 5 minutes without a break. Times are trusted time in milliseconds. What it holds
 * is kept with the family's records, so that starting the app again doesn't send sooner.
 */
class ApproxGate(
    /** The cell last reported, or null if none since approximate sharing began. */
    var reported: PositionE7? = null,
    /** When a `loc` last went up while approximate. */
    var sentAt: Long = 0,
    /** The cell the phone is in now, and since when without a break. */
    var cell: PositionE7? = null,
    var cellSince: Long = 0,
) {
    /**
     * The phone is at [p] at [now]: the cell centre to send now, or null to send nothing. The cell
     * reported stays the old one until the new one has held for 5 minutes.
     */
    fun next(p: PositionE7, now: Long): PositionE7? {
        val here = Approx.snap(p)
        if (here != cell) {
            cell = here
            cellSince = now
        }
        val show = if (now - cellSince >= DWELL_MS) here else reported ?: return null
        // Within 15 minutes either way: a clock that went back doesn't open the gate early.
        if (sentAt != 0L && abs(now - sentAt) < EVERY_MS) return null
        reported = show
        sentAt = now
        return show
    }

    /** A turn to send: the [cell] to send, and what the gate held before it. */
    class Turn internal constructor(val cell: PositionE7, internal val at: Long, internal val reportedBefore: PositionE7?, internal val sentBefore: Long)

    /** [next], with what it takes to give the turn back ([giveBack]). */
    fun turn(p: PositionE7, now: Long): Turn? {
        val before = reported
        val sentBefore = sentAt
        return next(p, now)?.let { Turn(it, now, before, sentBefore) }
    }

    /**
     * What went up in [turn] certainly didn't reach the server, so the next position may go in its
     * place and the family doesn't wait 15 minutes for it. False if another turn was taken since.
     */
    fun giveBack(turn: Turn): Boolean {
        if (sentAt != turn.at) return false
        reported = turn.reportedBefore
        sentAt = turn.sentBefore
        return true
    }

    /** Starts again, as when the person turns approximate sharing on. */
    fun reset() {
        reported = null
        sentAt = 0
        cell = null
        cellSince = 0
    }

    companion object {
        /** At most one `loc` this often (§8.3). */
        const val EVERY_MS = 15 * 60_000L

        /** A new cell is reported only after this long inside it (§8.3). */
        const val DWELL_MS = 5 * 60_000L
    }
}
