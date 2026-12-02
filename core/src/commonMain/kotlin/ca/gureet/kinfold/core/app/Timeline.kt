// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.math.PI
import kotlin.math.asin
import kotlin.math.cos
import kotlin.math.roundToLong
import kotlin.math.sin
import kotlin.math.sqrt

/** A part of someone's day: a [Stay] in one place, or a [Move] between places. Times are trusted time. */
sealed class Segment {
    abstract val from: Long
    abstract val to: Long
}

/** Somewhere the person stayed at least [Timeline.STAY_MS]: the middle of the points, and how far they spread. */
data class Stay(override val from: Long, override val to: Long, val latE7: Long, val lonE7: Long, val radiusM: Long, val approx: Boolean) : Segment()

/** Going from one stay to the next, or to the day's edge: how far along the points, and the points to draw. */
data class Move(override val from: Long, override val to: Long, val distanceM: Long, val points: List<Point>) : Segment()

/**
 * Turns a day's points into stays and moves, for the timeline on a person's history. A stay is a
 * run of points, at least [STAY_MS] long, that all lie near their first: within [NEAR_M], or the
 * points' own accuracy up to [NEAR_MAX_M]. Approximate points (§8.3) are each a grid cell's centre,
 * so a run of the same cell is a stay however long. What lies between stays is a move.
 */
object Timeline {
    const val STAY_MS = 5 * 60_000L
    const val NEAR_M = 100L
    const val NEAR_MAX_M = 250L

    /** Points less accurate than this, which aren't approximate, are left out: a stray fix would make a move of nothing. */
    const val WORST_ACC_M = 500L

    fun of(points: List<Point>): List<Segment> {
        val ps = points.filter { it.approx || it.accM <= WORST_ACC_M }.sortedBy { it.ts }
        val out = ArrayList<Segment>()
        var moving = ArrayList<Point>()
        var i = 0
        while (i < ps.size) {
            // The longest run from i whose points all lie near ps[i].
            var j = i + 1
            while (j < ps.size && near(ps[i], ps[j])) j++
            val run = ps.subList(i, j)
            if (run.last().ts - run.first().ts >= STAY_MS) {
                if (moving.isNotEmpty()) {
                    moving.add(run.first())
                    out.add(moveOf(moving))
                }
                out.add(stayOf(run))
                moving = arrayListOf(run.last())
                i = j
            } else {
                moving.add(ps[i])
                i++
            }
        }
        if (moving.size > 1) out.add(moveOf(moving))
        return merged(out)
    }

    /** Two stays in a row at the same place, as a gap in the points can leave, are one. */
    private fun merged(segments: List<Segment>): List<Segment> {
        val out = ArrayList<Segment>()
        for (s in segments) {
            val last = out.lastOrNull()
            if (s is Stay && last is Stay && distanceM(last.latE7, last.lonE7, s.latE7, s.lonE7) <= maxOf(NEAR_M, last.radiusM, s.radiusM)) {
                out[out.size - 1] = last.copy(to = s.to, radiusM = maxOf(last.radiusM, s.radiusM))
            } else {
                out.add(s)
            }
        }
        return out
    }

    private fun near(a: Point, b: Point): Boolean {
        if (a.approx || b.approx) return a.approx && b.approx && a.latE7 == b.latE7 && a.lonE7 == b.lonE7
        return distanceM(a.latE7, a.lonE7, b.latE7, b.lonE7) <= maxOf(a.accM, b.accM).coerceIn(NEAR_M, NEAR_MAX_M)
    }

    private fun stayOf(run: List<Point>): Stay {
        val lat = run.sumOf { it.latE7 } / run.size
        val lon = run.sumOf { it.lonE7 } / run.size
        val radius = run.maxOf { distanceM(lat, lon, it.latE7, it.lonE7) }
        return Stay(run.first().ts, run.last().ts, lat, lon, radius, run.first().approx)
    }

    private fun moveOf(points: List<Point>): Move {
        var d = 0L
        for (k in 1 until points.size) d += distanceM(points[k - 1].latE7, points[k - 1].lonE7, points[k].latE7, points[k].lonE7)
        return Move(points.first().ts, points.last().ts, d, points.toList())
    }
}

/** The distance between two positions along the earth's surface, in metres. */
fun distanceM(lat1E7: Long, lon1E7: Long, lat2E7: Long, lon2E7: Long): Long {
    val r = 6_371_008.8
    val lat1 = lat1E7 / 1e7 * PI / 180
    val lat2 = lat2E7 / 1e7 * PI / 180
    val dLat = lat2 - lat1
    val dLon = (lon2E7 - lon1E7) / 1e7 * PI / 180
    val h = sin(dLat / 2) * sin(dLat / 2) + cos(lat1) * cos(lat2) * sin(dLon / 2) * sin(dLon / 2)
    return (2 * r * asin(sqrt(h.coerceIn(0.0, 1.0)))).roundToLong()
}
