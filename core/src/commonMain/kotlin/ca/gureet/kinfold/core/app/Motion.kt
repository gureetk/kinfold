// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.math.max

/** A fix as the engine keeps it, in memory only: it is never logged and never stored. */
class Fix(
    /** When it was taken, in the phone's elapsed time (milliseconds since boot, sleep included). */
    val atMs: Long,
    val latE7: Long,
    val lonE7: Long,
    val accM: Long,
    /** Centimetres per second, or null when the fix carries no speed. */
    val spdCms: Long?,
)

/** How the phone is sharing, which decides how often it looks where it is. */
enum class Mode(val intervalMs: Long) {
    /** Not moving: no fixes, a heartbeat now and then, and the motion sensor to wake it. */
    STILL(0),

    /** Walking or about: a fix every 30 seconds, each one uploaded. */
    MOVING(30_000),

    /** Faster than about 25 km/h: a fix every 10 seconds, uploaded together once a minute. */
    DRIVING(10_000),

    /** Someone looks at this phone's position now, an SOS is on, or a safe walk runs late: a fix every 5 seconds. */
    LIVE(5_000),
}

/** What becomes of one fix: the mode after it, whether it changed, and whether it goes up now with [prev]. */
class Step(val mode: Mode, val changed: Boolean, val upload: Boolean, val prev: List<Fix>, val movedM: Long?)

/**
 * The location engine's decisions: when to change modes and when a fix goes to the server. It has
 * no clock and touches nothing a platform has, so both apps share it and it is tested on its own.
 */
class Motion(mode: Mode = Mode.MOVING) {
    var mode: Mode = mode
        private set

    private val recent = ArrayDeque<Fix>()

    /** The fixes that haven't gone up, oldest first: between two uploads, and those of an upload that failed ([giveBack]). They go as the `prev` of a later one. */
    private val waiting = ArrayList<Fix>()
    private var lastUploadMs: Long? = null
    private var liveUntilMs = 0L

    /** Until when live updates go up as often as they come; after it, until [liveUntilMs], every [LATE_UPLOAD_MS]. */
    private var watchedUntilMs = 0L
    private var fast = 0
    private var slowSinceMs: Long? = null
    private var anchor: Fix? = null

    /** During a safe walk: the engine never stops, so fixes go up at a moving phone's rate (§8.2). */
    var walking = false
        private set

    /** A safe walk started or ended. True if that changed the mode: a walk wakes a still phone. */
    fun walk(on: Boolean): Boolean {
        walking = on
        return on && mode == Mode.STILL && leave(Mode.MOVING)
    }

    /**
     * Live updates until [nowMs] + [forMs], with an upload every [everyMs]: [LIVE_UPLOAD_MS], or
     * [LATE_UPLOAD_MS] while nobody asked to look on. True if that changed the mode.
     */
    fun live(nowMs: Long, forMs: Long, everyMs: Long = LIVE_UPLOAD_MS): Boolean {
        liveUntilMs = max(liveUntilMs, nowMs + forMs)
        if (everyMs <= LIVE_UPLOAD_MS) watchedUntilMs = max(watchedUntilMs, nowMs + forMs)
        return leave(Mode.LIVE)
    }

    /** Ends live updates once their time is up. True if that changed the mode. */
    fun tick(nowMs: Long): Boolean = mode == Mode.LIVE && nowMs >= liveUntilMs && set(Mode.MOVING)

    /** Ends live updates now, as when an SOS ends. True if that changed the mode. */
    fun endLive(nowMs: Long): Boolean {
        liveUntilMs = minOf(liveUntilMs, nowMs)
        watchedUntilMs = minOf(watchedUntilMs, nowMs)
        return tick(nowMs)
    }

    /** The motion sensor fired. True if that changed the mode. */
    fun motionDetected(): Boolean = mode == Mode.STILL && leave(Mode.MOVING)

    fun add(fix: Fix): Step {
        val before = mode
        val moved = recent.lastOrNull()?.let { distanceM(it, fix) }
        recent.addLast(fix)
        while (recent.size > 1 && fix.atMs - recent.first().atMs > HISTORY_MS) recent.removeFirst()
        val speed = fix.spdCms
        when (mode) {
            Mode.LIVE -> if (fix.atMs >= liveUntilMs) set(Mode.MOVING)
            Mode.STILL -> {
                val a = anchor
                val away = a != null && distanceM(a, fix) > max(LEFT_M, 2 * fix.accM)
                if (away || (speed != null && speed > WALKING_CMS)) {
                    leave(Mode.MOVING)
                    recent.addLast(fix)
                }
            }
            Mode.MOVING -> {
                fast = if (speed != null && speed >= DRIVING_CMS) fast + 1 else 0
                if (fast >= 2) {
                    set(Mode.DRIVING)
                } else if (!walking && stillFor(STILL_AFTER_MS)) {
                    set(Mode.STILL)
                    anchor = fix
                }
            }
            Mode.DRIVING -> {
                if (speed == null || speed < SLOW_CMS) {
                    val since = slowSinceMs ?: fix.atMs.also { slowSinceMs = it }
                    if (fix.atMs - since >= SLOW_FOR_MS) set(Mode.MOVING)
                } else {
                    slowSinceMs = null
                }
            }
        }
        val last = lastUploadMs
        val upload = when (mode) {
            // By time and not by fix: some phones give them twice as often as asked, and the server
            // takes only so many uploads a minute (API.md §3).
            Mode.LIVE -> last == null || fix.atMs - last >= (if (fix.atMs < watchedUntilMs) LIVE_UPLOAD_MS else LATE_UPLOAD_MS) * 9 / 10
            Mode.MOVING -> last == null || fix.atMs - last >= MOVING_UPLOAD_MS
            Mode.DRIVING -> last == null || fix.atMs - last >= DRIVING_UPLOAD_MS
            // The fix that showed the phone has stopped goes up once, so the map shows where it stopped.
            Mode.STILL -> before != Mode.STILL
        }
        // Some of those who would get them keep a day's history and no more.
        while (waiting.isNotEmpty() && fix.atMs - waiting.first().atMs > WAIT_MS) waiting.removeAt(0)
        val prev = if (upload) waiting.takeLast(MAX_PREV) else emptyList()
        if (upload) {
            lastUploadMs = fix.atMs
            waiting.subList(waiting.size - prev.size, waiting.size).clear()
        } else if (mode != Mode.STILL) {
            waiting.add(fix)
            thin()
        }
        return Step(mode, mode != before, upload, prev, moved)
    }

    /**
     * [fixes], which [add] said to upload, didn't reach the server ([FixSent.waiting]): they wait
     * again, and go with later uploads, so that a way through a tunnel or an evening without signal
     * leaves no hole in what the family sees.
     */
    fun giveBack(fixes: List<Fix>) {
        if (fixes.isEmpty()) return
        waiting.addAll(fixes)
        waiting.sortBy { it.atMs }
        thin()
    }

    /** Keeps at most [MAX_WAITING] fixes waiting. Of too many, the one whose place the others tell best goes first. */
    private fun thin() {
        while (waiting.size > MAX_WAITING) {
            val i = (1 until waiting.size - 1).minBy { distanceM(waiting[it - 1], waiting[it]) + distanceM(waiting[it], waiting[it + 1]) - distanceM(waiting[it - 1], waiting[it + 1]) }
            waiting.removeAt(i)
        }
    }

    /** Changes the mode; leaving [Mode.STILL], only fixes from now on count towards the next stop. */
    private fun leave(m: Mode): Boolean {
        val wasStill = mode == Mode.STILL
        return set(m).also { if (it && wasStill) recent.clear() }
    }

    private fun set(m: Mode): Boolean {
        if (m == mode) return false
        mode = m
        fast = 0
        slowSinceMs = null
        if (m != Mode.STILL) anchor = null
        return true
    }

    /** Whether every fix of the last [ms] stayed near the latest, slower than a walk, with at least [ms] of fixes. */
    private fun stillFor(ms: Long): Boolean {
        val latest = recent.last()
        if (latest.atMs - recent.first().atMs < ms) return false
        return recent.filter { latest.atMs - it.atMs <= ms }.all {
            distanceM(it, latest) <= max(NEAR_M, it.accM + latest.accM) && (it.spdCms ?: 0) < WALKING_CMS
        }
    }

    companion object {
        const val HISTORY_MS = 5 * 60_000L
        const val STILL_AFTER_MS = 3 * 60_000L
        const val NEAR_M = 50L
        const val LEFT_M = 100L
        const val WALKING_CMS = 100L
        const val DRIVING_CMS = 700L
        const val SLOW_CMS = 300L
        const val SLOW_FOR_MS = 2 * 60_000L
        const val MOVING_UPLOAD_MS = 25_000L
        const val DRIVING_UPLOAD_MS = 60_000L

        /** How far apart live updates go up while someone looks on, and while nobody asked to, as during a safe walk that runs late (PROTOCOL.md §8.2). */
        const val LIVE_UPLOAD_MS = 5_000L
        const val LATE_UPLOAD_MS = 15_000L

        /** The most fixes that wait to go up, about an hour of a drive or an evening on foot, and how long they do. */
        const val MAX_WAITING = 240
        const val WAIT_MS = 24 * 3_600_000L

        /** `prev` holds at most 8 earlier fixes (PROTOCOL.md §8.2). */
        const val MAX_PREV = 8
    }
}

/** The distance between two fixes along the earth's surface, in metres. */
fun distanceM(a: Fix, b: Fix): Long = distanceM(a.latE7, a.lonE7, b.latE7, b.lonE7)

/** What a `loc` says the person is doing (§8.2 `act`), from the engine's mode and the fix's speed. */
fun activityOf(mode: Mode, spdCms: Long?): String = when {
    mode == Mode.STILL -> "still"
    spdCms == null -> if (mode == Mode.DRIVING) "drive" else "walk"
    spdCms < 50 -> "still"
    spdCms < 300 -> "walk"
    spdCms < 700 -> "cycle"
    else -> "drive"
}
