// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * A drive the phone recorded (plan Phase 3, PROTOCOL.md §8.2 *Driving*): when it started and
 * ended, by trusted time; how far, in metres; the top speed held for 30 seconds, in centimetres a
 * second; how often the phone saw hard braking and rapid acceleration; how many seconds it was
 * unlocked while moving; where it started and ended; whether it shared exactly throughout, which
 * a report needs; and whether its person marked themselves a passenger.
 */
data class Drive(
    val startMs: Long,
    val endMs: Long,
    val distM: Long,
    val topCms: Long,
    val brakes: Int,
    val accels: Int,
    val phoneS: Long,
    val fromLatE7: Long,
    val fromLonE7: Long,
    val toLatE7: Long,
    val toLonE7: Long,
    val exact: Boolean,
    val passenger: Boolean = false,
)

/** What the tracker tells its owner as fixes, the screen and the motion sensor come in. */
sealed interface TripNews {
    /** A drive began at [atMs]. */
    data class Started(val atMs: Long) : TripNews

    /** A drive ended, long enough to keep. */
    data class Ended(val drive: Drive) : TripNews

    /** A drive ended too short to count: a few hundred metres, or a minute or two. */
    data object Dropped : TripNews

    /** The speed held for 30 seconds went over the limit; [topCms] is the highest it held. */
    data class Speeding(val atMs: Long, val topCms: Long) : TripNews

    /** The phone was unlocked for [durS] seconds while moving. */
    data class PhoneUse(val atMs: Long, val durS: Long) : TripNews
}

/**
 * Finds jolts in the motion sensor's readings during a drive: at least [Trips.JOLT_MG] thousandths
 * of g of horizontal acceleration for [Trips.JOLT_MS] or more. One for each stream of readings,
 * used on the thread that delivers them; the app tells [Drives.jolt] of each one.
 */
class JoltDetector {
    private var from: Long? = null

    /** One reading of [mg] thousandths of g at [sensorMs] by the sensor's clock: true when a jolt just ended. */
    fun sample(sensorMs: Long, mg: Int): Boolean {
        if (mg >= Trips.JOLT_MG) {
            if (from == null) from = sensorMs
            return false
        }
        val f = from ?: return false
        from = null
        return sensorMs - f >= Trips.JOLT_MS
    }

    companion object {
        /**
         * The horizontal part of acceleration [ax], [ay], [az] (gravity taken out), in thousandths
         * of g, given gravity [gx], [gy], [gz] in the same units: the part across gravity, which is
         * the car's braking, speeding up and turning, whichever way the phone lies.
         */
        fun horizontalMg(ax: Double, ay: Double, az: Double, gx: Double, gy: Double, gz: Double): Int {
            val g2 = gx * gx + gy * gy + gz * gz
            if (g2 <= 0.0) return 0
            val along = (ax * gx + ay * gy + az * gz) / g2
            val hx = ax - along * gx
            val hy = ay - along * gy
            val hz = az - along * gz
            return (kotlin.math.sqrt((hx * hx + hy * hy + hz * hz) / g2) * 1000).roundToInt()
        }
    }
}

/**
 * Drive detection and measurement on the phone (plan Phase 3): a pure state machine, fed every fix
 * the engine takes (not just those that go up), whether the screen is unlocked, and the motion
 * sensor's jolts. It has no clock of its own; every time is trusted time in milliseconds.
 *
 * A drive starts when the engine finds sustained driving speed ([Motion]) and ends after
 * [END_AFTER_MS] without it. Its distance adds up fixes accurate to [DIST_ACC_M], skipping jumps
 * faster than [MAX_CMS]; its top speed is the highest speed held for [HELD_MS] in fixes accurate to
 * [SPEED_ACC_M]. A jolt of at least [JOLT_MG] for [JOLT_MS] counts as hard braking or rapid
 * acceleration only if the next fix shows the speed fell or rose by [CHANGE_CMS] or more, so that
 * picking the phone up counts as neither. Phone use is the time the screen was unlocked while the
 * last fix moved faster than [MOVING_CMS]; a navigation app on the screen counts too.
 */
class Trips {
    /** The speed limit to alert on, in cm/s, or null for none: a teen's rule, while it applies. */
    var limitCms: Long? = null

    /** Whether to tell of phone use while moving: a teen's rule, while it applies. */
    var phoneAlerts = false

    /** The drive under way, if any; [save] and [restore] keep it across a restart of the app. */
    internal var open: Open? = null
        private set

    private var last: Point? = null
    private val held = ArrayDeque<Pair<Long, Long>>()
    private var speeding: Long? = null
    private var speedingSince = 0L
    private var lastSpeedAlertMs: Long? = null
    private var lastPhoneAlertMs: Long? = null
    private var unlocked = false
    private var moving = false
    private var useSince: Long? = null
    private var useTold = false
    private var jolt: Jolt? = null

    val driving: Boolean get() = open != null

    /**
     * One fix: [atMs] when it was taken, [spdCms] its speed or null, [fast] whether the engine is in
     * its driving mode, [exact] whether the phone shares exactly now.
     */
    fun fix(atMs: Long, latE7: Long, lonE7: Long, accM: Long, spdCms: Long?, fast: Boolean, exact: Boolean): List<TripNews> {
        val news = ArrayList<TripNews>()
        val before = last
        val p = Point(atMs, latE7, lonE7, accM, spdCms?.takeIf { it in 0..MAX_CMS })
        // A fix with no speed of its own gets the speed between it and the last good one.
        val speed = p.spdCms ?: before?.let { b ->
            val dt = atMs - b.atMs
            if (dt in 1_000..120_000 && accM <= DIST_ACC_M && b.accM <= DIST_ACC_M) distanceM(b.latE7, b.lonE7, latE7, lonE7) * 100_000 / dt else null
        }
        last = p
        var trip = open
        if (trip == null) {
            if (!fast) {
                speed?.let { moving = it >= MOVING_CMS }
                return news
            }
            // The drive starts where the phone was just before it sped up, if that is recent.
            val from = before?.takeIf { atMs - it.atMs <= START_BACK_MS && it.accM <= DIST_ACC_M } ?: p
            trip = Open(from.atMs, from.latE7, from.lonE7, from.atMs, from.latE7, from.lonE7, exact = exact, lastFastMs = atMs)
            if (from !== p) trip.add(p)
            open = trip
            held.clear()
            news.add(TripNews.Started(trip.startMs))
            if (unlocked && moving) {
                useSince = atMs
                useTold = false
            }
        } else {
            if (!exact) trip.exact = false
            trip.add(p)
        }
        if (speed != null && speed >= Motion.DRIVING_CMS) {
            trip.lastFastMs = atMs
            trip.commit()
        } else {
            trip.slow(p)
        }
        speed?.let { moving(atMs, it >= MOVING_CMS, news) }
        // A long stretch of phone use is told of without waiting for its end.
        useSince?.let { since ->
            if (!useTold && atMs - since >= PHONE_TELL_MS) {
                useTold = true
                phoneUseCheck(atMs, (atMs - since) / 1000, news)
            }
        }
        if (accM <= SPEED_ACC_M && p.spdCms != null) heldSpeed(atMs, p.spdCms)?.let { h -> speedingCheck(atMs, h, news) }
        jolt?.let { j ->
            if (atMs > j.atMs && speed != null) {
                val change = speed - j.before
                if (change <= -CHANGE_CMS) trip.brakes++ else if (change >= CHANGE_CMS) trip.accels++
                jolt = null
            } else if (atMs - j.atMs > CHANGE_WITHIN_MS) {
                jolt = null
            }
        }
        if (atMs - trip.lastFastMs >= END_AFTER_MS) end(atMs, news)
        return news
    }

    /** The clock moved on to [nowMs] with no fix, as when the engine stopped taking them: a drive ends after [END_AFTER_MS]. */
    fun tick(nowMs: Long): List<TripNews> {
        val news = ArrayList<TripNews>()
        val trip = open ?: return news
        if (nowMs - trip.lastFastMs >= END_AFTER_MS + TICK_GRACE_MS) end(nowMs, news)
        return news
    }

    /** The screen was unlocked or locked at [atMs]. */
    fun screen(atMs: Long, unlocked: Boolean): List<TripNews> {
        val news = ArrayList<TripNews>()
        if (unlocked == this.unlocked) return news
        val wasUsing = this.unlocked && moving
        this.unlocked = unlocked
        using(atMs, wasUsing, news)
        return news
    }

    /** The motion sensor felt a jolt ([JoltDetector]) at [nowMs]; the next fix says whether the speed followed. */
    fun jolt(nowMs: Long) {
        if (open == null) return
        val j = jolt
        if (j != null && nowMs - j.atMs < JOLT_GAP_MS) return
        val before = last?.takeIf { nowMs - it.atMs <= CHANGE_WITHIN_MS }?.spdCms ?: return
        jolt = Jolt(nowMs, before)
    }

    private fun moving(atMs: Long, now: Boolean, news: MutableList<TripNews>) {
        if (now == moving) return
        val wasUsing = unlocked && moving
        moving = now
        using(atMs, wasUsing, news)
    }

    /** Phone use starts when the screen is unlocked while moving, and ends when either stops. */
    private fun using(atMs: Long, wasUsing: Boolean, news: MutableList<TripNews>) {
        val isUsing = unlocked && moving && open != null
        if (isUsing && !wasUsing) {
            useSince = atMs
            useTold = false
        } else if (!isUsing && wasUsing) {
            val since = useSince ?: return
            useSince = null
            val s = (atMs - since) / 1000
            open?.let { it.phoneS += s }
            if (!useTold) phoneUseCheck(atMs, s, news)
        }
    }

    private fun phoneUseCheck(atMs: Long, durS: Long, news: MutableList<TripNews>) {
        if (!phoneAlerts || durS < PHONE_ALERT_S) return
        val lastAt = lastPhoneAlertMs
        if (lastAt != null && atMs - lastAt < ALERT_EVERY_MS) return
        lastPhoneAlertMs = atMs
        news.add(TripNews.PhoneUse(atMs, durS))
    }

    /** The lowest speed of the last [HELD_MS], once the fixes reach back that far: the speed held that long. */
    private fun heldSpeed(atMs: Long, spdCms: Long): Long? {
        held.addLast(atMs to spdCms)
        // Keep one sample at or before the window's start, so that the window is covered.
        while (held.size > 1 && held[1].first <= atMs - HELD_MS) held.removeFirst()
        if (held.first().first > atMs - HELD_MS) return null
        return held.minOf { it.second }
    }

    private fun speedingCheck(atMs: Long, heldCms: Long, news: MutableList<TripNews>) {
        open?.let { it.topCms = max(it.topCms, heldCms) }
        val limit = limitCms
        val top = speeding
        if (limit != null && heldCms > limit) {
            if (top == null) speedingSince = atMs
            speeding = max(top ?: 0, heldCms)
            // A long stretch over the limit is told of without waiting for its end.
            if (atMs - speedingSince >= SPEEDING_TELL_MS) speedingDone(atMs, news)
        } else if (top != null) {
            speedingDone(atMs, news)
        }
    }

    private fun speedingDone(atMs: Long, news: MutableList<TripNews>) {
        val top = speeding ?: return
        speeding = null
        val lastAt = lastSpeedAlertMs
        if (lastAt != null && atMs - lastAt < ALERT_EVERY_MS) return
        lastSpeedAlertMs = atMs
        news.add(TripNews.Speeding(atMs, top))
    }

    private fun end(atMs: Long, news: MutableList<TripNews>) {
        val trip = open ?: return
        // Phone use going on ends with the drive.
        if (unlocked && moving) {
            moving = false
            using(atMs, true, news)
        }
        moving = false
        useSince = null
        speedingDone(atMs, news)
        open = null
        held.clear()
        jolt = null
        val endMs = trip.slowSinceMs ?: trip.lastFastMs
        val drive = Drive(
            trip.startMs, endMs, trip.distM, trip.topCms, trip.brakes, trip.accels, minOf(trip.phoneS, (endMs - trip.startMs) / 1000),
            trip.fromLatE7, trip.fromLonE7, trip.slowLatE7 ?: trip.lastLatE7, trip.slowLonE7 ?: trip.lastLonE7, trip.exact,
        )
        news.add(if (drive.distM >= MIN_DIST_M && drive.endMs - drive.startMs >= MIN_DURATION_MS) TripNews.Ended(drive) else TripNews.Dropped)
    }

    /** The drive under way, for the app's sealed storage; null when there is none. */
    fun save(): Json.Obj? = open?.encode()

    /** Takes up a drive kept by [save] before the app stopped; one that ended meanwhile ends at once. */
    fun restore(o: Json.Obj?, nowMs: Long): List<TripNews> {
        open = o?.let { Open.decode(it) }
        if (open == null) return emptyList()
        setBack(nowMs)
        return tick(nowMs)
    }

    /**
     * The clock may have been set back to [nowMs] (§8.4). If any time kept here lies ahead of it,
     * they all go back by as much as the latest does, so that a drive under way stays as long as it
     * was, and can end.
     */
    fun setBack(nowMs: Long) {
        val latest = listOfNotNull(last?.atMs, open?.latestMs, useSince, lastSpeedAlertMs, lastPhoneAlertMs).maxOrNull() ?: return
        val by = latest - nowMs
        if (by <= 0) return
        last = last?.let { Point(it.atMs - by, it.latE7, it.lonE7, it.accM, it.spdCms) }
        open?.back(by)
        for (i in held.indices) held[i] = held[i].copy(first = held[i].first - by)
        speedingSince -= by
        lastSpeedAlertMs = lastSpeedAlertMs?.minus(by)
        lastPhoneAlertMs = lastPhoneAlertMs?.minus(by)
        useSince = useSince?.minus(by)
        jolt = null
    }

    internal class Point(val atMs: Long, val latE7: Long, val lonE7: Long, val accM: Long, val spdCms: Long?)

    private class Jolt(val atMs: Long, val before: Long)

    /** A drive under way: what is measured so far. Distance driven while slow waits in [pendingM] until the drive goes on. */
    internal class Open(
        var startMs: Long,
        val fromLatE7: Long,
        val fromLonE7: Long,
        var goodAtMs: Long,
        var lastLatE7: Long,
        var lastLonE7: Long,
        var distM: Long = 0,
        var pendingM: Long = 0,
        var topCms: Long = 0,
        var brakes: Int = 0,
        var accels: Int = 0,
        var phoneS: Long = 0,
        var exact: Boolean,
        var lastFastMs: Long,
        var slowSinceMs: Long? = null,
        var slowLatE7: Long? = null,
        var slowLonE7: Long? = null,
    ) {
        /** The latest time kept here. */
        val latestMs: Long get() = maxOf(startMs, goodAtMs, maxOf(lastFastMs, slowSinceMs ?: lastFastMs))

        /** Every time goes back by [ms] ([Trips.setBack]). */
        fun back(ms: Long) {
            startMs -= ms
            goodAtMs -= ms
            lastFastMs -= ms
            slowSinceMs = slowSinceMs?.minus(ms)
        }

        /** Adds the way from the last good fix to [p], if [p] is good and the jump is a possible one. */
        fun add(p: Point) {
            if (p.accM > DIST_ACC_M) return
            val d = distanceM(lastLatE7, lastLonE7, p.latE7, p.lonE7)
            val dt = p.atMs - goodAtMs
            if (dt <= 0 || d * 100_000 / dt > MAX_CMS) return
            pendingM += d
            goodAtMs = p.atMs
            lastLatE7 = p.latE7
            lastLonE7 = p.lonE7
        }

        /** The drive goes on: the way since the last fast fix counts. */
        fun commit() {
            distM += pendingM
            pendingM = 0
            slowSinceMs = null
            slowLatE7 = null
            slowLonE7 = null
        }

        fun slow(p: Point) {
            if (slowSinceMs != null) return
            slowSinceMs = p.atMs
            slowLatE7 = p.latE7
            slowLonE7 = p.lonE7
            // The way to the spot where it slowed counts; what comes after waits.
            distM += pendingM
            pendingM = 0
        }

        fun encode(): Json.Obj = Json.Obj(
            linkedMapOf(
                "start" to Json.Num(startMs),
                "from" to Json.Arr(listOf(Json.Num(fromLatE7), Json.Num(fromLonE7))),
                "good" to Json.Num(goodAtMs),
                "last" to Json.Arr(listOf(Json.Num(lastLatE7), Json.Num(lastLonE7))),
                "dist" to Json.Num(distM),
                "pending" to Json.Num(pendingM),
                "top" to Json.Num(topCms),
                "brakes" to Json.Num(brakes.toLong()),
                "accels" to Json.Num(accels.toLong()),
                "phone" to Json.Num(phoneS),
                "exact" to Json.Bool(exact),
                "fast" to Json.Num(lastFastMs),
            ).also { m ->
                slowSinceMs?.let { m["slow"] = Json.Num(it) }
                if (slowLatE7 != null && slowLonE7 != null) m["slow_at"] = Json.Arr(listOf(Json.Num(slowLatE7!!), Json.Num(slowLonE7!!)))
            },
        )

        companion object {
            fun decode(o: Json.Obj): Open? {
                fun pair(k: String): Pair<Long, Long>? {
                    val a = (o[k] as? Json.Arr)?.items?.map { (it as? Json.Num)?.value } ?: return null
                    return if (a.size == 2 && a[0] != null && a[1] != null) a[0]!! to a[1]!! else null
                }
                val from = pair("from") ?: return null
                val last = pair("last") ?: return null
                val slowAt = pair("slow_at")
                return Open(
                    startMs = o.long("start") ?: return null,
                    fromLatE7 = from.first,
                    fromLonE7 = from.second,
                    goodAtMs = o.long("good") ?: return null,
                    lastLatE7 = last.first,
                    lastLonE7 = last.second,
                    distM = o.long("dist") ?: 0,
                    pendingM = o.long("pending") ?: 0,
                    topCms = o.long("top") ?: 0,
                    brakes = (o.long("brakes") ?: 0).toInt(),
                    accels = (o.long("accels") ?: 0).toInt(),
                    phoneS = o.long("phone") ?: 0,
                    exact = (o["exact"] as? Json.Bool)?.value ?: false,
                    lastFastMs = o.long("fast") ?: return null,
                    slowSinceMs = o.long("slow"),
                    slowLatE7 = slowAt?.first,
                    slowLonE7 = slowAt?.second,
                )
            }
        }
    }

    companion object {
        /** A drive ends after this long without driving speed. */
        const val END_AFTER_MS = 5 * 60_000L

        /** How long past [END_AFTER_MS] a drive waits for a fix before the clock alone ends it. */
        const val TICK_GRACE_MS = 60_000L

        /** A fix this recent before driving began marks where the drive started. */
        const val START_BACK_MS = 2 * 60_000L

        /** Drives shorter than these are dropped. */
        const val MIN_DIST_M = 500L
        const val MIN_DURATION_MS = 2 * 60_000L

        /** Top speed and speeding count a speed held this long. */
        const val HELD_MS = 30_000L

        /** Fixes accurate to this count towards speeds; to [DIST_ACC_M], towards distance. */
        const val SPEED_ACC_M = 50L
        const val DIST_ACC_M = 100L

        /** Faster than this, 360 km/h, a speed or a jump between fixes is a glitch. The spec's ceiling for `top` (§8.2). */
        const val MAX_CMS = 10_000L

        /** Phone use counts while the phone moves faster than this, 15 km/h (§8.2). */
        const val MOVING_CMS = 417L

        /** A jolt: at least this much horizontal acceleration, in thousandths of g, for at least this long. */
        const val JOLT_MG = 350
        const val JOLT_MS = 400L

        /** Jolts closer together than this are one. */
        const val JOLT_GAP_MS = 5_000L

        /** A jolt is braking or acceleration if the speed changed by this much (15 km/h) by the next fix, within [CHANGE_WITHIN_MS]. */
        const val CHANGE_CMS = 417L
        const val CHANGE_WITHIN_MS = 15_000L

        /** Phone use is told of from 10 seconds (§8.2). */
        const val PHONE_ALERT_S = 10L

        /** Phone use this long is told of before it ends. */
        const val PHONE_TELL_MS = 60_000L

        /** At most one alert of each kind this often (§8.2). */
        const val ALERT_EVERY_MS = 10 * 60_000L

        /** A stretch over the limit this long is told of before it ends. */
        const val SPEEDING_TELL_MS = 5 * 60_000L

        /** km/h as cm/s. */
        fun cms(kmh: Long): Long = kmh * 100_000 / 3_600
    }
}
