// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.concurrent.Volatile
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Crash detection (plan Phase 3; PROTOCOL.md §8.2, *Crash detection*): the person's own choice,
 * off by default, and only during a drive. Not yet tried in a car, let alone a crash: the numbers
 * below are a first guess, and the screens say so.
 *
 * An impact of at least [IMPACT_MG] within [FAST_WITHIN_MS] of a fix at driving speed counts. If
 * within [STOP_WITHIN_MS] a fix shows the phone at walking pace or slower, or no fix shows it
 * moving at all, the phone alerts its person ([AlertKind.CRASH_CHECK]) and counts down
 * [COUNTDOWN_MS]. Unless they say they're OK, it then starts an SOS from the last fix it took, with
 * `cause: "crash"`, and the app goes into its SOS mode ([FamilyHooks.sos]). A fix at driving speed
 * [RESUMED_AFTER_MS] after the impact calls it off: the car kept going, as when a phone falls off
 * its mount. A fix without a speed gets one from where the phone was before ([speedCms]). Phones'
 * accelerometers top out at 8 to 16 g, so a hard impact reads as their top value.
 */
class CrashDetection internal constructor(private val f: Family) {
    @Volatile
    private var on = false
    private val lock = f.records(FILE) { on = f.files.read(FILE) { parse(it) } == true }

    /** When the last fix at driving speed came, by trusted time. */
    private var fastAt: Long? = null

    /** The last fix the engine took during the drive. */
    private var last: Seen? = null

    /** An impact waiting on what the next fixes say, those that have come since, and whether one showed the phone moving. */
    private var impactAt: Long? = null
    private val since = ArrayList<Seen>()
    private var moving = false

    /** While the countdown runs: when the SOS starts. */
    @Volatile
    var countdownUntil: Long? = null
        private set

    private var countdown: Job? = null

    /** How long the fixes have to show the car stopped, and the countdown: tests shorten them. */
    internal var stopWithinMs = STOP_WITHIN_MS
    internal var countdownMs = COUNTDOWN_MS

    /** Whether the person turned crash detection on. */
    val enabled: Boolean get() = on

    /** Turns crash detection on or off. */
    suspend fun setEnabled(enabled: Boolean) {
        lock.withLock {
            on = enabled
            f.host.storage.write(FILE, Json.Obj(linkedMapOf("v" to Json.Num(1), "on" to Json.Bool(enabled))).encode())
            if (!enabled) clear()
        }
        f.log("crash", "state" to if (enabled) "on" else "off")
        f.refresh()
    }

    /** The clock was set back ([Family.mendTimes]): a fix from before that says nothing about how fast the phone moved lately. */
    internal suspend fun mend(m: Mend) = lock.withLock {
        fastAt = fastAt?.takeIf { it <= m.now }
        last = last?.let { it.copy(ts = m.atMost(it.ts)) }
    }

    /** A fix the engine took during a drive ([driveFix]), with its speed if it has one. */
    internal suspend fun fix(ts: Long, latE7: Long, lonE7: Long, accM: Long, spdCms: Long?) {
        if (!on) return
        val suspect = lock.withLock {
            val seen = Seen(ts, latE7, lonE7, accM, null, null, null)
            val before = last
            last = seen
            val at = impactAt
            if (at == null || ts < at) {
                // How far the phone went before the impact says nothing about after it, nor the other way round.
                val spd = spdCms ?: before?.takeIf { at == null }?.let { speedCms(it, seen) }
                if (spd != null && spd >= Motion.DRIVING_CMS) fastAt = ts
                return@withLock false
            }
            // The latest fix that is long enough ago to tell.
            val spd = spdCms ?: since.asReversed().firstNotNullOfOrNull { speedCms(it, seen) }
            since.add(seen)
            if (spd == null) return@withLock false
            if (spd >= Motion.DRIVING_CMS) fastAt = ts
            when {
                spd >= Motion.DRIVING_CMS && ts - at >= RESUMED_AFTER_MS -> {
                    impactAt = null
                    f.log("crash", "state" to "kept_going")
                    false
                }
                spd <= STOPPED_CMS -> {
                    impactAt = null
                    true
                }
                else -> {
                    moving = true
                    false
                }
            }
        }
        if (suspect) suspect("stopped")
    }

    /**
     * The motion sensor felt an impact of at least [IMPACT_MG] ([magnitudeMg]). The apps call it
     * only while a drive is under way and crash detection is on; impacts at low speed, or while one
     * is already being looked into, are ignored.
     */
    suspend fun impact() {
        if (!on || !f.drives.driving) return
        val now = f.host.now().toLong()
        val at = lock.withLock {
            if (impactAt != null || countdownUntil != null) return@withLock null
            val fast = fastAt
            if (fast == null || now - fast > FAST_WITHIN_MS) {
                f.log("crash", "state" to "impact_slow")
                return@withLock null
            }
            impactAt = now
            since.clear()
            moving = false
            now
        } ?: return
        f.log("crash", "state" to "impact")
        f.background.launch {
            delay(stopWithinMs)
            val sign = lock.withLock {
                // Already decided, one way or the other.
                if (impactAt != at) return@withLock null
                impactAt = null
                when {
                    // Neither stopped nor back at speed, as in slow traffic.
                    moving -> SLOW
                    // The phone may have lost the sky in the crash.
                    since.isEmpty() -> "no_fix"
                    // Fixes without a speed, too few or too inexact to tell.
                    else -> "no_speed"
                }
            } ?: return@launch
            if (sign == SLOW) f.log("crash", "state" to "called_off") else suspect(sign)
        }
    }

    private suspend fun suspect(why: String) {
        val until = f.host.now().toLong() + countdownMs
        val started = lock.withLock {
            if (countdownUntil != null) return@withLock false
            countdownUntil = until
            countdown = f.background.launch {
                delay(countdownMs)
                fire("countdown")
            }
            true
        }
        if (!started) return
        f.log("crash", "state" to "countdown", "why" to why)
        val me = f.client()?.keys?.accountId
        f.addAlert(
            AlertKind.CRASH_CHECK, me, "Did you crash?",
            "Kinfold sends your family an SOS at ${f.host.timeOfDay(until)} unless you say you're OK.",
        )
        f.refresh()
    }

    /** The person is OK: the countdown stops, and nothing is sent. */
    suspend fun ok() {
        val was = lock.withLock {
            val was = countdownUntil != null
            clear()
            was
        }
        if (was) f.log("crash", "state" to "ok")
        f.refresh()
    }

    /** The person wants help now: the SOS starts at once. */
    suspend fun helpNow() {
        lock.withLock { countdown?.cancel() }
        fire("asked")
    }

    private suspend fun fire(why: String) {
        val starts = lock.withLock {
            (countdownUntil != null).also {
                countdownUntil = null
                countdown = null
            }
        }
        if (!starts) return
        val at = lock.withLock { last }
        f.log("crash", "state" to "sos", "why" to why)
        f.startSos(at, cause = CAUSE)
        f.refresh()
    }

    /** Ends what is under way: called with the lock held. */
    private fun clear() {
        countdown?.cancel()
        countdown = null
        countdownUntil = null
        impactAt = null
        since.clear()
    }

    companion object {
        const val FILE = "app-crash"
        const val CAUSE = "crash"

        /** An impact this hard, in thousandths of g, gravity taken out. */
        const val IMPACT_MG = 4_000

        /** It counts only this soon after a fix at driving speed. */
        const val FAST_WITHIN_MS = 15_000L

        /** A fix this slow, in cm/s (about 5 km/h), after the impact means the car stopped. */
        const val STOPPED_CMS = 150L

        /** How long the fixes have to show the car stopped. */
        const val STOP_WITHIN_MS = 30_000L

        /** A fix at driving speed this long after the impact means the car kept going. */
        const val RESUMED_AFTER_MS = 10_000L

        /** How long the person has to say they're OK. */
        const val COUNTDOWN_MS = 30_000L

        /** What the fixes since an impact came to, when the phone kept moving slower than it drove. */
        private const val SLOW = "slow"

        /** Two fixes this far apart in time at most give a speed: what the phone did in between is no news. */
        private const val APART_MS = STOP_WITHIN_MS

        /**
         * How fast the phone went from [a] to [b], in cm/s, by the distance that is certain: what is
         * left once both fixes' inexactness is taken off, and 0 if nothing is, as for a phone that
         * stands still ([Motion]). Null unless they are far enough apart in time for a drive to
         * have left that inexactness behind: closer together they can't tell a drive from a stop.
         */
        internal fun speedCms(a: Seen, b: Seen): Long? {
            val ms = b.ts - a.ts
            val doubtM = a.accM + b.accM
            if (ms !in 1_000..APART_MS || ms * Motion.DRIVING_CMS <= doubtM * 100_000) return null
            return (distanceM(a.latE7, a.lonE7, b.latE7, b.lonE7) - doubtM).coerceAtLeast(0) * 100_000 / ms
        }

        /** The size of acceleration [ax], [ay], [az] (gravity taken out) in thousandths of g, given in g. */
        fun magnitudeMg(ax: Double, ay: Double, az: Double): Int = (sqrt(ax * ax + ay * ay + az * az) * 1000).roundToInt()

        private fun parse(data: ByteArray): Boolean? = (Json.parseObject(data, Json.Limits.MESSAGE)?.get("on") as? Json.Bool)?.value
    }
}
