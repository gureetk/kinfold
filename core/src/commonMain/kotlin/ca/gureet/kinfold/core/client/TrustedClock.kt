// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/** Milliseconds on a clock that never goes back and keeps counting while the device sleeps. */
internal expect fun monotonicMillis(): Long

/** The device's wall clock, in milliseconds since the epoch: what the person may have changed. */
internal expect fun wallMillis(): Long

/**
 * Trusted time (PROTOCOL.md §8.4): the latest server time taken, from `Kinfold-Time` on every
 * response, the stream's `time` messages and a login's signed time, plus the monotonic time
 * elapsed since.
 *
 * Every time heard is the server's clock as the answer left, so it trails the server by however
 * long the answer took to be read. An answer that took longer than the last, such as a stream
 * message that waited while its reader was busy, would set trusted time back, and a phone's
 * reports must carry times that never go back, or the family takes a newer one for an older one.
 * So an unsigned time behind trusted time is never taken: nobody without the server key can set
 * a device's clock back. A signed time ([observeSigned]) is taken when it is more than
 * [STEP_BACK_MS] behind: then the server's clock itself went back, and said so under its key.
 *
 * Nor can anyone without the server key set it far ahead. The **signed clock** runs from the last
 * signed time taken, and no unsigned time moves it. An unsigned time more than [JUMP_MS] ahead of
 * it isn't taken, however small the step from the time before. An honest server's never is: the
 * signed clock counts through sleep, and a device logs in at least once a day. Whoever holds the
 * clock asks for a signed time instead ([askForSigned]), as after an unsigned time far behind
 * trusted time, which says that trusted time itself may be ahead.
 *
 * The highest time ([highest]) is the latest time held on the server's signature: a signed time
 * plus the monotonic time since, never lowered, and kept from one process to the next with
 * [highestToSave]. Envelopes are judged `expired`, and the replay record forgets pairs, by it
 * alone, so whatever any clock says later, an envelope the record forgot is one it refuses.
 *
 * Until a server time is taken in this process, trusted time is the later of the wall clock and
 * the server time [saved] before, which is what §8.4 asks after a restart, and until a signed one
 * is, the signed clock runs from the later of the wall clock and the signed clock saved before
 * ([savedSigned]), read once as this clock is made. A device that isn't [registered] can't log in
 * for a signed time yet: its signed clock runs from the first unsigned time it hears, whatever its
 * wall clock says.
 *
 * A monotonic reading is never carried from one process to the next: a reboot starts the
 * monotonic clock again. Times at or past 2^63 milliseconds are never taken, so that adding the
 * time elapsed can't wrap around.
 */
@OptIn(ExperimentalAtomicApi::class)
class TrustedClock(
    private val saved: ULong = 0UL,
    private val monotonic: () -> Long = ::monotonicMillis,
    private val wall: () -> Long = ::wallMillis,
    savedHighest: ULong = 0UL,
    private val savedSigned: ULong = saved,
    registered: Boolean = false,
) {
    private class Heard(val serverTime: ULong, val at: Long)

    private val heard = AtomicReference<Heard?>(null)

    /** The latest signed time taken in this process, and when. */
    private val signed = AtomicReference<Heard?>(null)

    /** What the signed clock runs from until a signed time is taken; null while an unregistered device has heard nothing. */
    private val start = AtomicReference(if (registered) Heard(maxOf(wallNow(), savedSigned), monotonic()) else null)

    /** Held as a Long, whose bits are the ULong: times stay far below 2^63. */
    private val highestBefore = AtomicLong(savedHighest.toLong())

    /** Whether an unsigned time heard since the last signed one calls for another. */
    private val signedWanted = AtomicBoolean(false)

    /** When a signed time was last asked for, on the monotonic clock; [NEVER] before the first. */
    private val askedAt = AtomicLong(NEVER)

    /**
     * Takes in an unsigned server time, in milliseconds since the epoch, if it is later than
     * trusted time and at most [JUMP_MS] ahead of the signed clock. One further ahead, or more than
     * [JUMP_MS] behind trusted time, calls for a signed time ([askForSigned]). Until this process has
     * taken a signed one, [STEP_BACK_MS] behind is enough: trusted time then goes by the wall clock,
     * which may be minutes ahead.
     */
    fun observe(serverTime: ULong) {
        if (serverTime > MAX_TIME) return
        while (true) {
            val h = heard.load()
            val at = monotonic()
            val signedNow = signedClock(at)
            if (signedNow == null) {
                if (serverTime < saved) return
                val first = Heard(serverTime, at)
                if (!start.compareAndSet(null, first)) continue
                heard.compareAndSet(h, first)
                return
            }
            val current = h?.timeAt(at) ?: unheard()
            if (serverTime <= current) {
                val behind = if (hasSigned) JUMP_MS else STEP_BACK_MS
                if (current - serverTime > behind.toULong()) signedWanted.store(true)
                return
            }
            if (serverTime > signedNow && serverTime - signedNow > JUMP_MS.toULong()) {
                signedWanted.store(true)
                return
            }
            if (heard.compareAndSet(h, Heard(serverTime, at))) return
        }
    }

    /**
     * Takes in a server time the server key signed for this device's nonce (§13.2): forward, or
     * back if it is more than [STEP_BACK_MS] behind. The signed clock runs on from it whichever way
     * it goes, and [highest] too, but never below where it stood. Whether it set trusted time back.
     */
    fun observeSigned(serverTime: ULong): Boolean {
        if (serverTime > MAX_TIME) return false
        val at = monotonic()
        while (true) {
            val s = signed.load()
            // Kept as a fixed time, not one that runs on: one signed time far ahead would otherwise
            // hold the highest time ahead by as much for as long as this process runs.
            if (s != null) raiseHighest(s.timeAt(at))
            if (signed.compareAndSet(s, Heard(serverTime, at))) break
        }
        signedWanted.store(false)
        while (true) {
            val h = heard.load()
            val current = h?.timeAt(at) ?: unheard()
            val back = current > serverTime && current - serverTime > STEP_BACK_MS.toULong()
            if (h != null && !back && serverTime <= current) return false
            if (heard.compareAndSet(h, Heard(serverTime, at))) return back
        }
    }

    /**
     * Whether to log in now for a signed time, because an unsigned one called for it ([observe]):
     * yes at most once in [ASK_EVERY_MS], so that whoever answers for the server without its key
     * can't have the device log in without end.
     */
    fun askForSigned(): Boolean = signedWanted.load() && ask()

    /**
     * Whether to log in now for a signed time before trusted time is relied on to refuse something:
     * no within [ASK_EVERY_MS] of the last signed time or the last such login.
     */
    fun askForSignedUnlessRecent(): Boolean {
        val s = signed.load()
        return (s == null || monotonic() - s.at >= ASK_EVERY_MS) && ask()
    }

    private fun ask(): Boolean {
        val last = askedAt.load()
        val at = monotonic()
        return (last == NEVER || at - last >= ASK_EVERY_MS) && askedAt.compareAndSet(last, at)
    }

    /** Whether a server time has been taken since this clock was made. */
    val hasHeard: Boolean get() = heard.load() != null

    /** Whether a signed time has been taken since this clock was made, so that [highest] runs on this process's monotonic clock. */
    val hasSigned: Boolean get() = signed.load() != null

    /**
     * What to save for the next process: trusted time now, built on the server's time, or the time
     * saved before while the server hasn't been heard. Not the server time it is built on, which can
     * be days old in a process that has run that long.
     */
    val lastServerTime: ULong get() = heard.load()?.timeAt(monotonic()) ?: saved

    /**
     * The signed clock now, for the next process to start its own from, or null until this process
     * has taken a signed time: what the wall clock said isn't kept. Apart from [lastServerTime],
     * which unsigned times may have moved [JUMP_MS] ahead: a process that started from that would
     * allow another [JUMP_MS], and so on from process to process.
     */
    fun signedToSave(): ULong? = signed.load()?.timeAt(monotonic())

    /** Trusted time now, in milliseconds since the epoch. */
    fun now(): ULong = heard.load()?.timeAt(monotonic()) ?: unheard()

    /** Trusted time while no server time has been taken. */
    private fun unheard(): ULong = maxOf(wallNow(), saved)

    /** The signed clock at [monotonicNow]; null for an unregistered device that has heard nothing. */
    private fun signedClock(monotonicNow: Long): ULong? = (signed.load() ?: start.load())?.timeAt(monotonicNow)

    /**
     * The highest time held on the server's signature (§8.4): never lower than it was, in this
     * process or, through [highestToSave] and [raiseHighest], any other. 0 until a signed time.
     */
    fun highest(): ULong {
        val fromSigned = signed.load()?.timeAt(monotonic()) ?: 0UL
        return maxOf(highestBefore.load().toULong(), fromSigned)
    }

    /** What to keep for the next process: [highest] now. */
    fun highestToSave(): ULong = highest()

    /** Takes in a highest time another process kept, if it is later. */
    fun raiseHighest(other: ULong) {
        while (true) {
            val h = highestBefore.load()
            if (other <= h.toULong() || highestBefore.compareAndSet(h, other.toLong())) return
        }
    }

    /**
     * The device's own wall clock now, which no server sets, in milliseconds since the epoch (0
     * before 1970). The person may have changed it.
     */
    fun wallNow(): ULong = wall().coerceAtLeast(0).toULong()

    /** The monotonic clock now, in milliseconds from nowhere in particular: only another reading in this process means anything beside it. */
    fun monotonicNow(): Long = monotonic()

    /** Now by each clock ([Moment]). */
    internal fun moment(): Moment = Moment(now().toLong(), wallNow().toLong(), monotonicNow())

    /** The phone's own clock less trusted time, once a server time has been taken since this clock was made; null before. */
    fun wallDriftMs(): Long? {
        val h = heard.load() ?: return null
        return wall() - h.timeAt(monotonic()).toLong()
    }

    /** [serverTime] plus the time elapsed since, stopping at [MAX_TIME]. */
    private fun Heard.timeAt(monotonicNow: Long): ULong {
        val elapsed = (monotonicNow - at).coerceAtLeast(0).toULong()
        return if (elapsed > MAX_TIME - serverTime) MAX_TIME else serverTime + elapsed
    }

    companion object {
        /** A signed time further behind trusted time than this means the server's clock went back. */
        const val STEP_BACK_MS = 60_000L

        /** How far ahead of the signed clock an unsigned time may be, and how far behind trusted time before a device that has a signed time asks for another. */
        const val JUMP_MS = 600_000L

        /** How often at most a device logs in because unsigned times call for a signed one. */
        const val ASK_EVERY_MS = 600_000L

        private const val NEVER = Long.MIN_VALUE

        /** The latest time taken: 2^63 - 1 milliseconds, some 292 million years on. */
        private val MAX_TIME: ULong = Long.MAX_VALUE.toULong()
    }
}
