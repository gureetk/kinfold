// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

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
 * The highest time ([highest]) is the latest time held on the server's signature: a signed time
 * plus the monotonic time since, never lowered, and kept from one process to the next with
 * [highestToSave]. Envelopes are judged `expired`, and the replay record forgets pairs, by it
 * alone, so whatever any clock says later, an envelope the record forgot is one it refuses.
 *
 * Until the server is first heard in this process, trusted time is the later of the wall clock
 * and the server time [saved] before, which is what §8.4 asks after a restart, and the first
 * unsigned time is taken only if it isn't behind [saved], nor behind the highest time saved: a new
 * process gives nobody a way back either. A monotonic reading is never carried from one process to the next: a reboot starts the
 * monotonic clock again. Times at or past 2^63 milliseconds are never taken, so that adding the
 * time elapsed can't wrap around.
 */
@OptIn(ExperimentalAtomicApi::class)
class TrustedClock(
    saved: ULong = 0UL,
    private val monotonic: () -> Long = ::monotonicMillis,
    private val wall: () -> Long = ::wallMillis,
    savedHighest: ULong = 0UL,
) {
    private class Heard(val serverTime: ULong, val at: Long)

    private val heard = AtomicReference<Heard?>(null)

    /** The latest signed time taken in this process, and when. */
    private val signed = AtomicReference<Heard?>(null)

    private val saved: ULong = saved

    /**
     * Below this the first unsigned time of a process isn't taken: the later of the time saved and
     * the highest time, which another process may have saved more recently.
     */
    private val floor: ULong = maxOf(saved, savedHighest)

    /** Held as a Long, whose bits are the ULong: times stay far below 2^63. */
    private val highestBefore = AtomicLong(savedHighest.toLong())

    /** Takes in an unsigned server time, in milliseconds since the epoch, if it is later than trusted time. */
    fun observe(serverTime: ULong) {
        if (serverTime > MAX_TIME) return
        while (true) {
            val h = heard.load()
            val at = monotonic()
            if (h != null && serverTime <= h.timeAt(at)) return
            if (h == null && serverTime < floor) return
            if (heard.compareAndSet(h, Heard(serverTime, at))) return
        }
    }

    /**
     * Takes in a server time the server key signed for this device's nonce (§13.2): forward, or
     * back if it is more than [STEP_BACK_MS] behind. It raises [highest] whichever way it goes.
     */
    fun observeSigned(serverTime: ULong) {
        if (serverTime > MAX_TIME) return
        val at = monotonic()
        while (true) {
            val s = signed.load()
            if (s != null && s.timeAt(at) >= serverTime) break
            if (signed.compareAndSet(s, Heard(serverTime, at))) break
        }
        while (true) {
            val h = heard.load()
            if (h != null) {
                val current = h.timeAt(at)
                if (serverTime < current && current - serverTime <= STEP_BACK_MS.toULong()) return
                if (serverTime == current) return
            }
            if (heard.compareAndSet(h, Heard(serverTime, at))) return
        }
    }

    /** Whether the server has been heard since this clock was made. */
    val hasHeard: Boolean get() = heard.load() != null

    /** Whether a signed time has been taken since this clock was made, so that [highest] runs on this process's monotonic clock. */
    val hasSigned: Boolean get() = signed.load() != null

    /**
     * What to save for the next process: trusted time now, built on the server's time, or the time
     * saved before while the server hasn't been heard. Not the server time it is built on, which can
     * be days old in a process that has run that long.
     */
    val lastServerTime: ULong get() = heard.load()?.timeAt(monotonic()) ?: saved

    /** Trusted time now, in milliseconds since the epoch. */
    fun now(): ULong {
        val h = heard.load() ?: return maxOf(wall().coerceAtLeast(0).toULong(), saved)
        return h.timeAt(monotonic())
    }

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

    /** The phone's own clock less trusted time, once the server has been heard since this clock was made; null before. */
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

        /** The latest time taken: 2^63 - 1 milliseconds, some 292 million years on. */
        private val MAX_TIME: ULong = Long.MAX_VALUE.toULong()
    }
}
