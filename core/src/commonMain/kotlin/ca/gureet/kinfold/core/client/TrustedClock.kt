// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/** Milliseconds on a clock that never goes back and keeps counting while the device sleeps. */
internal expect fun monotonicMillis(): Long

/** The device's wall clock, in milliseconds since the epoch: what the person may have changed. */
internal expect fun wallMillis(): Long

/**
 * Trusted time (PROTOCOL.md §8.4): the latest server time heard, from `Kinfold-Time` on every
 * response and the stream's `time` messages, plus the monotonic time elapsed since.
 *
 * Every time heard is the server's clock as the answer left, so it trails the server by however
 * long the answer took to be read. An answer that took longer than the last, such as a stream
 * message that waited while its reader was busy, would set trusted time back, and a phone's
 * reports must carry times that never go back, or the family takes a newer one for an older one.
 * So a time behind trusted time is ignored, unless it is more than [STEP_BACK_MS] behind: then
 * the server's clock itself went back, and trusted time follows it.
 *
 * Until the server is first heard in this process, it is the later of the wall clock and the
 * server time [saved] before, which is what §8.4 asks after a restart. A monotonic reading is never
 * carried from one process to the next: a reboot starts the monotonic clock again.
 */
@OptIn(ExperimentalAtomicApi::class)
class TrustedClock(
    saved: ULong = 0UL,
    private val monotonic: () -> Long = ::monotonicMillis,
    private val wall: () -> Long = ::wallMillis,
) {
    private class Heard(val serverTime: ULong, val at: Long)

    private val heard = AtomicReference<Heard?>(null)

    private val saved: ULong = saved

    /** Takes in a server time, in milliseconds since the epoch, unless it would set trusted time back by less than [STEP_BACK_MS]. */
    fun observe(serverTime: ULong) {
        while (true) {
            val h = heard.load()
            val at = monotonic()
            if (h != null) {
                val current = h.timeAt(at)
                if (serverTime < current && current - serverTime <= STEP_BACK_MS.toULong()) return
            }
            if (heard.compareAndSet(h, Heard(serverTime, at))) return
        }
    }

    /** Whether the server has been heard since this clock was made. */
    val hasHeard: Boolean get() = heard.load() != null

    /** The server time trusted time is built on, or the one saved before: what to save for the next process. */
    val lastServerTime: ULong get() = heard.load()?.serverTime ?: saved

    /** Trusted time now, in milliseconds since the epoch. */
    fun now(): ULong {
        val h = heard.load() ?: return maxOf(wall().coerceAtLeast(0).toULong(), saved)
        return h.timeAt(monotonic())
    }

    /** The phone's own clock less trusted time, once the server has been heard since this clock was made; null before. */
    fun wallDriftMs(): Long? {
        val h = heard.load() ?: return null
        return wall() - h.timeAt(monotonic()).toLong()
    }

    private fun Heard.timeAt(monotonicNow: Long): ULong = serverTime + (monotonicNow - at).coerceAtLeast(0).toULong()

    companion object {
        /** A time heard further behind trusted time than this means the server's clock went back. */
        const val STEP_BACK_MS = 60_000L
    }
}
