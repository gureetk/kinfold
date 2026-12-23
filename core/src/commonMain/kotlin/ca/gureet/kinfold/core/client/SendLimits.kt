// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.malformed
import ca.gureet.kinfold.core.wire.readAll

/**
 * How much of what the server allows this device (API.md §3) it has used: its uploads and its
 * wake-ups of the last hour, by the minute, kept in [Names.LIMITS] so that a restart forgets
 * neither and an iPhone's extensions count into the same record.
 *
 * The device counts so that the ordinary never uses up what an SOS needs. The server refuses every
 * upload of a device past its hour's limit, whatever it carries, and past the limit for wake-ups
 * it wakes nobody more. So the last third of the wake-ups is for what can't wait ([urgent]), and
 * positions go further apart as the hour fills and stop before it is full ([positionsEvery]).
 *
 * The server counts by the clock's hour. The last sixty minutes never hold less than that, so this
 * count errs on the careful side. The limits themselves are the defaults of API.md §3: an operator
 * may have set lower ones, which the device meets as a refusal. It then waits as long as the server
 * says, with positions and with asking for wake-ups, and doesn't spend an upload on each new try.
 */
internal class SendLimits(private val storage: Storage, private val now: () -> ULong) {
    /** What one minute used, by its number since the epoch. */
    private class Used(val minute: ULong, val uploads: Int, val wakes: Int)

    private class Record(val used: List<Used>, val uploadsFrom: ULong, val wakesFrom: ULong)

    /** One more upload goes to the server, which counts it even if it refuses it; [wake] if it asks for a wake-up too. */
    fun uploading(wake: Boolean) = change { r, t ->
        val minute = t / MINUTE_MS
        val last = r.used.lastOrNull()?.takeIf { it.minute == minute }
        val next = Used(minute, minOf((last?.uploads ?: 0) + 1, MOST), minOf((last?.wakes ?: 0) + if (wake) 1 else 0, MOST))
        Record((if (last != null) r.used.dropLast(1) else r.used) + next, r.uploadsFrom, r.wakesFrom)
    }

    /** The server takes no more uploads for now, for [afterS] seconds as it said. */
    fun uploadsRefused(afterS: Long?) = change { r, t -> Record(r.used, t + wait(afterS), r.wakesFrom) }

    /** The server wakes nobody more for this device for now, for [afterS] seconds as it said. */
    fun wakesRefused(afterS: Long?) = change { r, t -> Record(r.used, r.uploadsFrom, t + wait(afterS)) }

    /** Whether the server has said to wait with uploads. */
    fun held(): Boolean = read().uploadsFrom > now()

    /** Whether to ask for a wake-up with an upload that goes now. */
    fun mayWake(urgent: Boolean): Boolean {
        val r = read()
        return r.wakesFrom <= now() && (urgent || r.used.sumOf { it.wakes } < WAKES - WAKES_KEPT)
    }

    /** When the server wakes for this device again, while it has refused to; null if it hasn't. */
    fun wakesFrom(): ULong? = read().wakesFrom.takeIf { it > now() }

    /**
     * How far apart this device's positions should go now, in milliseconds: 0 while there is room
     * for as many as the phone takes, null while none should go at all. During an SOS they are what
     * the rest is kept for, and never stop.
     */
    fun positionsEvery(sos: Boolean): Long? {
        val r = read()
        if (r.uploadsFrom > now()) return null
        val used = r.used.sumOf { it.uploads }
        return if (sos) {
            if (used < UPLOADS - UPLOADS_KEPT) 0 else MINUTE_MS.toLong()
        } else {
            when {
                used < UPLOADS / 2 -> 0
                used < UPLOADS * 2 / 3 -> 10_000
                used < UPLOADS * 3 / 4 -> 20_000
                used < UPLOADS - UPLOADS_KEPT -> MINUTE_MS.toLong()
                else -> null
            }
        }
    }

    private fun read(): Record = current(storage.read(Names.LIMITS), now())

    private fun change(next: (Record, ULong) -> Record) = storage.update(Names.LIMITS) { raw ->
        val t = now()
        encoded(next(current(raw, t), t))
    }

    /**
     * What [raw] says that still counts at [t]. A minute from further ahead than an hour, or a wait
     * that long, was written before the clock was set back, and says nothing.
     */
    private fun current(raw: ByteArray?, t: ULong): Record {
        val r = raw?.let { attempt { decoded(it) }.getOrNull() } ?: return Record(emptyList(), 0UL, 0UL)
        val minute = t / MINUTE_MS
        fun holds(from: ULong) = if (from <= t + HOUR_MS) from else 0UL
        return Record(r.used.filter { it.minute + MINUTES > minute && it.minute < minute + MINUTES }, holds(r.uploadsFrom), holds(r.wakesFrom))
    }

    companion object {
        /** The server's limits for an hour (API.md §3), and how much of each is kept for what can't wait. */
        const val UPLOADS = 600
        const val UPLOADS_KEPT = 100
        const val WAKES = 60
        const val WAKES_KEPT = 20

        private const val VERSION = 1
        private const val MINUTES: ULong = 60UL
        private const val MINUTE_MS: ULong = 60_000UL
        private const val HOUR_MS: ULong = 3_600_000UL

        /** The most a minute's count holds: far more than a server takes. */
        private const val MOST = 0xffff

        /** How long to wait when the server doesn't say. */
        private const val WAIT_S = 60L

        private fun wait(afterS: Long?): ULong = (afterS ?: WAIT_S).coerceIn(1L, 3_600L).toULong() * 1000UL

        /**
         * Whether [payload] is one that can't wait until its receivers next look: an SOS, a check-in, a
         * safe walk, or a request to check in. The last third of the hour's wake-ups is for these.
         */
        fun urgent(payload: Json.Obj): Boolean = when (payload.string("t")) {
            "sos", "checkin", "walk" -> true
            "sig" -> payload.string("k") == "checkin_req"
            else -> false
        }

        private fun encoded(r: Record): ByteArray = encode {
            u8(VERSION)
            u64(r.uploadsFrom)
            u64(r.wakesFrom)
            for (u in r.used) {
                u64(u.minute)
                u16(u.uploads)
                u16(u.wakes)
            }
        }

        private fun decoded(raw: ByteArray): Record = readAll(raw) {
            if (u8() != VERSION) malformed()
            val uploads = u64()
            val wakes = u64()
            val used = ArrayList<Used>()
            while (remaining > 0) used.add(Used(u64(), u16(), u16()))
            Record(used, uploads, wakes)
        }
    }
}
