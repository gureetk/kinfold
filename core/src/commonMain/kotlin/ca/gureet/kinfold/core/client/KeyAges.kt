// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.malformed
import ca.gureet.kinfold.core.wire.readAll

/**
 * How long this device's encryption key has been in use, and each retired one out of it, by the
 * device's own clock (PROTOCOL.md §4.5), kept in [Names.KEY_AGES]. The week after which a key is
 * replaced and the 32 days a retired one is kept are counted by the server's signed time too, and
 * end when either count does: a server that signs the time of one day over and over stops its own
 * count, and would otherwise keep one key in use, and every retired one on the phone, for as long
 * as it liked.
 *
 * It is a count and not a date, since the device's clock can be wrong. Each round adds the time
 * since the last one, two days at most, so a clock that starts in 1970 after the battery died, or
 * that someone sets years ahead, adds no more than that when it moves; one that goes back adds
 * nothing. Two days is what a retired key is kept beyond the longest envelope's life, so one such
 * jump loses no message still on its way. A phone that runs no round for days counts too little,
 * and the server's signed time, where it is honest, makes up for that.
 */
internal class KeyAges private constructor(private val at: ULong, private val current: Bytes, private val inUse: ULong, private val retired: Map<Bytes, ULong>) {
    /** Whether the current key has been in use for [ms]. */
    fun inUseFor(ms: ULong): Boolean = inUse >= ms

    /** The retired keys that have been out of use, and out of every log, for longer than [ms]. */
    fun outOfUseFor(ms: ULong): Set<Bytes> = retired.filterValues { it > ms }.keys

    private fun encode(): ByteArray = encode {
        u8(VERSION)
        u64(at)
        bytes(current)
        u64(inUse)
        for ((id, age) in retired) {
            bytes(id)
            u64(age)
        }
    }

    companion object {
        private const val VERSION = 1
        private const val KEY_ID = 8

        /** The most one round adds. */
        private const val MAX_STEP_MS: ULong = 172_800_000UL

        /** Counted by the hour, so that a round every few minutes doesn't mean a write each time. */
        private const val MIN_STEP_MS: ULong = 3_600_000UL

        /**
         * Counts up to [wall], the device's own clock, for the keys it holds now: [current], and
         * [retired], of which those [inLogs] are still sealed to and start again from nothing. The
         * count so far, kept in [storage] once an hour has passed or the keys have changed.
         */
        fun count(storage: Storage, wall: ULong, current: Bytes, retired: List<Bytes>, inLogs: Set<Bytes>): KeyAges {
            val before = storage.read(Names.KEY_AGES)?.let { raw -> attempt { decode(raw) }.getOrNull() }
            val step = if (before != null && wall > before.at) minOf(wall - before.at, MAX_STEP_MS) else 0UL
            val same = before != null && before.current == current && before.retired.keys == retired.toSet()
            if (before != null && same && wall >= before.at && step < MIN_STEP_MS && before.retired.none { (id, age) -> age > 0UL && id in inLogs }) return before
            val now = KeyAges(
                wall,
                current,
                if (before?.current == current) before.inUse + step else 0UL,
                // A key retired since the last round, whatever it had counted while it was current, starts from nothing.
                retired.associateWith { id -> before?.retired?.get(id)?.takeIf { id !in inLogs }?.let { it + step } ?: 0UL },
            )
            storage.write(Names.KEY_AGES, now.encode())
            return now
        }

        private fun decode(raw: ByteArray): KeyAges = readAll(raw) {
            if (u8() != VERSION) malformed()
            val at = u64()
            val current = Bytes.of(bytes(KEY_ID))
            val inUse = u64()
            val retired = LinkedHashMap<Bytes, ULong>()
            while (remaining > 0) retired[Bytes.of(bytes(KEY_ID))] = u64()
            KeyAges(at, current, inUse, retired)
        }
    }
}
