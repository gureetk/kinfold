// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll

/**
 * When this device first saw its server say it is in repair mode, by the device's own clock
 * ([Names.REPAIR]). For as long as repair mode can last from then ([LASTS_MS], API.md §16), an older
 * revision of an object is no surprise (PROTOCOL.md §8.7); after that it is what the device tells
 * its person of, whatever the server says. A server that stops saying so and starts again gets no
 * new time until [AGAIN_MS] have passed since the first.
 */
internal object RepairNote {
    private const val VERSION = 1

    /** The longest a server stays in repair mode: 72 hours. */
    const val LASTS_MS: ULong = 259_200_000UL

    /** How long after the first sight of repair mode another counts as a new one: 30 days. */
    const val AGAIN_MS: ULong = 2_592_000_000UL

    /** The server says it is in repair mode, at [wall] by the device's own clock. */
    fun seen(storage: Storage, wall: ULong) = storage.update(Names.REPAIR) { raw ->
        val first = raw?.let(::decode)
        // A time ahead of the clock was noted before the person set it back.
        if (first != null && wall >= first && wall - first < AGAIN_MS) {
            null
        } else {
            encode {
                u8(VERSION)
                u64(wall)
            }
        }
    }

    /** Whether repair mode, first seen when the note says, may still be on at [wall]. */
    fun holds(storage: Storage, wall: ULong): Boolean {
        val first = storage.read(Names.REPAIR)?.let(::decode) ?: return true
        return wall < first || wall - first < LASTS_MS
    }

    private fun decode(raw: ByteArray): ULong? = attempt { readAll(raw) { if (u8() == VERSION) u64() else null } }.getOrNull()
}
