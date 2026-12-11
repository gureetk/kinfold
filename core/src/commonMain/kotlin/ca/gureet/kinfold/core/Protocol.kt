// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

/** What every structure carries (PROTOCOL.md §3.1): version 0 and, where it matters, suite 0x0001. */
object Protocol {
    const val VERSION: Int = 0

    /** Every structure's suite, and the X25519 suite of a wrap or a link response. */
    const val SUITE: Int = 0x0001

    /** Suite 0x0002: a wrap or a link response sealed with X-Wing (§3.1). It appears nowhere else. */
    const val SUITE_XWING: Int = 0x0002

    /** HPKE's `enc` by suite (§3.5): 32 bytes for X25519, 1,120 for X-Wing; null for a suite §3.1 doesn't define. */
    fun encSize(suite: Int): Int? = when (suite) {
        SUITE -> 32
        SUITE_XWING -> 1120
        else -> null
    }

    /** A wrap body by suite (§4.6): `enc`, then a 32-byte secret sealed in 48. */
    fun bodySize(suite: Int): Int? = encSize(suite)?.plus(48)

    /** The suite §4.6 requires of a wrap: X-Wing when both the sender and the receiver have an X-Wing key. */
    fun wrapSuite(senderPq: Boolean, receiverPq: Boolean): Int = if (senderPq && receiverPq) SUITE_XWING else SUITE
}
