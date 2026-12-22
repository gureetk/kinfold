// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

/**
 * A phone's contact with its server, by its monotonic clock: whether it has been long enough for
 * the phone to have heard what waited for it, so that a guardian's phone that was offline doesn't
 * take its own gap for the teen's (§8.4). Contact is an open stream, or an inbox read to its end.
 * A gap shorter than [GAP_MS] doesn't end it, or a server that closes every stream after a minute
 * would keep the phone from ever judging.
 */
internal class Contact {
    /** When this contact began, and the last sign of it; null and 0 before the first. */
    private var since: Long? = null
    private var last = 0L

    /** Since when something may wait at the server that this phone hasn't read; null once it has read everything. */
    private var unread: Long? = null

    /** Whether a stream opened and hasn't been heard to close. One the app stopped itself says nothing. */
    private var opened = false

    /** The stream opened, or closed or failed to open. */
    fun stream(open: Boolean, at: Long) {
        if (open) {
            reached(at)
            unread = unread ?: at
        } else if (opened) {
            last = at
        }
        opened = open
    }

    /** The phone has read everything the server holds for it. */
    fun caughtUp(at: Long) {
        reached(at)
        unread = null
    }

    private fun reached(at: Long) {
        if (since == null || at - last >= GAP_MS) {
            since = at
            unread = at
        }
        last = at
    }

    /** Whether the phone has been in contact for [SETTLE_MS] at [at], and still is; [open] says whether it has a stream now. */
    fun settled(at: Long, open: Boolean): Boolean {
        if (open && opened) last = at
        val from = since ?: return false
        return at - last < GAP_MS && at - from >= SETTLE_MS && (unread?.let { at - it >= SETTLE_MS } ?: true)
    }

    companion object {
        /** How long contact must last: what waited comes first, and so does a teen's phone that lost the server at the same time. */
        const val SETTLE_MS = 2 * 60_000L

        /** A gap this long ends it. */
        const val GAP_MS = 5 * 60_000L
    }
}
