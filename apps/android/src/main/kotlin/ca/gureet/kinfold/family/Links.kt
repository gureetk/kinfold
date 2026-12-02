// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.family

import android.content.Context
import android.content.Intent
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.SharedLink
import ca.gureet.kinfold.share.Here

/**
 * Share links as the screen makes them (PROTOCOL.md §12): where the phone is now goes with a new
 * link, and the phone's share sheet sends its address. After that the core sends each fix to the
 * link as precisely as the phone shares with the family.
 */
object Links {
    /** A position older than this doesn't go with a new link; the link waits for the next fix. */
    private const val MAX_AGE_MS = 5 * 60_000L

    /** Makes a link lasting [lastsMs]: null if the server didn't take it. */
    suspend fun make(context: Context, lastsMs: Long): SharedLink? {
        val seen = Here.seen(context, timeoutMs = 10_000, maxAgeMs = MAX_AGE_MS)
        return Kinfold.family.createLink(lastsMs, seen)
    }

    /** The share sheet with the link's address, and nothing else: the key is in the part after `#`. */
    fun shareIntent(link: SharedLink): Intent =
        Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, link.url), "Share your location")
}
