// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.content.Context
import android.os.PowerManager

/** Keeps the processor awake for a moment of work, never longer than [ms]. */
object Wakelocks {
    fun hold(context: Context, tag: String, ms: Long): PowerManager.WakeLock =
        make(context, tag).apply { acquire(ms) }

    /** One not held yet. Acquired again while it is held, it lasts from then. */
    fun make(context: Context, tag: String): PowerManager.WakeLock =
        context.getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "kinfold:$tag").apply {
            setReferenceCounted(false)
        }

    fun release(lock: PowerManager.WakeLock) {
        if (lock.isHeld) lock.release()
    }
}
