// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/**
 * An alarm at the soonest of the core's deadlines (`FamilyState.deadlines`), such as a safe walk
 * that should have ended by then, or someone due at a place: the phone wakes, even in Doze, and
 * the core checks. Android may
 * hold such an alarm back in Doze, by up to several minutes; the watchdog's next round checks too.
 */
class Deadlines : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!Kinfold.isSetUp) return
        val wake = Wakelocks.hold(context, "deadline", 60_000)
        val done = goAsync()
        Kinfold.scope.launch {
            try {
                Kinfold.log.write("deadline", "late_ms" to SystemClock.elapsedRealtime() - intent.getLongExtra(AT, 0L))
                Kinfold.family.checkDeadlines()
            } finally {
                Wakelocks.release(wake)
                done.finish()
            }
        }
    }

    companion object {
        private const val AT = "at"

        /** Keeps the alarm at the soonest deadline, from the app's start on. */
        fun watch(context: Context) {
            Kinfold.scope.launch {
                Kinfold.family.ui.map { it.deadlines.firstOrNull()?.atMs }.distinctUntilChanged().collect { schedule(context, it) }
            }
        }

        private fun schedule(context: Context, atMs: Long?) {
            val am = context.getSystemService(AlarmManager::class.java)
            if (atMs == null) {
                am.cancel(pending(context, 0))
                return
            }
            // Deadlines are in trusted time; the alarm counts on the phone's elapsed clock.
            val at = SystemClock.elapsedRealtime() + (atMs - Kinfold.now().toLong()).coerceAtLeast(0)
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, pending(context, at))
        }

        private fun pending(context: Context, at: Long): PendingIntent =
            PendingIntent.getBroadcast(
                context,
                1,
                Intent(context, Deadlines::class.java).putExtra(AT, at),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
    }
}
