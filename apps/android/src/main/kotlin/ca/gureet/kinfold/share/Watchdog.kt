// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold

/**
 * The watchdog: an alarm every 15 minutes, or more often on a teen's phone whose silence time
 * needs it, for as long as the phone is in a family. Android delivers it even in Doze, though no
 * more often than it allows there. It wakes the service, which logs the phone's state and sends a
 * heartbeat if nothing has gone up for a while; and if the service was stopped, from the task
 * manager say, it starts it again. Android allows that from the background because the person
 * exempted the app from battery optimization, and refuses it otherwise, which the log shows. When
 * the service isn't wanted, or may not start, the phone makes a short [Visit] to the server instead.
 */
class Watchdog : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!Kinfold.storage.hasDevice()) return
        val at = intent.getLongExtra(AT, 0L)
        // Awake until the service or the visit has taken over, which takes a moment; the lock lapses by itself.
        Wakelocks.hold(context, "watchdog", HAND_OVER_MS)
        schedule(context)
        if (Duty.now() != null && SharingService.settle(context, SharingService.KEEPALIVE, at)) return
        val pending = goAsync()
        Visit.start(context, at) { pending.finish() }
    }

    companion object {
        private const val AT = "at"
        private const val HAND_OVER_MS = 10_000L
        private const val USUAL_MS = 15 * 60_000L

        /** The period while the service doesn't run. */
        @Volatile
        private var visitsEveryMs = USUAL_MS

        /** The alarm's period now. */
        @Volatile
        private var everyMs = USUAL_MS

        /** Sets the alarm's period: the core's ([ca.gureet.kinfold.core.app.Teens.keepaliveEveryMs]) while the service runs. */
        fun every(context: Context, ms: Long) {
            if (ms == everyMs) return
            everyMs = ms
            schedule(context)
        }

        /** The service doesn't run: from now on the alarm is for a [Visit]. */
        fun forVisits(context: Context) = every(context, visitsEveryMs)

        /** For a test build, which can't wait a quarter of an hour ([ca.gureet.kinfold.ui.TestDriver]). */
        fun visitsEvery(context: Context, ms: Long) {
            visitsEveryMs = ms
            forVisits(context)
        }

        /** Sets the alarm, [everyMs] from now, in place of the one that waits. */
        private fun schedule(context: Context) {
            val at = SystemClock.elapsedRealtime() + everyMs
            val am = context.getSystemService(AlarmManager::class.java)
            pending(context, at, PendingIntent.FLAG_UPDATE_CURRENT)?.let { am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, it) }
        }

        /**
         * Sets the alarm if none waits. One outlives the app's process, and ends with its pending
         * intent when the phone restarts or the person force-stops the app: opening it brings the
         * alarm back.
         */
        fun ensure(context: Context) {
            if (pending(context, 0, PendingIntent.FLAG_NO_CREATE) == null) schedule(context)
        }

        /** No alarm any more: the phone is in no family. */
        fun cancel(context: Context) {
            val waiting = pending(context, 0, PendingIntent.FLAG_NO_CREATE) ?: return
            context.getSystemService(AlarmManager::class.java).cancel(waiting)
            waiting.cancel()
        }

        private fun pending(context: Context, at: Long, flag: Int): PendingIntent? =
            PendingIntent.getBroadcast(context, 0, Intent(context, Watchdog::class.java).putExtra(AT, at), flag or PendingIntent.FLAG_IMMUTABLE)
    }
}

/** After a reboot or an update of the app: the service starts again if there is something for it to do, and the watchdog either way. */
class Restart : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val why = when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> "boot"
            Intent.ACTION_MY_PACKAGE_REPLACED -> "updated"
            else -> return
        }
        Kinfold.log.write("restart", "why" to why, "for" to Duty.now()?.name?.lowercase())
        SharingService.settle(context, why)
    }
}
