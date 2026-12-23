// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.content.Context
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A short visit to the server by a phone that keeps no connection, because its person doesn't share
 * and hasn't chosen to stay connected, or because Android won't let the service start: the stream
 * opens, brings everything the server held, which rings as it would have, and closes again once
 * the phone has done what the family needs of it (core `Home.finishVisit`). [Watchdog] makes one
 * about every 15 minutes, where Android lets the app run that often.
 */
object Visit {
    private const val OWNER = "visit"

    /** Android gives the alarm's receiver a minute. */
    private const val LONGEST_MS = 45_000L

    /** Starts one, for the alarm set for [scheduledAt]; [done] hears when it is over. */
    fun start(context: Context, scheduledAt: Long, done: () -> Unit) {
        val wake = Wakelocks.hold(context, "visit", LONGEST_MS + 5_000)
        val began = SystemClock.elapsedRealtime()
        Kinfold.scope.launch {
            var state = "failed"
            try {
                state = withTimeoutOrNull(LONGEST_MS) { visit(context) } ?: "out_of_time"
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Kinfold.log.write("failed", "what" to "visiting the server", "error" to Kinfold.describe(e))
            } finally {
                Connection.release(OWNER)
                Kinfold.log.write(
                    "visit",
                    "state" to state,
                    "late_ms" to (if (scheduledAt > 0) began - scheduledAt else null),
                    "took_ms" to SystemClock.elapsedRealtime() - began,
                    *Probes.state(context),
                )
                Wakelocks.release(wake)
                done()
            }
        }
    }

    private suspend fun visit(context: Context): String {
        if (Kinfold.loadClient()?.circles().isNullOrEmpty()) {
            Watchdog.cancel(context)
            return "no_family"
        }
        Watchdog.forVisits(context)
        Connection.acquire(OWNER)
        Connection.caughtUp.first { it }
        Kinfold.home.finishVisit()
        return "done"
    }
}
