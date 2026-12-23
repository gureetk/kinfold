// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.content.Context
import android.location.Location
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Battery
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.Fix
import ca.gureet.kinfold.core.app.FixDetails
import ca.gureet.kinfold.core.app.Step
import ca.gureet.kinfold.core.app.activityOf
import ca.gureet.kinfold.core.app.driveFix
import ca.gureet.kinfold.core.app.phoneSettings
import ca.gureet.kinfold.core.app.sendFix
import ca.gureet.kinfold.core.app.sendHeartbeat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.TimeZone
import kotlin.math.roundToLong

/**
 * What runs while this phone's position goes up, for sharing or an SOS: uploads of the fixes that
 * [Locator] and [Motion][ca.gureet.kinfold.core.app.Motion] decide on, drives, the person's own safe
 * walk, the settings that keep sharing from working as it should, and a heartbeat when nothing else
 * has gone up for a while. [SharingService] keeps one only while it is there for that: without one
 * the phone doesn't look for where it is. [onChange] hears that the notification has something new
 * to say. Everything it does goes to the log as times, delays and states, never positions.
 */
class Sharer(private val context: Context, parent: CoroutineScope, private val onChange: () -> Unit) {
    private val scope = CoroutineScope(parent.coroutineContext + SupervisorJob(parent.coroutineContext[Job]))
    private val log get() = Kinfold.log
    private val watcher = Probes.Watcher(context) { why -> scope.launch { settings(why) } }
    private val driving = Driving(context, scope)
    private var walkTicks: Job? = null

    /** The location engine. */
    val locator = Locator(context, ::onFix)

    /** When the phone last uploaded anything, in elapsed time; 0 before it has. */
    @Volatile
    var sentMs = 0L
        private set

    /** When the last fix came, in elapsed time; 0 before one has. */
    @Volatile
    var fixMs = 0L
        private set

    fun start() {
        driving.start()
        walks()
        locator.start()
        if (Kinfold.sosActive) locator.liveUntilEnded(Family.SOS_LASTS_MS)
        scope.launch { settings("start") }
    }

    fun stop() {
        locator.stop()
        watcher.close()
        driving.stop()
        scope.cancel()
    }

    /** The watchdog's visit: a heartbeat if the family is due one, and an end to live updates whose time is up. */
    suspend fun keepalive() {
        if (sentMs == 0L || Kinfold.family.teens.heartbeatDue(SystemClock.elapsedRealtime() - sentMs)) heartbeat("quiet")
        locator.tick()
    }

    /**
     * Reads the settings that keep sharing from working as it should (PROTOCOL.md §8.4), for the
     * heartbeats; the family hears at once of each that has just come on.
     */
    private suspend fun settings(why: String) {
        log.write("settings", "why" to why)
        Kinfold.home.phoneSettings(Health.flags(context), TimeZone.getDefault().id, Connection.via())
    }

    private fun onFix(fix: Fix, step: Step, location: Location) {
        fixMs = SystemClock.elapsedRealtime()
        log.write(
            "fix",
            "age_ms" to fixMs - fix.atMs,
            "acc_m" to fix.accM,
            "spd_cms" to fix.spdCms,
            "moved_m" to step.movedM,
            "provider" to location.provider,
            "mode" to step.mode.name.lowercase(),
            "upload" to step.upload,
        )
        if (step.upload) upload(fix, step, location)
        // Every fix, uploaded or not, goes to drive detection.
        scope.launch {
            Kinfold.home.driveFix(fix, step.mode, SystemClock.elapsedRealtime(), Locator.isMock(location))
            driving.changed()
        }
        onChange()
    }

    /**
     * During the person's own safe walk: the engine never stops, and the core checks each minute,
     * so that a walk past its end asks the person and goes live (core `Walks`).
     */
    private fun walks() {
        scope.launch {
            Kinfold.family.ui.map { it.myWalk != null }.distinctUntilChanged().collect { on ->
                locator.walking(on)
                walkTicks?.cancel()
                if (on) {
                    walkTicks = scope.launch {
                        while (isActive) {
                            delay(60_000)
                            Kinfold.family.walks.tick()
                        }
                    }
                }
            }
        }
    }

    private fun upload(fix: Fix, step: Step, location: Location) {
        val wake = Wakelocks.hold(context, "upload", 30_000)
        scope.launch {
            try {
                val b = Probes.battery(context)
                val details = FixDetails(
                    if (location.hasBearing()) location.bearing.roundToLong() else null,
                    Battery(b.pct, b.charging),
                    activityOf(step.mode, fix.spdCms),
                    Locator.isMock(location),
                )
                if (Kinfold.home.sendFix(fix, step.prev, SystemClock.elapsedRealtime(), details, Connection.via())) {
                    sentMs = SystemClock.elapsedRealtime()
                } else {
                    locator.giveBack(fix, step)
                }
            } finally {
                Wakelocks.release(wake)
            }
        }
    }

    private suspend fun heartbeat(why: String) {
        // A permission taken away ends the process, so a restarted service finds it here.
        settings("heartbeat")
        val b = Probes.battery(context)
        if (Kinfold.home.sendHeartbeat(Battery(b.pct, b.charging), why, Connection.via())) sentMs = SystemClock.elapsedRealtime()
    }
}
