// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.app.Notification
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.store.Erase
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What the foreground service is there for, by what the person chose and what their family is owed. */
enum class Duty {
    /** The person shares, or has an SOS on: the phone's position goes up. */
    SHARE,

    /** An SOS ended while sharing is off, and the family hasn't been told yet. */
    TELL,

    /** The person doesn't share, and chose to stay connected, so that an SOS or a message still rings at once. */
    LISTEN,
    ;

    companion object {
        /** What it is there for now; null when it needn't run, and [Visit] does what is left. */
        fun now(): Duty? = when {
            Kinfold.sharing || Kinfold.sosActive -> SHARE
            Kinfold.family.owed.sosEnd -> TELL
            Kinfold.stayConnected == true -> LISTEN
            else -> null
        }
    }
}

/**
 * The foreground service that keeps the app going with its screen closed. While it runs, the
 * connection to the server stays open (API.md §7), so the family's alerts and messages ring at once.
 * Sharing, or an SOS, makes it a service of type `location`, with a [Sharer] that uploads where the
 * phone is; for anything else ([Duty]) it is of type `specialUse` and never looks for that. Its
 * notification tells the person which of the two it is. [Watchdog] wakes it every 15 minutes, or as
 * often as a teen's silence time needs, and starts it again if it was stopped.
 */
class SharingService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val log get() = Kinfold.log

    /** What it is in the foreground for. Written on the main thread. */
    @Volatile
    private var duty: Duty? = null

    /** Whether Android has it down as a location service, which lets it find where the phone is with the app closed. */
    private var located = false

    @Volatile
    private var sharer: Sharer? = null

    /** The device's client is loaded: before that there is nothing to share, or to stay connected to. */
    private var ready = false

    /** Done once it runs as [settle] says, which the first visit of the watchdog waits for. */
    private val settled = CompletableDeferred<Unit>()
    private var lastStart = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (Kinfold.keysGone) {
            stopSelf()
            return START_NOT_STICKY
        }
        // A null intent means Android restarted the service after ending the process.
        val why = intent?.getStringExtra(WHY) ?: "restarted by Android"
        val first = instance == null
        instance = this
        lastStart = startId
        // Android wants every service it was asked to start in the foreground, one with nothing left to do too.
        if (!foreground(Duty.now() ?: Duty.LISTEN)) return START_NOT_STICKY
        log.write("service", "state" to if (first) "start" else "running", "why" to why, "for" to duty?.name?.lowercase())
        if (first) scope.launch { run() } else settle()
        if (why == KEEPALIVE) scope.launch { keepalive(intent?.getLongExtra(AT, 0L) ?: 0L) }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        log.write("service", "state" to "task_removed")
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        log.write("service", "state" to "stop")
        instance = null
        sharer?.stop()
        // Not here, on the main thread, which would wait for the disk; and not in the service's own
        // scope, which ends below.
        val wake = Wakelocks.hold(this, "save", 10_000)
        Kinfold.scope.launch {
            try {
                // A phone erasing itself keeps nothing more.
                if (!Erase.begun) Kinfold.family.flush()
            } catch (e: Exception) {
                log.write("failed", "what" to "saving as sharing stops", "error" to Kinfold.describe(e))
            } finally {
                Wakelocks.release(wake)
            }
        }
        Connection.release(OWNER)
        scope.cancel()
        super.onDestroy()
    }

    /** Puts the service in the foreground for [duty]; false, and the service stopped, if Android refuses. */
    private fun foreground(duty: Duty): Boolean {
        this.duty = duty
        // Without location permission Android 14 and later refuse a location service. As another kind
        // it still tells the family what is wrong with the phone's settings, and hears from them.
        located = duty == Duty.SHARE
        if (located && foreground(ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION)) return true
        located = false
        if (foreground(if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0)) return true
        stopSelf()
        return false
    }

    private fun foreground(type: Int): Boolean = try {
        startForeground(notificationId(), notification(), type)
        true
    } catch (e: Exception) {
        log.write("service", "state" to "refused", "type" to type, "error" to Kinfold.describe(e))
        false
    }

    private suspend fun run() {
        if (Kinfold.loadClient() == null) {
            log.write("service", "state" to "not_set_up")
            stopSelf()
            return
        }
        val sos = Kinfold.family.sosOn()
        if (Kinfold.sosActive != sos) {
            log.write("service", "state" to "sos_mark", "on" to sos)
            Kinfold.sosActive = sos
        }
        Connection.acquire(OWNER)
        Kinfold.family.refresh()
        // As often as a teen's silence time needs from the first visit, not only from the second.
        Watchdog.every(this, Kinfold.family.teens.keepaliveEveryMs())
        log.write("state", *Probes.state(this))
        withContext(Dispatchers.Main) {
            ready = true
            settle()
            settled.complete(Unit)
            // What it is there for may end when the family has been told that an SOS ended, or when
            // the phone leaves the family.
            Kinfold.family.ui.map { it.mySosEndOwed to (it.circleId == null) }.distinctUntilChanged().collect { settle() }
        }
    }

    /** Goes by what the service is there for now. On the main thread, whenever that may have changed. */
    private fun settle() {
        if (!ready || instance !== this) return
        // A phone in no family has nothing to hear.
        val alone = Kinfold.family.ui.value.circleId == null
        val now = Duty.now().takeUnless { alone && it == Duty.LISTEN }
        if (now != duty) log.write("service", "state" to "now", "for" to (now?.name?.lowercase() ?: "nothing"))
        val s = sharer
        if (now != Duty.SHARE && s != null) {
            s.stop()
            sharer = null
        }
        if (now == null) {
            if (alone) Watchdog.cancel(this)
            // Not if it was asked to start again in the meantime: then it goes by that.
            stopSelfResult(lastStart)
            return
        }
        val before = located
        if (!foreground(now)) return
        if (now == Duty.SHARE && s == null) {
            sharer = Sharer(this, scope, ::update).also { it.start() }
        } else if (located && !before) {
            s?.locator?.start()
        }
        update()
    }

    /** The watchdog's visit: logs the phone's state, keeps the server hearing from the phone, and mends the stream. */
    private suspend fun keepalive(scheduledAt: Long) {
        val wake = Wakelocks.hold(this, "keepalive", 60_000)
        try {
            settled.await()
            val now = SystemClock.elapsedRealtime()
            val down = Connection.downSinceMs
            val sent = sharer?.sentMs ?: 0L
            val fix = sharer?.fixMs ?: 0L
            log.write(
                "keepalive",
                "for" to duty?.name?.lowercase(),
                "late_ms" to (if (scheduledAt > 0) now - scheduledAt else null),
                "stream" to Connection.connected.value,
                "down_ms" to (if (down != 0L) now - down else null),
                "since_sent_ms" to (if (sent != 0L) now - sent else null),
                "since_fix_ms" to (if (fix != 0L) now - fix else null),
                "mode" to sharer?.locator?.mode?.name?.lowercase(),
                *Probes.state(this),
            )
            if (Kinfold.loadClient()?.circles()?.firstOrNull() == null) return
            // A teen's silence time may need the watchdog more often than every 15 minutes.
            Watchdog.every(this, Kinfold.family.teens.keepaliveEveryMs())
            sharer?.keepalive()
            if (!Connection.connected.value && down != 0L && now - down >= STREAM_STUCK_MS) Connection.restart("down too long")
            Kinfold.family.maintain("keepalive")
            Kinfold.family.flush()
            update()
        } finally {
            Wakelocks.release(wake)
        }
    }

    /** The notification's line, and the screen's. */
    private fun update() {
        // On the main thread, as onDestroy is, so that no notification stays behind the service.
        scope.launch(Dispatchers.Main.immediate) {
            if (instance !== this@SharingService) return@launch
            val now = SystemClock.elapsedRealtime()
            fun ago(ms: Long): String = when {
                ms == 0L -> "never"
                now - ms < 60_000 -> "just now"
                else -> "${(now - ms) / 60_000} min ago"
            }
            status = (if (Connection.connected.value) "Connected" else "Connecting") + " · last update sent " + ago(sharer?.sentMs ?: 0L)
            getSystemService(NotificationManager::class.java).notify(notificationId(), notification())
        }
    }

    private fun notificationId(): Int = if (duty == Duty.LISTEN) Notifications.CONNECTED_ID else Notifications.SHARING_ID

    private fun notification(): Notification {
        val ui = Kinfold.family.ui.value
        // The family's name stays out of it while the person hides names in notifications.
        val circle = ui.circleName.takeUnless { ui.hideNames }
        return when (duty) {
            Duty.LISTEN -> Notifications.connected(this, circle, Connection.connected.value)
            Duty.TELL -> Notifications.telling(this, Connection.connected.value)
            else -> Notifications.sharing(this, circle, Kinfold.family.precision(), Kinfold.sosActive, blind = !located || !Health.mayLocate(this), status)
        }
    }

    companion object {
        const val WHY = "why"
        const val AT = "at"
        const val KEEPALIVE = "keepalive"
        private const val OWNER = "service"

        /** A stream down this long is started again, which resets its backoff. */
        const val STREAM_STUCK_MS = 10 * 60_000L

        @Volatile
        private var instance: SharingService? = null

        /** Whether this phone's position goes up now, for sharing or an SOS. */
        val sharing: Boolean get() = instance?.sharer != null

        /** What the screen shows of sharing. */
        @Volatile
        var status: String = "Starting"
            private set

        /** Fixes every 5 seconds for [forMs], with an upload every [everyMs] ([Locator.live]). */
        fun live(forMs: Long, everyMs: Long) {
            val s = instance ?: return
            val sharer = s.sharer ?: return
            Wakelocks.hold(s, "live", forMs + 15_000)
            sharer.locator.live(forMs, everyMs)
        }

        /**
         * An SOS started or ended: live updates until it ends, with the service running for it
         * even while sharing is off; once it ends and the family has been told, the service goes
         * back to what it was there for before, if anything.
         */
        fun sos(context: Context, on: Boolean) {
            val locator = instance?.sharer?.locator
            Kinfold.log.write("service", "state" to if (on) "sos" else "sos_end", "running" to (locator != null), "sharing" to Kinfold.sharing)
            if (on) locator?.liveUntilEnded(Family.SOS_LASTS_MS) else locator?.endLive()
            settle(context, if (on) "sos" else "sos_end")
        }

        /** Shows the service's state again, after the stream changed. */
        fun show() {
            instance?.update()
        }

        /**
         * Puts the service right after anything it goes by changed ([Duty]), on the main thread:
         * started, there for something else, or stopped. [Watchdog] takes over from one that
         * needn't run. False if Android wouldn't let it start, as it may in the background.
         */
        fun settle(context: Context, why: String, at: Long = 0): Boolean {
            if (!Kinfold.isSetUp) return true
            Watchdog.ensure(context)
            val running = instance
            if (running != null && why != KEEPALIVE) {
                running.settle()
                return true
            }
            if (Duty.now() == null) return true
            return try {
                context.startForegroundService(Intent(context, SharingService::class.java).putExtra(WHY, why).putExtra(AT, at))
                true
            } catch (e: Exception) {
                Kinfold.log.write("service", "state" to "start_refused", "why" to why, "error" to Kinfold.describe(e))
                false
            }
        }

        /** Turns sharing on, from the app: the person chose to. */
        fun turnOn(context: Context) {
            Kinfold.sharing = true
            Kinfold.log.write("sharing", "on" to true)
            settle(context, "turned on in the app")
        }

        fun turnOff(context: Context) {
            Kinfold.sharing = false
            Kinfold.log.write("sharing", "on" to false)
            settle(context, "turned off in the app")
        }

        /** The person's answer on staying connected while they don't share, which this keeps. */
        fun stayConnected(context: Context, on: Boolean) {
            Kinfold.stayConnected = on
            Kinfold.log.write("stay_connected", "on" to on)
            settle(context, "stay connected")
        }
    }
}
