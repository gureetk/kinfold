// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.CrashDetection
import ca.gureet.kinfold.core.app.JoltDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/**
 * What drive detection needs from the phone besides its fixes (core `Drives`): whether the screen
 * is unlocked, all the time sharing runs, since a phone already unlocked when a drive starts is in
 * use; and only while a drive is under way, the motion sensor's jolts, for hard braking and quick
 * starts, and a tick each minute, so that a drive ends once the phone stops moving and its fixes
 * stop. Between drives the motion sensor is off.
 *
 * The motion sensor doesn't wake a phone that sleeps, and a phone in a pocket sleeps between two
 * fixes: a hard brake then, or an impact, would be lost. So while someone counts on it, for crash
 * detection or for drives that go to the family, the phone is kept awake ([Sensing.awake]), for
 * [AWAKE_MS] after each fix: that covers the question and the countdown that follow an impact, and
 * ends by itself when no fix comes any more.
 */
class Driving(private val context: Context, private val scope: CoroutineScope) : SensorEventListener {
    private val sensors = context.getSystemService(SensorManager::class.java)
    private val detector = JoltDetector()

    /** Gravity as the gravity sensor last gave it, in m/s²; jolts are measured across it. */
    private var gravity: FloatArray? = null

    /** How the motion sensor is read now; null while it is off. */
    private var sensing: Sensing? = null
    private var awake: PowerManager.WakeLock? = null
    private var ticking: Job? = null
    private var stopped = false

    /** The motion sensor's readings since the last tick, for the log. */
    private val readings = AtomicInteger()

    private val screen = object : BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            val unlocked = when (intent.action) {
                Intent.ACTION_USER_PRESENT -> true
                Intent.ACTION_SCREEN_OFF -> false
                // With no lock screen set, the screen coming on is the phone in use.
                Intent.ACTION_SCREEN_ON -> unlockedNow()
                else -> return
            }
            scope.launch { Kinfold.family.drives.screen(unlocked) }
        }
    }

    fun start() {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(screen, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            context.registerReceiver(screen, filter)
        }
        val unlocked = unlockedNow()
        scope.launch {
            Kinfold.family.drives.screen(unlocked)
            // A choice made during a drive counts from then on.
            Kinfold.family.ui.map { it.crashDetection to it.driveSharing.share }.distinctUntilChanged().collect { changed() }
        }
    }

    @Synchronized
    fun stop() {
        stopped = true
        try {
            context.unregisterReceiver(screen)
        } catch (_: IllegalArgumentException) {
            // Never registered: start didn't run.
        }
        listen(null)
        ticking?.cancel()
    }

    /** After each fix, and when a choice changes: listens to the motion sensor and ticks only while a drive is under way. */
    @Synchronized
    fun changed() {
        if (stopped) return
        val driving = Kinfold.family.drives.driving
        listen(if (driving) Sensing.of(Kinfold.family.crashes.enabled, Kinfold.family.ui.value.driveSharing.share) else null)
        if (driving && ticking?.isActive != true) {
            ticking = scope.launch {
                while (isActive && Kinfold.family.drives.driving) {
                    val from = SystemClock.elapsedRealtime()
                    readings.set(0)
                    delay(TICK_MS)
                    // Fewer than the sensor was asked for say that the phone slept.
                    Kinfold.log.write("drive", "readings" to readings.get(), "ms" to SystemClock.elapsedRealtime() - from)
                    Kinfold.family.drives.tick()
                }
                changed()
            }
        }
    }

    /** Reads the motion sensor as [to] says, or not at all, and keeps the phone awake for it from now on, or lets it sleep. */
    private fun listen(to: Sensing?) {
        val s = sensors ?: return
        // Phones without both still find drives; they only count no jolts.
        val linear = s.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION) ?: return
        val down = s.getDefaultSensor(Sensor.TYPE_GRAVITY) ?: return
        if (to != sensing) {
            if (sensing != null) s.unregisterListener(this)
            if (to != null) {
                s.registerListener(this, down, to.everyUs)
                s.registerListener(this, linear, to.everyUs)
            } else {
                gravity = null
            }
            sensing = to
            Kinfold.log.write("drive", "sensor" to (if (to != null) "on" else "off"), "every_ms" to to?.let { it.everyUs / 1_000 }, "awake" to to?.awake)
        }
        if (to?.awake == true) {
            val lock = awake ?: Wakelocks.make(context, "drive").also { awake = it }
            lock.acquire(AWAKE_MS)
        } else {
            awake?.let { Wakelocks.release(it) }
        }
    }

    override fun onSensorChanged(event: SensorEvent) {
        when (event.sensor.type) {
            Sensor.TYPE_GRAVITY -> gravity = event.values.copyOf()
            Sensor.TYPE_LINEAR_ACCELERATION -> {
                readings.incrementAndGet()
                val v = event.values
                if (CrashDetection.magnitudeMg(v[0] / G_MG, v[1] / G_MG, v[2] / G_MG) >= CrashDetection.IMPACT_MG && Kinfold.family.crashes.enabled) {
                    scope.launch { Kinfold.family.crashes.impact() }
                }
                val g = gravity ?: return
                val mg = JoltDetector.horizontalMg(
                    v[0] / G_MG, v[1] / G_MG, v[2] / G_MG,
                    g[0] / G_MG, g[1] / G_MG, g[2] / G_MG,
                )
                if (detector.sample(event.timestamp / 1_000_000, mg)) scope.launch { Kinfold.family.drives.jolt() }
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) {}

    private fun unlockedNow(): Boolean {
        val power = context.getSystemService(PowerManager::class.java)
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        return power?.isInteractive == true && keyguard?.isKeyguardLocked != true
    }

    private companion object {
        const val TICK_MS = 60_000L

        /** How long after a fix the phone stays awake: a fix, an impact 15 s later, 30 s to see whether the car stopped, 30 s to answer, and some to spare. */
        const val AWAKE_MS = 2 * 60_000L

        /** m/s² in one thousandth of g ([SensorManager.STANDARD_GRAVITY]). */
        const val G_MG = 9.80665 / 1_000.0
    }
}

/** How the motion sensor is read during a drive: every [everyUs] microseconds, with the phone kept [awake] for it or not. */
internal data class Sensing(val everyUs: Int, val awake: Boolean) {
    companion object {
        /** 20 readings a second: a jolt the core counts lasts at least 400 ms. */
        const val JOLTS_US = 50_000

        /** 50 a second: an impact lasts a tenth of a second or so. */
        const val IMPACTS_US = 20_000

        /**
         * With crash detection on ([crashes]), or drives that go to the family ([shared]), nothing
         * may be missed. A drive that only its own driver sees counts what the phone feels while
         * it is awake anyway.
         */
        fun of(crashes: Boolean, shared: Boolean) = Sensing(if (crashes) IMPACTS_US else JOLTS_US, crashes || shared)
    }
}
