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
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.CrashDetection
import ca.gureet.kinfold.core.app.JoltDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * What drive detection needs from the phone besides its fixes (core `Drives`): whether the screen
 * is unlocked, all the time sharing runs, since a phone already unlocked when a drive starts is in
 * use; and only while a drive is under way, the motion sensor's jolts, for hard braking and quick
 * starts, and a tick each minute, so that a drive ends once the phone stops moving and its fixes
 * stop. Between drives the motion sensor is off.
 */
class Driving(private val context: Context, private val scope: CoroutineScope) : SensorEventListener {
    private val sensors = context.getSystemService(SensorManager::class.java)
    private val detector = JoltDetector()

    /** Gravity as the gravity sensor last gave it, in m/s²; jolts are measured across it. */
    private var gravity: FloatArray? = null
    private var listening = false
    private var ticking: Job? = null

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
            changed()
        }
    }

    fun stop() {
        try {
            context.unregisterReceiver(screen)
        } catch (_: IllegalArgumentException) {
            // Never registered: start didn't run.
        }
        listen(false)
        ticking?.cancel()
    }

    /** After each fix: listens to the motion sensor and ticks only while a drive is under way. */
    fun changed() {
        val driving = Kinfold.family.drives.driving
        listen(driving)
        if (driving && ticking?.isActive != true) {
            ticking = scope.launch {
                while (isActive && Kinfold.family.drives.driving) {
                    delay(TICK_MS)
                    Kinfold.family.drives.tick()
                }
                listen(false)
            }
        }
    }

    @Synchronized
    private fun listen(on: Boolean) {
        if (on == listening) return
        val s = sensors ?: return
        if (on) {
            // Phones without both still find drives; they only count no jolts.
            val linear = s.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION) ?: return
            val down = s.getDefaultSensor(Sensor.TYPE_GRAVITY) ?: return
            // Crash detection reads impacts, which last a tenth of a second or so: 50 readings a second.
            val every = if (Kinfold.family.crashes.enabled) CRASH_SAMPLE_US else SAMPLE_US
            s.registerListener(this, down, every)
            s.registerListener(this, linear, every)
            listening = true
            Kinfold.log.write("drive", "sensor" to "on", "crash" to (every == CRASH_SAMPLE_US))
        } else {
            s.unregisterListener(this)
            listening = false
            gravity = null
            Kinfold.log.write("drive", "sensor" to "off")
        }
    }

    override fun onSensorChanged(event: SensorEvent) {
        when (event.sensor.type) {
            Sensor.TYPE_GRAVITY -> gravity = event.values.copyOf()
            Sensor.TYPE_LINEAR_ACCELERATION -> {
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

        /** 20 readings a second: a jolt the core counts lasts at least 400 ms. */
        const val SAMPLE_US = 50_000

        /** 50 a second, with crash detection on. */
        const val CRASH_SAMPLE_US = 20_000

        /** m/s² in one thousandth of g ([SensorManager.STANDARD_GRAVITY]). */
        const val G_MG = 9.80665 / 1_000.0
    }
}
