// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Seen
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.math.max
import kotlin.math.roundToLong

/**
 * Where the phone is now, for a check-in or an SOS: a recent fix the phone already has, or a new
 * one, from Android's own location service (never Google Play services). The log gets how old and
 * how accurate the fix was, never where.
 */
object Here {
    /** A fix this recent and accurate is used as it is. */
    const val GOOD_AGE_MS = 60_000L
    private const val GOOD_ACC_M = 50f

    /**
     * The phone's position as a [Seen] by trusted time: a fresh fix if one comes within
     * [timeoutMs], otherwise the newest the phone has that is at most [maxAgeMs] old, or null.
     * Null too without location permission or with location off.
     */
    suspend fun seen(context: Context, timeoutMs: Long, maxAgeMs: Long): Seen? {
        if (!allowed(context)) {
            Kinfold.log.write("here", "state" to "no_permission")
            return null
        }
        val lm = context.getSystemService(LocationManager::class.java)
        val known = newestKnown(lm)
        val location = if (known != null && ageMs(known) <= GOOD_AGE_MS && known.hasAccuracy() && known.accuracy <= GOOD_ACC_M) {
            known
        } else {
            fresh(lm, timeoutMs) ?: known?.takeIf { ageMs(it) <= maxAgeMs }
        }
        if (location == null) {
            Kinfold.log.write("here", "state" to "none", "location_on" to lm.isLocationEnabled)
            return null
        }
        return seen(context, location)
    }

    /** The newest position the phone has already, however old, without waiting for one; null if it has none, or the app may not have it. */
    fun known(context: Context): Seen? {
        if (!allowed(context)) {
            Kinfold.log.write("here", "state" to "no_permission")
            return null
        }
        return newestKnown(context.getSystemService(LocationManager::class.java))?.let { seen(context, it) }
    }

    private fun seen(context: Context, location: Location): Seen {
        val age = ageMs(location)
        Kinfold.log.write("here", "state" to "found", "age_ms" to age, "acc_m" to (if (location.hasAccuracy()) location.accuracy.roundToLong() else null), "provider" to location.provider)
        val b = Probes.battery(context)
        return Seen(
            ts = Kinfold.now().toLong() - age,
            latE7 = (location.latitude * 1e7).roundToLong(),
            lonE7 = (location.longitude * 1e7).roundToLong(),
            accM = if (location.hasAccuracy()) max(1L, location.accuracy.roundToLong()) else 1_000L,
            bat = b.pct.toLong(),
            charging = b.charging,
            act = null,
        )
    }

    fun allowed(context: Context): Boolean =
        context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
            context.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED

    private fun ageMs(l: Location): Long = max(0L, (SystemClock.elapsedRealtimeNanos() - l.elapsedRealtimeNanos) / 1_000_000)

    private fun providers(lm: LocationManager): List<String> {
        val fused = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && lm.hasProvider(LocationManager.FUSED_PROVIDER)
        val all = if (fused) listOf(LocationManager.FUSED_PROVIDER, LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER) else listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)
        return all.filter { lm.allProviders.contains(it) && lm.isProviderEnabled(it) }
    }

    @SuppressLint("MissingPermission") // checked in seen()
    private fun newestKnown(lm: LocationManager): Location? =
        providers(lm).mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }.maxByOrNull { it.elapsedRealtimeNanos }

    /** The first fix from any enabled provider within [timeoutMs]. */
    @SuppressLint("MissingPermission") // checked in seen()
    private suspend fun fresh(lm: LocationManager, timeoutMs: Long): Location? {
        val wanted = providers(lm)
        if (wanted.isEmpty()) return null
        val first = CompletableDeferred<Location>()
        val listener = object : LocationListener {
            override fun onLocationChanged(location: Location) {
                first.complete(location)
            }

            // Before Android 11 these have no default, so they must be here.
            @Deprecated("Android stopped calling it in version 10")
            override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}

            override fun onProviderEnabled(provider: String) {}

            override fun onProviderDisabled(provider: String) {}
        }
        // The listener runs on the main thread's looper; asking and stopping work from any thread.
        return try {
            for (p in wanted) lm.requestLocationUpdates(p, 1_000L, 0f, listener, Looper.getMainLooper())
            withTimeoutOrNull(timeoutMs) { first.await() }
        } finally {
            lm.removeUpdates(listener)
        }
    }
}
