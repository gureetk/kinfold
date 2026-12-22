// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.share

import android.Manifest
import android.app.ActivityManager
import android.app.NotificationManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import android.os.PowerManager
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.HearingWords
import ca.gureet.kinfold.core.app.PhoneFlag

/**
 * Sharing health (plan §17): every permission and setting that sharing depends on, each green or
 * red, with what to do about a red one.
 */
object Health {
    enum class Fix { LOCATION_SETTINGS, LOCATION, BACKGROUND_LOCATION, NOTIFICATIONS, BATTERY, APP_INFO, SHARING, SOS_ALERTS }

    /** One row: whether it's as sharing needs, and what tapping it does when it isn't. */
    class Check(val title: String, val ok: Boolean, val detail: String, val fix: Fix?, val warningOnly: Boolean = false)

    fun checks(context: Context): List<Check> {
        val lm = context.getSystemService(LocationManager::class.java)
        val pm = context.getSystemService(PowerManager::class.java)
        val am = context.getSystemService(ActivityManager::class.java)
        val nm = context.getSystemService(NotificationManager::class.java)
        val fine = granted(context, Manifest.permission.ACCESS_FINE_LOCATION)
        val coarse = granted(context, Manifest.permission.ACCESS_COARSE_LOCATION)
        val always = granted(context, Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        val notifications = (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || granted(context, Manifest.permission.POST_NOTIFICATIONS)) && nm.areNotificationsEnabled()
        val bucket = context.getSystemService(UsageStatsManager::class.java).appStandbyBucket
        val samsung = Build.MANUFACTURER.equals("samsung", ignoreCase = true)
        return listOf(
            Check("Location is on", lm.isLocationEnabled, if (lm.isLocationEnabled) "The phone's location services are on." else "Turn on location in the phone's settings.", Fix.LOCATION_SETTINGS),
            Check(
                "Precise location",
                fine,
                when {
                    fine -> "Kinfold may use your precise location."
                    coarse -> "Kinfold has approximate location only. Allow precise location."
                    else -> "Kinfold may not use your location yet."
                },
                Fix.LOCATION,
            ),
            Check(
                "Location all the time",
                always,
                if (always) "Sharing works with the app closed." else "In the next screen, choose Allow all the time, so sharing works with the app closed.",
                if (fine || coarse) Fix.BACKGROUND_LOCATION else Fix.LOCATION,
            ),
            Check("Notifications", notifications, if (notifications) "Kinfold can tell you when a family member's phone goes quiet." else "Allow notifications, so Kinfold can show that it's sharing and tell you about your family.", Fix.NOTIFICATIONS),
            Check(
                "Battery optimization off",
                pm.isIgnoringBatteryOptimizations(context.packageName),
                "Android lets an app that is not optimized keep its connection in deep sleep, and restart sharing if it was stopped.",
                Fix.BATTERY,
            ),
            Check(
                "Background activity allowed",
                !am.isBackgroundRestricted && bucket < UsageStatsManager.STANDBY_BUCKET_RESTRICTED,
                if (samsung) {
                    "In App info › Battery, choose Unrestricted. On Samsung phones also check that Kinfold isn't under Settings › Battery › Background usage limits as a sleeping app."
                } else {
                    "In App info › Battery, choose Unrestricted."
                },
                Fix.APP_INFO,
            ),
            Check("Sharing is on", Kinfold.sharing && SharingService.sharing, if (Kinfold.sharing) SharingService.status else "Sharing is off: your family doesn't see where you are.", Fix.SHARING),
            Check("Connected to your server", Connection.connected.value, if (Connection.connected.value) "Updates go to your family as they happen." else "Not connected right now. Kinfold keeps trying.", null),
            Check(
                "SOS alerts sound in Do Not Disturb",
                notifications && Notifications.sosBreaksThrough(context),
                if (notifications && Notifications.sosBreaksThrough(context)) {
                    "An SOS from your family sounds like an alarm, even in Do Not Disturb."
                } else {
                    "Do Not Disturb may silence an SOS from your family. Tap, then allow SOS alerts to override Do Not Disturb."
                },
                Fix.SOS_ALERTS,
                warningOnly = true,
            ),
            Check(
                "Battery saver off",
                !pm.isPowerSaveMode,
                if (pm.isPowerSaveMode) "Battery saver may delay updates." else "Battery saver is off.",
                null,
                warningOnly = true,
            ),
        )
    }

    /**
     * The settings that keep sharing from working as it should, as heartbeats name them
     * (PROTOCOL.md §8.4): Location off, no location all the time, approximate location only,
     * background activity restricted, battery saver on.
     */
    fun flags(context: Context): Set<PhoneFlag> {
        val lm = context.getSystemService(LocationManager::class.java)
        val pm = context.getSystemService(PowerManager::class.java)
        val am = context.getSystemService(ActivityManager::class.java)
        val fine = granted(context, Manifest.permission.ACCESS_FINE_LOCATION)
        val coarse = granted(context, Manifest.permission.ACCESS_COARSE_LOCATION)
        val always = granted(context, Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        val bucket = context.getSystemService(UsageStatsManager::class.java).appStandbyBucket
        return buildSet {
            if (!lm.isLocationEnabled) add(PhoneFlag.LOC_OFF)
            if (!(fine || coarse) || !always) add(PhoneFlag.PERM_LOW)
            if (coarse && !fine) add(PhoneFlag.PRECISE_OFF)
            if (am.isBackgroundRestricted || bucket >= UsageStatsManager.STANDBY_BUCKET_RESTRICTED) add(PhoneFlag.BG_OFF)
            if (pm.isPowerSaveMode) add(PhoneFlag.SAVER)
        }
    }

    /**
     * What this phone hears of while its person doesn't share and Kinfold is closed: everything at
     * once if they chose to stay connected; otherwise what a [Visit] finds, if Android lets the
     * app make them.
     */
    fun hearing(context: Context): String {
        val am = context.getSystemService(ActivityManager::class.java)
        val free = context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName) && !am.isBackgroundRestricted
        return when {
            Kinfold.stayConnected == true -> if (free) HearingWords.CONNECTED else HearingWords.CONNECTED_LIGHTLY
            free -> HearingWords.VISITS
            else -> HearingWords.ONLY_OPEN
        }
    }

    /** Whether Android lets Kinfold find where the phone is at all, roughly or exactly. */
    fun mayLocate(context: Context): Boolean =
        granted(context, Manifest.permission.ACCESS_FINE_LOCATION) || granted(context, Manifest.permission.ACCESS_COARSE_LOCATION)

    /** Whether every check that matters is green. */
    fun allGood(context: Context): Boolean = checks(context).all { it.ok || it.warningOnly }

    private fun granted(context: Context, permission: String): Boolean = context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
}
