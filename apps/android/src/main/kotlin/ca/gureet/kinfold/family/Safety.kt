// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.family

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.telephony.TelephonyManager
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Seen
import ca.gureet.kinfold.core.app.SosWords
import ca.gureet.kinfold.share.Here
import ca.gureet.kinfold.share.SharingService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

/**
 * Check-ins and SOS as the screens start them (PROTOCOL.md §8.2): where the phone is now, then the
 * core's [ca.gureet.kinfold.core.app.Family] sends it. An SOS also keeps the location engine live
 * until it ends, sharing or not, and the screen offers ways to reach people that don't depend on
 * the family's server: a text message and the phone's dialer.
 */
object Safety {
    enum class Outcome {
        /** The server has it. */
        SENT,

        /** The phone couldn't tell where it is. */
        NO_POSITION,

        /** It didn't reach the server; for an SOS, the next fix tries again. */
        NOT_SENT,
    }

    /** A check-in with an older position than this is refused: the family would be misled. */
    private const val CHECK_IN_MAX_AGE_MS = 10 * 60_000L

    suspend fun checkIn(context: Context, note: String?): Outcome {
        val seen = Here.seen(context, timeoutMs = 20_000, maxAgeMs = CHECK_IN_MAX_AGE_MS) ?: return Outcome.NO_POSITION
        return if (Kinfold.family.checkIn(seen, note)) Outcome.SENT else Outcome.NOT_SENT
    }

    /**
     * Starts an SOS from where the phone is now, or from the newest position it knows, however old:
     * the family is better told late than not at all. The location engine goes live until the SOS ends.
     */
    suspend fun startSos(context: Context): Outcome {
        val seen = Here.seen(context, timeoutMs = 15_000, maxAgeMs = Long.MAX_VALUE) ?: myLatest()
        if (seen == null) {
            Kinfold.log.write("sos", "state" to "no_position")
            return Outcome.NO_POSITION
        }
        Kinfold.sosActive = true
        withContext(Dispatchers.Main) { SharingService.sos(context, true) }
        return if (Kinfold.family.startSos(seen)) Outcome.SENT else Outcome.NOT_SENT
    }

    suspend fun endSos(context: Context): Boolean {
        val told = Kinfold.family.endSos()
        Kinfold.sosActive = false
        withContext(Dispatchers.Main) { SharingService.sos(context, false) }
        return told
    }

    /** This phone's own latest position, as the family's records hold it. */
    private fun myLatest(): Seen? = Kinfold.family.ui.value.myPosition

    /**
     * A text message with where the phone was last, to [numbers] (the person's emergency contacts)
     * or to recipients they choose: for people outside the family, and for when the family's server
     * can't be reached. Nothing is sent until the person sends it in their messaging app.
     */
    fun textIntent(seen: Seen?, numbers: List<String> = emptyList()): Intent {
        val body = if (seen == null) {
            "I need help. (Sent from Kinfold, which couldn't tell where I am.)"
        } else {
            val lat = String.format(Locale.ROOT, "%.5f", seen.latE7 / 1e7)
            val lon = String.format(Locale.ROOT, "%.5f", seen.lonE7 / 1e7)
            // The position goes after `#` only: a messaging app that fetches a preview of the link sends the map's site nothing of it.
            "I need help. I'm near $lat, $lon (within ${Kinfold.family.ui.value.units.distance(seen.accM)}) as of ${Kinfold.timeOfDay(seen.ts)}: " +
                "https://www.openstreetmap.org/#map=17/$lat/$lon"
        }
        // Numbers are only `+` and digits (EmergencyContacts.cleanNumber); messaging apps split recipients at `;`.
        return Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:" + numbers.joinToString(";"))).putExtra("sms_body", body)
    }

    /** A text message to [numbers], or to recipients the person chooses, that they are OK: for when the family can't be told that an SOS ended. */
    fun okIntent(numbers: List<String>): Intent =
        Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:" + numbers.joinToString(";"))).putExtra("sms_body", SosWords.OK_TEXT)

    /** The phone's dialer with [number] filled in, for the person to call. */
    fun callIntent(number: String): Intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(number)))

    /**
     * The phone's dialer with an emergency number filled in, for the person to call: 911 in Canada
     * and the United States, 112 elsewhere. Mobile phones treat both as emergency numbers wherever
     * they are (3GPP TS 22.101), so the familiar one is shown and neither fails abroad.
     */
    fun dialIntent(context: Context): Intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + emergencyNumber(context)))

    fun emergencyNumber(context: Context): String {
        val tm = context.getSystemService(TelephonyManager::class.java)
        val country = (tm?.networkCountryIso?.takeIf { it.isNotEmpty() } ?: tm?.simCountryIso ?: "").lowercase(Locale.ROOT)
        return if (country in NINE_ONE_ONE) "911" else "112"
    }

    /** Canada, the United States and its territories. */
    private val NINE_ONE_ONE = setOf("ca", "us", "pr", "vi", "gu", "as", "mp")
}
