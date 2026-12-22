// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.Storage

/**
 * What [Family] needs from the app it runs in: the device's client, a place for its sealed
 * records, the person's choice on silence watches, the log, and the time.
 */
interface FamilyHost {
    /** The device's client, loaded when first needed; null before the phone is set up. */
    suspend fun client(): Client?

    /** Whether a device has been set up on this phone. */
    fun hasDevice(): Boolean

    /** Where the family's records go, as `app-family`. The app seals what it keeps there: it holds names and positions. */
    val storage: Storage

    /** The name this phone gives itself in a profile's device list, such as its make and model. */
    fun deviceName(): String

    /**
     * Whether the person agreed that the circle's other adults may be told when this phone goes
     * quiet (PROTOCOL.md §14.1): null until they have answered.
     */
    var watchConsent: Boolean?

    /** Writes one line to the app's log ([LogLines]): never a coordinate, a key, a name or an address. */
    fun log(event: String, fields: List<Pair<String, Any?>>)

    /** Trusted time in milliseconds (PROTOCOL.md §8.4), or the phone's clock before there is a client. */
    fun now(): ULong

    /** [ms], a time today or lately, as the phone shows a time of day. */
    fun timeOfDay(ms: Long): String

    /** Whether the app is on the screen now ([Platform.inFront]). */
    fun inFront(): Boolean = true
}

/** What [FamilyEvents] asks the app to do. Plain calls, so that an app in any language can make them. */
interface FamilyHooks {
    /** Whether the phone shares its location now: a live-view request is honoured only then (§8.2). */
    fun sharing(): Boolean

    /** Frequent updates for [forMs] milliseconds, one every [everyMs]: for someone who looks on ([Motion.LIVE_UPLOAD_MS]), or a safe walk that runs late ([Motion.LATE_UPLOAD_MS]). */
    fun live(forMs: Long, everyMs: Long)

    /** Shows an alert that a phone this account watches has gone quiet (§14.1); [id] tells one phone's alert from another's. */
    fun silenceAlert(id: Int, title: String, text: String)

    /**
     * Shows [alert] as a notification: an SOS, its end, a check-in or a low battery. An SOS is
     * [AlertKind.urgent], and should reach the person through silent modes where the phone allows.
     * Alerts that replace each other's notification share an [Alert.tag]. The silence alert has its
     * own hook, [silenceAlert].
     */
    fun alert(alert: Alert) {}

    /**
     * An alert that needs no sound of its own: old news, which the list has, or a message of the
     * chat that came together with others that did ring. An app may leave it out, or show it silently.
     */
    fun quiet(alert: Alert) {}

    /** Someone is waiting on this phone's invite: [name] is the name they gave. */
    fun joinRequest(name: String)

    /**
     * This phone's SOS started, by its person or by crash detection ([CrashDetection]), or with
     * [on] false is over: ended by them, or gone with the family they left. While it is on the app
     * keeps the location engine live, sharing or not, and hands on the first new position at once
     * ([Family.sosFix]), since the SOS doesn't wait for one.
     */
    fun sos(on: Boolean) {}

    /**
     * Whether the app shows each alert it is given. A process that opens one push shows one alert
     * at most, or none: the family then keeps them for the next push to say ([wordsFor]).
     */
    val showsEach: Boolean get() = true

    /** The stream to the server opened, closed or failed (API.md §7). */
    fun stream(change: StreamChange)

    /** The phone has everything the server held for it, and has handled it: what a visit waits for ([finishVisit]). */
    fun caughtUp() {}
}
