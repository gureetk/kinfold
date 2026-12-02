// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes

/** What an alert is about (plan §10). [notifies] says whether the phone shows it as a notification, besides listing it. */
enum class AlertKind(val wire: String, val notifies: Boolean, val urgent: Boolean) {
    /** Someone started an SOS (PROTOCOL.md §8.2 `sos`). */
    SOS("sos", notifies = true, urgent = true),

    /** Someone ended their SOS. */
    SOS_ENDED("sos_end", notifies = true, urgent = false),

    /** Someone checked in (`checkin`). */
    CHECK_IN("checkin", notifies = true, urgent = false),

    /** Someone's phone is low on battery and not charging. */
    BATTERY("battery", notifies = true, urgent = false),

    /** A phone this account watches has gone quiet (§14.1). The app shows it through its own hook. */
    SILENCE("silence", notifies = true, urgent = true),

    /** Someone paused sharing, or went from exact to approximate (§8.4). Listed only. */
    PAUSED("paused", notifies = false, urgent = false),

    /** Someone shares exactly again. Listed only. */
    RESUMED("resumed", notifies = false, urgent = false),

    /** A share link this phone made was opened for the first time (§12). */
    LINK_OPENED("link_opened", notifies = true, urgent = false),

    /** A teen this person guards asks to pause or share approximately (§8.4 `pause_req`). */
    PAUSE_ASK("pause_ask", notifies = true, urgent = false),

    /** A guardian allowed or declined this teen's ask. */
    PAUSE_ANSWER("pause_answer", notifies = true, urgent = false),

    /** A teen's phone says it pauses or shares approximately when nothing allows it (§8.4). */
    TAMPER("tamper", notifies = true, urgent = true),

    /** A guardian's own check: a teen's phone has sent nothing for longer than their rules allow (§8.4). */
    QUIET("quiet", notifies = true, urgent = true),

    /** A teen's teen settings ended: they are an adult in the circle now (§6.5 `END_TEEN`, §6.6). */
    TEEN_ENDED("teen_ended", notifies = true, urgent = false),

    /** This phone is out of the family: someone removed it or its person (PROTOCOL.md §6.4), and it has forgotten the family. */
    OUT_OF_FAMILY("out", notifies = true, urgent = false),

    /** Someone joined, left or was removed, or became or stopped being an admin (§6.8). */
    FAMILY("family", notifies = true, urgent = false),

    /** A device or a recovery kit added to someone's account, or removed (§6.8). */
    DEVICE("device", notifies = true, urgent = false),

    /** Someone's identity key was replaced, so their safety code changed (§6.8, §11). */
    SAFETY_CODE("safety_code", notifies = true, urgent = false),

    /** An identity key that was replaced is someone's current key again (§6.8). */
    OLD_KEY("old_key", notifies = true, urgent = true),

    /** The circle's options changed: which kinds of device it allows (§16.7). */
    SETTINGS("settings", notifies = true, urgent = false),

    /** A teen's guardians or rules changed. */
    GUARDIANS("guardians", notifies = true, urgent = false),

    /** The circle's name changed. Listed only. */
    NAME("name", notifies = false, urgent = false),

    /** For admins: an entry the rules refused, or a new member whose terms didn't hold (§6.8). */
    REFUSED("refused", notifies = true, urgent = false),

    /** For admins: another device's state hash differs from this one's at the same head (§6.9). */
    DISAGREE("disagree", notifies = true, urgent = false),

    /** Someone arrived at one of the family's places or left it (§8.2 `evt`). */
    PLACE("place", notifies = true, urgent = false),

    /** Something wrong with the family's places: a change put back, a phone writing noise, or a server that may hold places back (§8.7). */
    PLACE_TROUBLE("place_trouble", notifies = true, urgent = false),
    ;

    companion object {
        fun of(wire: String): AlertKind? = entries.firstOrNull { it.wire == wire }
    }
}

/**
 * One line of the alerts list, kept on this phone only, in the sealed `app-family` file. [id]
 * increases with each alert; [tag] is the same for alerts that replace each other's notification,
 * such as one person's SOS and its end. [account] is the person it is about, if any.
 */
data class Alert(
    val id: Int,
    val kind: AlertKind,
    val account: Bytes?,
    /** When it arrived, by this phone's trusted time. */
    val at: Long,
    val title: String,
    val text: String,
) {
    val tag: String get() = kind.wire.removeSuffix("_end") + ":" + (account?.let { Base64Url.encode(it.toByteArray()) } ?: id.toString())

    internal fun encode(): Json = Json.Arr(
        listOf(
            Json.Num(id.toLong()),
            Json.Str(kind.wire),
            account?.let { Json.Str(Base64Url.encode(it.toByteArray())) } ?: Json.Null,
            Json.Num(at),
            Json.Str(title),
            Json.Str(text),
        ),
    )

    companion object {
        /** The most alerts kept, and for how long. */
        const val KEEP = 200
        const val KEEP_MS = 30 * 86_400_000L

        internal fun decode(j: Json): Alert? {
            val a = (j as? Json.Arr)?.items ?: return null
            if (a.size < 6) return null
            val id = (a[0] as? Json.Num)?.value?.toInt() ?: return null
            val kind = (a[1] as? Json.Str)?.value?.let { AlertKind.of(it) } ?: return null
            val account = (a[2] as? Json.Str)?.value?.let { Base64Url.decode(it) }?.let { Bytes.of(it) }
            val at = (a[3] as? Json.Num)?.value ?: return null
            val title = (a[4] as? Json.Str)?.value ?: return null
            val text = (a[5] as? Json.Str)?.value ?: return null
            return Alert(id, kind, account, at, title, text)
        }
    }
}
