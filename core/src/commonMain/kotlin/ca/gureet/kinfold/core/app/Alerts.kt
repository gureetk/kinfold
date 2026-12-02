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

    /** A teen this person guarded is an adult in the circle now (§6.5 `END_TEEN`). */
    TEEN_ENDED("teen_ended", notifies = true, urgent = false),

    /** This phone is out of the family: someone removed it or its person (PROTOCOL.md §6.4), and it has forgotten the family. */
    OUT_OF_FAMILY("out", notifies = true, urgent = false),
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
