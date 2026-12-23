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

    /** Someone asked this phone's person to check in (§8.2 `sig` with `checkin_req`). */
    CHECK_IN_ASK("checkin_ask", notifies = true, urgent = false),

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

    /** A teen's phone turned Location or sharing off, or a setting that keeps their position from their guardians (§8.2 `evt`, §8.4 flags). */
    TEEN_PHONE("teen_phone", notifies = true, urgent = false),

    /** Someone's phone turned sharing or Location off or on, or changed a setting; for a teen's guardians, the settings that matter less. Listed only. */
    PHONE("phone", notifies = false, urgent = false),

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

    /**
     * The same about this phone's own person, and what else only taking a device or a kit out of
     * their account puts right. Someone else may be behind it, so it leads straight to where that
     * is done ([Alert.opensFamily]).
     */
    MY_DEVICE("my_device", notifies = true, urgent = false),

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

    /** The server seems to show this phone another history of the family than a member's phone (§7.7): it has stopped sending. */
    FORKED("forked", notifies = true, urgent = true),

    /**
     * A device in the family sent something without post-quantum encryption when it should have
     * used it, so this phone refused it (§7.6 `downgraded`): the server may be keeping the
     * family's changes from that device. Urgent, so that an ordinary alert that comes with it
     * doesn't take its notification's place.
     */
    DOWNGRADED("downgraded", notifies = true, urgent = true),

    /**
     * A device in the family still goes by who was in it before a change that this phone has known
     * for more than a day (§7.6): the server may be keeping the change from it. What it sends may
     * reach someone who was removed, so this is urgent.
     */
    UNHEARD("unheard", notifies = true, urgent = true),

    /** A device in the family sends to everyone but some (§7.2), which no phone that keeps to the rules does. */
    LEFT_OUT("left_out", notifies = true, urgent = false),

    /**
     * A device in the family keeps sending what can't be opened, or isn't allowed (§7.6). The server
     * counts it as a sign of life, so nobody would hear that the phone went quiet.
     */
    UNREADABLE("unreadable", notifies = true, urgent = false),

    /** For more than a day the server has had an older version of the family's log than this phone (§6.7). */
    BEHIND("behind", notifies = true, urgent = false),

    /**
     * This phone has tried for a day to publish its post-quantum key to the family and can't
     * (PROTOCOL.md §4.5): the server may be refusing it. Until it is there, what this phone sends
     * and receives is protected as before.
     */
    PQ_KEY("pq_key", notifies = true, urgent = false),

    /**
     * For an admin: this phone has tried for a day to make the family require post-quantum
     * encryption and can't (PROTOCOL.md §16.7): the server may be refusing it.
     */
    PQ_REQUIRE("pq_require", notifies = true, urgent = false),

    /** Someone arrived at one of the family's places or left it (§8.2 `evt`). */
    PLACE("place", notifies = true, urgent = false),

    /** Something wrong with the family's places: a change put back, a phone writing noise, or a server that may hold places back (§8.7). */
    PLACE_TROUBLE("place_trouble", notifies = true, urgent = false),

    /** A teen this person guards: their phone held a speed over their rules' limit (§8.2 `speed`). */
    SPEED("speed", notifies = true, urgent = false),

    /** A teen this person guards: their phone was unlocked while moving (§8.2 `phone_use`). */
    PHONE_USE("phone_use", notifies = true, urgent = false),

    /** On a teen's own phone: a drive report or driving alert it sent to their guardians, or what it will send (§8.2 *Driving*). */
    DRIVE_TOLD("drive_told", notifies = true, urgent = false),

    /** Someone started a safe walk, or gave it more time (§8.2 `walk`). */
    WALK("walk", notifies = true, urgent = false),

    /** Someone's safe walk ended. */
    WALK_END("walk_end", notifies = true, urgent = false),

    /** Someone's safe walk passed its end without ending. */
    WALK_LATE("walk_late", notifies = true, urgent = true),

    /** On the walker's own phone: their walk passed its end; are they there? */
    WALK_CHECK("walk_check", notifies = true, urgent = true),

    /** On this phone: crash detection felt what may have been a crash, and counts down to an SOS ([CrashDetection]). */
    CRASH_CHECK("crash_check", notifies = true, urgent = true),

    /** Someone this phone checks on wasn't at a place by the time its person set ([ArrivalChecks]). */
    NOT_THERE("not_there", notifies = true, urgent = false),

    /** Some of what this phone keeps couldn't be read, and started afresh ([KeptFiles]). */
    DAMAGED("damaged", notifies = true, urgent = false),

    /** A message in the family's chat (§8.2 `chat`). Notified only: the chat itself lists it. */
    CHAT("chat", notifies = true, urgent = false),
    ;

    /**
     * What a notification says of this kind of alert while the person hides names and places
     * (plan §10, lock-screen privacy): only what happened. Also the version an Android lock
     * screen shows when the phone hides sensitive content.
     */
    val plainTitle: String
        get() = when (this) {
            SOS -> "SOS from your family"
            SOS_ENDED -> "An SOS ended"
            CHECK_IN -> "A check-in from your family"
            CHECK_IN_ASK -> "Someone in your family asks you to check in"
            BATTERY -> "A phone in your family is low on battery"
            SILENCE -> "A phone in your family has gone quiet"
            PAUSED -> "Someone changed how they share"
            RESUMED -> "Someone shares their location again"
            LINK_OPENED -> "Your share link was opened"
            PAUSE_ASK -> "A teen is asking you something"
            PAUSE_ANSWER -> "Your guardians answered"
            TAMPER -> "A teen's phone needs a look"
            TEEN_PHONE -> "A teen's phone changed a setting"
            PHONE -> "A phone in your family changed a setting"
            QUIET -> "A teen's phone has gone quiet"
            TEEN_ENDED -> "Teen settings ended"
            OUT_OF_FAMILY -> "This phone is no longer in your family"
            FAMILY -> "Your family changed"
            DEVICE -> "A device changed in your family"
            MY_DEVICE -> "Something changed on your account"
            SAFETY_CODE -> "A safety code changed"
            OLD_KEY -> "A replaced key is in use again"
            SETTINGS -> "Your family's settings changed"
            GUARDIANS -> "A teen's rules changed"
            NAME -> "Your family's name changed"
            REFUSED -> "Kinfold refused a change"
            DISAGREE -> "A phone sees your family differently"
            FORKED -> "Your family's server may be tampering with it"
            DOWNGRADED -> "A device in your family sent without post-quantum encryption"
            UNHEARD -> "A device in your family missed a change"
            LEFT_OUT -> "A device in your family leaves someone out"
            UNREADABLE -> "A device in your family sends what this phone can't read"
            BEHIND -> "Your server has an old version of your family"
            PQ_KEY -> "This phone can't publish its post-quantum key"
            PQ_REQUIRE -> PostQuantumWords.REQUIRE_FAILED_TITLE
            PLACE -> "Someone arrived at a place or left it"
            PLACE_TROUBLE -> "Something is wrong with your places"
            SPEED -> "A teen's phone went over their speed limit"
            PHONE_USE -> "A teen's phone was used while moving"
            DRIVE_TOLD -> "Kinfold told your guardians about a drive"
            WALK -> "Someone in your family started a safe walk"
            WALK_END -> "A safe walk ended"
            WALK_LATE -> "A safe walk is running late"
            WALK_CHECK -> "Are you there?"
            NOT_THERE -> "Someone isn't where you expected"
            CRASH_CHECK -> "Did you crash?"
            DAMAGED -> DamageWords.TITLE
            CHAT -> "A message from your family"
        }

    /** The text under [plainTitle]. */
    val plainText: String
        get() = when (this) {
            SOS -> "Open Kinfold to see who and where."
            CHAT -> "Open Kinfold to read it."
            else -> "Open Kinfold to see more."
        }

    companion object {
        fun of(wire: String): AlertKind? = entries.firstOrNull { it.wire == wire }
    }
}

/** What the apps write around an alert. */
object AlertWords {
    /** The button under an alert that leads to the Your family screen ([Alert.opensFamily]). */
    const val OPEN_FAMILY = "Open Your family"
}

/**
 * One line of the alerts list, kept on this phone only, in the sealed `app-family` file. [id]
 * increases with each alert; [tag] is the same for alerts that replace each other's notification,
 * such as one person's SOS and its end. [account] is the person it is about, if any, and [device]
 * the one device of theirs, where the alert is about a device: then two devices' notifications
 * stand side by side.
 */
data class Alert(
    val id: Int,
    val kind: AlertKind,
    val account: Bytes?,
    /** When it arrived, by this phone's trusted time. */
    val at: Long,
    val title: String,
    val text: String,
    val device: Bytes? = null,
) {
    /** Whether the alert, and a tap on its notification, lead to the Your family screen, where the person's devices are. */
    val opensFamily: Boolean get() = kind == AlertKind.MY_DEVICE

    val tag: String get() = group + ":" + ((device ?: account)?.let { Base64Url.encode(it.toByteArray()) } ?: id.toString())

    /** A walk's start, end and lateness replace one another's notification, as an SOS and its end do. */
    private val group: String get() = if (kind == AlertKind.WALK_LATE) "walk" else kind.wire.removeSuffix("_end")

    /** The alert with no name, place or note in it, as a notification shows it while the person hides them. */
    fun plain(): Alert = copy(title = kind.plainTitle, text = kind.plainText)

    internal fun encode(): Json = Json.Arr(
        listOf(
            Json.Num(id.toLong()),
            Json.Str(kind.wire),
            account?.let { Json.Str(Base64Url.encode(it.toByteArray())) } ?: Json.Null,
            Json.Num(at),
            Json.Str(title),
            Json.Str(text),
        ) + listOfNotNull(device?.let { Json.Str(Base64Url.encode(it.toByteArray())) }),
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
            val device = (a.getOrNull(6) as? Json.Str)?.value?.let { Base64Url.decode(it) }?.let { Bytes.of(it) }
            return Alert(id, kind, account, at, title, text, device)
        }
    }
}

/** An alert no notification has said yet ([Family.sayNext]), and whether it is worth a sound. */
internal data class Unsaid(val alert: Alert, val ring: Boolean)
