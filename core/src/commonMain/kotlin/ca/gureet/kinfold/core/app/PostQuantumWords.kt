// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.PostQuantum

/**
 * Post-quantum encryption in words, the same in both apps: this phone's state (PROTOCOL.md §4.4),
 * the family's (§16.7), and the warnings an admin reads before letting in a device that can't use
 * it, or letting anyone add one for a day, which say what §16.7 asks: that what is sent to such a
 * device is as weak as X25519, and that what the family set before can be read with its key too.
 */
object PostQuantumWords {
    const val TITLE = "Post-quantum encryption"

    /** This phone's state in a few words. */
    fun status(pq: PostQuantum): String = when (pq) {
        PostQuantum.ON -> "On"
        PostQuantum.STARTING -> "Turning on"
        PostQuantum.UNSUPPORTED -> "Not on this phone"
        PostQuantum.FAILED -> "Off: failed its check"
        PostQuantum.LOST -> "Lost"
    }

    /** What the state means for this phone. */
    fun explain(pq: PostQuantum): String = when (pq) {
        PostQuantum.ON ->
            "What this phone sends and receives is sealed so that even a future quantum computer couldn't open a recording of it, " +
                "wherever the other device can do the same."
        PostQuantum.STARTING ->
            "This phone can use it, and turns it on with its next key, which it sends to your family the next time it connects."
        PostQuantum.UNSUPPORTED ->
            "This phone's system doesn't offer it yet: it needs iOS 26 or later, or a recent Android. " +
                "Until then this phone uses today's encryption, as before."
        PostQuantum.FAILED ->
            "This phone's system offers it, but failed Kinfold's check, so Kinfold doesn't use it here. " +
                "A system update may fix it. Until then this phone uses today's encryption."
        PostQuantum.LOST ->
            "This phone used post-quantum encryption and no longer can, perhaps since a system update. " +
                "It can't renew its keys, so it will stop receiving from your family. Remove this phone from your family and add it again."
    }

    /**
     * Whether the family requires it, or which of its people have a device that can't use it yet,
     * by name; and while an admin has let older devices in, until when, such as "3:40 PM tomorrow".
     */
    fun family(requires: Boolean, waitsFor: List<String>, openUntil: String?): String = when {
        requires -> "Required: every device in your family uses it, and one that can't is added only if an admin allows it."
        openUntil != null && waitsFor.isEmpty() ->
            "Not required until $openUntil: an admin let in devices that can't use it, so until then anyone in your family can add one. " +
                "After that an admin's phone requires it again, if every device can use it."
        openUntil != null ->
            "Not required, since some devices can't use it: ${waitsFor.joinToString(", ")}. " +
                "An admin let such devices in, so until $openUntil anyone in your family can add one."
        waitsFor.isEmpty() -> "Every device in your family can use it, so an admin's phone will require it soon."
        else -> "Not required yet, since some devices can't use it: ${waitsFor.joinToString(", ")}. Devices that can use it already do with each other."
    }

    /** The admin's button that lets anyone in the family add a device that can't use it, for a day (§16.7). */
    const val LET_IN = "Let older devices in for a day"

    const val LET_IN_TITLE = "Let older devices in for a day?"

    const val LET_IN_ACTION = "Let them in"

    /** The admin's warning before [LET_IN]. */
    const val LET_IN_TEXT =
        "For the next day, anyone in your family can add a phone, tablet or browser that can't use post-quantum encryption, " +
            "and everyone is told now. What's sent to such a device uses only today's encryption, which a future quantum computer " +
            "could open from a recording, and your family's settings and places from before can be read with its key too. " +
            "What was sent before stays protected. If none is added, an admin's phone requires post-quantum encryption again after the day."

    const val OLDER_TITLE = "This device can't use post-quantum encryption"

    const val OLDER_ALLOW = "Let it in anyway"

    /** The admin's warning before letting in [what], such as "Sam's phone", where the family requires post-quantum encryption (§16.7). */
    fun older(what: String): String =
        "Your family requires post-quantum encryption, and $what can't use it. If you let it in, your family stops requiring it, and everyone is told. " +
            "What's sent to it from then on uses only today's encryption, which a future quantum computer could open from a recording, " +
            "and your family's settings and places from before can be read with its key too. What was sent before stays protected."

    /** Why a recovery kit can't add this phone: the family requires post-quantum encryption, and only an admin's phone or tablet can stop that. */
    const val RECOVERY =
        "Your family requires post-quantum encryption, and this phone can't use it, so your recovery kit can't add it. " +
            "Recover on a phone that can (iOS 26 or later, or a recent Android), or ask an admin to let older devices in for a day, " +
            "from Your family, and try again."

    /** Why a device can't be added where the person isn't an admin: an admin can add one, or let anyone add one for a day. */
    const val NOT_ADMIN =
        "Your family requires post-quantum encryption, and this device can't use it. Ask an admin to let older devices in for a day, " +
            "from Your family, and try again. Phones and tablets on iOS 26 or later or a recent Android can use it, " +
            "and so can Chrome and Edge 155 and later."
}
