// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.PostQuantum

/**
 * Post-quantum encryption in words, the same in both apps: this phone's state (PROTOCOL.md §4.4),
 * the family's (§16.7), and the warning an admin reads before letting in a device that can't use
 * it, which says what §16.7 asks: that what is sent to it from then on is as weak as X25519, and
 * that what the family set before can be read with its key too.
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

    /** Whether the family requires it, or which of its people have a device that can't use it yet, by name. */
    fun family(requires: Boolean, waitsFor: List<String>): String = when {
        requires -> "Required: every device in your family uses it, and one that can't is added only if an admin allows it."
        waitsFor.isEmpty() -> "Every device in your family can use it, so an admin's phone will require it soon."
        else -> "Not required yet, since some devices can't use it: ${waitsFor.joinToString(", ")}. Devices that can use it already do with each other."
    }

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
            "Recover on a phone that can: iOS 26 or later, or a recent Android."

    /** Why a device can't be added where the person isn't an admin, who alone can let one in. */
    const val NOT_ADMIN =
        "Your family requires post-quantum encryption, and this device can't use it, so it can't be added. " +
            "A device on iOS 26 or later, or a recent Android, can."

    // ---- When a step that keeps the family post-quantum keeps failing ----

    const val REQUIRE_FAILED_TITLE = "Your family couldn't be made to require post-quantum encryption"

    /** An admin's phone has tried for a day to make the family require post-quantum encryption (§16.7), and couldn't. */
    const val REQUIRE_FAILED =
        "For a day this phone has tried to make your family require post-quantum encryption, and couldn't. Your server may be refusing it. " +
            "Your family's devices still use it with each other. If it keeps happening, tell whoever runs your server."

    const val LOST_TITLE = "Your lost devices are still in your family"

    /** A phone recovered with a kit couldn't take out the devices its person said were lost (§10.4). */
    const val LOST =
        "This phone couldn't take your lost phones and tablets out of your family, and keeps trying. " +
            "Until they're out, whoever has them can still see what your family shares. " +
            "If it lasts, remove them yourself or ask an admin to, and tell whoever runs your server."
}
