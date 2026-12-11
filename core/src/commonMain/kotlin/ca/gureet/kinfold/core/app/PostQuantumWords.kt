// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.PostQuantum

/**
 * Post-quantum encryption in words, the same in both apps: this phone's state (PROTOCOL.md §4.4),
 * the family's (§16.7), the warning an admin reads before letting in a device that can't use it,
 * and what everyone is told when that happens (§6.8). Both say what §16.7 asks. Whoever opens any
 * one wrap of a message has its secret (§4.6), so with that device in the family everything the
 * family shares is only as strong as X25519 from then on, not just what goes to that device. The
 * family's settings and places from before can be read with its key too, since it receives every
 * earlier epoch secret. Positions and messages sent before were never sealed to it.
 *
 * The apps treat a family where every device has an X-Wing key like one that requires it (bit 3),
 * so the warning, the refusals and the notes about a recovery kit are worded for both: "Your
 * family requires post-quantum encryption" under bit 3, and "Every device in your family uses
 * post-quantum encryption" where it isn't set yet. A presence device, Home Assistant, gets no
 * circle envelope and no epoch secret (§4.7), so for one only what is sent to it is weak; what it
 * changes for the family is that bit 3 can't be set while it stays.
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
                "as long as the device that sends it and every device it's sent to can use post-quantum encryption too."
        PostQuantum.STARTING ->
            "This phone's post-quantum key hasn't reached your family yet. Until it does, what this phone sends and receives is protected as before."
        PostQuantum.UNSUPPORTED ->
            "This phone's system doesn't offer it yet: it needs iOS 26 or later, or a recent Android. " +
                "Until then this phone uses today's encryption, as before."
        PostQuantum.FAILED ->
            "This phone's system offers it, but failed Kinfold's check, so Kinfold doesn't use it here. " +
                "A system update may fix it. Until then this phone uses today's encryption."
        PostQuantum.LOST ->
            "This phone used post-quantum encryption and no longer can, perhaps since a system update. " +
                "Its key stays in use and can't be renewed, so remove this phone from your family and add it again from another device."
    }

    /** Where [f]'s family stands: see the other [family]. */
    fun family(f: FamilyState): String = family(f.requiresPostQuantum, f.postQuantumWaitsFor, f.postQuantumWaitsForPresence)

    /**
     * Whether the family requires it, or which of its people have a device that can't use it yet,
     * by name. With [presenceOnly], each of those devices is a Home Assistant install, which gets
     * nothing the family shares but whether people are at one place (§4.7).
     */
    fun family(requires: Boolean, waitsFor: List<String>, presenceOnly: Boolean = false): String = when {
        requires -> "Required: every device in your family uses it, and one that can't is added only if an admin allows it."
        waitsFor.isEmpty() -> "Every device in your family uses it, and one that can't is added only if an admin allows it. An admin's phone will require it soon."
        presenceOnly -> "Not required, since Home Assistant can't use it: ${waitsFor.joinToString(", ")}. " +
            "What's sent to it is only as strong as today's encryption. " +
            "While it stays, your family can't require post-quantum encryption, so a phone, tablet or browser that can't use it can be added without asking an admin."
        else -> "Not required yet, since some devices can't use it: ${waitsFor.joinToString(", ")}. " +
            "While they stay in your family, what your family shares is only as strong as today's encryption."
    }

    /**
     * How the rule starts. The apps hold a family where every device has an X-Wing key to the
     * same rule as one that requires it ([requires], bit 3), but it doesn't require it yet, and
     * the words don't say it does (§16.7).
     */
    private fun rule(requires: Boolean): String =
        if (requires) "Your family requires post-quantum encryption" else "Every device in your family uses post-quantum encryption"

    const val OLDER_TITLE = "This device can't use post-quantum encryption"

    const val OLDER_ALLOW = "Let it in anyway"

    /**
     * The admin's warning before letting in [what], such as "Sam's phone" (§16.7). With
     * [requires], the family requires post-quantum encryption and letting the device in stops
     * that; without, every device in it uses it and nothing is there to stop. With [presence],
     * the device is a Home Assistant install, which is sent only whether people are at one place
     * (§4.7): what letting it in costs the family is that it can't require post-quantum
     * encryption while the install stays.
     */
    fun older(what: String, requires: Boolean = true, presence: Boolean = false): String {
        val start = "${rule(requires)}, and $what can't use it. If you let it in, " +
            if (requires) "your family stops requiring it, and everyone is told." else "everyone is told."
        return if (presence) {
            "$start What's sent to it, whether each person who says yes is at one place, is only as strong as today's encryption, " +
                "which a future quantum computer could open from a recording. Nothing else your family shares goes to it. " +
                "But while it stays, your family can't require post-quantum encryption, " +
                "so a phone, tablet or browser that can't use it can be added without asking an admin."
        } else {
            "$start What your family shares from then on is only as strong as today's encryption, which a future quantum computer could open from a recording, " +
                "because it goes to that device too. Your family's settings and places from before can be read with its key as well. " +
                "Positions and messages sent before stay protected."
        }
    }

    /** What everyone is told when [by], such as "Sam" or "You", stops the family requiring post-quantum encryption to let in a device that can't use it (§6.8). */
    fun stoppedRequiring(by: String): String =
        "$by stopped requiring post-quantum encryption, to let in a device that can't use it. " +
            "What your family shares from now on is only as strong as today's encryption, which a future quantum computer could open from a recording. " +
            "Your family's settings and places from before can be read with that device's key. Positions and messages sent before stay protected."

    /**
     * The sentence an alert adds when the device it tells of has no X-Wing key (§6.8): [who] is
     * "It" or "Their device". A presence device hears only `presence` and gets no circle envelope
     * or epoch secret (§4.7), so for one only what is sent to it is weak; but the family can't
     * require post-quantum encryption while it stays.
     */
    fun noXWing(who: String, presence: Boolean = false): String =
        if (presence) {
            "$who can't use post-quantum encryption, so what's sent to it is only as strong as today's encryption. " +
                "While it stays, your family can't require post-quantum encryption."
        } else {
            "$who can't use post-quantum encryption, so while it stays, what your family shares is only as strong as today's encryption."
        }

    /**
     * Why a recovery kit can't add this phone: the family requires post-quantum encryption
     * ([requires]), or every device in it uses it, and only an admin's phone or tablet can let in
     * one that can't.
     */
    fun recovery(requires: Boolean): String =
        "${rule(requires)}, and this phone can't use it, so your recovery kit can't add it. " +
            "Recover on a phone that can: iOS 26 or later, or a recent Android."

    /**
     * Why a device can't be added where the person isn't an admin, who alone can let one in. It is
     * shown for any kind of device, so it names none; an admin lets in only their own devices and
     * new members, never another member's device.
     */
    fun notAdmin(requires: Boolean): String =
        "${rule(requires)}, and this device can't use it, so it can't be added, and an admin can't let it in for you. " +
            "Use a device that can use post-quantum encryption instead."

    /**
     * What to show when adding a device is refused after all, because the family came to require
     * post-quantum encryption, or every device in it came to use it, since the app last looked
     * (§16.7). An admin ([canAllow]) starts again and reads [older]; anyone else reads [notAdmin].
     */
    fun refused(canAllow: Boolean, requires: Boolean): String = if (canAllow) {
        (if (requires) "Your family now requires post-quantum encryption" else "Every device in your family now uses post-quantum encryption") +
            ", and this device can't use it. Try again to read what letting it in means."
    } else {
        notAdmin(requires)
    }

    /**
     * What a recovery kit can't do where the family requires post-quantum encryption
     * ([requires]), or every device in it uses it: it can add only a phone that can use it
     * (§10.4), whoever's kit it is.
     */
    fun kitRule(requires: Boolean): String = "${rule(requires)}, so this kit can add only a phone that can use it."

    /** [kitRule] for [f]'s family, or null where a kit can add any phone. */
    fun kitRule(f: FamilyState): String? = if (f.olderNeedsAdmin) kitRule(f.requiresPostQuantum) else null

    /**
     * What an only admin should do where a recovery kit can't add a phone that can't use
     * post-quantum encryption (§10.4, §16.7): the kit can't let one in, so with every phone that
     * can lost, they would be locked out.
     */
    fun lockout(requires: Boolean): String =
        "${rule(requires)} and you're its only admin, so if every phone of yours that can use it is lost, " +
            "a recovery kit can't add one that can't, and you can't get back in. " +
            "Keep a phone that can use post-quantum encryption, or make another person an admin."

    /** Whether this phone's person is the family's only admin, for whom a recovery kit is the way back in. */
    fun onlyAdmin(f: FamilyState): Boolean = f.people.count { it.admin } == 1 && f.people.any { it.isMe && it.admin }

    /**
     * The lockout warning for an only admin of a family whose recovery kits can't add an older
     * phone, else null. That is the apps' rule ([FamilyState.olderNeedsAdmin]), not bit 3 alone:
     * the kit is refused as soon as every device uses post-quantum encryption.
     */
    fun lockout(f: FamilyState): String? = if (f.olderNeedsAdmin && onlyAdmin(f)) lockout(f.requiresPostQuantum) else null

    /** What to read where a recovery kit is shown: [lockout] for an only admin, else [kitRule]; null where a kit can add any phone. */
    fun kitNote(f: FamilyState): String? = lockout(f) ?: kitRule(f)

    // ---- When a step that keeps the family post-quantum keeps failing ----

    const val REQUIRE_FAILED_TITLE = "Your family couldn't be made to require post-quantum encryption"

    /** An admin's phone has tried for a day to make the family require post-quantum encryption (§16.7), and couldn't. */
    const val REQUIRE_FAILED =
        "For a day this phone has tried to make your family require post-quantum encryption, and couldn't. Your server may be refusing it. " +
            "If it keeps happening, tell whoever runs your server."

    /**
     * An admin's phone that has lost post-quantum encryption let a device in, the device wasn't
     * added, and the phone can't make the family require post-quantum encryption again (§16.7).
     * Shown under [REQUIRE_FAILED_TITLE].
     */
    const val REQUIRE_AGAIN_FAILED =
        "The device you agreed to let in wasn't added, and this phone can't make your family require post-quantum encryption again, " +
            "because it can no longer use it itself. Another admin's phone that uses it will, the next time it's online. " +
            "Until then, a device that can't use it still gets in only if an admin allows it."

    const val LOST_TITLE = "Your lost devices are still in your family"

    /** A phone recovered with a kit couldn't take out the devices its person said were lost (§10.4). */
    const val LOST =
        "This phone couldn't take your lost phones and tablets out of your family, and keeps trying. " +
            "Until they're out, whoever has them can still see what your family shares. " +
            "If it lasts, remove them yourself or ask an admin to, and tell whoever runs your server."
}
