// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.PostQuantum

/**
 * Post-quantum encryption in words, the same in both apps: this phone's state (PROTOCOL.md §4.4),
 * the family's (§16.7), the warnings an admin reads before letting in a device that can't use it,
 * or letting anyone add one, and what everyone is told when that happens (§6.8). They say what
 * §16.7 asks. Whoever opens any one wrap of a message has its secret (§4.6), so with that device
 * in the family everything the family shares is only as strong as X25519 from then on, not just
 * what goes to that device. The family's settings and places from before can be read with its key
 * too, since it receives every earlier epoch secret. Positions and messages sent before were never
 * sealed to it.
 *
 * The apps treat a family where every device has an X-Wing key like one that requires it (bit 3),
 * so the warning, the refusals and the notes about a recovery kit are worded for both: "Your
 * family requires post-quantum encryption" under bit 3, and "Every device in your family uses
 * post-quantum encryption" where it isn't set yet. A presence device, Home Assistant, gets no
 * circle envelope and no epoch secret (§4.7), so for one only what is sent to it is weak; what it
 * changes for the family is that bit 3 can't be set while it stays.
 *
 * Letting older devices in is not a day with a fixed end. The day (§16.7) only keeps an admin's
 * phone from requiring post-quantum encryption again by itself. It can be shorter: an admin may
 * require it again at any time, and their phone does at once when the add it stopped requiring
 * it for fails. And it can be longer: once a device that can't use it is in, bit 3 can't be set
 * while it stays, and anyone can keep adding more, with no warning. So the words say "for a day,
 * unless an admin requires it again sooner, and for as long as such a device stays", and name an
 * end time only with both. Only a family that requires it has a day to open: where every device
 * uses it and bit 3 isn't set yet, an admin has nothing to stop, and the words send nobody to a
 * button that isn't there.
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
                "Until it's put right, your family may get nothing this phone sends, and it may show nothing of theirs: " +
                "no location, messages or check-ins, and no SOS. If you need them, call them. " +
                "To put it right, remove this phone from your family and add it again from another of your devices. " +
                "If it's your only one, leave the family here and join again with a new invite; if you're also the only admin, make someone else an admin first."
    }

    /** Beside something that wasn't sent from a phone that has lost post-quantum encryption: trying again may never help. */
    const val NOT_SENT = "Not sent: this phone can no longer use post-quantum encryption, so it may not reach your family at all. Call them."

    /**
     * Beside this phone's own SOS while it has lost post-quantum encryption. That the server has
     * it ([sent]) doesn't mean the family's phones can open it.
     */
    fun sos(sent: Boolean): String =
        if (sent) {
            "Your server has your SOS, but this phone can no longer use post-quantum encryption, so your family's phones may not be able to open it. Call them."
        } else {
            "Your family hasn't been told: this phone can no longer use post-quantum encryption, so it may not reach them at all. Call them."
        }

    /** [sos] for the home screen, where a tap opens the ways to reach someone. */
    const val SOS_BANNER = "Your family may not have been told: this phone can no longer use post-quantum encryption. Tap to reach someone another way."

    /** Where [f]'s family stands: see the other [family]. [openUntil] is when its day for older devices ends, in words, while one is open. */
    fun family(f: FamilyState, openUntil: String? = null): String =
        family(f.requiresPostQuantum, f.postQuantumWaitsFor, f.postQuantumWaitsForPresence, openUntil)

    /**
     * Whether the family requires it, or which of its people have a device that can't use it yet,
     * by name. With [presenceOnly], each of those devices is a Home Assistant install, which gets
     * nothing the family shares but whether people are at one place (§4.7). And while an admin has
     * let older devices in, [openUntil] is when the day ends, such as "tomorrow, 3:40 PM". The day
     * ends at that time only if no admin requires it again sooner and no such device has been
     * added by then; with one in, it stays open until every device can use it, so with names the
     * line promises no end.
     */
    fun family(requires: Boolean, waitsFor: List<String>, presenceOnly: Boolean = false, openUntil: String? = null): String = when {
        requires -> "Required: every device in your family uses it, and one that can't is added only if an admin allows it."
        openUntil != null && waitsFor.isEmpty() ->
            "Not required until $openUntil, unless an admin requires it again sooner: an admin let in devices that can't use it, " +
                "so until then, and for as long as such a device stays, anyone in your family can add one. " +
                "If none is added, an admin's phone requires it again after that."
        waitsFor.isEmpty() -> "Every device in your family uses it, and one that can't is added only if an admin allows it. An admin's phone will require it soon."
        presenceOnly -> "Not required, since Home Assistant can't use it: ${waitsFor.joinToString(", ")}. " +
            "What's sent to it is only as strong as today's encryption. " +
            "While it stays, your family can't require post-quantum encryption, so a phone, tablet or browser that can't use it can be added without asking an admin."
        openUntil != null ->
            "Not required, since some devices can't use it: ${waitsFor.joinToString(", ")}. " +
                "An admin let such devices in, so anyone in your family can add one, and it stays that way until every device can use it. " +
                "While they stay, what your family shares is only as strong as today's encryption."
        else -> "Not required yet, since some devices can't use it: ${waitsFor.joinToString(", ")}. " +
            "While they stay in your family, what your family shares is only as strong as today's encryption."
    }

    /**
     * The admin's button that lets anyone in the family add a device that can't use it (§16.7). It
     * names no length of time: what it starts can end before a day is over, or last longer.
     */
    const val LET_IN = "Let older devices in"

    const val LET_IN_TITLE = "Let older devices in?"

    const val LET_IN_ACTION = "Let them in"

    /** The admin's warning before [LET_IN]. */
    const val LET_IN_TEXT =
        "For a day, unless an admin requires it again sooner, and for as long as such a device stays, anyone in your family can add a phone, tablet or browser " +
            "that can't use post-quantum encryption, and everyone is told now. Once one is in, your family can't require post-quantum " +
            "encryption again until it is out, and more can be added without asking an admin, though everyone is told. " +
            "While such a device is in your family, what your family shares is only as strong as today's encryption, " +
            "which a future quantum computer could open from a recording, because it goes to that device too. " +
            "Your family's settings and places from before can be read with its key as well. Positions and messages sent before stay protected. " +
            "If none is added, an admin's phone requires post-quantum encryption again after the day, " +
            "and an admin can do it sooner with “Require it again now”, once every device can use it."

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
     *
     * Letting one device in opens the way for more: under [requires] the same day for everyone
     * as [LET_IN] opens, and in either case for as long as the device stays. The admin who lets
     * it in is never shown [stoppedRequiring], so the warning says so itself.
     */
    fun older(what: String, requires: Boolean = true, presence: Boolean = false): String {
        val start = "${rule(requires)}, and $what can't use it. If you let it in, " +
            if (requires) "your family stops requiring it, and everyone is told." else "everyone is told."
        val more = (if (requires) "For a day, unless an admin requires it again sooner, and for as long as such a device stays, " else "For as long as it stays, ") +
            "anyone in your family can add another device that can't use it without asking an admin, though everyone is told."
        return if (presence) {
            "$start What's sent to it, whether each person who says yes is at one place, is only as strong as today's encryption, " +
                "which a future quantum computer could open from a recording. Nothing else your family shares goes to it. " +
                "But while it stays, your family can't require post-quantum encryption, " +
                "so a phone, tablet or browser that can't use it can be added without asking an admin."
        } else {
            "$start $more " +
                "What your family shares from then on is only as strong as today's encryption, which a future quantum computer could open from a recording, " +
                "because it goes to that device too. Your family's settings and places from before can be read with its key as well. " +
                "Positions and messages sent before stay protected."
        }
    }

    /** What everyone is told when [by], such as "Sam" or "You", stops the family requiring post-quantum encryption to let in a device that can't use it (§6.8). */
    fun stoppedRequiring(by: String): String =
        "$by stopped requiring post-quantum encryption, to let in a device that can't use it. " +
            "For a day, unless an admin requires it again sooner, and for as long as such a device stays, " +
            "anyone in your family can add one. While one is in your family, what your family shares is only as strong as today's encryption, " +
            "which a future quantum computer could open from a recording. " +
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
     * one that can't, or let older devices in for everyone ([askAnAdmin]).
     */
    fun recovery(requires: Boolean): String =
        "${rule(requires)}, and this phone can't use it, so your recovery kit can't add it. " +
            "Recover on a phone that can (iOS 26 or later, or a recent Android)" +
            if (requires) ", or ask an admin to let older devices in, from Your family, and try again. ${askAnAdmin(true)}" else ". ${askAnAdmin(false)}"

    /**
     * Why a device can't be added where the person isn't an admin. It is shown for any kind of
     * device, so it names none. An admin adds only their own devices and new members, never another
     * member's device, but can let anyone in the family add one, for the day of §16.7.
     */
    fun notAdmin(requires: Boolean): String =
        "${rule(requires)}, and this device can't use it, so it can't be added now. " +
            if (requires) {
                "Ask an admin to let older devices in, from Your family, and try again, or use a device that can use post-quantum encryption instead. ${askAnAdmin(true)}"
            } else {
                "Use a device that can use post-quantum encryption instead. ${askAnAdmin(false)}"
            }

    /**
     * What asking an admin gets someone who isn't one, or a recovery kit (§16.7). Under bit 3
     * ([requires]) an admin can let older devices in, and this says what that opens. Where every
     * device uses post-quantum encryption and bit 3 isn't set yet, an admin has nothing to stop
     * and no button to press, until an admin's phone has set it. [notAdmin] is shown for any kind
     * of device, so neither sentence names one.
     */
    private fun askAnAdmin(requires: Boolean): String =
        if (requires) {
            "Letting them in lets anyone in your family add a device like this one, " +
                "for a day, unless an admin requires it again sooner, and for as long as such a device stays."
        } else {
            "Or wait: your family will require it soon, and after that an admin can let older devices in, from Your family."
        }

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
     * The day for older devices that its yes opened runs on, and no admin's phone ends it by
     * itself, so the words say what stays open and who can close it. Shown under
     * [REQUIRE_FAILED_TITLE].
     */
    const val REQUIRE_AGAIN_FAILED =
        "The device you agreed to let in wasn't added, and this phone can't make your family require post-quantum encryption again, " +
            "because it can no longer use it itself. So for a day, unless another admin requires it again sooner, and for as long as such a device stays, " +
            "anyone in your family can add a device that can't use it without asking an admin. " +
            "Another admin can end that with “Require it again now”, in Your family."

    const val LOST_TITLE = "Your lost devices are still in your family"

    /** A phone recovered with a kit couldn't take out the devices its person said were lost (§10.4). */
    const val LOST =
        "This phone couldn't take your lost phones and tablets out of your family, and keeps trying. " +
            "Until they're out, whoever has them can still see what your family shares. " +
            "If it lasts, remove them yourself or ask an admin to, and tell whoever runs your server."

    // ---- Ending the day for older devices early ----

    /**
     * The admin's button, beside [family]'s text while a day for older devices is under way and
     * every device can use post-quantum encryption ([FamilyState.canRequireNow]): the family
     * requires it again at once, and everyone is told (§16.7).
     */
    const val REQUIRE_NOW = "Require it again now"
}
