// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.wire.Bytes

/**
 * Whom a phone recovered with a kit still waits for before it sends its family anything but an SOS
 * (PROTOCOL.md §10.4): people, by their [accounts], and [devices] of its own person.
 */
data class Waiting(val accounts: Set<Bytes>, val devices: Set<Bytes>)

/** What both apps say while a phone recovered with a kit waits for its family to confirm it. */
object WaitWords {
    const val TITLE = "This phone is waiting for your family"
    const val SEND = "Send without waiting"
    const val ASK_TITLE = "Send without waiting?"
    const val ASK =
        "Only if you've checked with them, in person or on a call, that the people in Your family are the right ones and everyone's devices are too. " +
            "Your server could be showing this phone an old list, with someone who was taken out since. Then they would get everything this phone sends, your location included."

    /** Beside something that wasn't sent, or couldn't be done, because the phone waits. */
    const val NOT_YET = "Not yet: this phone is waiting for your family's phones to confirm it, and until then it sends nothing but an SOS."

    const val OVER_TITLE = "Your family's phones confirmed this one"
    const val OVER =
        "It now sends your family your location, messages and check-ins. Your recovery kit, and any phone you lost, still know your account's key: " +
            "replace it in Your family, and then make a new kit."

    /** Why this phone sends nothing yet, who has confirmed it and who hasn't, and what to do about it; [f] is waiting ([FamilyState.waiting]). */
    fun text(f: FamilyState): String {
        val w = f.waiting ?: return ""
        val others = f.people.filter { !it.isMe }
        val open = others.count { it.accountId in w.accounts }
        val devices = f.myDevices.count { it.id in w.devices }
        val gone = w.accounts.size - open + w.devices.size - devices
        val heard = others.filter { it.accountId !in w.accounts }.mapNotNull { it.name }
        return listOfNotNull(
            "Your recovery kit set this phone up, so all it knows of your family is the list your server gave it. " +
                "Until the phones in your family confirm that list, this one sends them no location, messages or check-ins. An SOS still goes to everyone in Your family.",
            heard.takeIf { it.isNotEmpty() }?.let { "${list(it)} confirmed it." },
            listOfNotNull(
                open.takeIf { it > 0 }?.let { n -> (if (heard.isEmpty()) people(n) else if (n == 1) "one more person" else "$n more people") },
                devices.takeIf { it > 0 }?.let { n -> if (n == 1) "your other phone or tablet" else "$n other phones and tablets of yours" },
            ).takeIf { it.isNotEmpty() }?.let { "Still to come: ${it.joinToString(" and ")}." },
            when (gone) {
                0 -> null
                1 -> "One it waits for has been taken out of your family since, and can't answer. Ask them whether that is right."
                else -> "$gone it waits for have been taken out of your family since, and can't answer. Ask them whether that is right."
            },
            "Their phones do this by themselves, mostly within half an hour, and later if one is off.",
        ).joinToString(" ")
    }

    private fun people(n: Int) = if (n == 1) "one person" else "$n people"

    private fun list(names: List<String>): String = if (names.size == 1) names[0] else names.dropLast(1).joinToString(", ") + " and " + names.last()
}
