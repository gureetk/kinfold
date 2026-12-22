// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.identity.DeviceKind

/** What both apps say about replacing the account's key (PROTOCOL.md §4.3, §10.4) and about its devices on their way out. */
object KeyWords {
    /**
     * Why a new identity key, wherever it is offered, and which of the person's phones and tablets
     * get it; [hasKit] if the account has a recovery kit.
     */
    fun why(f: FamilyState, hasKit: Boolean): String {
        val knows = if (hasKit) {
            "Your recovery kit, and any phone you lost, still know your account's key, and with it can add a device to your account. " +
                "Replacing the key makes their copies useless. "
        } else {
            "A phone you lost still knows your account's key, and with it can add a device to your account. Replacing the key makes its copy useless. "
        }
        val others = f.myDevices.filter { !it.thisPhone && !it.leaving && it.kind.isPhoneOrTablet }.map { name(it) }
        val gets = when (others.size) {
            0 -> "Only this phone gets the new one. "
            1 -> "Besides this phone, ${others[0]} gets the new one. If you no longer have it, remove it first. "
            else -> "Besides this phone, ${list(others)} get the new one. If you no longer have one of them, remove it first. "
        }
        return knows + gets + "Your safety code changes and your family is told." + if (hasKit) " Your kit stops working, so make a new one afterwards." else ""
    }

    /**
     * Why the key can't be replaced yet, or null when it can: this phone waits for its family
     * itself ([WaitWords]), or a device the person took out is still in the family, and would get it.
     */
    fun waits(f: FamilyState): String? {
        if (f.waiting != null) {
            return "Your recovery kit, and any phone you lost, still know your account's key. You can replace it in Your family once your family's phones have confirmed this one, " +
                "and then make a new recovery kit. This phone tells you when they have."
        }
        val out = f.myDevices.filter { it.leaving && it.kind != DeviceKind.RECOVERY }.map { name(it) }
        if (out.isEmpty()) return null
        val one = out.size == 1
        return "${list(out).replaceFirstChar { it.uppercase() }} ${if (one) "is" else "are"} still in your family, and would get your account's new key. " +
            "This phone keeps trying to take ${if (one) "it" else "them"} out. Once that has worked, you can replace the key in Your family."
    }

    /** What to say beside one of the person's devices that is on its way out, or null for any other. */
    fun leaving(d: MyDevice): String? = when {
        !d.leaving -> null
        d.kind == DeviceKind.RECOVERY -> "Your old kit is still in the family. This phone keeps trying to take it out."
        else -> "Still in the family. This phone keeps trying to take it out."
    }

    private fun name(d: MyDevice): String = d.label ?: when (d.kind) {
        DeviceKind.TABLET -> "your other tablet"
        DeviceKind.WEB -> "your web browser"
        DeviceKind.HOME_ASSISTANT -> "Home Assistant"
        else -> "your other phone"
    }

    private fun list(names: List<String>): String =
        if (names.size == 1) names[0] else names.dropLast(1).joinToString(", ") + " and " + names.last()
}
