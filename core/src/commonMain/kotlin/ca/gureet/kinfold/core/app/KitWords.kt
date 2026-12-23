// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.KitDevice
import ca.gureet.kinfold.core.client.KitFamily
import ca.gureet.kinfold.core.client.KitLeft
import ca.gureet.kinfold.core.identity.DeviceKind

/**
 * What both apps show of each family a recovery kit opens, before the phone joins it (PROTOCOL.md
 * §10.4). The server alone says what is in it, and the person may notice what no phone can: that
 * someone in it was taken out, or that it ends before they last used their old phone. [date] words
 * a time in Unix ms as the phone writes dates.
 */
object KitWords {
    const val INTRO = "This is what your server shows of your family. Check it before this phone joins. A kit can't read names, so people are told apart by the day they joined."
    const val NONE = "Your kit couldn't open your family: a newer kit may have replaced it. This phone can still be set up as yours, and someone in the family can invite you again."
    const val LEAVE_OUT = "Leave out any you had left."

    /** After the family changed between the person's look and their going ahead. */
    const val MOVED = "Your family changed while you were looking at it. Check it again before you go on."

    /** Beside a kit that is due for replacing ([FamilyState.kitOld]). */
    const val OLD =
        "Your recovery kit is from before your family last changed. Make a new one and destroy the old paper: with the old one, " +
            "a dishonest server could show your next phone the family as it was then, with anyone who was taken out since."

    /** Over the card on the first screen that leads to the kit, while [FamilyState.kitLeft] says something. */
    const val LEFT_TITLE = "Your recovery kit isn't finished"

    /** The answer to [left] of someone who has the paper. */
    const val HAVE_IT = "I have it"

    /** What the making of the last kit left behind, and what to do about it. */
    fun left(kit: KitLeft): String = when (kit) {
        KitLeft.UNSEEN ->
            "Kinfold made a recovery kit for you, but closed before you said you have it. If you printed it, it works. " +
                "If you didn't, make a new one: the one nobody has then stops working."
        KitLeft.GONE ->
            "Kinfold began to make a new recovery kit for you and didn't finish. The one you had no longer works, and there's no new one yet. Make one now."
    }

    /** Every phone in use renews its key weekly (§4.5), so its person's own log entries stop when it does. */
    private const val MINE_QUIET_MS = 14 * 86_400_000L
    private const val ALL_QUIET_MS = 8 * 86_400_000L

    fun title(index: Int, count: Int): String = if (count == 1) "Your family" else "Family ${index + 1} of $count"

    /** Who is in [f], the person first. */
    fun people(f: KitFamily, date: (Long) -> String): String {
        val me = f.people.firstOrNull { it.isMe }
        val others = f.people.filter { !it.isMe }
        val mine = me?.let { "You joined on ${date(it.joinedAt)}" + if (it.admin) ", and are an admin." else "." }
        val theirs = when (others.size) {
            0 -> "Nobody else is in it."
            1 -> "One other person is in it, who joined on ${joined(others[0].joinedAt, others[0].admin, date)}."
            else -> "${others.size} other people are in it, who joined on ${list(others.map { joined(it.joinedAt, it.admin, date) })}."
        }
        return listOfNotNull(mine, theirs).joinToString(" ")
    }

    /** The person's own devices in [f]. */
    fun devices(f: KitFamily, date: (Long) -> String): String {
        val mine = f.myDevices.filter { !it.cutShort }
        val still = when (mine.size) {
            0 -> "None of your own devices is in it."
            else -> "Your own devices in it: ${list(mine.map { "${word(it)}, added on ${date(it.addedAt)}" })}."
        }
        val cut = "This phone is in it from an earlier try that stopped half way: that one is taken out.".takeIf { f.myDevices.any { it.cutShort } }
        return listOfNotNull(still, cut).joinToString(" ")
    }

    /**
     * Why what the server shows of [f] may be old, or null when nothing says so: its newest entries
     * by the person's own devices, or by anyone at all, are older by [nowMs] than phones in use
     * would leave them. A server that shows an old list on purpose can have fresh entries put on
     * it by someone in it, but none by the person's own devices.
     */
    fun warning(f: KitFamily, nowMs: Long, date: (Long) -> String): String? {
        val mine = f.iWroteAt?.takeIf { nowMs - it > MINE_QUIET_MS }?.let {
            "The last sign of your own devices in it is from ${date(it)}. Each one in use leaves one at least every week. If you used yours after that, your server is showing an old list."
        }
        if (mine != null) return "$mine $CHECK"
        if (nowMs - f.lastWroteAt <= ALL_QUIET_MS) return null
        return "The last sign of anyone's phone in it is from ${date(f.lastWroteAt)}. Each one in use leaves one at least every week, so your server may be showing an old list, such as from a backup. $CHECK"
    }

    private const val CHECK = "Ask someone in your family who is in it now, or whoever runs your server, before you go on."

    private fun joined(at: Long, admin: Boolean, date: (Long) -> String) = date(at) + if (admin) " (an admin)" else ""

    private fun word(d: KitDevice): String = when (d.kind) {
        DeviceKind.PHONE -> "a phone"
        DeviceKind.TABLET -> "a tablet"
        DeviceKind.WEB -> "a web browser"
        DeviceKind.HOME_ASSISTANT -> "Home Assistant"
        DeviceKind.RECOVERY -> "a recovery kit"
    }

    private fun list(items: List<String>): String = if (items.size == 1) items[0] else items.dropLast(1).joinToString("; ") + " and " + items.last()
}
