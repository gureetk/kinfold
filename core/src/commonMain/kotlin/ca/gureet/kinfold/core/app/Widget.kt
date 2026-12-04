// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.wire.Bytes

/**
 * What the home-screen widget shows, the same on both apps: the family at a glance, each person
 * with where they are in the family's own words (at one of its places, paused, approximate) and
 * when their phone last said where, someone in an SOS first. A home screen is seen by whoever
 * holds the phone, so while the person hides names and places in notifications the widget shows
 * neither, and says to open the app.
 */
object Widget {
    /** One person on the widget. [at] is when their position was taken, for the app to show as a time; null without one. */
    data class Line(val account: Bytes, val name: String, val initials: String, val where: String, val at: Long?, val sos: Boolean, val isMe: Boolean)

    /**
     * The widget as a whole: [lines] in order, or a [note] instead of them, and how many people
     * didn't fit. [inFamily] says the phone is in a family, so that checking in has someone to tell.
     */
    data class View(val lines: List<Line>, val note: String?, val more: Int = 0, val inFamily: Boolean = false)

    /** At most this many people fit on the widget. */
    const val MAX = 4

    fun of(st: FamilyState, max: Int = MAX): View {
        if (!st.setUp || st.circleId == null) return View(emptyList(), "Open Kinfold to set up your family.")
        if (st.hideNames) {
            val note = if (st.people.any { it.sos != null }) "SOS in your family. Open Kinfold." else "Open Kinfold to see your family."
            return View(emptyList(), note, inFamily = true)
        }
        // An SOS first, then everyone else as the family list has them, this phone's person last.
        val people = st.people.sortedWith(compareBy({ it.sos == null }, { it.isMe }))
        val lines = people.take(max).map { p ->
            val name = p.name ?: "Someone"
            Line(p.accountId, if (p.isMe) "You" else name, initials(name), where(p, st.places, st.precision), p.seen?.ts, p.sos != null, p.isMe)
        }
        return View(lines, null, (people.size - max).coerceAtLeast(0), inFamily = true)
    }

    /** Where [p] is, in the family's words: an SOS, paused, approximate, at a place or not. */
    fun where(p: Person, places: List<Place>, precision: Precision): String {
        val how = if (p.isMe) precision.flag else p.sharing
        val seen = p.seen
        return when {
            p.sos != null -> "SOS"
            how == "paused" -> if (p.isMe) "Your location is paused" else "Paused sharing"
            seen == null -> "No position yet"
            how == "approx" -> "Approximate location"
            else -> placeAt(places, seen.latE7, seen.lonE7)?.let { "At $it" } ?: "Not at a family place"
        }
    }

    /** The smallest of [places] that holds the position, by name. */
    fun placeAt(places: List<Place>, latE7: Long, lonE7: Long): String? =
        places.filter { distanceM(it.latE7, it.lonE7, latE7, lonE7) <= it.radiusM }.minByOrNull { it.radiusM }?.name

    /** Up to two letters for a name's badge: "Maya Singh" is "MS". */
    fun initials(name: String): String =
        name.split(' ', '-').filter { it.isNotBlank() }.take(2).joinToString("") { it.take(1).uppercase() }.ifEmpty { "?" }
}
