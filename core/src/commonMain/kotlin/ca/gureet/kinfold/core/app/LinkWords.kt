// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

/** What became of a share link the person ended ([Family.endLink]). */
enum class LinkEnd {
    /** It has ended here and on the server. */
    ENDED,

    /** It has ended here, and nothing more goes to it. The server hasn't confirmed that it has there, and is asked again. */
    HERE,

    /** This phone couldn't keep that it ended, so it goes on. */
    FAILED,
}

/** What the share links' screen says beside the links, in the same words on both phones (PROTOCOL.md §12). */
object LinkWords {
    /** What to tell the person who ended a link and got [end]; null when there is nothing to add. */
    fun ended(end: LinkEnd): String? = when (end) {
        LinkEnd.ENDED -> null
        LinkEnd.HERE ->
            "Ended on this phone. Your server hasn't confirmed it yet, so people with the link may still see your last position. Kinfold keeps trying."
        LinkEnd.FAILED -> "Couldn't end the link. Try again in a moment."
    }

    /**
     * What holds for every link now: this phone has [stopped] sending to the family (§6.7, §7.7), or
     * its clock and the server's are more than ten minutes apart ([clocksApart]), of which either may
     * be the wrong one.
     */
    fun notes(stopped: Boolean, clocksApart: Boolean): List<String> = listOfNotNull(
        if (stopped) "This phone has stopped sending to your family, so your links get no updates either. The home screen says why." else null,
        if (clocksApart) {
            "This phone's clock and your server's are more than 10 minutes apart, so the times below may be wrong. " +
                "A link stops getting updates once the time you chose is over on this phone."
        } else {
            null
        },
    )
}
