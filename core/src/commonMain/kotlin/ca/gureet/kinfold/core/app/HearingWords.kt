// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

/**
 * What the apps say of a phone whose person doesn't share: with sharing off nothing keeps the app
 * running, so whether an SOS or a message reaches the phone while Kinfold is closed depends on what
 * else wakes it. The person has to know which it is.
 */
object HearingWords {
    /** Nothing wakes the phone: an iPhone whose server has no way to Apple, or an Android phone that may not run in the background. */
    const val ONLY_OPEN = "While sharing is off and Kinfold is closed, this phone may hear of an SOS or a message only when you open it."

    /** An Android phone that looks at the server on its own every so often. */
    const val VISITS =
        "While sharing is off and Kinfold is closed, this phone looks for news about every 15 minutes. You may hear of an SOS or a message that much later."

    /** An Android phone that keeps its connection. */
    const val CONNECTED = "While sharing is off, this phone stays connected to your server, so an SOS or a message still rings at once."

    /** The same on a phone whose battery settings hold it back. */
    const val CONNECTED_LIGHTLY =
        "While sharing is off, this phone stays connected to your server. Until you turn battery optimization off for Kinfold, " +
            "Android may still hold back an SOS or a message while the phone sleeps."

    /** What an iPhone's person can do about [ONLY_OPEN]. */
    const val NO_PUSH = "Your server can't send this phone notifications. Whoever runs it can set that up."

    /** The question an Android phone asks when sharing is off, and its answers. */
    const val STAY_TITLE = "Stay connected while you don't share?"
    const val STAY =
        "Then an SOS from your family, a message or a request to check in still rings at once when Kinfold is closed. " +
            "Kinfold keeps a connection to your server for it, never your location, and Android shows a small notification."
    const val STAY_YES = "Stay connected"
    const val STAY_NO = "Not now"
}
