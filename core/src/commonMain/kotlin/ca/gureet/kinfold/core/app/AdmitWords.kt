// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

/** What both apps say under someone asking to join when the person's answer didn't go through. Either button can be tapped again. */
object AdmitWords {
    /** After [Family.allow] failed: they may be half in, which the app finishes by itself once it can. */
    const val ALLOW_FAILED = "They aren't in yet. Check that this phone is online, then try again, or decline."

    /** After [Family.decline] failed. */
    const val DECLINE_FAILED = "That didn't go through, and they're still waiting. Check that this phone is online, then try again."
}
