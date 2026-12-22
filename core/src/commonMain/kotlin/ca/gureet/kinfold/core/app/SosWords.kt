// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

/** What both apps say of this phone's SOS when the family may not know what the person thinks they do. */
object SosWords {
    /** On the SOS screen: the server has the SOS. */
    const val TOLD = "Your family has been told, and sees where you are as you move."

    /** The same from a phone that doesn't know where it is ([FamilyState.mySosNoPlace]). */
    const val TOLD_NO_PLACE =
        "Your family has been told, but this phone doesn't know where you are. Check that location is on: Kinfold tells them as soon as it knows. Call them."

    /** Of someone else, whose SOS came without a position ([Sos.position]). */
    const val NO_PLACE = "their phone doesn't know where they are"

    /** On the SOS screen: the server has the SOS and woke no phone for it ([FamilyState.mySosUnwoken]). */
    const val UNWOKEN =
        "Your family has been told, but a phone that is asleep may not have rung: your server has woken their phones as often as it may this hour. Kinfold asks again as soon as it can. Call them."

    /** The same, in the home screen's card. */
    const val UNWOKEN_BANNER = "Your family has been told, but a phone that is asleep may not have rung. Tap to call someone."

    /** Over [END_OWED]. */
    const val END_OWED_TITLE = "Your SOS has ended on this phone"

    /** The family hasn't been told of its end ([FamilyState.mySosEndOwed]). */
    const val END_OWED = "Your family hasn't been told yet, and their phones still show it: Kinfold can't reach your server. It keeps trying."

    /** What follows it in the home screen's card. */
    const val END_OWED_TAP = "Tap to tell them another way."

    /** A text message to people who may still think that the person needs help. */
    const val OK_TEXT = "I'm OK. I ended my SOS in Kinfold, which hasn't been able to tell you yet."
}
