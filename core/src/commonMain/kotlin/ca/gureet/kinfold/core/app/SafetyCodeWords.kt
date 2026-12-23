// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

/** The words around the safety code with someone in the family (PROTOCOL.md §11), on Your family and under an alert that asks to compare it. */
object SafetyCodeWords {
    /** On each person's card, on Your family. */
    const val SHOW = "Safety code"

    /** Under an alert that asks for it ([FamilyState.toCompare]). */
    const val COMPARE = "Compare safety codes"

    /** Instead of a code, when the person has left meanwhile. */
    const val GONE = "They aren't in the family any more."

    fun title(name: String?): String = "Safety code with ${name ?: "them"}"

    fun how(name: String?): String =
        "${if (name == null) "Their" else "$name's"} phone shows the same code: on Your family there, tap Safety code under your name. " +
            "Compare the two when you're together, or on a video call. The same code means that nobody has put a key of their own between you."

    const val DIFFER = "If they differ, one of your phones may not have heard of a replaced key yet. Open Kinfold on both while they're online, then look again. " +
        "If they still differ, don't rely on what you see from each other, and have an admin remove and invite the one whose phone was replaced or lost."
}
