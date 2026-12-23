// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

/** What both apps' notifications say of someone who asks to join with this phone's invite. */
object JoinWords {
    /** Who the notification names while the person hides names in notifications, or when the asker gave none. */
    const val SOMEONE = "Someone"

    fun title(name: String): String = "$name asks to join"

    const val TEXT = "Open Kinfold and compare the safety code before you let them in."

    /** The iPhone's name for these notifications, which group together and replace each other. */
    const val GROUP = "join-request"
}
