// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.family

import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.share.Connection
import ca.gureet.kinfold.share.Here
import ca.gureet.kinfold.share.Notifications
import ca.gureet.kinfold.share.SharingService
import ca.gureet.kinfold.ui.MainActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/** What the core's family events ask of this app: the sharing service, notifications and the connection. */
object Events : FamilyHooks {
    override fun sharing(): Boolean = SharingService.sharing

    override fun live(forMs: Long, everyMs: Long) = SharingService.live(forMs, everyMs)

    override fun silenceAlert(id: Int, title: String, text: String) = Notifications.alert(Kinfold.context, id, title, text)

    override fun alert(alert: Alert) = Notifications.family(Kinfold.context, alert)

    /** Old news stays in the list. A message takes the place of the person's last one, without a sound. */
    override fun quiet(alert: Alert) {
        if (alert.kind == AlertKind.CHAT) Notifications.family(Kinfold.context, alert, quiet = true)
    }

    /**
     * This phone's SOS started, or is over: the one place that sets the mark ([Kinfold.sosActive]).
     * The location engine goes live until it ends. The first position doesn't wait for that, which
     * a phone without the service, or one that Android lets start it only later, may never get to.
     */
    override fun sos(on: Boolean) {
        Kinfold.sosActive = on
        Kinfold.scope.launch(Dispatchers.Main) { SharingService.sos(Kinfold.context, on) }
        if (on) {
            Kinfold.scope.launch {
                Here.seen(Kinfold.context, timeoutMs = FIRST_FIX_MS, maxAgeMs = Here.GOOD_AGE_MS)?.let { Kinfold.family.sosFix(it) }
            }
        }
    }

    /** How long to look for the first position of an SOS: a cold start of the receiver takes this long under a poor sky. */
    private const val FIRST_FIX_MS = 60_000L

    override fun joinRequest(name: String) {
        if (!MainActivity.visible) Notifications.joinRequest(Kinfold.context, name)
    }

    override fun stream(change: StreamChange) {
        Connection.changed(change)
        SharingService.show()
    }

    override fun caughtUp() = Connection.nowCaughtUp()
}
