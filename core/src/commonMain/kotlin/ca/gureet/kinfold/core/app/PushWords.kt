// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.push.PushMessage
import ca.gureet.kinfold.core.push.PushReceipt

/** What the notification for a push says, where the phone words it outside the app (API.md §12). */
internal data class PushWords(
    val title: String,
    val text: String,
    /** Whether it should break through Focus where the phone allows, as an SOS or a silence alert. */
    val urgent: Boolean = false,
    /** The same for notifications that belong together ([Alert.tag]). */
    val group: String,
    /** Whether it makes no sound: old news, or one more of messages that rang already. */
    val quiet: Boolean = false,
    /** Whether the phone has shown the very same before, so that this one takes its place. */
    val again: Boolean = false,
) {
    constructor(alert: Alert, quiet: Boolean, again: Boolean = false) : this(alert.title, alert.text, alert.kind.urgent, group(alert), quiet, again)

    companion object {
        /** Silence alerts have a hook of their own, which gives the app a number for the phone ([FamilyHooks.silenceAlert]). */
        private fun group(alert: Alert): String =
            if (alert.kind == AlertKind.SILENCE && alert.device != null) "silence:${alert.device.hashCode()}" else alert.tag

        fun join(name: String, again: Boolean) = PushWords(JoinWords.title(name), JoinWords.TEXT, group = JoinWords.GROUP, quiet = again, again = again)
    }
}

/**
 * [FamilyHooks] of a process that only opens a push, such as one of an iPhone's extensions. What
 * its push brings is kept by [Family], which [wordsFor] asks; [sharing] is the person's choice.
 */
internal class PushHooks(private val sharing: Boolean) : FamilyHooks {
    /** Who asks to join, once the core has said so. */
    var asker: String? = null
        private set

    override val showsEach: Boolean get() = false

    override fun sharing(): Boolean = sharing

    // A location push gets one fix whatever it held; there is no live mode here.
    override fun live(forMs: Long, everyMs: Long) {}

    override fun silenceAlert(id: Int, title: String, text: String) {}

    override fun joinRequest(name: String) {
        asker = name
    }

    override fun stream(change: StreamChange) {}
}

/**
 * What the notification for the push that came to [receipt] says, once the client has handled it;
 * null if there is nothing to say, for the app's fixed text.
 *
 * It says one alert. When the inbox held more, or another process of the app opened a push and
 * couldn't show what it brought, the pushes that follow say those. A wake-up doesn't say what for:
 * if it brought nothing, it may be someone who asks to join, whom the server tells only an open
 * stream of (API.md §9), so that is looked up. And a push may come twice, or after the app heard of
 * the same over the stream: then the phone says again what it said last, without a sound, and the
 * notification takes the earlier one's place.
 */
internal suspend fun Home.wordsFor(receipt: PushReceipt, hooks: PushHooks): PushWords? {
    if (receipt is PushReceipt.Dropped) return null
    family.sayNext()?.let { return PushWords(it.alert, quiet = !it.ring) }
    if (receipt is PushReceipt.Late || (receipt as? PushReceipt.Opened)?.message is PushMessage.Wake) {
        lookForAsks()
        hooks.asker?.let { return PushWords.join(it, again = false) }
    }
    return family.saidLast()?.let { PushWords(it, quiet = true, again = true) } ?: family.askerName()?.let { PushWords.join(it, again = true) }
}
