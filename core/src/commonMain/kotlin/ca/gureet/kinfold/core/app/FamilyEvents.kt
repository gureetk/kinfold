// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.FormerDevice
import ca.gureet.kinfold.core.client.ServerEvent
import ca.gureet.kinfold.core.client.SilenceAlert
import ca.gureet.kinfold.core.client.StoredItem
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.push.PushReceipt
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.launch

/** What the client tells an app, sent on to [family], the log, [reach] and the app's own [hooks]. */
class FamilyEvents(private val family: Family, private val host: FamilyHost, private val hooks: FamilyHooks, private val reach: Reach) : ClientListener {
    init {
        family.onAlert = { hooks.alert(it) }
        family.onQuiet = { hooks.quiet(it) }
        family.onLive = { forMs, everyMs -> hooks.live(forMs, everyMs) }
        family.onCrash = { hooks.crashSos() }
        family.showsEach = hooks.showsEach
    }

    override suspend fun delivered(delivery: Delivery) {
        val live = family.onDelivery(delivery, sharing = hooks.sharing())
        if (live != null) hooks.live(live, Motion.LIVE_UPLOAD_MS)
    }

    override suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device?) {
        log("refused", "reason" to reason.toString())
        if (reason == Reason.DOWNGRADED && circleId != null && sender != null) family.downgraded(circleId, sender)
    }

    override suspend fun downgraded(circleId: Bytes, sender: Device, receivers: List<Device>) = family.downgraded(circleId, sender, receivers)

    override suspend fun unreadable(circleId: Bytes, sender: Device, seq: ULong) = family.unreadable(circleId, sender, seq)

    override suspend fun serverBehind(circleId: Bytes) = family.serverBehind()

    override suspend fun unheard(circleId: Bytes, sender: Device, goes: List<FormerDevice>, misses: List<Device>) =
        family.unheard(circleId, sender, goes, misses)

    override suspend fun leftOut(circleId: Bytes, sender: Device, devices: List<Device>) = family.leftOut(circleId, sender, devices)

    override suspend fun silence(alert: SilenceAlert) {
        // The server may tell the same twice, as when the answer to its push got lost.
        val (title, text) = family.silence(alert) ?: return
        hooks.silenceAlert(alert.watchedDevice.hashCode(), title, text)
    }

    override suspend fun event(event: ServerEvent) {
        when (event) {
            is ServerEvent.JoinRequest -> joinAsks()
            is ServerEvent.WatchEnded -> family.watchEnded(event.watchedDevice, event.reason)
            is ServerEvent.ShareView -> family.linkViewed(event.linkId, event.views)
            is ServerEvent.Removed -> {
                log("removed", "seq" to event.seq)
                family.refresh()
            }
            is ServerEvent.Notice -> log("notice", "code" to event.code)
            is ServerEvent.Objects -> {}
            else -> log("event", "type" to event::class.simpleName)
        }
    }

    /**
     * Fetches who waits to be let in with this phone's invites, and tells its person: with
     * [onlyNew], only of someone they haven't heard of. [finish] as for [Family.pollAsks].
     */
    internal suspend fun joinAsks(onlyNew: Boolean = false, finish: Boolean = true) {
        val shown = family.ui.value.asks.map { it.ask.deviceId }.toSet()
        val asks = family.pollAsks(finish)
        val new = asks.filter { family.isNew("ask/${Family.b64(it.pending.inviteId)}/${Family.b64(it.ask.deviceId)}") && it.ask.deviceId !in shown }
        val ask = (if (onlyNew) new else asks).firstOrNull() ?: return
        hooks.joinRequest(family.nameForNotice(ask))
    }

    override suspend fun stream(change: StreamChange) {
        reach.stream(change)
        family.teens.streamUp(change is StreamChange.Connected)
        hooks.stream(change)
    }

    override suspend fun caughtUp() {
        family.teens.caughtUp()
        family.showAll()
        // Not on the stream's own coroutine, which the answers to these uploads come through.
        val sharing = hooks.sharing()
        family.background.launch {
            family.attempt("sending what is owed") { family.catchUp() }
            if (sharing) family.attempt("sending where the phone is") { family.sendUnsent() }
        }
        hooks.caughtUp()
    }

    override suspend fun unwoken(circleId: Bytes) = log("wake", "state" to "none_left")

    override suspend fun logChanged(circleId: Bytes, seq: Long) {
        log("log", "seq" to seq)
        family.logChanged()
    }

    override suspend fun stateDiffers(circleId: Bytes, sender: Device) {
        family.stateDiffers(sender)
    }

    override suspend fun forked(circleId: Bytes, sender: Device) {
        family.forked(sender)
    }

    override suspend fun branched(circleId: Bytes) {
        family.branched()
    }

    override suspend fun linkedWithoutPostQuantum(sender: Device) {
        family.linkedWithoutPostQuantum(sender)
    }

    override suspend fun keyNotPublished() {
        family.keyNotPublished()
    }

    override suspend fun lostNotRemoved() {
        family.lostNotRemoved()
    }

    override suspend fun confirmed(circleId: Bytes, over: Boolean) {
        family.confirmed(over)
    }

    override suspend fun notRequiredAgain(circleId: Bytes) {
        family.notRequiredAgain()
    }

    override suspend fun timeSetBack() {
        // Not on the login's own coroutine, which may hold the family's records.
        family.background.launch {
            family.attempt("putting the kept times right") {
                family.mendTimes()
                family.refresh()
            }
        }
    }

    override suspend fun uploaded(circleId: Bytes) {
        // Not on the uploading coroutine, which may hold the family's records (§8.2 *When it goes*).
        val sharing = hooks.sharing()
        family.background.launch {
            family.attempt("telling Home Assistant") { family.homeAssistant.uploaded(circleId, sharing) }
            // The server takes messages: whatever waited for that goes too.
            family.attempt("sending what is owed") { family.catchUp() }
        }
    }

    override suspend fun pushDropped(reason: PushReceipt.Drop) {
        log("push_dropped", "reason" to reason.toString())
    }

    override suspend fun objectChanged(item: StoredItem) {
        if (item.type == "place") family.places.changed(item)
    }

    override suspend fun objectRewritten(item: StoredItem, replaced: Bytes?) {
        if (item.type == "place") family.places.putBack(item, replaced)
    }

    override suspend fun objectRefused(circleId: Bytes, objectId: Bytes?, author: Bytes?, reason: Reason) {
        family.places.refused(author, reason, repair = family.client()?.repairExcuses() == true)
    }

    override suspend fun failed(what: String, error: Throwable) {
        log("failed", "what" to what, "error" to describe(error))
    }

    private fun log(event: String, vararg fields: Pair<String, Any?>) = host.log(event, fields.toList())
}
