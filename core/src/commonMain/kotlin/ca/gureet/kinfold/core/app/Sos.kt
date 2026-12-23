// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/** Someone's SOS: when it started, and the latest position it carried, always exact; null while their phone doesn't know where it is. */
data class Sos(val startedAt: Long, val position: Seen?, val note: String?, val crash: Boolean = false)

/**
 * SOS messages (§8.2 `sos`): this phone's own, from its start until the family has its end, and
 * the family's. The app goes through [Family.startSos], [Family.sosFix] and [Family.endSos].
 */
internal class SosCalls(private val f: Family) {
    @Volatile
    private var askingToWake: Job? = null

    /**
     * Starts an SOS (§8.2 `sos`) from [at], the newest position the phone has, however old, or from
     * the last one this app took if that is newer, or from none if there is none: the whole
     * circle is woken with a notification, and nobody waits for a better position first. It lasts
     * until [end]; meanwhile each new fix goes up as an exact update, whatever the phone's
     * precision ([fix]), the first one at once. True once the server has the start; if it hasn't,
     * the phone goes on trying ([Family.catchUp]), and the app offers the person another way to
     * reach their family.
     */
    suspend fun start(at: Seen?, cause: String? = null): Boolean {
        val from = listOfNotNull(at, f.ui.value.myPosition).maxByOrNull { it.ts }
        val mine = MySos(f.host.now().toLong(), from, cause)
        // The end of the last one has nothing left to say, and mustn't end this one. But while the
        // family doesn't know of it, to them an SOS is on, and this one's end is theirs as well.
        mine.heard = f.owed.owes(Owed.SOS)
        // What the phone does in the background leaves this start alone: the person waits to hear how it went.
        mine.starting = true
        f.lock.withLock {
            f.rec.mySos = mine
            f.save()
        }
        return try {
            starting(mine, from)
        } finally {
            mine.starting = false
        }
    }

    private suspend fun starting(mine: MySos, from: Seen?): Boolean {
        f.owed.drop { it == Owed.SOS }
        f.log("sos", "state" to "started_here", "crash" to (mine.cause == CrashDetection.CAUSE), "position_age_ms" to from?.let { mine.startedAt - it.ts })
        f.onSos?.invoke(true)
        f.refresh()
        return tell(mine, from, starts = true)
    }

    /**
     * Ends this phone's SOS, telling the circle. True once the server has that; until then it is
     * owed ([Owed]), for as long as the family's phones show the SOS as going on. From here on no
     * start or update of it is sealed ([isOn]), so the end is the last the family hears of it, in
     * the order they go by (§8.2 *SOS*). It is dated no earlier than what went before, whatever the
     * clock did since, for phones that still go by that. Nothing goes for an SOS that surely never
     * reached the server: it would wake every phone for nothing.
     */
    suspend fun end(): Boolean {
        val mine = f.lock.withLock { f.rec.mySos } ?: return !f.owed.owes(Owed.SOS)
        val now = f.host.now().toLong()
        val last = mine.last
        if (mine.heard) {
            val ts = maxOf(now, mine.startedAt, (last?.ts ?: 0) + 1)
            // Owed before the SOS goes off this phone, which may be stopped in between.
            f.owed.add(
                Owed.Item(
                    Owed.SOS, Payloads.sos(ts.toULong(), "cancel", last?.latE7, last?.lonE7, last?.accM), wake = true, since = now,
                    lapsesAt = maxOf(mine.startedAt, mine.heardAt) + Family.SOS_LASTS_MS,
                ),
            )
        }
        val over = f.lock.withLock {
            if (isOn(mine)) f.rec.mySos = null
            f.save()
            f.rec.mySos == null
        }
        if (over) f.onSos?.invoke(false)
        f.log("sos", "state" to "ended_here", "lasted_ms" to now - mine.startedAt, "heard" to mine.heard)
        f.refresh()
        f.attempt("ending the SOS") { f.owed.send(now = true) }
        return !f.owed.owes(Owed.SOS)
    }

    /**
     * Whether another device of this person's has said something of an SOS since this phone's ended
     * at [endedAt]: that is the later word, and an end that this phone still owes would undo it
     * (§8.2). It asks the server first, unless the end is only just due.
     */
    suspend fun overtaken(c: Client, id: Bytes, endedAt: Long): Boolean {
        val me = c.keys.accountId
        if (c.state(id)?.receivingDevices()?.any { it.accountId == me && it.id != c.keys.deviceId } != true) return false
        if (f.host.now().toLong() - endedAt >= Family.SOS_EVERY_MS) c.fetchInbox()
        return f.lock.withLock { f.rec.sos[b64(me)] }?.let { it.device != b64(c.keys.deviceId) && it.at > endedAt } == true
    }

    /** Whether this phone's SOS is on. */
    fun isOn(): Boolean = f.rec.mySos != null

    /** Whether [mine] is still this phone's SOS: asked as each start and update is sealed, once the person may have ended it. */
    private fun isOn(mine: MySos): Boolean = f.rec.mySos?.startedAt == mine.startedAt

    /**
     * A new fix during this phone's SOS: the start again if it hasn't reached the server, otherwise
     * an update at most every [Family.SOS_EVERY_MS], without waking anyone. The first since the SOS started
     * goes at once, where the start had an old position or none. True if it went up.
     */
    suspend fun fix(at: Seen): Boolean {
        val mine = f.lock.withLock {
            f.rec.mySos?.also {
                it.last = at
                f.saveSoon()
            }
        } ?: return false
        return tell(mine, at)
    }

    /**
     * Without waiting for a new position, which a phone lying still indoors may never get: sends
     * again what the family has to have of this phone's SOS. That is its start until the server has
     * it, and the wake-up once the server gives one again.
     */
    suspend fun again() {
        val mine = f.lock.withLock { f.rec.mySos } ?: return
        if (!mine.delivered || (!mine.woken && f.client()?.wakesFrom() == null)) tell(mine, mine.last)
    }

    /**
     * Tells the family of this phone's SOS with the position [at], or without one: its start until
     * the server has it, then updates, at most one every [Family.SOS_EVERY_MS]. Only the start wakes their
     * phones, unless the server had no wake-up left for it: then an update asks again, once the
     * server says it has some (API.md §3), and so not with each. True if it went up. [starts] is
     * for [start] alone, which goes first.
     */
    suspend fun tell(mine: MySos, at: Seen?, starts: Boolean = false): Boolean {
        val c = f.client() ?: return false
        val id = c.family() ?: return false
        // The start is tried however full the hour is: nothing else matters more.
        val every = if (mine.delivered) c.positionsEvery(sos = true) ?: return false else 0
        var known = false
        // Where the person is now, as far as the family has been told only where they were, if that.
        val places = at != null && mine.isFresh(at)
        var first = false
        var now = 0L
        val start = f.lock.withLock {
            now = f.host.now().toLong()
            first = places && !mine.placed
            // The first new position doesn't wait its turn, unless the start is still on its way: that would start the SOS twice.
            val apart = if (first && mine.delivered) 0 else Family.SOS_EVERY_MS
            // A last try dated ahead of now, from before the clock was set back, holds back none.
            if (!isOn(mine) || (mine.starting && !starts) || now - mine.sentAt in 0 until maxOf(apart, every)) return@withLock null
            mine.starting = false
            mine.sentAt = now
            mine.placed = mine.placed || places
            // From here on the family may have heard of it, whatever becomes of this phone.
            known = mine.heard
            mine.heard = true
            f.save()
            !mine.delivered
        } ?: return false
        val payload = Payloads.sos((at?.ts ?: now).toULong(), if (start) "start" else "update", at?.latE7, at?.lonE7, at?.accM, mine.cause)
        val tried = f.trySend(if (start) "starting an SOS" else "updating the SOS") {
            c.send(id, payload, wake = if (mine.woken) null else Wake.NOTIFY, still = { isOn(mine) })
        }
        val mayGoOn = tried.sent || c.positionsEvery(sos = true) != null
        f.lock.withLock {
            // Not a second SOS that the person started meanwhile, whose own start hasn't gone.
            f.rec.mySos?.takeIf { isOn(mine) }?.let {
                if (tried.maybe) it.heardAt = f.host.now().toLong() else if (!known && it.heardAt == 0L) it.heard = false
                if (tried.sent) {
                    it.delivered = true
                    it.woken = it.woken || tried.woke
                } else {
                    if (first) it.placed = false
                    // The next position tries at once, unless the server just said to wait.
                    if (mayGoOn) it.sentAt = 0
                }
                f.save()
            }
        }
        if (tried.sent && start) f.log("sos", "state" to "start_sent", "woke" to tried.woke)
        if (tried.sent && !tried.woke) askToWakeLater(c)
        if (tried.sent) f.refresh()
        // A new position that came while the start was on its way.
        if (tried.sent && start) mine.last?.takeIf { !mine.placed && mine.isFresh(it) }?.let { tell(mine, it) }
        return tried.sent
    }

    /** Asks for the wake-up of this phone's SOS again once the server has said it gives one, and not before: each try it refuses counts against the phone. */
    private fun askToWakeLater(c: Client) {
        if (askingToWake?.isActive == true) return
        askingToWake = f.background.launch {
            val ms = (c.wakesFrom()?.toLong() ?: 0) - f.host.now().toLong()
            delay(ms.coerceIn(Family.SOS_EVERY_MS, 3_600_000L) + 500)
            askingToWake = null
            f.attempt("asking to wake the family again") { again() }
        }
    }

    /**
     * An SOS (§8.2 *SOS*): a start, an update with a new position, or its end. A person's messages
     * count in the order they were sealed, by their envelopes ([SosRec.isBefore]) and not by the time
     * of the position each carries: a start may carry one from before the last SOS ended. A start
     * always starts one. An update does if this phone never heard of the SOS, but once one ended,
     * only with a position from after that. One without a position, from a phone that doesn't know
     * where it is, is an SOS like any other, and says nothing of where its person is.
     */
    suspend fun received(d: Delivery) {
        val p = d.payload
        val ts = p.long("ts") ?: return
        val pos = f.positionOf(p)
        val state = p.string("state") ?: return
        if (state != "start" && state != "update" && state != "cancel") return
        val from = d.sender.accountId
        val key = b64(from)
        val note = Family.cleanText(p.string("note"))
        // A cause this phone doesn't know makes an ordinary SOS (§8.1).
        val crash = state != "cancel" && p.string("cause") == CrashDetection.CAUSE
        val change = f.lock.withLock { keep(d, state, ts, pos, note, crash) } ?: return
        if (pos != null) f.place(d, pos) else f.lock.withLock { f.rec.heard[key] = maxOf(f.rec.heard[key] ?: 0, ts) }
        // A guardian counts an SOS with a position as one (§8.4): a phone in an SOS sends no other.
        f.teens.heardFrom(d, null, ts, position = pos != null)
        val late = f.lateWords(d)
        f.log(
            "sos",
            "state" to state, "from" to b64(d.sender.id), "age_ms" to d.openedAt.toLong() - ts, "position" to (pos != null), "change" to change, "late" to (late != null),
        )
        alertOf(change, d, note, crash, late, pos != null)
        f.refresh()
    }

    /**
     * Keeps what the message [d] says of its sender's SOS, under the lock. What that came to:
     * "started", "updated", "ended", or "none" for the end of one this phone never knew; null when
     * a later message already came.
     */
    private fun keep(d: Delivery, state: String, ts: Long, pos: Seen?, note: String?, crash: Boolean): String? {
        val key = b64(d.sender.accountId)
        val device = b64(d.sender.id)
        val at = d.sentAt.toLong()
        val old = f.rec.sos[key]
        // Handed over once more, since the app was stopped or failed after it kept this (§7.6): the person may not have been told yet.
        if (old != null && old.device == device && old.seq == d.seq) return if (!old.active) "ended" else if (old.startedAt == at) "started" else "updated"
        if (old != null && !old.isBefore(device, d.seq, at)) return null
        if (state == "update" && old?.active == false && ts <= old.at) return null
        val active = old?.takeIf { it.goesOn(at) }
        val starts = state == "start" || active == null
        f.rec.sos[key] = if (state == "cancel") {
            SosRec(false, active?.startedAt ?: at, pos, null, false, device, d.seq, at)
        } else {
            SosRec(
                true, if (starts) at else active.startedAt, pos ?: active?.position, note ?: active?.note,
                crash || (state != "start" && active?.crash == true), device, d.seq, at,
            )
        }
        f.save()
        return when {
            state == "cancel" -> if (active != null) "ended" else "none"
            starts -> "started"
            else -> "updated"
        }
    }

    private suspend fun alertOf(change: String, d: Delivery, note: String?, crash: Boolean, late: String?, hasPosition: Boolean) {
        val from = d.sender.accountId
        val at = d.sentAt.toLong()
        val name = f.nameOrSomeone(from)
        val noteLine = note?.let { "\n$it" } ?: ""
        val time = late ?: "at ${f.host.timeOfDay(at)}"
        // One that came late is still shown as going on if nobody ended it and it isn't run out, as on the phones that heard it in time.
        val look = (if (late != null) " ${Family.CAME_LATE}" else "") + when {
            !hasPosition -> " ${SosWords.NO_PLACE.replaceFirstChar { it.uppercase() }}. Check on them"
            d.openedAt.toLong() - at < Family.SOS_LASTS_MS -> " Open Kinfold to see where they are"
            else -> " Check on them"
        }
        when (change) {
            "started" -> if (crash) {
                f.addAlert(
                    AlertKind.SOS,
                    from,
                    "$name may have been in a crash",
                    "$name's phone felt what may have been a crash $time, and they didn't say they were OK.$look, and call them.$noteLine",
                )
            } else {
                f.addAlert(AlertKind.SOS, from, "SOS from $name", "$name started an SOS $time.$look.$noteLine")
            }
            "ended" -> f.addAlert(AlertKind.SOS_ENDED, from, "$name ended the SOS", if (late != null) "That was $late." else "At ${f.host.timeOfDay(at)}.")
        }
    }
}

/**
 * Someone's latest SOS message: going on or ended, when it started, and its position. And the
 * envelope it came in, which says what comes after it: the [device] it came
 * from (null in records from before it was kept), its `seq`, and when it counts as sent, [at].
 */
internal class SosRec(
    val active: Boolean,
    val startedAt: Long,
    /** The latest it carried; null while the phone says it doesn't know where it is. */
    val position: Seen?,
    val note: String?,
    val crash: Boolean,
    val device: String?,
    val seq: ULong,
    val at: Long,
) {
    /**
     * Whether an SOS message in an envelope [seq] from [device], sent at [at], comes after this one
     * (§8.2 *SOS*): by the envelopes' numbers from the same device, by when they were sent from another.
     */
    fun isBefore(device: String, seq: ULong, at: Long): Boolean = if (device == this.device) this.seq < seq else this.at < at

    /** Whether the SOS is still going on at [nowMs]: nobody ended it, and its last message isn't [Family.SOS_LASTS_MS] old. */
    fun goesOn(nowMs: Long): Boolean = active && nowMs - at < Family.SOS_LASTS_MS

    fun encode(): Json = Json.Arr(
        listOf(
            Json.Bool(active), Json.Num(startedAt),
            orNull(position?.ts), orNull(position?.latE7), orNull(position?.lonE7), orNull(position?.accM), orNull(note), Json.Bool(crash),
            // As text: a sequence number may be past what a JSON number holds exactly.
            orNull(device), Json.Str(seq.toString()), Json.Num(at),
        ),
    )

    companion object {
        fun decode(j: Json): SosRec? {
            val a = j.items ?: return null
            if (a.size < 7) return null
            val n = a.subList(1, 6).map { it.num }
            val startedAt = n[0] ?: return null
            return SosRec(
                a[0].bool ?: return null, startedAt, Records.position(n[1], n[2], n[3], n[4]), a[6].str, a.getOrNull(7).bool == true,
                a.getOrNull(8).str, a.getOrNull(9).str?.toULongOrNull() ?: 0UL, a.getOrNull(10).num ?: n[1] ?: startedAt,
            )
        }
    }
}

/**
 * This phone's own SOS: when it started, the latest position, if the phone has one, and what the
 * family knows of it. [placed] once a message has gone with where the person is now ([isFresh]).
 * [delivered] once the server has the start, and [woken] once it has woken their phones for it.
 * [heard] as soon as they may have heard of it at all, from before each message goes until it
 * surely didn't arrive; [heardAt] is when the last did or may have. [sentAt] is the last try that
 * the next one keeps its distance from.
 */
internal class MySos(
    var startedAt: Long,
    var last: Seen?,
    val cause: String? = null,
    var delivered: Boolean = false,
    var woken: Boolean = false,
    var heard: Boolean = false,
    var heardAt: Long = 0,
    var sentAt: Long = 0,
    var placed: Boolean = false,
) {
    /** While the SOS starts, until its first try goes out: nothing else sends for it. In memory only. */
    @Volatile
    var starting = false

    /** Whether [at] says where the person is in this SOS, and not only where they were before it. */
    fun isFresh(at: Seen): Boolean = at.ts >= startedAt - FRESH_MS

    fun encode(): Json = Json.Arr(
        listOf(
            Json.Num(startedAt), Json.Bool(delivered), Json.Num(sentAt), orNull(last?.latE7), orNull(last?.lonE7), orNull(last?.accM), orNull(last?.ts),
            orNull(cause), Json.Bool(woken), Json.Bool(heard), Json.Num(heardAt), Json.Bool(placed),
        ),
    )

    companion object {
        /** A position taken this long before the SOS started is as good as a new one. */
        private const val FRESH_MS = 60_000L

        fun decode(a: List<Json>): MySos? {
            val n = a.map { it.num }
            if (n.size < 7) return null
            val startedAt = n[0] ?: return null
            val sentAt = n[2] ?: return null
            val delivered = a[1].bool ?: false
            return MySos(
                startedAt, Records.position(n[6], n[3], n[4], n[5]), a.getOrNull(7).str, delivered,
                // Kept by a version before these: told of, and rung for, once its start had gone.
                woken = a.getOrNull(8).bool ?: delivered,
                heard = a.getOrNull(9).bool ?: delivered,
                heardAt = a.getOrNull(10).num ?: sentAt,
                sentAt = sentAt,
                placed = a.getOrNull(11).bool ?: delivered,
            )
        }
    }
}
