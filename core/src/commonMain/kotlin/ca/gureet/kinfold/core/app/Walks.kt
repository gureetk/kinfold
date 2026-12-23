// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.random.Random

/**
 * A safe walk as the screens show it: this person's own, or someone else's that this phone
 * follows (PROTOCOL.md §8.2 *Safe walks*). [placeName] is the destination, when the walker named
 * one of the family's places; [late] says the walk passed [untilMs] without ending.
 */
data class WalkView(
    val account: Bytes,
    val name: String,
    val mine: Boolean,
    val startedMs: Long,
    val untilMs: Long,
    val placeName: String?,
    val note: String?,
    val late: Boolean,
)

/**
 * Something this phone means to check at [atMs] by trusted time, such as a safe walk that should
 * have ended by then: the Android app sets an alarm for the earliest, and the iPhone, which can't
 * run then if iOS has suspended the app, schedules a notification of [title] and [text] a little
 * after, which it takes back once the deadline is gone from the list. [id] stays the same while the
 * deadline does.
 */
data class Deadline(val id: String, val atMs: Long, val title: String, val text: String)

/**
 * Safe walks (plan Phase 3, §8.2 `walk`): a person tells the family where they are going and by
 * when, their phone shares exactly at a moving phone's rate until they say they are there, and
 * every phone that follows walks alerts its person if they don't by then.
 *
 * The walker's phone: [start], [extend], [end]. Past the walk's end it asks its person whether they
 * are there, and shares at the live rate until they say so ([tick]). The others' phones keep each
 * walk that comes in, and once one runs late, fetch the inbox in case its `end` is waiting there,
 * and then alert their person ([tick]). Phones say they follow walks with the `walk` device feature
 * ([KeyBundle.FEATURE_WALK]); the walker's screen names those whose phones don't.
 */
class Walks internal constructor(private val f: Family) {
    private var rec = WalkRecords()
    private val lock = f.records(FILE) { rec = WalkRecords.decode(f.host.storage.read(FILE)) ?: WalkRecords() }

    /** Fixes go up at the live rate while the person's own walk runs late, this long at a time. */
    private var liveUntil = 0L

    /** A minute, which tests shorten. */
    internal var minuteMs = 60_000L

    /** How long after a walk's end a follower's phone alerts, which tests shorten. */
    internal var lateAfterMs = LATE_AFTER_MS

    /**
     * Starts a walk that should end [forMin] minutes from now, to the family's place [place] if
     * the person chose one, with [note]. True once the server has it; a walk already under way is
     * replaced. The phone shares exactly for the walk, whatever the person chose.
     */
    suspend fun start(forMin: Int, place: Bytes?, note: String?): Boolean {
        if (forMin !in 1..MAX_MIN) return false
        val c = f.client() ?: return false
        val id = c.circles().firstOrNull() ?: return false
        val moment = f.moment()
        val now = moment.at
        val w = Mine(Bytes.of(Random.nextBytes(ID_BYTES)), now, now + forMin * minuteMs, place, note?.let(::cleanNote), ended = false, asked = false, from = moment)
        val sent = send(c, id, w, "start")
        if (!sent) return false
        lock.withLock {
            rec.mine = w
            save()
        }
        f.log("walk", "state" to "started", "min" to forMin, "place" to (place != null), "note" to (w.note != null))
        f.refresh()
        return true
    }

    /** Gives the person's walk [byMin] more minutes from now, or from its end if that is later. */
    suspend fun extend(byMin: Int): Boolean {
        if (byMin !in 1..MAX_MIN) return false
        val c = f.client() ?: return false
        val id = c.circles().firstOrNull() ?: return false
        val w = lock.withLock { rec.mine?.takeIf { !it.ended } } ?: return false
        val moment = f.moment()
        val now = moment.at
        val until = maxOf(now, w.untilMs) + byMin * minuteMs
        val next = w.copy(untilMs = until, asked = false, from = moment)
        // `until` at most 12 hours after `ts` (§8.2).
        if (until - now > MAX_MIN * 60_000L) return false
        if (!send(c, id, next, "start")) return false
        lock.withLock {
            rec.mine = next
            save()
        }
        liveUntil = 0
        f.log("walk", "state" to "extended", "min" to byMin)
        f.refresh()
        return true
    }

    /** The person is there, or stops the walk. True once the server has it; the walk ends on this phone either way. */
    suspend fun end(): Boolean {
        val c = f.client() ?: return false
        val id = c.circles().firstOrNull()
        val w = lock.withLock {
            val w = rec.mine?.takeIf { !it.ended } ?: return@withLock null
            rec.mine = w.copy(ended = true)
            save()
            w
        } ?: return false
        liveUntil = 0
        val sent = id != null && send(c, id, w, "end")
        if (!sent) {
            // Told again at the next tick, so that nobody is alerted for a walk that ended.
            lock.withLock {
                rec.endOwed = true
                save()
            }
        }
        f.log("walk", "state" to "ended", "sent" to sent)
        f.refresh()
        return sent
    }

    private suspend fun send(c: Client, id: Bytes, w: Mine, state: String): Boolean {
        val p = linkedMapOf<String, Json>(
            "t" to Json.Str("walk"),
            "id" to Json.Str(Base64Url.encode(w.id.toByteArray())),
            "ts" to Json.Num(f.host.now().toLong()),
            "state" to Json.Str(state),
        )
        if (state == "start") {
            p["until"] = Json.Num(w.untilMs)
            w.place?.let { p["place"] = Json.Str(Base64Url.encode(it.toByteArray())) }
            w.note?.let { p["note"] = Json.Str(it) }
        }
        return f.attemptSend("telling of a walk") { c.send(id, Json.Obj(p), wake = Wake.NOTIFY) }
    }

    /** Puts right what lies ahead of now ([Family.mendTimes]): a walk goes back whole, as long as it was. */
    internal suspend fun mend(m: Mend) {
        val now = f.moment()
        lock.withLock {
            if (liveUntil - m.now > LIVE_STEP_MS) liveUntil = 0
            val before = rec.encode()
            rec.mine = rec.mine?.let { w ->
                val back = w.startedMs - m.atMost(w.startedMs)
                w.copy(startedMs = w.startedMs - back, untilMs = w.untilMs - back, from = w.from?.back(back)?.mended(now))
            }
            val theirs = rec.theirs.mapNotNull { t ->
                val back = t.ts - (m.report(t.ts) ?: return@mapNotNull null)
                t.copy(ts = t.ts - back, untilMs = t.untilMs - back, from = t.from?.back(back)?.mended(now))
            }
            rec.theirs.clear()
            rec.theirs.addAll(theirs)
            if (!before.contentEquals(rec.encode())) save()
        }
    }

    /** Whether the person's own walk is under way at [now], so that the phone shares exactly (§8.2). */
    internal fun sharingExactly(now: Moment): Boolean {
        val w = rec.mine ?: return false
        return !w.ended && now.past(w.untilMs, w.from ?: now) < OVER_AFTER_MS
    }

    /** When the person's own walk started, if one is under way. */
    internal fun startedMs(): Long? = rec.mine?.takeIf { !it.ended }?.startedMs

    /**
     * What the clock brings: the person's own walk past its end asks them whether they are there,
     * and shares at the live rate; someone else's walk past its end, once the inbox has been fetched
     * and it still hasn't ended, alerts this phone's person. The apps call it about once a minute
     * while a walk is under way, and at each [Deadline]; the family's maintenance calls it too. A
     * walk is past its end once any of the phone's clocks has counted that far ([Moment]).
     */
    suspend fun tick() {
        val c = f.client() ?: return
        val now = f.moment()
        lock.withLock {
            val before = rec.encode()
            rec.mine = rec.mine?.let { w -> w.copy(from = (w.from ?: now).kept(now)) }
            for (i in rec.theirs.indices) rec.theirs[i] = rec.theirs[i].let { t -> t.copy(from = (t.from ?: now).kept(now)) }
            if (!before.contentEquals(rec.encode())) save()
        }
        mine(c, now)
        theirs(c, now)
    }

    private suspend fun mine(c: Client, moment: Moment) {
        val now = moment.at
        val w = lock.withLock { rec.mine } ?: return
        if (lock.withLock { rec.endOwed }) {
            val id = c.circles().firstOrNull()
            if (id != null && send(c, id, w, "end")) {
                lock.withLock {
                    rec.endOwed = false
                    save()
                }
            }
        }
        val past = moment.past(w.untilMs, w.from ?: moment)
        val over = past >= OVER_AFTER_MS
        if (w.ended || over) {
            lock.withLock {
                // An ended walk goes once the family has heard of its end; any walk 12 hours past its end.
                if (rec.mine == w && (over || !rec.endOwed)) {
                    rec.mine = null
                    rec.endOwed = false
                    save()
                }
            }
            return
        }
        if (past < 0) return
        if (!w.asked) {
            lock.withLock {
                rec.mine = w.copy(asked = true)
                save()
            }
            f.addAlert(
                AlertKind.WALK_CHECK, c.keys.accountId, "Are you there?",
                "Your safe walk was due to end at ${f.host.timeOfDay(w.untilMs)}. Say you're there, or ask for more time; until then your family sees you live.",
            )
            f.log("walk", "state" to "late")
        }
        if (now >= liveUntil - LIVE_STEP_MS / 2) {
            liveUntil = now + LIVE_STEP_MS
            f.onLive?.invoke(LIVE_STEP_MS)
        }
    }

    private suspend fun theirs(c: Client, now: Moment) {
        val due = lock.withLock {
            // One this phone's person hasn't been told of goes only by trusted time: the phone's own clocks may be what says it is late.
            val gone = rec.theirs.removeAll { now.at >= it.untilMs + OVER_AFTER_MS || it.alerted && it.past(now) >= OVER_AFTER_MS }
            if (gone) save()
            rec.theirs.filter { !it.alerted && it.past(now) >= lateAfterMs }
        }
        if (due.isEmpty()) return
        // The walk's end may be waiting on the server, as for a phone that slept (§8.2).
        f.attempt("fetching the inbox for a walk") { c.fetchInbox() }
        for (t in due) {
            val still = lock.withLock {
                val i = rec.theirs.indexOfFirst { it.account == t.account && it.id == t.id }
                if (i < 0 || rec.theirs[i].alerted || rec.theirs[i].untilMs != t.untilMs) return@withLock false
                rec.theirs[i] = rec.theirs[i].copy(alerted = true)
                save()
                true
            }
            if (!still) continue
            val who = f.nameOrSomeone(t.account)
            val to = placeName(c, t.place)?.let { " to $it" } ?: ""
            f.addAlert(
                AlertKind.WALK_LATE, t.account, "$who isn't there yet",
                "Their safe walk$to was due to end at ${f.host.timeOfDay(t.untilMs)}. Check where they are, and call them.",
            )
            f.log("walk", "state" to "late_alerted")
        }
        f.refresh()
    }

    /** A `walk` from someone in the family (§8.2). */
    internal suspend fun event(d: Delivery) {
        val p = d.payload
        val c = f.client() ?: return
        if (d.sender.accountId == c.keys.accountId) return
        val now = f.moment()
        val walkId = p.string("id")?.let { Base64Url.decode(it) }?.takeIf { it.size == ID_BYTES }?.let { Bytes.of(it) } ?: return
        val ts = p.long("ts") ?: return
        val who = f.nameOrSomeone(d.sender.accountId)
        when (p.string("state")) {
            "start" -> {
                val until = p.long("until") ?: return
                if (until <= ts || until - ts > MAX_MIN * 60_000L) {
                    f.log("walk", "state" to "ignored")
                    return
                }
                val place = p.string("place")?.let { Base64Url.decode(it) }?.let { Bytes.of(it) }
                val note = p.string("note")?.let(::cleanNote)
                var news = false
                val before = lock.withLock {
                    val known = rec.theirs.lastOrNull { it.account == d.sender.accountId }
                    // An older message takes back neither the walk already known nor its time (§8.2).
                    if (known != null && (if (known.device == d.sender.id) known.seq >= d.seq else known.ts >= ts)) return@withLock null
                    news = true
                    val before = known?.takeIf { it.id == walkId }
                    rec.theirs.removeAll { it.account == d.sender.accountId }
                    rec.theirs.add(Theirs(d.sender.accountId, walkId, ts, until, place, note, alerted = false, d.sender.id, d.seq, from = now))
                    save()
                    before
                }
                if (!news) return
                val to = placeName(c, place)?.let { " to $it" } ?: ""
                val noteLine = note?.let { " \"$it\"" } ?: ""
                if (before == null) {
                    f.addAlert(
                        AlertKind.WALK, d.sender.accountId, "$who started a safe walk$to",
                        "They expect to be there by ${f.host.timeOfDay(until)}; this phone tells you if they aren't.$noteLine",
                    )
                } else {
                    f.addAlert(AlertKind.WALK, d.sender.accountId, "$who needs more time", "They now expect to be there by ${f.host.timeOfDay(until)}.$noteLine")
                }
                f.log("walk", "state" to "heard", "from" to Family.b64(d.sender.id))
            }
            "end" -> {
                val was = lock.withLock {
                    val i = rec.theirs.indexOfFirst { it.account == d.sender.accountId && it.id == walkId }
                    if (i < 0) return@withLock null
                    val was = rec.theirs.removeAt(i)
                    save()
                    was
                } ?: return
                f.addAlert(AlertKind.WALK_END, d.sender.accountId, "$who ended their safe walk", "At ${f.host.timeOfDay(ts)}." + if (was.alerted) " It ran late." else "")
                f.log("walk", "state" to "heard_end", "from" to Family.b64(d.sender.id))
            }
            else -> return
        }
        f.refresh()
    }

    // ---- for the screens ----

    /** The walks to show, this person's own first, and the names of those whose phones won't alert if the walker is late. */
    internal suspend fun shown(c: Client, st: CircleState?, places: List<Place>, nameOf: (Bytes) -> String): Triple<WalkView?, List<WalkView>, List<String>> {
        val me = c.keys.accountId
        val now = f.moment()
        val (mine, theirs) = lock.withLock {
            rec.theirs.removeAll { st?.members?.containsKey(it.account) == false }
            rec.mine?.takeIf { !it.ended } to rec.theirs.toList()
        }
        fun placeOf(id: Bytes?): String? = id?.let { p -> places.firstOrNull { it.id == p }?.name }
        val own = mine?.let { WalkView(me, nameOf(me), true, it.startedMs, it.untilMs, placeOf(it.place), it.note, now.past(it.untilMs, it.from ?: now) >= 0) }
        val others = theirs.map { WalkView(it.account, nameOf(it.account), false, it.ts, it.untilMs, placeOf(it.place), it.note, it.past(now) >= lateAfterMs) }
            .sortedBy { it.untilMs }
        val unfollowed = st?.members?.values?.filter { m ->
            m.accountId != me && st.receivingDevices().none { it.accountId == m.accountId && (it.bundle?.features ?: 0L) and KeyBundle.FEATURE_WALK != 0L }
        }?.map { nameOf(it.accountId) }?.sorted() ?: emptyList()
        return Triple(own, others, unfollowed)
    }

    /** What this phone means to check, and when (see [Deadline]). Words only what happened while the person hides names. */
    internal suspend fun deadlines(hideNames: Boolean, nameOf: (Bytes) -> String): List<Deadline> {
        val (mine, theirs) = lock.withLock { rec.mine?.takeIf { !it.ended && !it.asked } to rec.theirs.filter { !it.alerted } }
        val out = ArrayList<Deadline>()
        mine?.let { w ->
            out.add(Deadline("walk-" + Base64Url.encode(w.id.toByteArray()), w.untilMs, "Are you there?", "Your safe walk was due to end. Open Kinfold to say you're there, or ask for more time."))
        }
        for (t in theirs) {
            val title = if (hideNames) AlertKind.WALK_LATE.plainTitle else nameOf(t.account) + " isn't there yet"
            out.add(Deadline("walk-" + Base64Url.encode(t.id.toByteArray()), t.untilMs + lateAfterMs, title, "Their safe walk was due to end. Open Kinfold to see where they are."))
        }
        return out.sortedBy { it.atMs }
    }

    private suspend fun placeName(c: Client, place: Bytes?): String? {
        place ?: return null
        val id = c.circles().firstOrNull() ?: return null
        val st = c.state(id) ?: return null
        return f.places.list(c, id, st).firstOrNull { it.id == place }?.name
    }

    /** Forgets every walk: the phone left the family. */
    internal suspend fun forget() {
        lock.withLock {
            rec = WalkRecords()
            save()
        }
        liveUntil = 0
    }

    private fun save() {
        f.host.storage.write(FILE, rec.encode())
    }

    /** The person's own walk. [from] is when this phone last set [untilMs], by its clocks; null in records from before it was kept. */
    internal data class Mine(
        val id: Bytes, val startedMs: Long, val untilMs: Long, val place: Bytes?, val note: String?, val ended: Boolean, val asked: Boolean, val from: Moment? = null,
    )

    /**
     * Someone's walk, and the envelope that last told of it: the [device] it came from (null in records
     * from before it was kept), its `seq`, and when this phone heard it, by its clocks ([from]; null as before).
     */
    internal data class Theirs(
        val account: Bytes, val id: Bytes, val ts: Long, val untilMs: Long, val place: Bytes?, val note: String?, val alerted: Boolean, val device: Bytes?, val seq: ULong,
        val from: Moment? = null,
    ) {
        /** How far [now] is past the walk's end. */
        fun past(now: Moment): Long = now.past(untilMs, from ?: now)
    }

    companion object {
        const val FILE = "app-walks"

        /** `until` is at most 12 hours after `ts` (§8.2). */
        const val MAX_MIN = 12 * 60

        /** A walk with no `end` is over this long after its `until` (§8.2). */
        const val OVER_AFTER_MS = 12 * 3_600_000L

        /** How long after `until` a follower's phone alerts: a minute, for clocks and a last fix. */
        const val LATE_AFTER_MS = 60_000L

        const val LIVE_STEP_MS = 5 * 60_000L
        const val MAX_NOTE = 140
        private const val ID_BYTES = 8

        internal fun cleanNote(s: String): String? = PlainText.line(s, MAX_NOTE)
    }
}

internal class WalkRecords {
    var mine: Walks.Mine? = null

    /** Whether the person's walk ended here but the family wasn't told yet. */
    var endOwed = false
    val theirs = ArrayList<Walks.Theirs>()

    fun encode(): ByteArray = Json.Obj(
        linkedMapOf<String, Json>(
            "v" to Json.Num(1),
            "owed" to Json.Bool(endOwed),
            "theirs" to Json.Arr(
                theirs.map { t ->
                    Json.Arr(
                        listOf(
                            b64(t.account), b64(t.id), Json.Num(t.ts), Json.Num(t.untilMs), t.place?.let { b64(it) } ?: Json.Null,
                            t.note?.let { Json.Str(it) } ?: Json.Null, Json.Bool(t.alerted), t.device?.let { b64(it) } ?: Json.Null, Json.Str(t.seq.toString()),
                            Moment.toJson(t.from),
                        ),
                    )
                },
            ),
        ).also { m ->
            mine?.let { w ->
                m["mine"] = Json.Arr(
                    listOf(
                        b64(w.id), Json.Num(w.startedMs), Json.Num(w.untilMs), w.place?.let { b64(it) } ?: Json.Null,
                        w.note?.let { Json.Str(it) } ?: Json.Null, Json.Bool(w.ended), Json.Bool(w.asked), Moment.toJson(w.from),
                    ),
                )
            }
        },
    ).encode()

    companion object {
        private fun b64(b: Bytes): Json = Json.Str(Base64Url.encode(b.toByteArray()))

        private fun bytes(j: Json?): Bytes? = (j as? Json.Str)?.value?.let { Base64Url.decode(it) }?.let { Bytes.of(it) }

        private fun num(j: Json?): Long? = (j as? Json.Num)?.value

        private fun str(j: Json?): String? = (j as? Json.Str)?.value

        private fun bool(j: Json?): Boolean = (j as? Json.Bool)?.value == true

        fun decode(data: ByteArray?): WalkRecords? {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return null
            val r = WalkRecords()
            r.endOwed = bool(o["owed"])
            (o["mine"] as? Json.Arr)?.items?.let { a ->
                val id = bytes(a.getOrNull(0))
                val started = num(a.getOrNull(1))
                val until = num(a.getOrNull(2))
                if (id != null && started != null && until != null) {
                    r.mine = Walks.Mine(id, started, until, bytes(a.getOrNull(3)), str(a.getOrNull(4)), bool(a.getOrNull(5)), bool(a.getOrNull(6)), Moment.of(a.getOrNull(7)))
                }
            }
            (o["theirs"] as? Json.Arr)?.items?.forEach { j ->
                val a = (j as? Json.Arr)?.items ?: return@forEach
                val account = bytes(a.getOrNull(0)) ?: return@forEach
                val id = bytes(a.getOrNull(1)) ?: return@forEach
                val ts = num(a.getOrNull(2)) ?: return@forEach
                val until = num(a.getOrNull(3)) ?: return@forEach
                r.theirs.add(
                    Walks.Theirs(
                        account, id, ts, until, bytes(a.getOrNull(4)), str(a.getOrNull(5)), bool(a.getOrNull(6)), bytes(a.getOrNull(7)),
                        str(a.getOrNull(8))?.toULongOrNull() ?: 0UL, Moment.of(a.getOrNull(9)),
                    ),
                )
            }
            return r
        }
    }
}
