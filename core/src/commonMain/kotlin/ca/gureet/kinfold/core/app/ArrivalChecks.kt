// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.random.Random

/**
 * A "not there by" check as the screens show it: this phone tells its person if [account] isn't at
 * the place [place] by [atMin] (minutes of the day) on [days] (bit 0 Monday). [placeName] is null
 * once the place is gone, and then the check never falls due. [nextMs] is when it next does, by
 * trusted time; [there] says whether, as far as this phone knows, they are there now.
 */
data class ArrivalCheck(
    val id: String,
    val account: Bytes,
    val name: String,
    val place: Bytes,
    val placeName: String?,
    val days: Int,
    val atMin: Int,
    val nextMs: Long?,
    val there: Boolean,
) {
    /** "Mon–Fri by 08:45". */
    val text: String get() = TeenWords.days(days) + " by " + TeenWords.clock(atMin)
}

/**
 * "Not there by" checks (plan §4, Phase 3): "tell me if Leo isn't at school by 8:45". Arrival and
 * departure alerts alone don't cover it, since they say nothing when nothing happens.
 *
 * A check belongs to the phone that set it: it is worked out from what the family already sends
 * this phone, the `evt`s that say someone arrived at a place or left it, and their positions
 * (§8.2), and it sends nothing. So the person checked on learns nothing new about the one checking,
 * and the one checking learns nothing they couldn't see on the map. When a check falls due, the
 * phone fetches its inbox and alerts its person unless the newest word on where the person is,
 * an `evt` or a position good enough to tell, puts them there. Word older than a day doesn't count,
 * and when there is none, or they don't share exactly, the alert says the phone can't tell.
 */
class ArrivalChecks internal constructor(private val f: Family) {
    private var rec = CheckRecords()
    private val lock = f.records(FILE) { rec = CheckRecords.decode(f.host.storage.read(FILE)) ?: CheckRecords() }

    /**
     * Adds a check on [account] at the family's place [place], by [atMin] on [days], read in the
     * zone [tz] (the phone's own, as a rule). False if any of it doesn't do: not someone else in the
     * family, not one of the family's places, no day, a zone this phone doesn't know, or already
     * [MAX_CHECKS] checks.
     */
    suspend fun add(account: Bytes, place: Bytes, days: Int, atMin: Int, tz: String): Boolean {
        if (days !in 1..127 || atMin !in 0 until 1440) return false
        val c = f.client() ?: return false
        if (account == c.keys.accountId) return false
        val id = c.circles().firstOrNull() ?: return false
        val st = c.state(id) ?: return false
        if (!st.members.containsKey(account)) return false
        if (f.places.list(c, id, st).none { it.id == place }) return false
        val now = f.moment()
        if (TeenRules.zoned(now.at, tz) == null) return false
        val added = lock.withLock {
            if (rec.checks.size >= MAX_CHECKS) return@withLock false
            val key = Base64Url.encode(Random.nextBytes(ID_BYTES))
            // Only times after this one fall due: one set for 8:45 at 9:00 waits for tomorrow.
            rec.checks.add(Check(key, account, place, days, atMin, tz, doneMs = now.at, from = now))
            save()
            true
        }
        if (!added) return false
        f.log("arrival_check", "state" to "added", "days" to days)
        f.refresh()
        return true
    }

    /** Removes the check [id]. */
    suspend fun remove(id: String) {
        val gone = lock.withLock { rec.checks.removeAll { it.id == id }.also { if (it) save() } }
        if (gone) f.log("arrival_check", "state" to "removed")
        f.refresh()
    }

    /** Someone's `evt` (§8.2): word of where they are, kept whether or not the person hears of it. */
    internal suspend fun heard(account: Bytes, place: Bytes, arrive: Boolean, ts: Long) {
        val key = keyOf(account, place)
        lock.withLock {
            val old = rec.heard[key]
            if (old != null && old.ts >= ts) return@withLock
            rec.heard[key] = Heard(arrive, ts)
            save()
        }
    }

    /**
     * What the clock brings: each check due since it was last looked at, at most [MISSED_MS] ago,
     * once the inbox has been fetched, alerts the person unless the one checked on is there. The
     * apps call it at each [Deadline]; the family's maintenance calls it too.
     *
     * A check is due by trusted time, which the server moves, or by the phone's own clocks, counted
     * from when trusted time last came to one ([Check.time]). One that only the own clocks brought
     * comes again when trusted time gets there, for the own clock may be what was wrong.
     */
    suspend fun tick() {
        val c = f.client() ?: return
        val now = f.moment()
        val due = lock.withLock {
            val before = rec.encode()
            for (i in rec.checks.indices) rec.checks[i] = rec.checks[i].let { k -> k.copy(from = (k.from ?: now).kept(now)) }
            if (!before.contentEquals(rec.encode())) save()
            rec.checks.mapNotNull { due(it, now) }
        }
        if (due.isEmpty()) return
        // Word of an arrival may be waiting on the server, as for a phone that slept.
        if (due.any { it.time - it.at <= MISSED_MS }) f.attempt("fetching the inbox for a check") { c.fetchInbox() }
        val id = c.circles().firstOrNull() ?: return
        val st = c.state(id) ?: return
        val places = f.places.list(c, id, st)
        for (d in due) {
            val k = d.check
            val at = d.at
            val still = lock.withLock {
                val i = rec.checks.indexOfFirst { it.id == k.id }
                if (i < 0 || maxOf(rec.checks[i].doneMs, if (d.own) rec.checks[i].ownDoneMs else 0L) >= at) return@withLock false
                rec.checks[i] = rec.checks[i].let { if (d.own) it.copy(ownDoneMs = at) else it.copy(doneMs = at, from = now, ownDoneMs = 0L) }
                save()
                true
            }
            if (!still || d.time - at > MISSED_MS) continue
            val place = places.firstOrNull { it.id == k.place } ?: continue
            if (!st.members.containsKey(k.account)) continue
            val where = whereNow(k.account, place, d.time)
            f.log("arrival_check", "state" to "due", "where" to where.name.lowercase(), "own_clock" to d.own)
            if (where == Where.THERE) continue
            val who = f.nameOrSomeone(k.account)
            val by = f.host.timeOfDay(at)
            if (where == Where.AWAY) {
                f.addAlert(AlertKind.NOT_THERE, k.account, "$who isn't at ${place.name}", "They weren't there by $by. Check where they are, and call them.")
            } else {
                val why = when (f.sharingOf(k.account)) {
                    "paused" -> "their sharing is paused"
                    "approx" -> "they share only an approximate location"
                    else -> "nothing recent from their phone says where they are"
                }
                f.addAlert(AlertKind.NOT_THERE, k.account, "$who may not be at ${place.name}", "Kinfold can't tell whether they got there by $by: $why. Check with them.")
            }
        }
        f.refresh()
    }

    /** A [check] that fell due at [at], where it is [time] now, by trusted time or only by the phone's [own] clocks. */
    private class Due(val check: Check, val at: Long, val time: Long, val own: Boolean)

    /** What [k] owes at [now], if anything. */
    private fun due(k: Check, now: Moment): Due? {
        lastDue(k.days, k.atMin, k.tz, now.at)?.takeIf { it > k.doneMs }?.let { return Due(k, it, now.at, own = false) }
        val time = k.time(now)
        return lastDue(k.days, k.atMin, k.tz, time)?.takeIf { it > maxOf(k.doneMs, k.ownDoneMs) }?.let { Due(k, it, time, own = true) }
    }

    /**
     * Where [account] is as far as this phone knows, as of [nowMs]: the newest word in the last day
     * decides. While they pause or share approximately, word that they're away may be from before,
     * so the phone can't tell.
     */
    private suspend fun whereNow(account: Bytes, place: Place, nowMs: Long): Where {
        val heard = lock.withLock { rec.heard[keyOf(account, place.id)] }
        val w = where(place, heard, f.seenOf(account), nowMs - WORD_LASTS_MS)
        val sharing = f.sharingOf(account)
        return if (w == Where.AWAY && (sharing == "paused" || sharing == "approx")) Where.UNKNOWN else w
    }

    // ---- for the screens ----

    /** The checks to show, by person and time; checks on people no longer in the family are forgotten. */
    internal suspend fun shown(st: CircleState?, places: List<Place>, nameOf: (Bytes) -> String): List<ArrivalCheck> {
        val now = f.host.now().toLong()
        val checks = lock.withLock {
            if (st != null) {
                val gone = rec.checks.removeAll { !st.members.containsKey(it.account) }
                val heardGone = rec.heard.keys.removeAll { k -> st.members.keys.none { k.startsWith(Family.b64(it) + ".") } }
                if (gone || heardGone) save()
            }
            rec.checks.toList()
        }
        return checks.map { k ->
            val place = places.firstOrNull { it.id == k.place }
            ArrivalCheck(
                k.id, k.account, nameOf(k.account), k.place, place?.name, k.days, k.atMin,
                if (place == null) null else nextDue(k.days, k.atMin, k.tz, maxOf(now, k.doneMs)),
                place != null && whereNow(k.account, place, now) == Where.THERE,
            )
        }.sortedWith(compareBy({ it.name.lowercase() }, { it.atMin }))
    }

    /**
     * What this phone means to check, and when (see [Deadline]): each check's next time, unless the
     * one checked on is there already. An iPhone that iOS has suspended shows the notification
     * instead, which can't say more than that the phone couldn't check.
     */
    internal suspend fun deadlines(c: Client, hideNames: Boolean, nameOf: (Bytes) -> String): List<Deadline> {
        val checks = lock.withLock { rec.checks.toList() }
        if (checks.isEmpty()) return emptyList()
        val id = c.circles().firstOrNull() ?: return emptyList()
        val st = c.state(id) ?: return emptyList()
        val places = f.places.list(c, id, st)
        val now = f.host.now().toLong()
        return checks.mapNotNull { k ->
            val place = places.firstOrNull { it.id == k.place } ?: return@mapNotNull null
            if (!st.members.containsKey(k.account)) return@mapNotNull null
            val at = nextDue(k.days, k.atMin, k.tz, maxOf(k.doneMs, now - MISSED_MS)) ?: return@mapNotNull null
            if (whereNow(k.account, place, now) == Where.THERE) return@mapNotNull null
            val title = if (hideNames) AlertKind.NOT_THERE.plainTitle else nameOf(k.account) + " may not be at " + place.name
            Deadline("arrive-" + k.id, at, title, "Kinfold couldn't check whether they got there in time. Open it to see where they are.")
        }
    }

    /** Forgets every check: the phone left the family. */
    internal suspend fun forget() {
        lock.withLock {
            rec = CheckRecords()
            save()
        }
    }

    /** Puts right what lies ahead of now ([Family.mendTimes]). */
    internal suspend fun mend(m: Mend) {
        val now = f.moment()
        lock.withLock {
            var changed = m.reports(rec.heard, { it.ts }) { h, t -> h.copy(ts = t) }
            for (i in rec.checks.indices) {
                val k = rec.checks[i]
                val next = k.copy(doneMs = m.atMost(k.doneMs), from = k.from?.mended(now))
                if (next == k) continue
                rec.checks[i] = next
                changed = true
            }
            if (changed) save()
        }
    }

    /** Tests: makes every check look as if it was last looked at [byMs] earlier. */
    internal suspend fun backdate(byMs: Long) {
        lock.withLock {
            for (i in rec.checks.indices) rec.checks[i] = rec.checks[i].copy(doneMs = rec.checks[i].doneMs - byMs)
            save()
        }
    }

    private fun save() {
        f.host.storage.write(FILE, rec.encode())
    }

    /**
     * A check, and what it was last looked at for: [doneMs] by trusted time, and [ownDoneMs] by the
     * phone's own clocks since then, which count from [from] (null in records from before it was kept).
     */
    internal data class Check(
        val id: String, val account: Bytes, val place: Bytes, val days: Int, val atMin: Int, val tz: String, val doneMs: Long,
        val from: Moment? = null, val ownDoneMs: Long = 0L,
    ) {
        /** The time at [now] by whichever of the phone's clocks has counted furthest from [from]: trusted time or later. */
        fun time(now: Moment): Long = from?.let { it.at + now.since(it) } ?: now.at
    }

    internal data class Heard(val arrive: Boolean, val ts: Long)

    internal enum class Where { THERE, AWAY, UNKNOWN }

    companion object {
        const val FILE = "app-arrival-checks"
        const val MAX_CHECKS = 20

        /** A check this long overdue, as after the phone was off, passes without a word. */
        const val MISSED_MS = 2 * 3_600_000L

        /** Word of where someone is counts for a day. */
        const val WORD_LASTS_MS = 24 * 3_600_000L

        private const val ID_BYTES = 8

        private fun keyOf(account: Bytes, place: Bytes): String = Family.b64(account) + "." + Family.b64(place)

        /**
         * Where someone is, from the newest of [heard] (their phone's own word that they arrived or
         * left) and [seen] (their newest position), each only from [sinceMs] on. A position says
         * they're there when it is within the place's leaving margin and good to the place's size,
         * and away when even its far edge is past that margin; otherwise, or when it is vaguer than
         * places allow, as an approximate position is, it says nothing.
         */
        internal fun where(place: Place, heard: Heard?, seen: Seen?, sinceMs: Long): Where {
            val byWord = heard?.takeIf { it.ts >= sinceMs }
            val byFix = seen?.takeIf { it.ts >= sinceMs && it.accM <= Places.MAX_ACCURACY_M }?.let { s ->
                val d = distanceM(s.latE7, s.lonE7, place.latE7, place.lonE7)
                when {
                    d <= place.leaveRadiusM && s.accM <= maxOf(place.radiusM, Places.INSIDE_ACCURACY_M) -> Heard(true, s.ts)
                    d - s.accM > place.leaveRadiusM -> Heard(false, s.ts)
                    else -> null
                }
            }
            val newest = listOfNotNull(byWord, byFix).maxByOrNull { it.ts } ?: return Where.UNKNOWN
            return if (newest.arrive) Where.THERE else Where.AWAY
        }

        /** The times [atMin] on [days] read in [tz] from a week before [nowMs] to a week after, by epoch milliseconds. */
        private fun times(days: Int, atMin: Int, tz: String, nowMs: Long): List<Long> {
            val offset = zoneOffsetSeconds(nowMs, tz) ?: return emptyList()
            val today = (nowMs.floorDiv(1_000L) + offset).floorDiv(86_400L)
            val out = ArrayList<Long>()
            for (k in -8L..8L) {
                val day = today + k
                // 1 January 1970 was a Thursday; bit 0 is Monday.
                val weekday = (day + 3).mod(7L).toInt()
                if ((days shr weekday) and 1 == 0) continue
                val local = day * 86_400L + atMin * 60L
                // The offset where the time falls, which differs from today's across a change of clocks.
                val guess = (local - offset) * 1_000L
                val at = (local - (zoneOffsetSeconds(guess, tz) ?: offset)) * 1_000L
                out.add(at)
            }
            return out
        }

        /** When a check of [days] and [atMin] in [tz] next falls due after [afterMs]; null if the zone is unknown or there's no day. */
        internal fun nextDue(days: Int, atMin: Int, tz: String, afterMs: Long): Long? = times(days, atMin, tz, afterMs).filter { it > afterMs }.minOrNull()

        /** When it last fell due, at or before [nowMs]. */
        internal fun lastDue(days: Int, atMin: Int, tz: String, nowMs: Long): Long? = times(days, atMin, tz, nowMs).filter { it <= nowMs }.maxOrNull()
    }
}

/** What [ArrivalChecks] keeps in its own sealed file: the checks, and the newest word of each person at each place. */
internal class CheckRecords {
    val checks = ArrayList<ArrivalChecks.Check>()
    val heard = LinkedHashMap<String, ArrivalChecks.Heard>()

    fun encode(): ByteArray = Json.Obj(
        linkedMapOf(
            "v" to Json.Num(1),
            "checks" to Json.Arr(
                checks.map { k ->
                    Json.Arr(
                        listOf(
                            Json.Str(k.id), b64(k.account), b64(k.place), Json.Num(k.days.toLong()), Json.Num(k.atMin.toLong()),
                            Json.Str(k.tz), Json.Num(k.doneMs), Moment.toJson(k.from), Json.Num(k.ownDoneMs),
                        ),
                    )
                },
            ),
            "heard" to Json.Obj(heard.mapValues { (_, h) -> Json.Arr(listOf(Json.Bool(h.arrive), Json.Num(h.ts))) }),
        ),
    ).encode()

    companion object {
        private fun b64(b: Bytes): Json = Json.Str(Base64Url.encode(b.toByteArray()))

        private fun bytes(j: Json?): Bytes? = (j as? Json.Str)?.value?.let { Base64Url.decode(it) }?.let { Bytes.of(it) }

        private fun num(j: Json?): Long? = (j as? Json.Num)?.value

        private fun str(j: Json?): String? = (j as? Json.Str)?.value

        fun decode(data: ByteArray?): CheckRecords? {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return null
            val r = CheckRecords()
            (o["checks"] as? Json.Arr)?.items?.forEach { j ->
                val a = (j as? Json.Arr)?.items ?: return@forEach
                val id = str(a.getOrNull(0)) ?: return@forEach
                val account = bytes(a.getOrNull(1)) ?: return@forEach
                val place = bytes(a.getOrNull(2)) ?: return@forEach
                val days = num(a.getOrNull(3))?.toInt() ?: return@forEach
                val atMin = num(a.getOrNull(4))?.toInt() ?: return@forEach
                val tz = str(a.getOrNull(5)) ?: return@forEach
                val done = num(a.getOrNull(6)) ?: return@forEach
                r.checks.add(ArrivalChecks.Check(id, account, place, days, atMin, tz, done, Moment.of(a.getOrNull(7)), num(a.getOrNull(8)) ?: 0L))
            }
            (o["heard"] as? Json.Obj)?.fields?.forEach { (k, v) ->
                val a = (v as? Json.Arr)?.items ?: return@forEach
                val arrive = (a.getOrNull(0) as? Json.Bool)?.value ?: return@forEach
                val ts = num(a.getOrNull(1)) ?: return@forEach
                r.heard[k] = ArrivalChecks.Heard(arrive, ts)
            }
            return r
        }
    }
}
