// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.StoredItem
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.client.storedObjects
import ca.gureet.kinfold.core.client.syncObjects
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.envelope.SenderRules
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.objects.StoredObjects
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.sync.Mutex

/**
 * One of the family's places (PROTOCOL.md §8.2 `place`): a circle of [radiusM] metres around a
 * point, which the server keeps encrypted as a stored object (§8.7). [id] is the place's for its
 * whole life; [creator] is the account that made it.
 */
data class Place(
    val id: Bytes,
    val creator: Bytes,
    val name: String,
    val latE7: Long,
    val lonE7: Long,
    val radiusM: Long,
    /** Whether this phone's person may change or delete it: an adult any place, a teen only their own (§8.2). */
    val canChange: Boolean,
    /** Whether this phone tells its person when someone arrives or leaves. */
    val alerts: Boolean,
    /** Whether this phone is inside it, as it last worked out from its own fixes; null when it can't tell yet. */
    val here: Boolean?,
    internal val n: Bytes,
) {
    /**
     * How far from the centre the phone has to be before it counts as having left: the radius and a
     * margin, a fifth of the radius or 30 m (plan §9). The circle an iPhone asks iOS to watch.
     */
    val leaveRadiusM: Long get() = radiusM + maxOf(Places.MIN_MARGIN_M, radiusM / 5)
}

/**
 * The family's places on this phone (plan §8, §10): making, changing and deleting them; working
 * out from this phone's own fixes when its person arrives at one or leaves it, and telling the
 * family with an `evt` (§8.2); and turning the family's `evt`s into alerts. What it keeps of its
 * own (whether the phone is inside each place, which places the person keeps quiet, the person's
 * choices) goes in the sealed `app-places` file; the places themselves are the client's.
 */
class Places internal constructor(private val f: Family) {
    private var rec = PlaceRecords()
    private val lock = f.records(FILE) { rec = f.files.read(FILE) { PlaceRecords.decode(it) } ?: PlaceRecords() }

    // ---- the person's places ----

    /** Makes a place, or null if its name or radius doesn't do, or the server can't be reached. */
    suspend fun add(name: String, latE7: Long, lonE7: Long, radiusM: Long): Place? {
        val c = f.client() ?: return null
        val id = c.circles().firstOrNull() ?: return null
        val clean = checked(name, latE7, lonE7, radiusM) ?: return null
        val n = Bytes.of(c.p.random(8))
        var made: Place? = null
        f.attempt("making a place") {
            val item = c.writeObject(id, Payloads.place(c.p, c.keys.accountId, n, clean, latE7, lonE7, radiusM)) ?: return@attempt
            f.log("place", "state" to "made")
            made = placeOf(item, c.state(id) ?: return@attempt, c.keys.accountId)
        }
        f.refresh()
        return made
    }

    /** Changes [place]'s name, centre or radius; null if that doesn't do, someone deleted it meanwhile, or the server can't be reached. */
    suspend fun change(place: Place, name: String, latE7: Long, lonE7: Long, radiusM: Long): Place? {
        val c = f.client() ?: return null
        val id = c.circles().firstOrNull() ?: return null
        val clean = checked(name, latE7, lonE7, radiusM) ?: return null
        val payload = Payloads.place(c.p, place.creator, place.n, clean, latE7, lonE7, radiusM)
        val objectId = StoredObjects.objectIdOf(c.p, payload) ?: return null
        var changed: Place? = null
        f.attempt("changing a place") {
            // Whatever changed in the meantime gives way to this change, but a deletion stands.
            val item = c.writeObject(id, objectId) { held -> if (held == null || held.deleted) null else payload } ?: return@attempt
            f.log("place", "state" to "changed")
            changed = placeOf(item, c.state(id) ?: return@attempt, c.keys.accountId)
        }
        f.refresh()
        return changed
    }

    /** Deletes [place] for the whole family. False if the server can't be reached. */
    suspend fun delete(place: Place): Boolean {
        val c = f.client() ?: return false
        val id = c.circles().firstOrNull() ?: return false
        var done = false
        f.attempt("deleting a place") {
            c.writeObject(id, Payloads.placeDeletion(c.p, place.creator, place.n))
            f.log("place", "state" to "deleted")
            done = true
        }
        f.refresh()
        return done
    }

    /** Whether this phone tells its person when someone arrives at [place] or leaves it. */
    suspend fun setAlerts(place: Place, on: Boolean) {
        lock.withLock {
            val key = Family.b64(place.id)
            if (on) rec.quiet.remove(key) else rec.quiet.add(key)
            save()
        }
        f.refresh()
    }

    /**
     * Whether this phone tells the family when its person arrives somewhere or leaves (an adult's
     * choice; a teen's phone always does), and whether it does so while sharing approximately,
     * which gives away more than the grid does (§8.3).
     */
    suspend fun setSharing(arrivals: Boolean, whileApprox: Boolean) {
        lock.withLock {
            rec.send = arrivals
            rec.whileApprox = whileApprox
            save()
        }
        f.refresh()
    }

    /** The person's choices, for the screens: whether arrivals go out, and while approximate. */
    suspend fun sharing(): Pair<Boolean, Boolean> = lock.withLock { rec.send to rec.whileApprox }

    /** The family's places this phone holds, deletions left out, by name. */
    internal suspend fun list(c: Client, id: Bytes, st: CircleState): List<Place> {
        return c.storedObjects(id, "place").filter { !it.deleted }.mapNotNull { placeOf(it, st, c.keys.accountId) }.sortedBy { it.name.lowercase() }
    }

    private suspend fun placeOf(item: StoredItem, st: CircleState, me: Bytes): Place? {
        val p = item.payload
        val id = SenderRules.bytesField(p, "id", 8) ?: return null
        val creator = SenderRules.bytesField(p, "creator", 16) ?: return null
        val n = SenderRules.bytesField(p, "n", 8) ?: return null
        val name = PlainText.line(p.string("name"), MAX_NAME) ?: return null
        val lat = p.long("lat")?.takeIf { it in -900_000_000L..900_000_000L } ?: return null
        val lon = p.long("lon")?.takeIf { it in -1_800_000_000L..1_800_000_000L } ?: return null
        val r = p.long("r")?.coerceIn(MIN_RADIUS_M, MAX_RADIUS_M) ?: return null
        val canChange = st.members[me]?.let { it.role != Role.TEEN || creator == me } == true
        val key = Family.b64(id)
        val (quiet, here) = lock.withLock { (key in rec.quiet) to rec.fences[key]?.inside }
        return Place(id, creator, name, lat, lon, r, canChange, !quiet, here, n)
    }

    private fun checked(name: String, latE7: Long, lonE7: Long, radiusM: Long): String? {
        val clean = PlainText.line(name, MAX_NAME)
        if (clean == null || radiusM !in MIN_RADIUS_M..MAX_RADIUS_M) return null
        if (latE7 !in -900_000_000L..900_000_000L || lonE7 !in -1_800_000_000L..1_800_000_000L) return null
        return clean
    }

    // ---- arrivals and departures, from this phone's own fixes ----

    /**
     * This phone's own fix: for each place, whether it is now inside or outside, with a margin
     * outside the radius and two agreeing fixes before a change counts, unless one fix leaves no
     * doubt (plan §9). The first look at a place says nothing. A change goes to the family as an
     * `evt`, with a wake-up for each phone (§14.3), unless the phone is paused, shares approximately
     * and the person didn't choose to keep these then (§8.3), or the person turned them off.
     */
    internal suspend fun fix(seen: Seen) {
        val c = f.client() ?: return
        if (f.joining) return
        val id = c.circles().firstOrNull() ?: return
        val st = c.state(id) ?: return
        if (st.device(c.keys.deviceId) == null) return
        val places = list(c, id, st)
        val changes = lock.withLock {
            if (seen.ts < rec.lastFix) return@withLock null
            rec.lastFix = seen.ts
            val out = ArrayList<Pair<Place, Boolean>>()
            val live = places.map { Family.b64(it.id) }.toSet()
            rec.fences.keys.retainAll(live)
            for (pl in places) {
                val key = Family.b64(pl.id)
                val fence = rec.fences.getOrPut(key) { Fence() }
                if (fence.latE7 != pl.latE7 || fence.lonE7 != pl.lonE7 || fence.radiusM != pl.radiusM) {
                    // A place that moved or changed size starts again, without a word.
                    fence.reset(pl)
                }
                if (fence.step(seen, pl)) out.add(pl to fence.inside!!)
            }
            save()
            out
        } ?: return
        val now = f.teens.sharingNow().precision
        val sends = lock.withLock {
            val teen = st.members[c.keys.accountId]?.role == Role.TEEN
            when {
                !teen && !rec.send -> false
                f.sosOn() -> true
                now == Precision.PAUSED -> false
                now == Precision.APPROX -> rec.whileApprox
                else -> true
            }
        }
        for ((pl, inside) in changes) {
            f.log("place", "state" to if (inside) "arrived" else "left", "sent" to sends)
            if (!sends) continue
            val payload = Json.Obj(
                linkedMapOf(
                    "t" to Json.Str("evt"),
                    "ts" to Json.Num(seen.ts),
                    "k" to Json.Str(if (inside) "arrive" else "leave"),
                    "place" to Json.Str(Family.b64(pl.id)),
                ),
            )
            // Kept until the server has it: this phone may be stopped at any moment.
            lock.withLock {
                rec.outbox.add(payload)
                while (rec.outbox.size > OUTBOX_MAX) rec.outbox.removeAt(0)
                save()
            }
        }
        sendWaiting()
        if (changes.isNotEmpty()) f.refresh()
    }

    /** Held while arrivals go up, so that none goes twice. */
    private val sending = Mutex()

    /** Sends the arrivals that wait, oldest first, until one doesn't go. News that is no longer recent is dropped. */
    internal suspend fun sendWaiting() {
        if (!sending.tryLock()) return
        try {
            while (true) {
                val payload = lock.withLock {
                    val now = f.host.now().toLong()
                    if (rec.outbox.removeAll { now - (it.long("ts") ?: 0) > OUTBOX_MS }) save()
                    rec.outbox.firstOrNull()
                } ?: return
                val c = f.client() ?: return
                val id = c.circles().firstOrNull() ?: return
                val tried = f.trySend("telling of an arrival") { c.send(id, payload, wake = Wake.NOTIFY) }
                if (!tried.sent && !tried.never) return
                lock.withLock {
                    rec.outbox.remove(payload)
                    save()
                }
                // A Home Assistant install at this place hears of it now, right after (§8.2).
                val place = SenderRules.bytesField(payload, "place", 8)
                val st = c.state(id)
                if (tried.sent && place != null && st != null) f.homeAssistant.arrivedOrLeft(c, id, st, place)
            }
        } finally {
            sending.unlock()
        }
    }

    /**
     * For a Home Assistant install at [placeId] (§8.2): whether this phone is inside it, null while
     * that is undecided, and since when; and whether the phone keeps arrivals while it shares
     * approximately.
     */
    internal suspend fun fenceOf(placeId: Bytes): Pair<Boolean?, Long> = lock.withLock {
        val fence = rec.fences[Family.b64(placeId)]
        (fence?.inside) to (fence?.since ?: 0)
    }

    internal suspend fun keptWhileApprox(): Boolean = lock.withLock { rec.whileApprox }

    /** When this phone last had a fix of its own, by trusted time; 0 if never. */
    internal suspend fun lastFixAt(): Long = lock.withLock { rec.lastFix }

    /** Forgets the family's places, and arrivals that haven't gone to it: the phone left the family. What the person chose to tell of theirs stays. */
    internal suspend fun forget() {
        lock.withLock {
            val old = rec
            rec = PlaceRecords().also {
                it.send = old.send
                it.whileApprox = old.whileApprox
                it.lastFix = old.lastFix
            }
            save()
        }
    }

    // ---- what comes in ----

    /** Someone's `evt` (§8.2): an arrival or a departure becomes an alert, unless the person keeps that place quiet. */
    internal suspend fun event(d: Delivery) {
        val p = d.payload
        val k = p.string("k")
        if (k != "arrive" && k != "leave") return
        val c = f.client() ?: return
        if (d.sender.accountId == c.keys.accountId) return
        val ts = p.long("ts") ?: return
        val placeId = SenderRules.bytesField(p, "place", 8)
        val id = c.circles().firstOrNull() ?: return
        var place = placeId?.let { pid -> named(c, id, pid) }
        // A place made a moment ago may not be listed here yet.
        if (place == null && placeId != null) {
            f.attempt("listing the family's places") { c.syncObjects(id) }
            place = named(c, id, placeId)
        }
        if (placeId != null) f.arrivalChecks.heard(d.sender.accountId, placeId, k == "arrive", ts)
        val key = placeId?.let { Family.b64(it) }
        val quiet = key != null && lock.withLock { key in rec.quiet }
        f.log("place", "state" to "heard", "kind" to k, "from" to Family.b64(d.sender.id), "known" to (place != null), "quiet" to quiet)
        if (quiet) return f.refresh()
        val who = f.nameOrSomeone(d.sender.accountId)
        val where = place?.second ?: "a place"
        val title = if (k == "arrive") "$who arrived at $where" else "$who left $where"
        f.addAlert(AlertKind.PLACE, d.sender.accountId, title, f.whenIt(ts).replaceFirstChar { it.uppercase() } + ".", ring = f.fresh(ts))
        f.refresh()
    }

    private suspend fun named(c: Client, id: Bytes, placeId: Bytes): Pair<Bytes, String>? =
        c.storedObjects(id, "place").firstOrNull { !it.deleted && SenderRules.bytesField(it.payload, "id", 8) == placeId }
            ?.let { PlainText.line(it.payload.string("name"), MAX_NAME) }?.let { placeId to it }

    /** A place changed on the server: the screens show it. */
    internal suspend fun changed(item: StoredItem) {
        f.log("place", "state" to if (item.deleted) "gone" else "updated", "rev" to item.rev.toLong())
        f.refresh()
    }

    /**
     * This phone put back a place (§8.7): the revision it replaced was refused by the family's
     * phones. The person is told whose phone wrote it, while that phone is still in the family.
     */
    internal suspend fun putBack(item: StoredItem, replaced: Bytes?) {
        f.log("place", "state" to "put_back", "named" to (replaced != null))
        val c = f.client() ?: return
        val account = replaced?.let { d -> c.circles().firstOrNull()?.let { c.state(it) }?.device(d)?.accountId } ?: return f.refresh()
        val who = f.nameOrSomeone(account)
        val name = PlainText.line(item.payload.string("name"), MAX_NAME) ?: "a place"
        f.addAlert(
            AlertKind.PLACE_TROUBLE,
            account,
            "A change to $name was undone",
            "$who's phone wrote a version of $name that the family's phones can't accept, so this phone put back the one before.",
        )
        f.refresh()
    }

    /**
     * A revision from the server that this phone refused (§8.7). An older one than this phone holds,
     * outside repair mode, may mean the server holds back the family's places; noise from a phone
     * whose signature checks out means that phone is faulty. Each is told once a day at most.
     */
    internal suspend fun refused(author: Bytes?, reason: Reason, repair: Boolean) {
        f.log("place", "state" to "refused", "reason" to reason.code, "signed" to (author != null))
        if (reason == Reason.STALE_REV) {
            if (repair || !due(TAMPER_KEY)) return
            f.addAlert(
                AlertKind.PLACE_TROUBLE,
                null,
                "Your server may be holding back places",
                "It sent an older version of a place than this phone already has. If this keeps happening, ask whoever runs your server.",
            )
            return
        }
        if (author == null || reason !in FAULTS) return
        val c = f.client() ?: return
        val account = c.circles().firstOrNull()?.let { c.state(it) }?.device(author)?.accountId ?: return
        val key = Family.b64(author)
        val count = lock.withLock {
            val n = (rec.faults[key] ?: 0) + 1
            rec.faults[key] = n
            save()
            n
        }
        if (count < FAULTS_BEFORE_ALERT || !due("fault:$key")) return
        val who = f.nameOrSomeone(account)
        f.addAlert(AlertKind.PLACE_TROUBLE, account, "$who's phone writes places others can't read", "Their app may need an update. Places this phone already has are kept.")
    }

    /** Whether the alert [key] may be told again: once a day, by this phone's own clock. */
    private suspend fun due(key: String): Boolean {
        val wall = f.wallNow()
        return lock.withLock { Mend.tellAgain(rec.told, key, DAY_MS, wall).also { if (it) save() } }
    }

    /** Puts right what lies ahead of now ([Family.mendTimes]). */
    internal suspend fun mend(m: Mend) = lock.withLock {
        val before = rec.encode()
        rec.lastFix = m.atMost(rec.lastFix)
        for (fence in rec.fences.values) {
            fence.since = m.atMost(fence.since)
            fence.pendingSince = m.atMost(fence.pendingSince)
        }
        for (i in rec.outbox.indices) rec.outbox[i] = m.payload(rec.outbox[i])
        if (!before.contentEquals(rec.encode())) save()
    }

    private fun save() = f.host.storage.write(FILE, rec.encode())

    companion object {
        const val FILE = "app-places"
        const val MAX_NAME = 60

        /** The smallest and largest radius a place may have, in metres. */
        const val MIN_RADIUS_M = 50L
        const val MAX_RADIUS_M = 5_000L
        const val DEFAULT_RADIUS_M = 150L

        /** Fixes vaguer than this say nothing about places. */
        internal const val MAX_ACCURACY_M = 500L

        /** A fix inside a place counts only when its accuracy is within the radius, or this, whichever is larger. */
        internal const val INSIDE_ACCURACY_M = 75L

        /** The margin outside a place's radius that a fix must pass before it counts as leaving. */
        internal const val MIN_MARGIN_M = 30L

        /** Two agreeing fixes at least this far apart make a change, unless one leaves no doubt. */
        internal const val DWELL_MS = 20_000L

        /** Arrivals that didn't go up are sent again for half an hour, the newest 10. */
        internal const val OUTBOX_MS = 30 * 60_000L
        internal const val OUTBOX_MAX = 10

        /** A phone whose places fail this often at steps 8 to 10 is named to the person. */
        internal const val FAULTS_BEFORE_ALERT = 3
        private val FAULTS = setOf(Reason.BAD_EPOCH, Reason.BAD_CIPHERTEXT, Reason.BAD_PADDING, Reason.BAD_PAYLOAD, Reason.WRONG_OBJECT, Reason.NOT_ALLOWED)
        private const val TAMPER_KEY = "stale"
        private const val DAY_MS = 86_400_000L
    }
}

/**
 * Whether this phone is inside one place: [inside] as it last counted, null before the first look,
 * and the time of the fix that made it so ([since], 0 when not known); a change it has seen once
 * ([pending], since [pendingSince]); and the centre and radius it was worked out for.
 */
internal class Fence(
    var inside: Boolean? = null,
    var pending: Boolean? = null,
    var pendingSince: Long = 0,
    var latE7: Long = 0,
    var lonE7: Long = 0,
    var radiusM: Long = 0,
    var since: Long = 0,
) {
    fun reset(pl: Place) {
        inside = null
        pending = null
        since = 0
        latE7 = pl.latE7
        lonE7 = pl.lonE7
        radiusM = pl.radiusM
    }

    /** Takes [seen] into account; true if it changed [inside] from one known value to the other. */
    fun step(seen: Seen, pl: Place): Boolean {
        if (seen.accM > Places.MAX_ACCURACY_M) return false
        val d = distanceM(seen.latE7, seen.lonE7, pl.latE7, pl.lonE7)
        val r = pl.radiusM
        val looks = when {
            d <= r && seen.accM <= maxOf(r, Places.INSIDE_ACCURACY_M) -> true
            d > pl.leaveRadiusM && d - seen.accM > r -> false
            else -> null
        }
        if (looks == null) {
            pending = null
            return false
        }
        if (inside == null) {
            inside = looks
            since = seen.ts
            pending = null
            return false
        }
        if (looks == inside) {
            pending = null
            return false
        }
        // Leaving takes a fix that leaves no doubt by itself; arriving does when the whole of the fix's accuracy is inside.
        val sure = !looks || d + seen.accM <= r
        if (!sure && (pending != looks || seen.ts - pendingSince < Places.DWELL_MS)) {
            if (pending != looks) {
                pending = looks
                pendingSince = seen.ts
            }
            return false
        }
        inside = looks
        since = seen.ts
        pending = null
        return true
    }
}

/** What [Places] keeps in `app-places`. */
internal class PlaceRecords {
    val fences = LinkedHashMap<String, Fence>()
    val quiet = LinkedHashSet<String>()
    var send = true
    var whileApprox = false
    var lastFix = 0L
    val outbox = ArrayList<Json.Obj>()
    val faults = LinkedHashMap<String, Int>()
    val told = LinkedHashMap<String, Long>()

    fun encode(): ByteArray = Json.Obj(
        linkedMapOf(
            "v" to Json.Num(1),
            "fences" to Json.Obj(
                fences.mapValues { (_, f) ->
                    Json.Arr(
                        listOf(
                            f.inside?.let { Json.Bool(it) } ?: Json.Null,
                            f.pending?.let { Json.Bool(it) } ?: Json.Null,
                            Json.Num(f.pendingSince),
                            Json.Num(f.latE7),
                            Json.Num(f.lonE7),
                            Json.Num(f.radiusM),
                            Json.Num(f.since),
                        ),
                    )
                },
            ),
            "quiet" to Json.Arr(quiet.map { Json.Str(it) }),
            "send" to Json.Bool(send),
            "approx" to Json.Bool(whileApprox),
            "last" to Json.Num(lastFix),
            "outbox" to Json.Arr(outbox),
            "faults" to Json.Obj(faults.mapValues { Json.Num(it.value.toLong()) }),
            "told" to Json.Obj(told.mapValues { Json.Num(it.value) }),
        ),
    ).encode()

    companion object {
        fun decode(data: ByteArray?): PlaceRecords? {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return null
            val r = PlaceRecords()
            fun bool(j: Json?): Boolean? = (j as? Json.Bool)?.value
            fun num(j: Json?): Long? = (j as? Json.Num)?.value
            (o["fences"] as? Json.Obj)?.fields?.forEach { (k, v) ->
                val a = (v as? Json.Arr)?.items ?: return@forEach
                if (a.size < 6) return@forEach
                r.fences[k] = Fence(bool(a[0]), bool(a[1]), num(a[2]) ?: 0, num(a[3]) ?: 0, num(a[4]) ?: 0, num(a[5]) ?: 0, a.getOrNull(6)?.let { num(it) } ?: 0)
            }
            (o["quiet"] as? Json.Arr)?.items?.forEach { (it as? Json.Str)?.value?.let { s -> r.quiet.add(s) } }
            r.send = bool(o["send"]) ?: true
            r.whileApprox = bool(o["approx"]) ?: false
            r.lastFix = num(o["last"]) ?: 0
            (o["outbox"] as? Json.Arr)?.items?.forEach { (it as? Json.Obj)?.let { p -> r.outbox.add(p) } }
            (o["faults"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.faults[k] = it.toInt() } }
            (o["told"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.told[k] = it } }
            return r
        }
    }
}
