// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Member
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * A drive as the screens show it: this phone's own, or one someone shared (PROTOCOL.md §8.2
 * *Driving*). [phoneS] is null when the report left phone use out; [fromName] and [toName] are the
 * family's places the drive started and ended in, for this phone's own drives. [sent] says whether
 * a report of one of this phone's drives went to the family.
 */
data class DriveCard(
    val account: Bytes,
    val name: String,
    val mine: Boolean,
    val startMs: Long,
    val endMs: Long,
    val distM: Long,
    val topCms: Long,
    val brakes: Int,
    val accels: Int,
    val phoneS: Long?,
    val passenger: Boolean,
    val fromName: String?,
    val toName: String?,
    val sent: Boolean,
) {
    /** "Home to School", "From Home", "To School" or "A drive". */
    val title: String
        get() = when {
            fromName != null && toName != null && fromName != toName -> "$fromName to $toName"
            fromName != null && toName == null -> "From $fromName"
            toName != null -> "To $toName"
            else -> "A drive"
        }

    /** "14.2 km · 22 min · top 87 km/h". */
    fun summary(units: Units): String = units.distance(distM) + " · " + DriveWords.duration(endMs - startMs) + " · top " + units.speed(DriveWords.kmh(topCms))

    /** "1 hard brake · no rapid starts · 45 s on the phone". */
    val events: String
        get() = listOfNotNull(
            DriveWords.count(brakes, "hard brake", "hard brakes"),
            DriveWords.count(accels, "rapid start", "rapid starts"),
            phoneS?.let { if (it == 0L) "phone not used" else DriveWords.duration(it * 1000) + " on the phone" },
        ).joinToString(" · ")
}

/**
 * How this phone shares its drives: an adult chooses ([share], and [sharePhone] for phone use);
 * a teen's always go to their guardians ([canChoose] false), which [teenNote] says.
 */
data class DriveSharing(
    val share: Boolean = false,
    val sharePhone: Boolean = false,
    val canChoose: Boolean = true,
    val teenNote: String? = null,
)

/** Words for drives, the same in both apps. */
object DriveWords {
    fun kmh(cms: Long): Int = ((cms * 36 + 500) / 1_000).toInt()

    /** "45 s", "22 min", "1 h 5 min". */
    fun duration(ms: Long): String {
        val s = ms / 1000
        return when {
            s < 60 -> "$s s"
            s < 3_600 -> "${(s + 30) / 60} min"
            else -> {
                val m = (s + 30) / 60
                if (m % 60 == 0L) "${m / 60} h" else "${m / 60} h ${m % 60} min"
            }
        }
    }

    fun count(n: Int, one: String, many: String): String = when (n) {
        0 -> "no $many"
        1 -> "1 $one"
        else -> "$n $many"
    }

    /**
     * "Last 7 days: 5 drives, 62 km, 1 h 40 min", over [account]'s drives in [cards] that began in
     * the 7 days before [nowMs], leaving out those they were a passenger on; null when there are none.
     */
    fun week(cards: List<DriveCard>, account: Bytes, nowMs: Long, units: Units): String? {
        val driven = cards.filter { it.account == account && !it.passenger && nowMs - it.startMs in 0 until WEEK_MS }
        if (driven.isEmpty()) return null
        return "Last 7 days: " + count(driven.size, "drive", "drives") + ", " + units.distance(driven.sumOf { it.distM }) + ", " +
            duration(driven.sumOf { it.endMs - it.startMs })
    }

    private const val WEEK_MS = 7 * 86_400_000L
}

/**
 * The phone's drives (plan Phase 3, PROTOCOL.md §8.2 *Driving*): detected and measured here from
 * every fix the engine takes ([Trips]), kept on the phone for as long as positions are, and
 * reported to the family as the spec allows. A teen's phone reports every drive shared exactly
 * throughout, and tells their guardians of speeding and phone use as their rules ask, showing the
 * teen each report and alert it sends; an adult's reports only if the person chooses. Reports and
 * alerts that come in are kept or shown only where the spec lets this phone see them.
 */
class Drives internal constructor(private val f: Family) {
    private val trips = Trips()
    private var rec = DriveRecords()

    /** The drives as [shown] last gave them, until the records, the family, the places or the names change. */
    private val screen = Remembered<List<DriveCard>>()
    private val lock = f.records(FILE) {
        rec = f.files.read(FILE) { DriveRecords.decode(it) } ?: DriveRecords()
        screen.forget()
    }
    private var restored = false
    private var lastResendMs = 0L
    private var savedOpenAt = 0L

    /** Whether a drive is under way: the apps listen to the motion sensor and the screen only then. */
    val driving: Boolean get() = trips.driving

    /** One fix from the engine: [atMs] by trusted time, [fast] whether the engine is in its driving mode. */
    suspend fun fix(atMs: Long, latE7: Long, lonE7: Long, accM: Long, spdCms: Long?, fast: Boolean) {
        val c = f.client() ?: return
        val me = here(c)
        val exact = f.teens.sharingNow().precision == Precision.EXACT
        val news = lock.withLock {
            val restoredNews = restore()
            val rules = me?.takeIf { it.role == Role.TEEN }?.rules
            trips.limitCms = rules?.speedAlertKmh?.takeIf { it > 0 }?.let { Trips.cms(it.toLong()) }
            trips.phoneAlerts = rules?.phoneUseAlerts == 1
            val was = trips.driving
            val n = restoredNews + trips.fix(atMs, latE7, lonE7, accM, spdCms, fast, exact)
            if (trips.driving && (atMs - savedOpenAt >= SAVE_OPEN_MS || !was)) {
                savedOpenAt = atMs
                save()
            }
            n
        }
        handle(c, news)
    }

    /**
     * The clock moved on: a drive whose fixes stopped ends, and what didn't go is sent again. The
     * apps call it about once a minute while [driving]; the family's maintenance calls it too.
     */
    suspend fun tick() {
        val c = f.client() ?: return
        val news = lock.withLock { restore() + trips.tick(f.host.now().toLong()) }
        handle(c, news)
        if (f.host.now().toLong() - lastResendMs !in 0 until RESEND_MS) sendWaiting()
    }

    /** The screen was unlocked or locked, at [atMs] by trusted time, or now. */
    suspend fun screen(unlocked: Boolean, atMs: Long? = null) {
        val c = f.client() ?: return
        val news = lock.withLock { trips.screen(atMs ?: f.host.now().toLong(), unlocked) }
        handle(c, news)
    }

    /** The motion sensor felt a jolt ([JoltDetector]). */
    suspend fun jolt() {
        lock.withLock { trips.jolt(f.host.now().toLong()) }
    }

    /** An adult's choice: share drive reports with the family, and with them how long the phone was used while moving. */
    suspend fun setSharing(share: Boolean, phone: Boolean) {
        lock.withLock {
            rec.share = share
            rec.sharePhone = share && phone
            save()
        }
        f.log("settings", "share_drives" to share, "share_drive_phone" to (share && phone))
        f.refresh()
    }

    /**
     * Marks one of this phone's drives as one its person was a passenger on, or not. A report that
     * went to the family goes again, saying so, and replaces the first (§8.2).
     */
    suspend fun setPassenger(startMs: Long, passenger: Boolean): Boolean {
        val c = f.client() ?: return false
        val d = lock.withLock {
            val i = rec.mine.indexOfFirst { it.drive.startMs == startMs }
            if (i < 0) return@withLock null
            rec.mine[i] = rec.mine[i].copy(drive = rec.mine[i].drive.copy(passenger = passenger))
            save()
            rec.mine[i]
        } ?: return false
        f.log("drive", "state" to "passenger", "on" to passenger, "sent" to d.sent)
        if (d.sent) send(report(d.drive, phone(c)), wake = false)
        f.refresh()
        return true
    }

    /** Takes one of this phone's drives off it. A report already sent stays with the family. */
    suspend fun delete(startMs: Long) {
        lock.withLock {
            rec.mine.removeAll { it.drive.startMs == startMs }
            save()
        }
        f.log("drive", "state" to "deleted")
        f.refresh()
    }

    // ---- what goes out ----

    private suspend fun handle(c: Client, news: List<TripNews>) {
        if (news.isEmpty()) return
        val me = here(c) ?: return
        val teen = me.role == Role.TEEN
        val exactNow = f.teens.sharingNow().precision == Precision.EXACT
        val share = lock.withLock { teen || rec.share }
        for (n in news) {
            when (n) {
                is TripNews.Started -> {
                    f.log("drive", "state" to "started")
                    if (teen) noticeOnce(me)
                    // No `drive_start` goes: no phone does anything with one, and an envelope as each
                    // drive begins would tell the server when it did.
                }
                is TripNews.Ended -> {
                    val sends = share && exactNow && n.drive.exact
                    f.log("drive", "state" to "ended", "dist_m" to n.drive.distM, "min" to (n.drive.endMs - n.drive.startMs) / 60_000, "exact" to n.drive.exact, "reported" to sends)
                    var sent = false
                    if (sends) sent = send(report(n.drive, teen || lock.withLock { rec.sharePhone }), wake = false)
                    lock.withLock {
                        rec.mine.add(Mine(n.drive, sent))
                        trim(historyDays(me))
                        save()
                    }
                    if (teen && sends) {
                        told(
                            "Your drive report went to your guardians",
                            f.unitsNow().distance(n.drive.distM) + ", " + DriveWords.duration(n.drive.endMs - n.drive.startMs) + ". " + OTHERS_DISCARD,
                        )
                    }
                    f.refresh()
                }
                TripNews.Dropped -> {
                    f.log("drive", "state" to "dropped")
                    lock.withLock { save() }
                }
                is TripNews.Speeding -> {
                    val limit = me.rules?.speedAlertKmh ?: 0
                    if (!teen || limit <= 0 || !exactNow) continue
                    val p = event("speed", n.atMs, "spd" to Json.Num(n.topCms), "limit" to Json.Num(limit.toLong()))
                    val sent = send(p, wake = true)
                    f.log("drive", "state" to "speeding", "sent" to sent)
                    run {
                        val units = f.unitsNow()
                        told("Your guardians were told: " + units.speed(DriveWords.kmh(n.topCms)), "Your rules tell them when you go over " + units.speed(limit) + ". " + OTHERS_DISCARD)
                    }
                }
                is TripNews.PhoneUse -> {
                    if (!teen || me.rules?.phoneUseAlerts != 1 || !exactNow) continue
                    val p = event("phone_use", n.atMs, "dur" to Json.Num(n.durS))
                    val sent = send(p, wake = true)
                    f.log("drive", "state" to "phone_use", "sent" to sent)
                    run {
                        told("Your guardians were told you used your phone while moving", "For " + DriveWords.duration(n.durS * 1000) + ". A map on the screen counts too. " + OTHERS_DISCARD)
                    }
                }
            }
        }
        if (news.any { it is TripNews.Started || it is TripNews.Ended || it is TripNews.Dropped }) f.refresh()
    }

    /**
     * Sends [p], with a wake-up if [wake]; true once the server has it. It is kept from before it
     * goes until then: a phone in a garage has no signal, and may be stopped before it has one.
     */
    private suspend fun send(p: Json.Obj, wake: Boolean): Boolean {
        lock.withLock {
            rec.outbox.add(Waiting(p, wake))
            while (rec.outbox.size > OUTBOX_MAX) rec.outbox.removeAt(0)
            save()
        }
        sendWaiting()
        return lock.withLock { rec.outbox.none { it.payload == p } }
    }

    /** Held while reports and alerts go up, so that none goes twice. */
    private val sending = Mutex()

    /** Sends the reports and alerts that wait, oldest first, until one doesn't go. A report waits a day at most, an alert an hour. */
    internal suspend fun sendWaiting() = sending.withLock {
        while (true) {
            val w = lock.withLock {
                val now = f.host.now().toLong()
                lastResendMs = now
                if (rec.outbox.removeAll { now - (it.payload.long("ts") ?: 0) > if (it.wake) ALERT_KEEP_MS else REPORT_KEEP_MS }) save()
                rec.outbox.firstOrNull()
            } ?: return@withLock
            val c = f.client() ?: return@withLock
            val id = c.circles().firstOrNull() ?: return@withLock
            val tried = f.trySend("telling of a drive") { c.send(id, w.payload, wake = if (w.wake) Wake.NOTIFY else null) }
            if (!tried.sent && !tried.never) return@withLock
            lock.withLock {
                rec.outbox.removeAll { it.payload == w.payload }
                // The drive's own card says that its report went, however late.
                val start = w.payload.long("start")
                val i = rec.mine.indexOfFirst { it.drive.startMs == start }
                if (tried.sent && i >= 0) rec.mine[i] = rec.mine[i].copy(sent = true)
                save()
            }
        }
    }

    /** Before a teen's phone sends anything about their driving, it tells the teen what goes and to whom (§8.2). */
    private suspend fun noticeOnce(me: Member) {
        if (lock.withLock { rec.noticed }) return
        told("Your drives go to your guardians", noteFor(me))
        lock.withLock {
            rec.noticed = true
            save()
        }
    }

    private suspend fun told(title: String, text: String) {
        f.addAlert(AlertKind.DRIVE_TOLD, null, title, text)
    }

    private fun noteFor(me: Member): String {
        val units = f.unitsNow()
        val rules = me.rules
        val alerts = listOfNotNull(
            rules?.speedAlertKmh?.takeIf { it > 0 }?.let { "when you go over " + units.speed(it) },
            if (rules?.phoneUseAlerts == 1) "when you use your phone while moving" else null,
        )
        return "When you drive, your phone sends your guardians a report: how far, how fast, hard braking and phone use." +
            (if (alerts.isEmpty()) "" else " Your rules also tell them " + alerts.joinToString(" and ") + ".") +
            " Other phones in your family receive these and discard them. Mark a drive you were a passenger on, and the report says so."
    }

    private fun event(k: String, ts: Long, vararg extra: Pair<String, Json>): Json.Obj =
        Json.Obj(linkedMapOf<String, Json>("t" to Json.Str("evt"), "ts" to Json.Num(ts), "k" to Json.Str(k)).also { m -> extra.forEach { m[it.first] = it.second } })

    /** A `drive_end` with the drive's report (§8.2); `phone` only if [phone]. */
    private fun report(d: Drive, phone: Boolean): Json.Obj {
        val extra = mutableListOf<Pair<String, Json>>(
            "start" to Json.Num(d.startMs),
            "dist" to Json.Num(d.distM),
            "top" to Json.Num(d.topCms),
            "brakes" to Json.Num(d.brakes.toLong()),
            "accels" to Json.Num(d.accels.toLong()),
        )
        if (phone) extra.add("phone" to Json.Num(d.phoneS))
        if (d.passenger) extra.add("as" to Json.Str("passenger"))
        return event("drive_end", d.endMs, *extra.toTypedArray())
    }

    private suspend fun phone(c: Client): Boolean = here(c)?.role == Role.TEEN || lock.withLock { rec.sharePhone }

    // ---- what comes in ----

    /**
     * Someone's drive report, speed or phone-use alert (§8.2 `evt`). A teen's are seen only by the
     * teen and their guardians; other phones drop them unread. Alerts count only while the teen's
     * rules ask for them. A report or alert outside the spec's ranges is ignored.
     */
    internal suspend fun event(d: Delivery) {
        val p = d.payload
        val k = p.string("k") ?: return
        if (k != "drive_end" && k != "speed" && k != "phone_use") return
        val c = f.client() ?: return
        val me = c.keys.accountId
        if (d.sender.accountId == me) return
        val id = c.circles().firstOrNull() ?: return
        val st = c.state(id) ?: return
        val sender = st.members[d.sender.accountId] ?: return
        val teen = sender.role == Role.TEEN
        if (teen && me !in sender.guardians) {
            f.log("drive", "state" to "discarded", "kind" to k)
            return
        }
        val ts = p.long("ts") ?: return
        val passenger = p.string("as") == "passenger"
        val who = f.nameOrSomeone(d.sender.accountId)
        when (k) {
            "drive_end" -> {
                val start = p.long("start") ?: return
                val dist = p.long("dist") ?: return
                val top = p.long("top") ?: return
                val brakes = p.long("brakes") ?: 0
                val accels = p.long("accels") ?: 0
                val phone = p.long("phone")
                val ok = start < ts && ts - start <= MAX_DRIVE_MS && dist in 0..MAX_DIST_M && top in 0..Trips.MAX_CMS &&
                    brakes in 0..MAX_COUNT && accels in 0..MAX_COUNT && (phone == null || phone in 0..(ts - start) / 1000)
                if (!ok) {
                    f.log("drive", "state" to "ignored", "kind" to k)
                    return
                }
                val keepDays = minOf(historyDays(here(c)), sender.rules?.historyDays?.takeIf { teen } ?: Int.MAX_VALUE)
                val t = Theirs(d.sender.accountId, Drive(start, ts, dist, top, brakes.toInt(), accels.toInt(), phone ?: 0, 0, 0, 0, 0, true, passenger), phone != null, f.host.now().toLong(), keepDays, d.asSent.payload.long("start") ?: start)
                lock.withLock {
                    rec.theirs.removeAll { it.account == t.account && it.sentStart == t.sentStart }
                    rec.theirs.add(t)
                    save()
                }
                f.log("drive", "state" to "heard", "from" to Family.b64(d.sender.id))
                f.refresh()
            }
            "speed" -> {
                val limit = sender.rules?.speedAlertKmh ?: 0
                val spd = p.long("spd") ?: return
                val said = p.long("limit") ?: return
                if (!teen || limit <= 0 || spd !in 0..Trips.MAX_CMS || said !in 1..300) return
                val units = f.unitsNow()
                f.addAlert(
                    AlertKind.SPEED, d.sender.accountId, "$who's phone moved at " + units.speed(DriveWords.kmh(spd)),
                    "Over the " + units.speed(said.toInt()) + " limit in $who's rules, ${f.whenIt(ts)}." + passengerNote(who, passenger), ring = f.fresh(ts),
                )
                f.refresh()
            }
            "phone_use" -> {
                val dur = p.long("dur") ?: return
                if (!teen || sender.rules?.phoneUseAlerts != 1 || dur !in 0..86_400) return
                f.addAlert(
                    AlertKind.PHONE_USE, d.sender.accountId, "$who's phone was unlocked while moving",
                    "For " + DriveWords.duration(dur * 1000) + ", ${f.whenIt(ts)}. A map on the screen counts too." + passengerNote(who, passenger), ring = f.fresh(ts),
                )
                f.refresh()
            }
        }
    }

    private fun passengerNote(who: String, passenger: Boolean): String = if (passenger) " $who marked this drive as one they were a passenger on." else ""

    // ---- for the screens ----

    /** The drives to show, newest first, and how this phone shares them. Trims what is past keeping. */
    internal suspend fun shown(c: Client, st: CircleState?, places: List<Place>, nameOf: (Bytes) -> String): Pair<List<DriveCard>, DriveSharing> {
        val me = c.keys.accountId
        val mine = st?.members?.get(me)
        val teen = mine?.role == Role.TEEN
        return lock.withLock {
            val left = st != null && rec.theirs.removeAll { it.account !in st.members }
            if (trim(historyDays(mine), st) || left) save()
            val cards = screen.of(listOf(me, st?.head, places, nameOf)) { cards(me, st, places, nameOf) }
            cards to DriveSharing(teen || rec.share, teen || rec.sharePhone, !teen, mine?.takeIf { teen }?.let { noteFor(it) })
        }
    }

    /** The drives this phone keeps, as the screens show them, newest first. Under the lock. */
    private fun cards(me: Bytes, st: CircleState?, places: List<Place>, nameOf: (Bytes) -> String): List<DriveCard> {
        val own = rec.mine.map { m ->
            val d = m.drive
            DriveCard(
                me, nameOf(me), true, d.startMs, d.endMs, d.distM, d.topCms, d.brakes, d.accels, d.phoneS, d.passenger,
                placeAt(places, d.fromLatE7, d.fromLonE7), placeAt(places, d.toLatE7, d.toLonE7), m.sent,
            )
        }
        val others = rec.theirs.mapNotNull { t ->
            val m = st?.members?.get(t.account) ?: return@mapNotNull null
            // Someone who became a teen since: only their guardians keep seeing their reports.
            if (m.role == Role.TEEN && me !in m.guardians) return@mapNotNull null
            val d = t.drive
            DriveCard(t.account, nameOf(t.account), false, d.startMs, d.endMs, d.distM, d.topCms, d.brakes, d.accels, d.phoneS.takeIf { t.phone }, d.passenger, null, null, true)
        }
        return (own + others).sortedByDescending { it.startMs }
    }

    /** Forgets every drive: the phone left the family. What the person chose to share of theirs stays. */
    internal suspend fun forget() {
        lock.withLock {
            val old = rec
            rec = DriveRecords().also {
                it.share = old.share
                it.sharePhone = old.sharePhone
            }
            trips.restore(null, 0)
            restored = true
            save()
        }
    }

    /** Drops this phone's drives older than [days], and others' older than they may be kept; true if any went. */
    private fun trim(days: Int, st: CircleState? = null): Boolean {
        val now = f.host.now().toLong()
        val before = rec.mine.size + rec.theirs.size
        rec.mine.removeAll { now - it.drive.endMs > days * DAY_MS }
        rec.theirs.removeAll { t ->
            val teenDays = st?.members?.get(t.account)?.takeIf { it.role == Role.TEEN }?.rules?.historyDays ?: Int.MAX_VALUE
            now - t.drive.endMs > minOf(days, t.keepDays, teenDays) * DAY_MS
        }
        while (rec.mine.size > KEEP) rec.mine.removeAt(0)
        while (rec.theirs.size > KEEP) rec.theirs.removeAt(0)
        return rec.mine.size + rec.theirs.size != before
    }

    /** The drive kept before the app last stopped, taken up once. Under the lock. */
    private fun restore(): List<TripNews> {
        if (restored) return emptyList()
        restored = true
        return trips.restore(rec.open, f.host.now().toLong())
    }

    /** Puts right what lies ahead of now ([Family.mendTimes]): a drive goes back whole, as long as it was. */
    internal suspend fun mend(m: Mend) = lock.withLock {
        fun back(d: Drive, to: Long) = d.copy(startMs = d.startMs - (d.endMs - to), endMs = to)
        lastResendMs = m.atMost(lastResendMs)
        savedOpenAt = m.atMost(savedOpenAt)
        trips.setBack(m.now)
        val ahead = rec.mine.any { it.drive.endMs > m.now } || rec.theirs.any { it.drive.endMs > m.now } || rec.outbox.any { (it.payload.long("ts") ?: 0) > m.now }
        if (!ahead) return@withLock
        for (i in rec.mine.indices) rec.mine[i] = rec.mine[i].let { it.copy(drive = back(it.drive, m.atMost(it.drive.endMs))) }
        val theirs = rec.theirs.mapNotNull { t -> m.report(t.drive.endMs)?.let { t.copy(drive = back(t.drive, it)) } }
        rec.theirs.clear()
        rec.theirs.addAll(theirs)
        for (i in rec.outbox.indices) rec.outbox[i] = rec.outbox[i].let { Waiting(m.payload(it.payload), it.wake) }
        save()
    }

    private fun save() {
        // A drive kept before the app stopped, and not taken up yet ([restore]), stays as it is.
        if (restored) rec.open = trips.save()
        screen.forget()
        f.host.storage.write(FILE, rec.encode())
    }

    private suspend fun here(c: Client): Member? {
        val id = c.circles().firstOrNull() ?: return null
        return c.state(id)?.members?.get(c.keys.accountId)
    }

    private fun historyDays(me: Member?): Int = me?.rules?.takeIf { me.role == Role.TEEN }?.historyDays ?: f.rec.historyDays

    private fun placeAt(places: List<Place>, latE7: Long, lonE7: Long): String? =
        places.filter { distanceM(it.latE7, it.lonE7, latE7, lonE7) <= it.radiusM }.minByOrNull { it.radiusM }?.name

    internal data class Mine(val drive: Drive, val sent: Boolean)

    internal class Waiting(val payload: Json.Obj, val wake: Boolean)

    /** Someone's drive. [sentStart] is its `start` as their phone sent it, which names the drive (§8.2), where [drive] has it as this phone counts it. */
    internal data class Theirs(val account: Bytes, val drive: Drive, val phone: Boolean, val heardAt: Long, val keepDays: Int, val sentStart: Long)

    companion object {
        internal const val FILE = "app-drives"

        /** At most this many drives of the phone's own, and as many of others'. */
        const val KEEP = 500

        private const val DAY_MS = 86_400_000L

        /** A drive under way is written down at most this often. */
        private const val SAVE_OPEN_MS = 60_000L

        /** The ranges of §8.2 *Driving*. */
        private const val MAX_DRIVE_MS = 86_400_000L
        private const val MAX_DIST_M = 5_000_000L
        private const val MAX_COUNT = 65_535L

        /** Reports and alerts that didn't go wait here, at most this many. */
        private const val OUTBOX_MAX = 20
        private const val RESEND_MS = 30_000L
        private const val REPORT_KEEP_MS = 86_400_000L
        private const val ALERT_KEEP_MS = 3_600_000L

        private const val OTHERS_DISCARD = "Other phones in your family receive it and discard it."
    }
}

internal class DriveRecords {
    var share = false
    var sharePhone = false

    /** Whether a teen's phone has told the teen what goes to their guardians (§8.2). */
    var noticed = false
    val mine = ArrayList<Drives.Mine>()
    val theirs = ArrayList<Drives.Theirs>()
    val outbox = ArrayList<Drives.Waiting>()
    var open: Json.Obj? = null

    fun encode(): ByteArray = Json.Obj(
        linkedMapOf<String, Json>(
            "v" to Json.Num(1),
            "share" to Json.Bool(share),
            "share_phone" to Json.Bool(sharePhone),
            "noticed" to Json.Bool(noticed),
            "mine" to Json.Arr(mine.map { m -> Json.Arr(fields(m.drive) + listOf(Json.Num(flags(m.drive) or (if (m.sent) 4 else 0)))) }),
            "theirs" to Json.Arr(
                theirs.map { t ->
                    Json.Arr(
                        listOf(Json.Str(Base64Url.encode(t.account.toByteArray()))) + fields(t.drive) +
                            listOf(Json.Num(flags(t.drive) or (if (t.phone) 8 else 0)), Json.Num(t.heardAt), Json.Num(t.keepDays.toLong()), Json.Num(t.sentStart)),
                    )
                },
            ),
        ).also { m ->
            open?.let { m["open"] = it }
            if (outbox.isNotEmpty()) m["outbox"] = Json.Arr(outbox.map { Json.Arr(listOf(it.payload, Json.Bool(it.wake))) })
        },
    ).encode()

    companion object {
        private fun fields(d: Drive): List<Json> = listOf(
            d.startMs, d.endMs, d.distM, d.topCms, d.brakes.toLong(), d.accels.toLong(), d.phoneS, d.fromLatE7, d.fromLonE7, d.toLatE7, d.toLonE7,
        ).map { Json.Num(it) }

        private fun flags(d: Drive): Long = (if (d.exact) 1L else 0L) or (if (d.passenger) 2L else 0L)

        private fun drive(n: List<Long>, flags: Long): Drive =
            Drive(n[0], n[1], n[2], n[3], n[4].toInt(), n[5].toInt(), n[6], n[7], n[8], n[9], n[10], flags and 1L != 0L, flags and 2L != 0L)

        fun decode(data: ByteArray?): DriveRecords? {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return null
            val r = DriveRecords()
            r.share = (o["share"] as? Json.Bool)?.value == true
            r.sharePhone = (o["share_phone"] as? Json.Bool)?.value == true
            r.noticed = (o["noticed"] as? Json.Bool)?.value == true
            r.open = o["open"] as? Json.Obj
            (o["outbox"] as? Json.Arr)?.items?.forEach { j ->
                val a = (j as? Json.Arr)?.items ?: return@forEach
                val payload = a.getOrNull(0) as? Json.Obj ?: return@forEach
                r.outbox.add(Drives.Waiting(payload, (a.getOrNull(1) as? Json.Bool)?.value == true))
            }
            (o["mine"] as? Json.Arr)?.items?.forEach { j ->
                val n = (j as? Json.Arr)?.items?.map { (it as? Json.Num)?.value } ?: return@forEach
                if (n.size < 12 || n.any { it == null }) return@forEach
                val v = n.map { it!! }
                r.mine.add(Drives.Mine(drive(v, v[11]), v[11] and 4L != 0L))
            }
            (o["theirs"] as? Json.Arr)?.items?.forEach { j ->
                val a = (j as? Json.Arr)?.items ?: return@forEach
                if (a.size < 15) return@forEach
                val account = (a[0] as? Json.Str)?.value?.let { Base64Url.decode(it) }?.let { Bytes.of(it) } ?: return@forEach
                val n = a.drop(1).map { (it as? Json.Num)?.value }
                if (n.any { it == null }) return@forEach
                val v = n.map { it!! }
                r.theirs.add(Drives.Theirs(account, drive(v, v[11]), v[11] and 8L != 0L, v[12], v[13].toInt(), v.getOrNull(14) ?: v[0]))
            }
            return r
        }
    }
}
