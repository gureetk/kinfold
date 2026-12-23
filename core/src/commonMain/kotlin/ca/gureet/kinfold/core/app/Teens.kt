// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.client.endWatch
import ca.gureet.kinfold.core.client.grantWatch
import ca.gureet.kinfold.core.client.policy
import ca.gureet.kinfold.core.envelope.SenderRules
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Member
import ca.gureet.kinfold.core.log.PolicyChange
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/** A teen's ask to pause sharing ([TeenRules.PAUSE]) or share approximately ([TeenRules.APPROX]) from [start] to [end], trusted time (§8.4). */
data class PauseAsk(
    /** The ask's ID, which a guardian's grant takes as its `pause_id`. */
    val id: Bytes,
    val teen: Bytes,
    val kind: Int,
    val start: Long,
    val end: Long,
    val note: String?,
    /** When it was sent, or arrived. */
    val at: Long,
    val answer: PauseAnswer,
)

/** Where an ask stands. A guardian's phone lists only those waiting. */
enum class PauseAnswer(val wire: String) {
    WAITING("waiting"),
    ALLOWED("allowed"),
    DECLINED("declined"),
    ;

    companion object {
        fun of(wire: String?): PauseAnswer? = entries.firstOrNull { it.wire == wire }
    }
}

/** A pause a guardian granted (§5.5): of [kind], from [start] to [end]. */
data class GrantedPause(val id: Bytes, val kind: Int, val start: Long, val end: Long)

/** A teen's settings as the circle's log has them (§5.5), which every member's phone shows. */
data class TeenInfo(
    /** When the teen settings may end. */
    val until: Long,
    val guardians: List<Bytes>,
    val rules: Rules,
    /** Whether this phone's person is one of the guardians. */
    val guardedByMe: Boolean,
    /** The granted pauses that haven't ended, soonest first. */
    val pauses: List<GrantedPause>,
)

/** What a teen's own phone shows about their rules and how they share (§8.4). */
data class TeenView(
    val info: TeenInfo,
    /** When the pause or approximate sharing in force now ends; null while sharing exactly. */
    val sharesUntil: Long?,
    /** Whether the teen may pause now without asking: a granted pause in force, or a window open under mode 2. */
    val canPause: Boolean,
    /** The same for approximate location. */
    val canApprox: Boolean,
    /** Whether the teen may ask to pause: the rules allow it, and this phone has every epoch secret (§6.5). */
    val mayAskPause: Boolean,
    /** The same for approximate location. */
    val mayAskApprox: Boolean,
    /** The teen's own asks, newest first, until a day after they end. */
    val asks: List<PauseAsk>,
    /** The rules name a time zone this phone doesn't know: their windows stay closed (§5.5). */
    val zoneUnknown: Boolean,
    /** This phone lacks an epoch secret, and follows the rules it last knew (§6.5). */
    val lockedOut: Boolean,
    /** Whether the teen may end their teen settings themselves: their date has come (§6.5 `END_TEEN`). */
    val canEnd: Boolean,
)

/** What a teen invite offers (§9.1): teen settings [until] a date, these [guardians] (1 to 8 adults) and [rules]. */
class TeenTerms(val until: Long, val guardians: List<Bytes>, val rules: Rules)

/** How this phone shares now, and what its heartbeats carry besides (§8.4): `tz_unknown` or `locked_out`, and the granted pause's ID. */
internal class SharingNow(val precision: Precision, val flags: List<String>, val pauseId: Bytes?) {
    val heartbeatFlags: List<String> get() = listOf(precision.flag) + flags

    fun addTo(extra: MutableMap<String, Json>) {
        pauseId?.let { extra["pause_id"] = Json.Str(Family.b64(it)) }
    }

    /** What a heartbeat with these says, to tell when it changes. */
    val said: String get() = heartbeatFlags.joinToString(",") + (pauseId?.let { "/" + it.hex } ?: "")
}

/**
 * Teens and guardians (PROTOCOL.md §5.5, §6.5, §8.4, §14.1). A teen's phone shares as their
 * rules allow, asks the guardians for pauses, and keeps their silence watches without being
 * asked. A guardian's phone answers the asks, changes the rules, and checks for itself that a
 * teen's phone is honest about how it shares and isn't quiet.
 */
class Teens internal constructor(private val f: Family) {
    /** How this phone shared at the last look, for [Family.precision]: a teen's by their rules, an adult's by their choice and schedule. */
    @Volatile
    internal var shares: TeenRules.Effective? = null

    /** This phone's contact with its server. A guardian's own silence check waits for it. */
    private val contact = Contact()
    private val contactLock = Mutex()

    /**
     * The newest fix this phone took while it shared, sent or not (§8.4 positions while sharing).
     * A fix taken while paused never goes here, so it never goes up later. The last `loc` sent is
     * in the family's records ([TeenRec.sentFix]), to send again from a phone at rest.
     */
    @Volatile
    private var latestFix: Taken? = null

    /**
     * A fix to send as a position; whether it may go only as its grid cell (§8.3), having been
     * taken or sent while approximate; and whether it is one going again: the last one sent, or one
     * whose upload failed ([Unsent]).
     */
    internal class Taken(val fix: Seen, val approx: Boolean, val resend: Boolean = false)

    /** A position a teen's phone owes (§8.4): [taken] to send, or null when it has none it may send, and asks the system for a fix. */
    internal class Due(val taken: Taken?)

    private class Here(val c: Client, val id: Bytes, val st: CircleState) {
        val me: Bytes get() = c.keys.accountId
        val mine: Member? get() = st.members[me]

        fun teen(account: Bytes): Member? = st.members[account]?.takeIf { it.role == Role.TEEN }

        fun guards(account: Bytes): Boolean = teen(account)?.guardians?.contains(me) == true
    }

    private suspend fun here(): Here? {
        if (f.joining) return null
        val c = f.client() ?: return null
        val id = c.circles().firstOrNull() ?: return null
        return Here(c, id, c.state(id) ?: return null)
    }

    private fun now(): Long = f.host.now().toLong()

    /** The clock was set back ([Family.mendTimes]): what was noted since by a clock ahead of [m]'s counts as of now. */
    internal fun mend(m: Mend) {
        latestFix = latestFix?.takeIf { it.fix.ts <= m.now }
    }

    /** Whether this phone's person is one of [account]'s guardians. */
    internal suspend fun guards(account: Bytes): Boolean = here()?.guards(account) == true

    // ---- how a teen's phone shares ----

    /** A teen's phone took [fix], whether it goes up or not: kept to send later, unless the phone is paused. */
    internal suspend fun fixTaken(fix: Seen) {
        if (here()?.mine?.role != Role.TEEN || fix.ts <= (latestFix?.fix?.ts ?: 0L)) return
        val precision = sharingNow().precision
        if (precision == Precision.PAUSED) return
        latestFix = Taken(fix, precision == Precision.APPROX)
    }

    /** A `loc` carrying [sent] went up: the fix itself, or the grid cell's centre while [approx]. */
    internal suspend fun positionSent(sent: Seen, approx: Boolean) {
        val nowMs = now()
        f.lock.withLock {
            val t = f.rec.teens
            t.sentAt = nowMs
            if (sent.ts >= (t.sentFix?.ts ?: 0L)) {
                t.sentFix = Seen(sent.ts, sent.latE7, sent.lonE7, sent.accM, null, null, null, mock = sent.mock)
                t.sentApprox = approx
            }
            f.saveSoon()
        }
    }

    /**
     * The position a teen's phone owes with its heartbeat (§8.4 positions while sharing), when it
     * shares, its rules set a silence time, and waiting for the next heartbeat could leave its last
     * `loc` more than [POSITION_EARLY_MS] short of a silence time ago: the newest fix it took while
     * sharing, or, when it has taken none since, as a phone at rest doesn't, the last one it sent.
     * Neither goes if it was taken before the phone last changed how it shares ([TeenRec.sharedSince]),
     * nor a fix of an approximate time while the phone shares exactly. Null when none is owed.
     */
    internal suspend fun positionDue(): Due? {
        val h = here() ?: return null
        val mine = h.mine?.takeIf { it.role == Role.TEEN } ?: return null
        val silence = mine.rules?.silenceAlertMin ?: 0
        val precision = sharingNow().precision
        if (silence <= 0 || precision == Precision.PAUSED) return null
        val nowMs = now()
        val (sent, sentAt) = f.lock.withLock {
            val t = f.rec.teens
            t.sentFix?.let { Taken(it, t.sentApprox, resend = true) } to t.sentAt
        }
        if (!positionDue(silence * 60_000L, sentAt, nowMs, heartbeatAfterMs(silence))) return null
        val gate = gate(precision)
        return Due(pick(latestFix?.takeIf { gate.allows(it.fix.ts) }, sent?.takeIf { gate.allows(it.fix.ts) }, exact = precision == Precision.EXACT))
    }

    /**
     * What decides whether a fix taken at a given time may go up while the phone shares at [now]
     * (§8.4), read once for a fix and those held back with it.
     */
    internal suspend fun gate(now: Precision): Gate {
        val moment = f.moment()
        val nowMs = moment.at
        val mine = here()?.mine
        return f.lock.withLock {
            val t = f.rec.teens
            val walkFrom = f.walks.startedMs()?.takeIf { f.walks.sharingExactly(moment) }?.let { minOf(it, nowMs) }
            var since = minOf(t.sharedSince, nowMs)
            // A walk that shares exactly what was held back shares nothing from before it.
            if (walkFrom != null && t.shared != Precision.EXACT.wire) since = maxOf(since, walkFrom)
            val choice = f.rec.precision
            if (mine != null && mine.role == Role.TEEN) {
                val choiceAt = t.choiceAt
                val pausesFrom = mine.pauses.values.filter { it.kind == TeenRules.PAUSE }.map { it.start.toLong() }
                Gate(now, since, walkFrom, { ts -> TeenRules.effective(mine, choice, choiceAt, ts).precision }, { ts -> pausesFrom.any { it in (ts + 1)..nowMs } })
            } else {
                val schedule = f.rec.schedule
                val tz = f.rec.scheduleTz
                val choiceAt = f.rec.choiceAt
                Gate(now, since, walkFrom, { ts -> Schedules.effective(schedule, tz, choice, choiceAt, ts).precision }, { false })
            }
        }
    }

    /** Whether a fix taken at [ts] may go up while the phone shares at [now] ([gate]). */
    internal suspend fun mayGo(ts: Long, now: Precision): Boolean = gate(now).allows(ts)

    /**
     * Whether a fix may go up (§8.4) while the phone shares at [now]: not if it was taken before
     * [since], when the phone last changed how it shares, or a walk began that shares what was
     * otherwise held back; nor, unless a walk under way since [walkFrom] took it, if a granted
     * pause began after it ([pauseBegan]), so that nothing from before a pause stands in for a
     * position after it, or if the rules or schedule had the phone paused when it was taken
     * ([thenAt]), or sharing approximately while it shares exactly now. Those catch a pause or
     * window the phone never looked at while it lasted.
     */
    internal class Gate(
        private val now: Precision,
        private val since: Long,
        private val walkFrom: Long?,
        private val thenAt: (Long) -> Precision,
        private val pauseBegan: (Long) -> Boolean,
    ) {
        fun allows(ts: Long): Boolean {
            if (now == Precision.PAUSED || ts < since) return false
            if (walkFrom != null && ts >= walkFrom) return true
            if (pauseBegan(ts)) return false
            val then = thenAt(ts)
            return then != Precision.PAUSED && !(now == Precision.EXACT && then == Precision.APPROX)
        }
    }

    /** When this phone last asked the system for a fix it owes ([FRESH_FIX_MS]), by trusted time. */
    @Volatile
    private var askedAt = 0L

    /**
     * Whether to ask the system for a fix now: at most once each time the keepalive looks
     * ([keepaliveEveryMs]), so that a phone with none to send doesn't keep its location on.
     */
    internal suspend fun askForFix(): Boolean {
        val nowMs = now()
        val every = keepaliveEveryMs()
        if (askedAt != 0L && nowMs >= askedAt && nowMs - askedAt < every) return false
        askedAt = nowMs
        return true
    }

    /**
     * How long a phone goes without an upload before it sends a heartbeat: 25 minutes, or for a
     * teen's phone whose rules set a shorter silence time, 5 minutes inside it, so that neither the
     * silence alert nor the position check (§8.4) goes off while it sits still.
     */
    suspend fun heartbeatAfterMs(): Long = heartbeatAfterMs(silenceMin())

    /**
     * How often an app's keepalive, which can't wake the phone at an exact time, looks whether a
     * heartbeat is due ([heartbeatDue]): every 15 minutes, or on a teen's phone whose rules set a
     * silence time, often enough that one goes within [heartbeatAfterMs] of the last upload.
     */
    suspend fun keepaliveEveryMs(): Long = keepaliveEveryMs(silenceMin())

    /** Whether the keepalive, looking every [keepaliveEveryMs], sends a heartbeat now, [sinceMs] after the phone's last upload. */
    suspend fun heartbeatDue(sinceMs: Long): Boolean = heartbeatDue(silenceMin(), sinceMs)

    private suspend fun silenceMin(): Int = here()?.mine?.takeIf { it.role == Role.TEEN }?.rules?.silenceAlertMin ?: 0

    /**
     * How this phone shares now (§8.4). An adult's as they chose, or as their own schedule says
     * ([Schedules]); a teen's by [TeenRules.effective]. Once nothing allows what a teen chose, the
     * choice goes back to exact.
     */
    internal suspend fun sharingNow(): SharingNow {
        val chosen = sharingAsChosen()
        // A safe walk shares exactly for its length, whatever was chosen (§8.2 *Safe walks*).
        if (chosen.precision == Precision.EXACT || !f.walks.sharingExactly(f.moment())) return chosen
        shares = TeenRules.Effective(Precision.EXACT, null, null)
        return SharingNow(Precision.EXACT, chosen.flags, null)
    }

    private suspend fun sharingAsChosen(): SharingNow {
        val h = here()
        val mine = h?.mine
        if (h == null || mine == null || mine.role != Role.TEEN) {
            val nowMs = now()
            val e = f.lock.withLock {
                val e = f.adultSharing(nowMs)
                startAfresh(e, nowMs)
                e
            }
            shares = e
            return SharingNow(e.precision, emptyList(), null)
        }
        return judge(h, mine)
    }

    /**
     * Notes how the phone shares now, [e], under the lock. When that changed, approximate sharing
     * starts afresh, as when the person turns it on (§8.3), and the time of the change is kept, so
     * that no fix taken before it goes up after it (§8.4). A pause or window that ran to its end
     * changed it then; anything else changed it now, as far as this phone can tell.
     */
    private fun startAfresh(e: TeenRules.Effective, nowMs: Long) {
        val t = f.rec.teens
        // Noted while trusted time ran ahead: it would hold back every fix until time caught up.
        if (t.sharedSince > nowMs) {
            t.sharedSince = nowMs
            f.saveSoon()
        }
        if (t.shared == e.precision.wire) {
            if (t.sharedUntil != e.until) {
                t.sharedUntil = e.until
                f.saveSoon()
            }
            return
        }
        if (e.precision == Precision.APPROX) f.rec.approx.reset()
        t.sharedSince = t.sharedUntil?.takeIf { it <= nowMs && it > t.sharedSince } ?: nowMs
        t.shared = e.precision.wire
        t.sharedUntil = e.until
        f.save()
    }

    private suspend fun judge(h: Here, mine: Member): SharingNow {
        val nowMs = now()
        val e = f.lock.withLock {
            val t = f.rec.teens
            val e = TeenRules.effective(mine, f.rec.precision, t.choiceAt, nowMs)
            if (e.precision == Precision.EXACT && f.rec.precision != Precision.EXACT) {
                f.rec.precision = Precision.EXACT
                f.save()
            }
            startAfresh(e, nowMs)
            e
        }
        shares = e
        val flags = buildList {
            if (TeenRules.zoneUnknown(mine.rules ?: Rules.DEFAULT, nowMs)) add("tz_unknown")
            if (h.st.privateUnknownFrom != null) add("locked_out")
        }
        return SharingNow(e.precision, flags, e.pauseId)
    }

    /** A teen chose [to]: exact always, the others only while something allows them. False if nothing does. */
    internal suspend fun choose(mine: Member, to: Precision): Boolean {
        val nowMs = now()
        if (!TeenRules.mayChoose(mine, to, nowMs)) return false
        f.lock.withLock {
            f.rec.precision = to
            f.rec.teens.choiceAt = nowMs
            f.save()
        }
        return true
    }

    /** A heartbeat saying [now] went up. */
    internal suspend fun told(now: SharingNow) {
        f.lock.withLock {
            if (f.rec.teens.told != now.said) {
                f.rec.teens.told = now.said
                f.save()
            }
        }
    }

    /**
     * When how the phone shares changes by the clock, a teen's pause or window or an adult's
     * schedule, a heartbeat tells the circle at once, rather than at the phone's next one (§8.4).
     */
    internal suspend fun tellChange(why: String) {
        // During an SOS the phone shares exactly, whatever the clock says (§8.2 `sos`).
        if (f.sosOn()) return
        val h = here() ?: return
        val now = sharingNow()
        if (f.lock.withLock { f.rec.teens.told } == now.said) return
        val extra = LinkedHashMap<String, Json>()
        now.addTo(extra)
        val sent = f.attemptSend("telling the circle how the phone shares") {
            h.c.send(h.id, Payloads.heartbeat(h.c.clock.now(), now.heartbeatFlags, extra))
        }
        if (sent) {
            told(now)
            f.log("precision", "to" to now.precision.wire, "why" to why)
        }
    }

    // ---- asking, allowing and declining ----

    /**
     * As a teen: asks the guardians for a pause of [kind] from [start] to [end], trusted time, at
     * most a day, starting within a day; a start already past means now (§8.4). Once a guardian grants it, the phone
     * pauses, or shares approximately, from its start. False if the rules don't let the teen ask,
     * this phone may not (§6.5), the times don't fit, or the ask didn't go up.
     */
    suspend fun askToPause(kind: Int, start: Long, end: Long, note: String?): Boolean {
        val h = here() ?: return false
        val mine = h.mine?.takeIf { it.role == Role.TEEN } ?: return false
        if (kind != TeenRules.PAUSE && kind != TeenRules.APPROX) return false
        if (!TeenRules.mayAsk(mine.rules ?: Rules.DEFAULT, kind) || h.st.privateUnknownFrom != null) return false
        val nowMs = now()
        val from = maxOf(start, nowMs)
        if (end <= from || end - from > TeenRules.MAX_PAUSE_MS || from - nowMs > ASK_AHEAD_MS) return false
        val id = Bytes.of(h.c.p.random(8))
        val n = Family.cleanText(note)
        val sent = f.attemptSend("asking to pause") {
            h.c.send(h.id, Payloads.pauseRequest(id, kind, from.toULong(), end.toULong(), n), wake = Wake.NOTIFY)
        }
        if (!sent) return false
        f.lock.withLock {
            f.rec.teens.asks[Family.b64(id)] = PauseAsk(id, h.me, kind, from, end, n, nowMs, PauseAnswer.WAITING)
            f.save()
        }
        f.log("pause", "state" to "asked", "kind" to kind, "in_min" to (from - nowMs) / 60_000, "for_min" to (end - from) / 60_000)
        f.refresh()
        return true
    }

    /** As a guardian: grants [ask] with a `GRANT_PAUSE` entry (§6.5). True once the entry is in the log. */
    suspend fun allow(ask: PauseAsk): Boolean {
        val h = here() ?: return false
        val teen = h.teen(ask.teen)?.takeIf { h.me in it.guardians } ?: return false
        if (ask.id in teen.pauses) {
            forget(ask.id)
            return true
        }
        if (ask.end <= now()) {
            forget(ask.id)
            return false
        }
        val done = f.attemptSend("allowing a pause") {
            h.c.policy(h.id, PolicyChange.GrantPause(ask.teen, ask.id, ask.kind, ask.start.toULong(), ask.end.toULong()))
        }
        if (done) {
            forget(ask.id)
            f.log("pause", "state" to "allowed", "kind" to ask.kind)
            f.refresh()
        }
        return done
    }

    /** As a guardian: declines [ask] with a `pause_deny`, and a [note] for the teen if any (§8.4). True once the server has it. */
    suspend fun decline(ask: PauseAsk, note: String?): Boolean {
        val h = here() ?: return false
        if (!h.guards(ask.teen)) return false
        val sent = f.attemptSend("declining a pause") {
            h.c.send(h.id, Payloads.pauseDeny(ask.id, ask.teen, Family.cleanText(note)), wake = Wake.NOTIFY)
        }
        if (sent) {
            forget(ask.id)
            f.log("pause", "state" to "declined", "kind" to ask.kind)
            f.refresh()
        }
        return sent
    }

    /** As a guardian: ends a granted pause early, or takes back one that hasn't started (§6.5 `REVOKE_PAUSE`). */
    suspend fun revoke(teen: Bytes, pauseId: Bytes): Boolean {
        val h = here() ?: return false
        val t = h.teen(teen)?.takeIf { h.me in it.guardians } ?: return false
        if (pauseId !in t.pauses) return true
        return policy(h, "ending a pause", PolicyChange.RevokePause(teen, pauseId))
    }

    /** As a guardian: replaces a teen's [rules] (§6.5 `SET_RULES`). False if they aren't valid (§5.5). */
    suspend fun setRules(teen: Bytes, rules: Rules): Boolean {
        val h = here() ?: return false
        if (!h.guards(teen) || !rules.isValid) return false
        return policy(h, "changing a teen's rules", PolicyChange.SetRules(teen, rules))
    }

    /** As a guardian: replaces a teen's [guardians], 1 to 8 adults in the circle (§6.5 `SET_GUARDIANS`). */
    suspend fun setGuardians(teen: Bytes, guardians: List<Bytes>): Boolean {
        val h = here() ?: return false
        val list = guardians.distinct().sorted()
        if (!h.guards(teen) || list.size !in 1..8 || list.any { h.st.members[it]?.role != Role.ADULT }) return false
        return policy(h, "changing a teen's guardians", PolicyChange.SetGuardians(teen, list))
    }

    /** Ends [teen]'s teen settings (§6.5 `END_TEEN`): as one of their guardians, or as the teen once their date has come. */
    suspend fun end(teen: Bytes): Boolean {
        val h = here() ?: return false
        val t = h.teen(teen) ?: return true
        val ok = h.me in t.guardians || (teen == h.me && now() >= t.teenUntil.toLong())
        if (!ok) return false
        // The guardian who ends them needs no alert that they ended.
        f.lock.withLock { if (f.rec.teens.guarded.remove(Family.b64(teen))) f.save() }
        return policy(h, "ending teen settings", PolicyChange.EndTeen(teen))
    }

    private suspend fun policy(h: Here, what: String, change: PolicyChange): Boolean {
        val done = f.attemptSend(what) { h.c.policy(h.id, change) }
        if (done) {
            f.log("policy", "change" to change::class.simpleName)
            f.logChanged()
        }
        return done
    }

    private suspend fun forget(id: Bytes) {
        f.lock.withLock {
            if (f.rec.teens.asks.remove(Family.b64(id)) != null) f.save()
        }
    }

    // ---- what comes in ----

    /** A `pause_req` (§8.2): the sender rules let it through only from a teen's device, about that teen. */
    internal suspend fun asked(d: Delivery) {
        val p = d.payload
        val id = SenderRules.bytesField(p, "id", 8) ?: return
        val kind = p.long("kind")?.toInt()?.takeIf { it == TeenRules.PAUSE || it == TeenRules.APPROX } ?: return
        val start = p.long("start") ?: return
        val end = p.long("end") ?: return
        if (end <= start || end - start > TeenRules.MAX_PAUSE_MS) return
        val h = here() ?: return
        val teen = h.teen(d.sender.accountId) ?: return
        val nowMs = now()
        val note = Family.cleanText(p.string("note"))
        val key = Family.b64(id)
        val ask = PauseAsk(id, teen.accountId, kind, start, end, note, nowMs, PauseAnswer.WAITING)
        // From the teen's other phone or tablet: theirs to see too.
        if (teen.accountId == h.me) {
            f.lock.withLock { keep(key, ask) }
            f.refresh()
            return
        }
        // An ask for a day well ahead would read as one for today: the alert gives only times.
        if (h.me !in teen.guardians || id in teen.pauses || start - nowMs > ASK_AHEAD_MS) return
        val name = f.nameOrSomeone(teen.accountId)
        val what = if (kind == TeenRules.PAUSE) "pause sharing" else "share an approximate location"
        if (end <= nowMs) {
            // Nothing is left to answer, so it doesn't ring. The guardian still learns that they were asked.
            f.addAlert(AlertKind.PAUSE_ASK, teen.accountId, "$name asked to $what", "It was for a time that has passed. This phone got it too late." + (note?.let { "\n$it" } ?: ""), ring = false)
            f.refresh()
            return
        }
        val added = f.lock.withLock { keep(key, ask) }
        f.log("pause", "state" to "asked_of_me", "kind" to kind, "from" to Family.b64(d.sender.id))
        if (!added) return
        f.addAlert(AlertKind.PAUSE_ASK, teen.accountId, "$name asks to $what", span(start, end, nowMs) + (note?.let { "\n$it" } ?: ""))
        f.refresh()
    }

    /** Keeps [ask] unless it is known already, and at most [MAX_ASKS], dropping the oldest. True if kept. Under the lock. */
    private fun keep(key: String, ask: PauseAsk): Boolean {
        val asks = f.rec.teens.asks
        if (key in asks) return false
        asks[key] = ask
        while (asks.size > MAX_ASKS) asks.remove(asks.entries.minBy { it.value.at }.key)
        f.save()
        return true
    }

    /** A `pause_deny` (§8.2): the sender rules let it through only from a guardian of the teen it names. */
    internal suspend fun declined(d: Delivery) {
        val p = d.payload
        val id = SenderRules.bytesField(p, "id", 8) ?: return
        val teen = SenderRules.bytesField(p, "teen", 16) ?: return
        val h = here() ?: return
        val key = Family.b64(id)
        if (teen != h.me) {
            // Another guardian answered: the ask leaves this guardian's list.
            f.lock.withLock {
                if (f.rec.teens.asks[key]?.teen == teen && f.rec.teens.asks.remove(key) != null) f.save()
            }
            f.refresh()
            return
        }
        val ask = f.lock.withLock {
            val a = f.rec.teens.asks[key]?.takeIf { it.teen == teen && it.answer == PauseAnswer.WAITING } ?: return@withLock null
            f.rec.teens.asks[key] = a.copy(answer = PauseAnswer.DECLINED)
            f.save()
            a
        } ?: return
        f.log("pause", "state" to "declined_for_me", "kind" to ask.kind)
        val name = f.nameOrSomeone(d.sender.accountId)
        val note = Family.cleanText(p.string("note"))
        val what = if (ask.kind == TeenRules.PAUSE) "pause" else "approximate location"
        f.addAlert(AlertKind.PAUSE_ANSWER, d.sender.accountId, "$name didn't allow your $what", note ?: span(ask.start, ask.end, now()), ring = ask.end > now())
        f.refresh()
    }

    /**
     * A `loc` or `hb` from [d] said it shares as [precision], made at [ts]. On a guardian's phone,
     * the teen's phone was last heard from when the server says it took this, by each of this
     * phone's clocks ([Moment]), and the precision must be one that a granted pause or an open
     * window allows, or a tamper alert shows, at most hourly for each teen by this phone's own
     * clock (§8.4).
     */
    internal suspend fun heardFrom(d: Delivery, precision: Precision?, ts: Long, position: Boolean = false) {
        val h = here() ?: return
        val teen = h.teen(d.sender.accountId)?.takeIf { h.me in it.guardians } ?: return
        val now = f.moment()
        val nowMs = now.at
        val wall = f.wallNow()
        val honest = precision == null || TeenRules.honest(teen, precision, d.receivedAt.toLong(), ts)
        val key = Family.b64(teen.accountId)
        val after = silenceMs(teen)
        val alert = f.lock.withLock {
            val t = f.rec.teens
            val dev = Family.b64(d.sender.id)
            // The server's word, but never later than now: a time far ahead would keep both checks quiet for good.
            val at = minOf(d.receivedAt.toLong(), nowMs)
            val from = now.before(nowMs - at)
            val last = t.lastFrom[dev]
            if (last == null || at >= minOf(last.at, nowMs)) {
                // Something recent ends a quiet. What only waited on its way belongs to the quiet this
                // phone has told of, or the server has ([serverSaidQuiet]): that isn't told again.
                val sameQuiet = last != null && t.quietFor[dev] == last.at && nowMs - at > after
                t.lastFrom[dev] = from
                if (sameQuiet) t.quietFor[dev] = at else t.quietFor.remove(dev)
            }
            // A paused phone owes no position: the next is due a silence time after it shares again.
            // One that a later report overtook says nothing of now ([Family.status] has just counted this one).
            val overtaken = f.rec.statusSeqs[dev].let { it != null && d.seq < it }
            if ((position || precision == Precision.PAUSED && !overtaken) && at >= minOf(t.posFrom[dev]?.at ?: 0L, nowMs)) {
                t.posFrom[dev] = from
                t.positionFor.remove(dev)
            }
            if (precision != null && !overtaken && at >= minOf(t.saidAt[dev] ?: 0L, nowMs)) {
                t.saidAt[dev] = at
                t.said[dev] = precision.flag
            }
            f.saveSoon()
            if (honest) return@withLock false
            Mend.tellAgain(t.tamperAt, key, TAMPER_EVERY_MS, wall).also { if (it) f.save() }
        }
        if (honest) return
        f.log("tamper", "from" to Family.b64(d.sender.id), "said" to precision.wire, "alerted" to alert)
        if (!alert) return
        val name = f.nameOrSomeone(teen.accountId)
        val says = if (precision == Precision.PAUSED) "is paused" else "shares an approximate location"
        f.addAlert(
            AlertKind.TAMPER,
            teen.accountId,
            "$name's phone says it $says",
            "No pause or schedule allows that now. The app may have been changed, or the phone's clock.",
        )
    }

    /**
     * The server's silence alert came for [device]: the guardian's own check doesn't alert again for
     * the same quiet, if by this phone's own count it is one. The server's word alone doesn't use up
     * that alert: sent just after the phone was heard from, it would silence the quiet to come (§14.1).
     */
    internal suspend fun serverSaidQuiet(device: Bytes) {
        val teen = here()?.st?.members?.values?.firstOrNull { device in it.devices } ?: return
        val after = silenceMs(teen)
        val now = f.moment()
        val dev = Family.b64(device)
        f.lock.withLock {
            val t = f.rec.teens
            val last = t.lastFrom[dev] ?: return@withLock
            if (after == 0L || now.since(last) <= after || t.quietFor[dev] == last.at) return@withLock
            t.quietFor[dev] = last.at
            f.save()
        }
    }

    /** The stream connected, or went down. */
    internal suspend fun streamUp(up: Boolean) {
        val at = f.moment().mono ?: return
        contactLock.withLock { contact.stream(up, at) }
    }

    /** This phone has read everything the server holds for it. */
    internal suspend fun caughtUp() {
        val at = f.moment().mono ?: return
        contactLock.withLock { contact.caughtUp(at) }
    }

    // ---- keeping up ----

    /**
     * What [Family.maintain] does for teens and guardians: on a teen's phone, tells the circle when
     * a pause starts or ends; on a guardian's, checks that no teen's phone has gone quiet.
     */
    internal suspend fun maintain() {
        val h = here() ?: return
        val mine = h.mine ?: return
        tellChange(if (mine.role == Role.TEEN) "rules" else "schedule")
        checkQuiet(h)
    }

    /**
     * The watch grants this phone should have out (§14.1), as watcher account → `after_min`: a
     * teen's guardians with their rules' silence time (none for 0); and, if the person agreed,
     * every other adult with [Family.WATCH_AFTER_MIN].
     */
    internal fun watchers(st: CircleState, me: Bytes, consent: Boolean): Map<Bytes, Int> {
        val mine = st.members[me] ?: return emptyMap()
        val want = LinkedHashMap<Bytes, Int>()
        if (consent) {
            for (m in st.members.values) if (m.accountId != me && m.role == Role.ADULT) want[m.accountId] = Family.WATCH_AFTER_MIN
        }
        val after = mine.rules?.silenceAlertMin ?: 0
        if (mine.role == Role.TEEN && after != 0) for (g in mine.guardians) want[g] = after
        return want
    }

    /**
     * Keeps this phone's watch grants as [watchers] says: issues one where none is out, where it is
     * due for renewal or where its time changed, and ends those no longer wanted (§14.1).
     */
    internal suspend fun keepWatches(c: Client, id: Bytes, st: CircleState, consent: Boolean) {
        val nowMs = now()
        val want = watchers(st, c.keys.accountId, consent).mapKeys { Family.b64(it.key) }
        val (grants, mins) = f.lock.withLock { HashMap(f.rec.grants) to HashMap(f.rec.grantMin) }
        for (key in grants.keys - want.keys) {
            val account = Base64Url.decode(key)?.let { Bytes.of(it) }
            f.attempt("ending a watch") {
                // One whose watcher left the circle the server ended already.
                val newest = f.lock.withLock { f.rec.newestGrant(key, nowMs) }
                if (account != null && account in st.members) c.endWatch(id, account, newest?.toULong())
                f.lock.withLock {
                    f.rec.grants.remove(key)
                    f.rec.grantMin.remove(key)
                    f.rec.grantTop.remove(key)
                    f.save()
                }
                f.log("watch", "state" to "ended", "watcher" to key, "why" to "rules")
            }
        }
        for ((key, after) in want) {
            val at = grants[key]
            if (at != null && nowMs - at in 0 until Family.GRANT_RENEW_MS && (mins[key] ?: Family.WATCH_AFTER_MIN) == after) continue
            val account = Bytes.of(Base64Url.decode(key) ?: continue)
            f.attempt("granting a watch") {
                c.grantWatch(id, account, afterMin = after, validForMs = Family.GRANT_VALID_MS.toULong()) { g ->
                    f.lock.withLock {
                        f.rec.grantTop[key] = maxOf(f.rec.newestGrant(key, nowMs) ?: 0L, g.issuedAt.toLong())
                        f.save()
                    }
                }
                f.lock.withLock {
                    f.rec.grants[key] = nowMs
                    f.rec.grantMin[key] = after
                    f.save()
                }
                f.log("watch", "state" to "granted", "watcher" to key, "after_min" to after)
            }
        }
    }

    /**
     * A guardian's own silence check (§8.4): an alert when a teen's phone or tablet has sent
     * nothing this phone accepted for longer than their rules' silence time, once for each quiet.
     * Any of this phone's clocks may say so ([Moment]), since the server moves trusted time. Only
     * once it has been in contact with the server a while ([Contact]), so that a guardian's phone
     * that was offline doesn't take its own gap for the teen's.
     */
    private suspend fun checkQuiet(h: Here) {
        val now = f.moment()
        val nowMs = now.at
        val mono = now.mono ?: return
        if (!contactLock.withLock { contact.settled(mono, open = h.c.connection != null) }) return
        val quiet = ArrayList<Pair<Member, DeviceKind>>()
        val noPosition = ArrayList<Pair<Member, DeviceKind>>()
        f.lock.withLock {
            val t = f.rec.teens
            var changed = false
            for (teen in h.st.members.values) {
                if (teen.role != Role.TEEN || h.me !in teen.guardians) continue
                val after = silenceMs(teen)
                if (after == 0L) continue
                for (dev in teen.devices.values) {
                    if (!dev.kind.isPhoneOrTablet) continue
                    val key = Family.b64(dev.id)
                    changed = t.count(t.lastFrom, t.quietFor, key, now) or changed
                    changed = t.count(t.posFrom, t.positionFor, key, now) or changed
                    if ((t.saidAt[key] ?: 0L) > nowMs) {
                        t.saidAt[key] = nowMs
                        changed = true
                    }
                    val last = t.lastFrom[key]
                    if (last == null) {
                        // Never heard from here: from now.
                        t.lastFrom[key] = now
                        changed = true
                        continue
                    }
                    // Talking, and saying it shares, but no position for too long (§8.4).
                    val pos = t.posFrom[key]
                    if (pos == null) {
                        t.posFrom[key] = now
                        changed = true
                    } else if (sendsNoPosition(t.said[key], last, pos, after, t.positionFor[key])) {
                        t.positionFor[key] = pos.at
                        changed = true
                        noPosition.add(teen to dev.kind)
                    }
                    if (now.since(last) <= after || t.quietFor[key] == last.at) continue
                    t.quietFor[key] = last.at
                    changed = true
                    quiet.add(teen to dev.kind)
                }
            }
            if (changed) f.save()
        }
        for ((teen, kind) in noPosition) {
            val name = f.nameOrSomeone(teen.accountId)
            val what = if (kind == DeviceKind.TABLET) "tablet" else "phone"
            val minutes = teen.rules?.silenceAlertMin ?: 0
            f.log("no_position", "kind" to what, "after_min" to minutes)
            f.addAlert(
                AlertKind.QUIET,
                teen.accountId,
                "$name's $what sends no position",
                "It says it shares, but no position has come from it for more than ${Family.minutes(minutes + (POSITION_GRACE_MS / 60_000L).toInt())}. Location may be off for Kinfold, or the app may have been changed.",
            )
        }
        for ((teen, kind) in quiet) {
            val name = f.nameOrSomeone(teen.accountId)
            val what = if (kind == DeviceKind.TABLET) "tablet" else "phone"
            val minutes = teen.rules?.silenceAlertMin ?: 0
            f.log("quiet", "kind" to what, "after_min" to minutes)
            f.addAlert(
                AlertKind.QUIET,
                teen.accountId,
                "No updates from $name's $what",
                "Nothing has come from it for more than ${Family.minutes(minutes)}. It may be off, out of battery or without a connection.",
            )
        }
    }

    /**
     * After the log changed: a teen's asks that a guardian granted are allowed; a guardian's list
     * keeps only asks still waiting, for teens they still guard. [CircleAlerts] tells everyone
     * when a teen's settings end.
     */
    internal suspend fun logChanged() {
        val h = here() ?: return
        val nowMs = now()
        val allowed = ArrayList<PauseAsk>()
        f.lock.withLock {
            val t = f.rec.teens
            var changed = false
            val mine = h.mine?.takeIf { it.role == Role.TEEN }
            for ((key, a) in t.asks.entries.toList()) {
                if (a.teen == h.me) {
                    if (mine == null || nowMs - a.end > Family.ASK_KEPT_MS) {
                        t.asks.remove(key)
                    } else if (a.answer == PauseAnswer.WAITING && a.id in mine.pauses) {
                        t.asks[key] = a.copy(answer = PauseAnswer.ALLOWED)
                        allowed.add(a)
                    } else {
                        continue
                    }
                } else {
                    val teen = h.teen(a.teen)
                    if (teen != null && h.me in teen.guardians && a.id !in teen.pauses && a.end > nowMs) continue
                    t.asks.remove(key)
                }
                changed = true
            }
            val guarded = h.st.members.values.filter { it.role == Role.TEEN && h.me in it.guardians }.map { Family.b64(it.accountId) }.toSet()
            if (t.guarded != guarded) {
                t.guarded.clear()
                t.guarded.addAll(guarded)
                changed = true
            }
            // What the guardian's own checks keep, for the teens and phones they still guard.
            val devices = h.st.members.values.filter { Family.b64(it.accountId) in guarded }.flatMap { it.devices.keys }.map { Family.b64(it) }.toSet()
            changed = t.lastFrom.keys.retainAll(devices) or changed
            changed = t.quietFor.keys.retainAll(devices) or changed
            for (m in listOf(t.posFrom, t.positionFor, t.saidAt)) changed = m.keys.retainAll(devices) or changed
            changed = t.said.keys.retainAll(devices) or changed
            changed = t.tamperAt.keys.retainAll(guarded) or changed
            if (changed) f.save()
        }
        for (a in allowed) {
            f.log("pause", "state" to "allowed_for_me", "kind" to a.kind)
            val what = if (a.kind == TeenRules.PAUSE) "pause" else "approximate location"
            f.addAlert(AlertKind.PAUSE_ANSWER, null, "Your $what was allowed", span(a.start, a.end, nowMs))
        }
    }

    // ---- what the screens show ----

    /** [m]'s teen settings, if they are a teen, as [me] sees them. */
    internal fun info(m: Member, me: Bytes, nowMs: Long): TeenInfo? {
        if (m.role != Role.TEEN) return null
        val pauses = m.pauses.entries
            .filter { it.value.end.toLong() > nowMs }
            .map { (id, p) -> GrantedPause(id, p.kind, p.start.toLong(), p.end.toLong()) }
            .sortedBy { it.start }
        return TeenInfo(m.teenUntil.toLong(), m.guardians, m.rules ?: Rules.DEFAULT, me in m.guardians, pauses)
    }

    /** What a teen's own phone shows. Under the lock. */
    internal fun view(st: CircleState, mine: Member, nowMs: Long): TeenView? {
        val info = info(mine, mine.accountId, nowMs) ?: return null
        val e = TeenRules.effective(mine, f.rec.precision, f.rec.teens.choiceAt, nowMs)
        val lockedOut = st.privateUnknownFrom != null
        return TeenView(
            info,
            e.until,
            TeenRules.mayChoose(mine, Precision.PAUSED, nowMs),
            TeenRules.mayChoose(mine, Precision.APPROX, nowMs),
            !lockedOut && TeenRules.mayAsk(info.rules, TeenRules.PAUSE),
            !lockedOut && TeenRules.mayAsk(info.rules, TeenRules.APPROX),
            f.rec.teens.asks.values.filter { it.teen == mine.accountId }.sortedByDescending { it.at },
            TeenRules.zoneUnknown(info.rules, nowMs),
            lockedOut,
            nowMs >= info.until,
        )
    }

    /** The asks waiting for this guardian, oldest first. Under the lock. */
    internal fun waiting(me: Bytes): List<PauseAsk> = f.rec.teens.asks.values.filter { it.teen != me && it.answer == PauseAnswer.WAITING }.sortedBy { it.at }

    /**
     * When a pause runs, as the ask is made at [nowMs]: "Now, for 2 hours.", "From 3:00 PM, for 45
     * minutes.", or, when a time of day alone could be today's or tomorrow's, "From 9:00 AM, 14
     * hours after this ask, for 1 hour.", which stays true when read later.
     */
    private fun span(start: Long, end: Long, nowMs: Long): String {
        val from = when {
            start <= nowMs + 60_000L -> "Now"
            start - nowMs < 12 * 3_600_000L -> "From " + f.host.timeOfDay(start)
            else -> "From " + f.host.timeOfDay(start) + ", ${(start - nowMs + 1_800_000L) / 3_600_000L} hours after this ask"
        }
        return "$from, for ${Family.minutes(((end - start) / 60_000L).toInt())}."
    }

    companion object {
        /** How far ahead a pause may start (§8.4): an ask for later is not sent, and one that arrives is dropped. */
        const val ASK_AHEAD_MS = 86_400_000L

        /** At most one tamper alert this often for each teen. */
        const val TAMPER_EVERY_MS = 3_600_000L

        /** The most asks a phone keeps. */
        const val MAX_ASKS = 32

        /** A guardian alerts when a teen's newest position is this much older than their silence time (§8.4). */
        const val POSITION_GRACE_MS = 15 * 60_000L

        /** A teen's phone sends a position at least this long before its silence time is up, waiting for the next heartbeat included. */
        const val POSITION_EARLY_MS = 10 * 60_000L

        /** How long a teen's phone that owes a position and has none it may send asks the system for fixes, as a live view does. */
        const val FRESH_FIX_MS = 30_000L

        /** How often an app's keepalive looks, unless a teen's silence time needs more often. */
        const val KEEPALIVE_EVERY_MS = 15 * 60_000L

        /** How long a phone goes without an upload before a heartbeat, unless a teen's silence time is shorter. */
        const val HEARTBEAT_AFTER_MS = 25 * 60_000L

        /** [heartbeatAfterMs] for a teen whose rules set [silenceMin] (0 for an adult, or none). */
        fun heartbeatAfterMs(silenceMin: Int): Long =
            if (silenceMin <= 0) HEARTBEAT_AFTER_MS else minOf(HEARTBEAT_AFTER_MS, maxOf(silenceMin * 60_000L - 5 * 60_000L, 5 * 60_000L))

        /** The keepalive's period for a silence time of [silenceMin]: 15 minutes, or half of [heartbeatAfterMs] when that is shorter. */
        fun keepaliveEveryMs(silenceMin: Int): Long =
            if (silenceMin <= 0) KEEPALIVE_EVERY_MS else minOf(KEEPALIVE_EVERY_MS, heartbeatAfterMs(silenceMin) / 2)

        /**
         * Whether a keepalive that looks every [keepaliveEveryMs] sends a heartbeat [sinceMs] after
         * the last upload: with no silence time, once [heartbeatAfterMs] has passed; with one, when
         * waiting for the next look would pass it.
         */
        fun heartbeatDue(silenceMin: Int, sinceMs: Long): Boolean =
            if (silenceMin <= 0) sinceMs >= HEARTBEAT_AFTER_MS else sinceMs + keepaliveEveryMs(silenceMin) > heartbeatAfterMs(silenceMin)

        /**
         * Whether a teen's phone, whose silence time is [afterMs], owes a position now: its last
         * `loc` went up at [sentAt] (0 for never), and by the next heartbeat, up to [lookAgainMs]
         * away, that would be more than a silence time less [POSITION_EARLY_MS] ago. A [sentAt]
         * ahead of now, after trusted time stepped back, owes one too.
         */
        fun positionDue(afterMs: Long, sentAt: Long, nowMs: Long, lookAgainMs: Long): Boolean =
            afterMs > 0 && (sentAt == 0L || nowMs < sentAt || nowMs - sentAt + lookAgainMs > afterMs - POSITION_EARLY_MS)

        /**
         * What goes when a position is due, of those the [Gate] allows: the [latest] fix taken
         * while sharing if it is newer than the last [sent], else that again; but not one of an
         * approximate time while the phone shares [exact]ly. Null when neither may go.
         */
        internal fun pick(latest: Taken?, sent: Taken?, exact: Boolean): Taken? {
            fun mayGo(t: Taken?): Taken? = t?.takeIf { !(exact && it.approx) }
            val again = mayGo(sent)
            return mayGo(latest)?.takeIf { it.fix.ts > (again?.fix?.ts ?: 0L) } ?: again
        }

        /**
         * Whether a guardian alerts that a teen's device sends no position (§8.4): it last said
         * [said], something from it reached the server at [last], more than a silence time
         * ([afterMs]) and [POSITION_GRACE_MS] after its newest position at [pos], by any of this
         * phone's clocks ([Moment]), and no alert was for that position yet ([alertedFor], its time
         * by trusted time). A device that went quiet sooner is the silence
         * alert's to tell. A changed app can so send one position in twice the silence time and 15
         * minutes, if it is quiet for a silence time in between, without this alert.
         */
        internal fun sendsNoPosition(said: String?, last: Moment, pos: Moment, afterMs: Long, alertedFor: Long?): Boolean =
            said != Precision.PAUSED.flag && last.since(pos) > afterMs + POSITION_GRACE_MS && alertedFor != pos.at

        /** How long one of [teen]'s phones may be quiet before their guardians are told, by their rules; 0 for never. */
        private fun silenceMs(teen: Member): Long = (teen.rules?.silenceAlertMin ?: 0) * 60_000L
    }
}

/** What a phone keeps about teens, in the family's records. */
internal class TeenRec {
    /** Asks: a teen's own, and those waiting for a guardian, by pause ID. */
    val asks = LinkedHashMap<String, PauseAsk>()

    /** When a teen last chose how to share ([TeenRules.effective]). */
    var choiceAt = 0L

    /** How the phone shared at the last look, to start approximate sharing afresh. */
    var shared: String? = null

    /** When [shared] last changed (§8.4): no fix taken before then goes up. 0 for not since this was kept. */
    var sharedSince = 0L

    /** When the pause or window behind [shared] ends, if it does: a change found later happened then. */
    var sharedUntil: Long? = null

    /** What a teen's phone last told the circle in a heartbeat ([SharingNow.said]). */
    var told: String? = null

    /** A guardian's: when each teen phone's last accepted `loc` or `hb` reached the server, by device ID. */
    val lastFrom = HashMap<String, Moment>()

    /** A guardian's: the trusted time of the [lastFrom] that each quiet alert was for, by device ID. */
    val quietFor = HashMap<String, Long>()

    /** A guardian's: when each teen phone's last accepted `loc` or `sos`, or a heartbeat saying `paused`, reached the server, by device ID. */
    val posFrom = HashMap<String, Moment>()

    /** A guardian's: the trusted time of the [posFrom] that each "no position" alert was for, by device ID. */
    val positionFor = HashMap<String, Long>()

    /** A guardian's: how each teen phone last said it shares, and when that reached the server, by device ID. */
    val said = HashMap<String, String>()
    val saidAt = HashMap<String, Long>()

    /** A guardian's: when each teen's last tamper alert was, by account ID. */
    val tamperAt = HashMap<String, Long>()

    /** A teen's phone: the fix of the last `loc` it sent, to send again from a phone at rest, whether it went as its cell, and when it went up (§8.4). */
    var sentFix: Seen? = null
    var sentApprox = false
    var sentAt = 0L

    /** A guardian's: the teens they guard, by account ID. */
    val guarded = HashSet<String>()

    /**
     * Puts right what lies ahead of now ([Mend]). A fix dated ahead is forgotten, not lowered: lowered,
     * it could pass for one taken after the phone last changed how it shares ([sharedSince]). What a
     * guardian's checks count from is put right where they look ([Teens.checkQuiet]).
     */
    fun mend(m: Mend) {
        choiceAt = m.atMost(choiceAt)
        sharedSince = m.atMost(sharedSince)
        sentAt = m.atMost(sentAt)
        sentFix = sentFix?.takeIf { it.ts <= m.now }
        for ((k, a) in asks.entries.toList()) if (a.at > m.now) asks[k] = a.copy(at = m.now)
        tamperAt.values.removeAll { it > m.wall }
    }

    /**
     * Counts on from the time [times] keeps for [key] at [now] ([Moment.kept]). One ahead of trusted
     * time, which a server set back or an app kept before such times were capped, would keep the
     * guardian's checks quiet: it goes down to now, and the mark of its alert in [told] with it. Its
     * readings of the phone's own clocks stay, or a server could start the count again by going back.
     * Whether what is stored changed.
     */
    fun count(times: HashMap<String, Moment>, told: HashMap<String, Long>, key: String, now: Moment): Boolean {
        val was = times[key] ?: return false
        var m = was
        if (m.at > now.at) {
            if (told[key] == m.at) told[key] = now.at
            m = m.copy(at = now.at)
        }
        m = m.kept(now)
        times[key] = m
        return m.at != was.at || m.wall != was.wall
    }

    fun encode(): Json = Json.Obj(
        linkedMapOf(
            "asks" to Json.Arr(
                asks.values.map { a ->
                    Json.Arr(
                        listOf(
                            Json.Str(Family.b64(a.id)), Json.Str(Family.b64(a.teen)), Json.Num(a.kind.toLong()), Json.Num(a.start), Json.Num(a.end),
                            a.note?.let { Json.Str(it) } ?: Json.Null, Json.Num(a.at), Json.Str(a.answer.wire),
                        ),
                    )
                },
            ),
            "choice_at" to Json.Num(choiceAt),
            "shared" to (shared?.let { Json.Str(it) } ?: Json.Null),
            "shared_since" to Json.Num(sharedSince),
            "shared_until" to (sharedUntil?.let { Json.Num(it) } ?: Json.Null),
            "told" to (told?.let { Json.Str(it) } ?: Json.Null),
            "last_from" to Json.Obj(lastFrom.mapValues { Json.Num(it.value.at) }),
            "last_wall" to walls(lastFrom),
            "quiet_for" to Json.Obj(quietFor.mapValues { Json.Num(it.value) }),
            "pos_from" to Json.Obj(posFrom.mapValues { Json.Num(it.value.at) }),
            "pos_wall" to walls(posFrom),
            "position_for" to Json.Obj(positionFor.mapValues { Json.Num(it.value) }),
            "said" to Json.Obj(said.mapValues { Json.Str(it.value) }),
            "said_at" to Json.Obj(saidAt.mapValues { Json.Num(it.value) }),
            "tamper_at" to Json.Obj(tamperAt.mapValues { Json.Num(it.value) }),
            "sent_fix" to (sentFix?.let { Json.Arr(listOf(Json.Num(it.ts), Json.Num(it.latE7), Json.Num(it.lonE7), Json.Num(it.accM))) } ?: Json.Null),
            "sent_approx" to Json.Bool(sentApprox),
            "sent_mock" to Json.Bool(sentFix?.mock == true),
            "sent_at" to Json.Num(sentAt),
            "guarded" to Json.Arr(guarded.sorted().map { Json.Str(it) }),
        ),
    )

    /** The wall clock's readings of [times]. The monotonic clock's mean nothing to another process. */
    private fun walls(times: Map<String, Moment>): Json = Json.Obj(times.entries.mapNotNull { (k, m) -> m.wall?.let { k to Json.Num(it) } }.toMap())

    companion object {
        fun decode(j: Json?): TeenRec {
            val r = TeenRec()
            val o = j as? Json.Obj ?: return r
            fun bytes(j: Json?): Bytes? = (j as? Json.Str)?.value?.let { Base64Url.decode(it) }?.let { Bytes.of(it) }
            fun num(j: Json?): Long? = (j as? Json.Num)?.value
            ((o.fields["asks"] as? Json.Arr)?.items ?: emptyList()).forEach { item ->
                val a = (item as? Json.Arr)?.items ?: return@forEach
                val id = bytes(a.getOrNull(0))?.takeIf { it.size == 8 } ?: return@forEach
                val ask = PauseAsk(
                    id,
                    bytes(a.getOrNull(1))?.takeIf { it.size == 16 } ?: return@forEach,
                    num(a.getOrNull(2))?.toInt() ?: return@forEach,
                    num(a.getOrNull(3)) ?: return@forEach,
                    num(a.getOrNull(4)) ?: return@forEach,
                    (a.getOrNull(5) as? Json.Str)?.value,
                    num(a.getOrNull(6)) ?: return@forEach,
                    PauseAnswer.of((a.getOrNull(7) as? Json.Str)?.value) ?: return@forEach,
                )
                r.asks[Family.b64(id)] = ask
            }
            r.choiceAt = o.long("choice_at") ?: 0L
            r.shared = o.string("shared")
            r.sharedSince = num(o.fields["shared_since"]) ?: 0L
            r.sharedUntil = num(o.fields["shared_until"])
            r.told = o.string("told")
            fun moments(at: String, wall: String, into: HashMap<String, Moment>) {
                val walls = (o.fields[wall] as? Json.Obj)?.fields
                (o.fields[at] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { into[k] = Moment(it, num(walls?.get(k))) } }
            }
            moments("last_from", "last_wall", r.lastFrom)
            (o.fields["quiet_for"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.quietFor[k] = it } }
            moments("pos_from", "pos_wall", r.posFrom)
            (o.fields["position_for"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.positionFor[k] = it } }
            (o.fields["said"] as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Str)?.let { r.said[k] = it.value } }
            (o.fields["said_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.saidAt[k] = it } }
            (o.fields["tamper_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> num(v)?.let { r.tamperAt[k] = it } }
            (o.fields["sent_fix"] as? Json.Arr)?.items?.mapNotNull { num(it) }?.takeIf { it.size == 4 }?.let { (ts, lat, lon, acc) ->
                r.sentFix = Seen(ts, lat, lon, acc, null, null, null, mock = (o.fields["sent_mock"] as? Json.Bool)?.value == true)
            }
            r.sentApprox = (o.fields["sent_approx"] as? Json.Bool)?.value == true
            r.sentAt = num(o.fields["sent_at"]) ?: 0L
            ((o.fields["guarded"] as? Json.Arr)?.items ?: emptyList()).forEach { (it as? Json.Str)?.let { s -> r.guarded.add(s.value) } }
            return r
        }
    }
}
