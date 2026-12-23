// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes

/**
 * Asking someone to check in, as a person's page shows it ([Person.checkIn]). All times are by
 * trusted time.
 */
data class CheckInAsk(
    /** Whether this phone can ask them: someone else, with a phone or tablet that shows asks (PROTOCOL.md §16.7 `checkin_ask`). */
    val canAsk: Boolean = false,
    /** While the limits hold this phone back, when it may ask them again; null when it may now. */
    val nextAt: Long? = null,
    /** When this phone last asked them, within the last day. */
    val askedAt: Long? = null,
    /** When they last asked this phone's person, within the last day, as this phone showed it. */
    val askedMeAt: Long? = null,
    /** Until when this phone's person muted their asks; null when they aren't muted. */
    val mutedUntil: Long? = null,
)

/** What came of asking someone to check in. */
enum class AskOutcome {
    /** Their phones have the ask. */
    SENT,

    /** Asked too recently, or too often today: [CheckInAsk.nextAt] says when it may go. */
    TOO_SOON,

    /** None of their phones can show an ask yet, or they are this phone's own person. */
    CANT,

    /** The server didn't take it. */
    NOT_SENT,
}

/**
 * Asking someone to check in (PROTOCOL.md §8.2 `sig` with `checkin_req`), and being asked.
 *
 * An ask goes straight to the person's phones and tablets that show asks, and to no other device,
 * with a visible notification and a short life on the server. Nothing answers it but the person:
 * the notification opens the Check in sheet, which says that a check-in is exact whatever the
 * phone shares, and the person checks in, or doesn't. So an ask to someone who has paused asks
 * nothing of their phone.
 *
 * Both ends hold an account to one ask of a person every 10 minutes and six a day. The asked phone
 * lists each ask it shows among the alerts, and its person can mute anyone's asks for a day, a
 * guardian's too: muting tells no one, and takes nothing away from what anyone sees.
 */
class CheckInAsks internal constructor(private val f: Family) {
    private var rec = AskRecords()
    private val lock = f.records(FILE) { rec = AskRecords.decode(f.host.storage.read(FILE)) ?: AskRecords() }

    /** Asks [person] to check in. */
    suspend fun ask(person: Bytes): AskOutcome {
        val c = f.client() ?: return AskOutcome.CANT
        if (person == c.keys.accountId) return AskOutcome.CANT
        val id = c.circles().firstOrNull() ?: return AskOutcome.CANT
        val st = c.state(id) ?: return AskOutcome.CANT
        val devices = askable(st, person)
        if (devices.isEmpty()) return AskOutcome.CANT
        val now = f.host.now().toLong()
        val key = Family.b64(person)
        // Counted before it goes, so that a second tap can't send it twice; taken back if it doesn't go.
        val counted = lock.withLock {
            prune(now)
            if (nextAt(rec.sent[key].orEmpty(), now) != null) return@withLock false
            rec.sent.getOrPut(key) { ArrayList() }.add(now)
            save()
            true
        }
        if (!counted) return AskOutcome.TOO_SOON
        val sent = f.attemptSend("asking someone to check in") {
            c.send(id, Payloads.checkInRequest(), to = devices, wake = Wake.NOTIFY, ttlS = TTL_S)
        }
        if (!sent) {
            lock.withLock {
                rec.sent[key]?.remove(now)
                save()
            }
        }
        f.log("checkin_ask", "state" to if (sent) "sent" else "not_sent", "to" to key, "devices" to devices.size)
        f.refresh()
        return if (sent) AskOutcome.SENT else AskOutcome.NOT_SENT
    }

    /** Mutes [person]'s asks for a day, or, with [on] false, hears them again. */
    suspend fun mute(person: Bytes, on: Boolean) {
        val now = f.host.now().toLong()
        lock.withLock {
            if (on) rec.mutes[Family.b64(person)] = now + MUTE_MS else rec.mutes.remove(Family.b64(person))
            save()
        }
        f.log("checkin_ask", "state" to if (on) "muted" else "unmuted", "from" to Family.b64(person))
        f.refresh()
    }

    /**
     * An ask that passed every check of §7.6. Shown, and listed among the alerts, unless §8.2 says
     * to ignore it: from a browser or a Home Assistant device, from this account, more than 15
     * minutes old, muted, or past the limits.
     */
    internal suspend fun received(d: Delivery) {
        val from = d.sender.accountId
        val c = f.client() ?: return
        val now = f.host.now().toLong()
        val age = now - d.sentAt.toLong()
        val key = Family.b64(from)
        val why = when {
            !d.sender.kind.isPhoneOrTablet -> "kind"
            from == c.keys.accountId -> "self"
            age > FRESH_MS -> "old"
            else -> lock.withLock {
                prune(now)
                when {
                    (rec.mutes[key] ?: 0L) > now -> "muted"
                    nextAt(rec.shown[key].orEmpty(), now) != null -> "limit"
                    else -> {
                        rec.shown.getOrPut(key) { ArrayList() }.add(now)
                        save()
                        null
                    }
                }
            }
        }
        f.log("checkin_ask", "state" to (if (why == null) "shown" else "ignored"), "why" to why, "from" to Family.b64(d.sender.id), "age_ms" to age)
        if (why != null) return
        val name = f.nameOrSomeone(from)
        f.addAlert(AlertKind.CHECK_IN_ASK, from, "$name asks you to check in", "Tap to check in, if you want to. A check-in shows your family exactly where you are.")
        f.refresh()
    }

    /** What a person's page shows for each member of [st], by base64url account ID. */
    internal suspend fun view(st: CircleState, me: Bytes, nowMs: Long): Map<String, CheckInAsk> {
        val keys = st.members.keys.associateBy { Family.b64(it) }
        return lock.withLock {
            keys.mapValues { (key, account) ->
                val sent = rec.sent[key].orEmpty().filter { nowMs - it < DAY_MS }
                CheckInAsk(
                    canAsk = account != me && askable(st, account).isNotEmpty(),
                    nextAt = nextAt(sent, nowMs),
                    askedAt = sent.maxOrNull(),
                    askedMeAt = rec.shown[key].orEmpty().filter { nowMs - it < DAY_MS }.maxOrNull(),
                    mutedUntil = rec.mutes[key]?.takeIf { it > nowMs },
                )
            }
        }
    }

    /** Puts right what lies ahead of now ([Family.mendTimes]): asks counted then no longer hold back others, and a mute lasts its day from now. */
    internal suspend fun mend(m: Mend) = lock.withLock {
        val before = rec.encode()
        for (times in rec.sent.values + rec.shown.values) times.removeAll { it > m.now }
        for ((k, until) in rec.mutes.entries.toList()) rec.mutes[k] = minOf(until, m.now + MUTE_MS)
        if (!before.contentEquals(rec.encode())) save()
    }

    /** Forgets every ask and mute: the phone left the family. */
    internal suspend fun forget() {
        lock.withLock {
            rec = AskRecords()
            save()
        }
    }

    /** Drops asks older than a day and mutes that have ended. Under [lock]. */
    private fun prune(nowMs: Long) {
        for (times in rec.sent.values + rec.shown.values) times.removeAll { nowMs - it >= DAY_MS }
        rec.sent.values.removeAll { it.isEmpty() }
        rec.shown.values.removeAll { it.isEmpty() }
        rec.mutes.values.removeAll { it <= nowMs }
    }

    private fun save() {
        f.host.storage.write(FILE, rec.encode())
    }

    companion object {
        const val FILE = "app-checkin-asks"

        /** One ask of a person every 10 minutes from an account, and six a day (§8.2). */
        const val EVERY_MS = 10 * 60_000L
        const val PER_DAY = 6
        const val DAY_MS = 24 * 3_600_000L

        /** An ask older than this when it arrives is ignored; the server keeps it no longer either. */
        const val FRESH_MS = 15 * 60_000L
        const val TTL_S = 900L

        /** How long muting someone's asks lasts. */
        const val MUTE_MS = DAY_MS

        /** [person]'s phones and tablets that show asks (§16.7 `checkin_ask`). */
        internal fun askable(st: CircleState, person: Bytes): List<Bytes> =
            st.members[person]?.devices?.values
                ?.filter { it.kind.isPhoneOrTablet && (it.bundle?.features ?: 0L) and KeyBundle.FEATURE_CHECKIN_ASK != 0L }
                ?.map { it.id } ?: emptyList()

        /**
         * When another ask may go, given [times] of earlier ones, or null if it may now: 10 minutes
         * after the last, and a day after the sixth-newest once six fall within a day.
         */
        internal fun nextAt(times: List<Long>, nowMs: Long): Long? {
            val day = times.filter { nowMs - it < DAY_MS }.sorted()
            val afterLast = day.lastOrNull()?.plus(EVERY_MS)
            val afterDay = if (day.size >= PER_DAY) day[day.size - PER_DAY] + DAY_MS else null
            return listOfNotNull(afterLast, afterDay).maxOrNull()?.takeIf { it > nowMs }
        }
    }
}

/** What [CheckInAsks] keeps in its own sealed file: the asks sent and shown in the last day, by account, and the mutes. */
internal class AskRecords {
    val sent = LinkedHashMap<String, ArrayList<Long>>()
    val shown = LinkedHashMap<String, ArrayList<Long>>()
    val mutes = LinkedHashMap<String, Long>()

    fun encode(): ByteArray = Json.Obj(
        linkedMapOf(
            "v" to Json.Num(1),
            "sent" to times(sent),
            "shown" to times(shown),
            "mutes" to Json.Obj(mutes.mapValues { (_, until) -> Json.Num(until) }),
        ),
    ).encode()

    companion object {
        private fun times(m: Map<String, List<Long>>): Json = Json.Obj(m.mapValues { (_, t) -> Json.Arr(t.map { Json.Num(it) }) })

        private fun readTimes(j: Json?, into: MutableMap<String, ArrayList<Long>>) {
            (j as? Json.Obj)?.fields?.forEach { (k, v) ->
                if (Base64Url.decode(k) == null) return@forEach
                val t = (v as? Json.Arr)?.items?.mapNotNull { (it as? Json.Num)?.value } ?: return@forEach
                into[k] = ArrayList(t)
            }
        }

        fun decode(data: ByteArray?): AskRecords? {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return null
            val r = AskRecords()
            readTimes(o["sent"], r.sent)
            readTimes(o["shown"], r.shown)
            (o["mutes"] as? Json.Obj)?.fields?.forEach { (k, v) ->
                val until = (v as? Json.Num)?.value ?: return@forEach
                if (Base64Url.decode(k) != null) r.mutes[k] = until
            }
            return r
        }
    }
}
