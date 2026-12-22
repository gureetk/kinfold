// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.log.Member
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText

/**
 * A setting on the phone that keeps it from sharing as it should (PROTOCOL.md §8.4 heartbeat
 * flags), as the app reads it. [wire] is the flag; [turnedOn] is the `evt` kind (§8.2) that tells
 * the family the moment it comes on; [words] is what the family's phones show.
 */
enum class PhoneFlag(val wire: String, val turnedOn: String, val words: String) {
    LOC_OFF("loc_off", "loc_off", "Location is off"),
    PERM_LOW("perm_low", "perm_low", "Location only while Kinfold is open"),
    PRECISE_OFF("precise_off", "precise_off", "Precise location is off"),
    BG_OFF("bg_off", "bg_off", "Kinfold is restricted in the background"),
    SAVER("saver", "saver_on", "Battery saver is on"),
    CLOCK("clock", "clock", "The phone's clock is wrong"),
    ;

    companion object {
        fun of(wire: String): PhoneFlag? = entries.firstOrNull { it.wire == wire }
    }
}

/**
 * What phones say about their own settings (§8.4 flags, §8.2 `evt`): this phone's, as its app
 * reads them, for its heartbeats and the events that go up when one changes; and each family
 * member's, for their row, with an alert when one changes. A teen's guardians are notified of
 * anything that keeps the teen's position from them; everyone else sees only that someone turned
 * sharing or Location off, in the list.
 */
internal class PhoneSettings(private val f: Family) {
    /**
     * The app read [flags] and [zone] on this phone. Keeps them for the heartbeats, and returns the
     * events to send at once: each flag that has just come on, battery saver going off, and a new
     * time zone, each with its detail.
     */
    suspend fun mine(flags: Set<PhoneFlag>, zone: String?): List<Pair<String, String?>> = f.lock.withLock {
        val r = f.rec.phone
        val now = flags.map { it.wire }.toSet()
        val events = ArrayList<Pair<String, String?>>()
        for (flag in flags) if (flag.wire !in r.mine) events.add(flag.turnedOn to null)
        if (PhoneFlag.SAVER.wire in r.mine && PhoneFlag.SAVER !in flags) events.add("saver_off" to null)
        val tz = zone?.takeIf { it.isNotBlank() }?.take(MAX_ZONE)
        if (tz != null && r.zone != null && tz != r.zone) events.add("tz" to tz)
        if (now != r.mine || (tz != null && tz != r.zone)) {
            r.mine = now
            if (tz != null) r.zone = tz
            f.save()
        }
        events
    }

    /** The flags this phone's heartbeats carry now, in the order [PhoneFlag] lists them. */
    suspend fun mineNow(): List<String> = f.lock.withLock { PhoneFlag.entries.map { it.wire }.filter { it in f.rec.phone.mine } }

    /** A position went up from this phone, from a mock provider or not. True if it has just started to be. */
    suspend fun mock(mock: Boolean): Boolean = f.lock.withLock {
        val r = f.rec.phone
        if (r.mockOn == mock) return@withLock false
        r.mockOn = mock
        f.save()
        mock
    }

    /** A heartbeat from [d], made at [ts], said [flags]. */
    suspend fun heartbeat(d: Delivery, flags: List<String>, ts: Long) {
        val on = flags.mapNotNull { PhoneFlag.of(it) }.map { it.wire }.toSet()
        val came = report(d, ts) { it.copy(flags = on, stopped = false) } ?: return
        // What came on since the last report, if the event didn't already say so.
        for (flag in on - came.flags) notice(d, PhoneFlag.of(flag)!!.turnedOn, null, ts)
    }

    /** A `loc` from [d], made at [ts]: the phone shares again if it had stopped, and says whether the fix was a mock one. */
    suspend fun position(d: Delivery, ts: Long, mock: Boolean) {
        val came = report(d, ts) { it.copy(stopped = false, mock = mock) } ?: return
        if (mock && !came.mock) notice(d, "mock", null, ts)
    }

    /** An `evt` from [d] about the phone itself (§8.2); other kinds are for places and drives. */
    suspend fun event(d: Delivery) {
        val p = d.payload
        val k = p.string("k") ?: return
        if (k !in KINDS) return
        val ts = p.long("ts") ?: return
        val flag = PhoneFlag.entries.firstOrNull { it.turnedOn == k }
        val came = report(d, ts) { r ->
            when {
                flag != null -> r.copy(flags = r.flags + flag.wire)
                k == "saver_off" -> r.copy(flags = r.flags - PhoneFlag.SAVER.wire)
                k == "stopped" -> r.copy(stopped = true)
                k == "resume" -> r.copy(stopped = false)
                k == "mock" -> r.copy(mock = true)
                else -> r
            }
        } ?: return
        val already = when {
            flag != null -> flag.wire in came.flags
            k == "stopped" -> came.stopped
            k == "mock" -> came.mock
            else -> false
        }
        if (already) return
        val detail = PlainText.line(p.string("detail"), MAX_ZONE)
        notice(d, k, detail, ts)
    }

    /**
     * Takes a report from [d] made at [ts] into the device's record, unless a later one is there
     * already: by its envelope's number (§8.2), or by its time where the record is from before
     * those were kept. Returns the record as it was before, or null if the report was older.
     */
    private suspend fun report(d: Delivery, ts: Long, change: (DeviceReport) -> DeviceReport): DeviceReport? = f.lock.withLock {
        val dev = Family.b64(d.sender.id)
        val old = f.rec.phone.by[dev]
        if (old != null && if (old.seq != null) d.seq < old.seq else old.ts > ts) return@withLock null
        val was = old ?: DeviceReport(Family.b64(d.sender.accountId), ts, emptySet(), stopped = false, mock = false)
        f.rec.phone.by[dev] = change(was).copy(ts = ts, seq = d.seq)
        f.saveSoon()
        was
    }

    /** What [m]'s phone said last about itself, as their row shows it. Called under [Family.lock]. */
    fun words(m: Member, seenFrom: String?): List<String> {
        val reports = m.devices.keys.mapNotNull { f.rec.phone.by[Family.b64(it)]?.let { r -> Family.b64(it) to r } }
        // The phone the newest position came from, or else the one that reported last.
        val (_, r) = reports.firstOrNull { it.first == seenFrom } ?: reports.maxByOrNull { it.second.ts } ?: return emptyList()
        return listOfNotNull("Turned sharing off".takeIf { r.stopped }, "Simulated position".takeIf { r.mock }) +
            PhoneFlag.entries.filter { it.wire in r.flags }.map { it.words }
    }

    /** Alerts for [kind] from [d]'s phone, made at [ts], if it is news here. */
    private suspend fun notice(d: Delivery, kind: String, detail: String?, ts: Long) {
        // What a setting did hours ago is no news. That someone turned sharing off is, however late
        // it gets here: until then they looked like a phone without signal.
        val fresh = f.fresh(ts)
        if (!fresh && kind != "stopped" && kind != "resume") return
        val account = d.sender.accountId
        val guardian = f.teens.guards(account)
        val forAll = kind == "stopped" || kind == "resume" || kind == "loc_off"
        if (!guardian && !forAll) return
        val key = Family.b64(account) + "/" + kind
        val wall = f.wallNow()
        val alert = f.lock.withLock { Mend.tellAgain(f.rec.phone.alertAt, key, ALERT_EVERY_MS, wall).also { if (it) f.save() } }
        f.log("phone", "from" to Family.b64(d.sender.id), "k" to kind, "alerted" to alert)
        if (!alert) return
        val name = f.nameOrSomeone(account)
        val time = f.host.timeOfDay(ts)
        val at = f.whenIt(ts).replaceFirstChar { it.uppercase() }
        val (title, text) = when (kind) {
            "loc_off" -> "$name's phone has Location off" to "Since $time. Kinfold can't tell where they are until it's on again."
            "perm_low" -> "$name's phone limits Kinfold's location" to "Since $time, Kinfold may use location only while it's open, so their position may stop updating."
            "precise_off" -> "$name's phone gives approximate location only" to "Since $time. Their position may be off by a few kilometres."
            "bg_off" -> "$name's phone restricts Kinfold in the background" to "Since $time. Updates from it may stop or come late."
            "saver_on" -> "$name's phone is in battery saver" to "Since $time. Updates from it may come late."
            "saver_off" -> "$name's phone left battery saver" to "At $time."
            "clock" -> "$name's phone clock is wrong" to "It is more than 10 minutes off. Pauses and schedules still go by the server's time."
            "tz" -> "$name's phone changed its time zone" to (detail?.let { "To $it, at $time." } ?: "At $time.")
            "mock" -> "$name's phone reports a simulated location" to "Since $time. Its positions may not be where the phone is: an app on it may be making them up."
            "stopped" -> "$name turned sharing off" to "$at. Their phone has stopped sending its location."
            else -> "$name turned sharing on again" to "$at."
        }
        val listOnly = !guardian || kind == "saver_on" || kind == "saver_off" || kind == "tz" || kind == "resume"
        f.addAlert(if (listOnly) AlertKind.PHONE else AlertKind.TEEN_PHONE, account, title, text, ring = fresh)
        f.refresh()
    }

    /** After the log changed: forgets the devices that left. Called under [Family.lock]. */
    fun forgetGone(ids: Set<String>): Boolean = f.rec.phone.by.keys.retainAll(ids)

    companion object {
        /** The `evt` kinds about the phone itself (§8.2). */
        val KINDS = setOf("loc_off", "perm_low", "precise_off", "bg_off", "mock", "saver_on", "saver_off", "clock", "tz", "stopped", "resume")

        /** One alert for each person and kind at most this often, so a setting turned off and on again doesn't flood the list. */
        const val ALERT_EVERY_MS = 15 * 60_000L

        /** How far the phone's own clock may be from trusted time before its heartbeats say `clock` (§8.4). */
        const val CLOCK_OFF_MS = 10 * 60_000L

        /** The longest time zone name kept or sent. */
        const val MAX_ZONE = 64
    }
}

/**
 * What one phone or tablet last said about its own settings, by its own trusted time, and the
 * number of the envelope that said it (null in records from before it was kept).
 */
internal data class DeviceReport(val account: String, val ts: Long, val flags: Set<String>, val stopped: Boolean, val mock: Boolean, val seq: ULong? = null)

/** The record [PhoneSettings] keeps, inside the family's file. */
internal class PhoneRec {
    /** This phone's: the flags its app last read, the time zone, and whether its last fix was a mock one. */
    var mine: Set<String> = emptySet()
    var zone: String? = null
    var mockOn = false

    /** Every other phone's report, by device ID. */
    val by = HashMap<String, DeviceReport>()

    /** When this phone last alerted for each person and kind ([PhoneSettings.ALERT_EVERY_MS]), by its own clock. */
    val alertAt = HashMap<String, Long>()

    /** Puts right the reports dated ahead of now ([Mend]). */
    fun mend(m: Mend) {
        m.reports(by, { it.ts }) { r, t -> r.copy(ts = t) }
    }

    fun encode(): Json = Json.Obj(
        linkedMapOf(
            "mine" to Json.Arr(mine.sorted().map { Json.Str(it) }),
            "zone" to (zone?.let { Json.Str(it) } ?: Json.Null),
            "mock" to Json.Bool(mockOn),
            "by" to Json.Obj(
                by.mapValues { (_, r) ->
                    Json.Arr(
                        listOfNotNull(
                            Json.Str(r.account), Json.Num(r.ts), Json.Arr(r.flags.sorted().map { Json.Str(it) }), Json.Bool(r.stopped), Json.Bool(r.mock),
                            r.seq?.let { Json.Str(it.toString()) },
                        ),
                    )
                },
            ),
            "alert_at" to Json.Obj(alertAt.mapValues { Json.Num(it.value) }),
        ),
    )

    companion object {
        fun decode(j: Json?): PhoneRec {
            val r = PhoneRec()
            val o = j as? Json.Obj ?: return r
            fun strs(j: Json?): Set<String> = ((j as? Json.Arr)?.items ?: emptyList()).mapNotNull { (it as? Json.Str)?.value }.toSet()
            r.mine = strs(o.fields["mine"])
            r.zone = o.string("zone")
            r.mockOn = (o.fields["mock"] as? Json.Bool)?.value == true
            (o.fields["by"] as? Json.Obj)?.fields?.forEach { (k, v) ->
                val a = (v as? Json.Arr)?.items ?: return@forEach
                val account = (a.getOrNull(0) as? Json.Str)?.value ?: return@forEach
                val ts = (a.getOrNull(1) as? Json.Num)?.value ?: return@forEach
                r.by[k] = DeviceReport(
                    account, ts, strs(a.getOrNull(2)), (a.getOrNull(3) as? Json.Bool)?.value == true, (a.getOrNull(4) as? Json.Bool)?.value == true,
                    (a.getOrNull(5) as? Json.Str)?.value?.toULongOrNull(),
                )
            }
            (o.fields["alert_at"] as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Num)?.let { r.alertAt[k] = it.value } }
            return r
        }
    }
}
