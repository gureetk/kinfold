// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.payload.PositionE7

/** What `app-family` holds: names, positions and times this phone learned, and its own choices. */
internal class Records {
    /**
     * What stays when the phone leaves a family: the person's name and what they chose for
     * themselves, such as that notifications leave out names, and the number of the last alert, as
     * numbers aren't used twice.
     */
    fun ofThePerson(): Records = Records().also {
        it.myName = myName
        it.precision = precision
        it.schedule = schedule
        it.scheduleTz = scheduleTz
        it.choiceAt = choiceAt
        it.historyDays = historyDays
        it.hideNames = hideNames
        it.units = units
        it.alertSeq = alertSeq
        it.alertsSeen = alertSeq
    }

    var myName: String? = null
    val names = HashMap<String, String>()
    val seen = HashMap<String, Seen>()
    val heard = HashMap<String, Long>()

    /**
     * The same for each phone or tablet, by device ID: its latest position, when it was last
     * heard from, and its battery; which device each person's [seen] came from; and each
     * device's name from its person's profile.
     */
    val seenBy = HashMap<String, Seen>()
    val heardBy = HashMap<String, Long>()
    val batteryBy = HashMap<String, Bat>()
    val seenFrom = HashMap<String, String>()
    val deviceNames = HashMap<String, String>()

    /**
     * The highest `seq` taken from each phone or tablet, by device ID, for a position ([seen],
     * [seenBy]), for its battery and how it shares ([battery], [sharing]), which a `loc` or an `hb`
     * may carry, and for a profile ([names], [deviceNames]): no lower one replaces what it set
     * (§7.6). In the file with what they guard, since the app starts again often, and on an iPhone
     * a push may start a process of its own.
     */
    val seqs = HashMap<String, ULong>()
    val statusSeqs = HashMap<String, ULong>()
    val profileSeqs = HashMap<String, ULong>()
    var profileAt = 0L
    var profileFor: Set<String> = emptySet()

    /** When this phone last granted each account a watch. */
    val grants = HashMap<String, Long>()

    /** The accounts whose phones let this one know when they go quiet. */
    val watching = HashSet<String>()
    val live = ArrayList<LiveAsk>()

    /** Each person's battery, as their phone last said; and when this phone last alerted that it ran low. */
    val battery = HashMap<String, Bat>()
    val batteryAlertAt = HashMap<String, Long>()

    /** How each person's phone last said it shares (§8.4). */
    val sharing = HashMap<String, Shared>()

    /** Each person's latest SOS message, going on or ended. */
    val sos = HashMap<String, SosRec>()

    /** The alerts list, oldest first; the last alert's number; and the newest the person has seen. */
    val alerts = ArrayList<Alert>()
    var alertSeq = 0
    var alertsSeen = 0

    /**
     * What the person was told of last, to pass over it when it comes again: arrivals, departures
     * and driving alerts as [Family.alertOf] names them, phones that went quiet, and people who
     * asked to join.
     */
    val alertsTaken = ArrayList<String>()

    /**
     * The last alert the phone notified its person of, and those that came where they couldn't be
     * shown at once ([Family.sayNext]), oldest first. One of a chat message isn't in [alerts].
     */
    var said: Alert? = null
    val unsaid = ArrayList<Unsaid>()

    /** How precisely this phone shares, and the approximate rules' state (§8.3). */
    var precision = Precision.EXACT
    val approx = ApproxGate()

    /** This phone's own SOS, while it lasts. */
    var mySos: MySos? = null

    /** Whether notifications leave out names, places and notes. */
    var hideNames = false

    /** How distances and speeds read. */
    var units = Units.METRIC

    /** An adult's own schedule, the zone it is read in, and when the person last chose how to share ([Schedules.effective]). */
    var schedule: List<Window> = emptyList()
    var scheduleTz = ""
    var choiceAt = 0L

    /** The open share links whose first view has been alerted, by link ID. */
    val linksOpened = HashSet<String>()

    /** How many days the history keeps, as the person chose; a teen's rules decide theirs. */
    var historyDays = History.DEFAULT_DAYS

    /** The `after_min` of each watch grant in [grants], where it isn't [Family.WATCH_AFTER_MIN]: a teen's rules set theirs. */
    val grantMin = HashMap<String, Int>()

    /** The `issued_at` of the newest grant this phone gave each watcher, which ending its watch names (API.md §8). */
    val grantTop = HashMap<String, Long>()

    /**
     * [grantTop] of [watcher], to name when ending its watch at [now]; null if there is none, or it
     * is dated further ahead than a server takes: naming none then refuses every grant up to
     * 10 minutes from now, and the server took no later one.
     */
    fun newestGrant(watcher: String, now: Long): Long? = grantTop[watcher]?.takeIf { it - now <= Family.GRANT_AHEAD_MS }

    /** Teens and guardians ([Teens]). */
    var teens = TeenRec()

    /** What phones say about their own settings ([PhoneSettings]). */
    var phone = PhoneRec()

    /** The circle whose changes were last told of, and its last entry told of ([CircleAlerts]). */
    var changesCircle: String? = null
    var changesSeq = -1L

    /** Identity keys that rotations in the circle retired, to warn if one comes back (§6.8). */
    val retiredKeys = HashSet<String>()

    /** When each device whose state hash differed from this one's was last alerted (§6.9), by device ID. */
    val differsAt = HashMap<String, Long>()

    /** The devices a fork was told for (§7.7), until the fork ends, so that each is told once. */
    val forkTold = HashSet<String>()

    /** When each device that sent without post-quantum encryption was last told of (§7.6), by circle and device ID. */
    val downgradedAt = HashMap<String, Long>()

    /** When this phone last told of each device that hadn't heard of a change (§7.6), by its own clock, and which devices it told were left out by which (§7.2). */
    val unheardAt = HashMap<String, Long>()
    val leftOutTold = HashSet<String>()

    /** By circle and device ID, the `seq` of each message that failed by its sender's own doing (§7.6) and when it came, by this phone's own clock, and when the person was last told. */
    val unreadable = HashMap<String, HashMap<String, Long>>()
    val unreadableAt = HashMap<String, Long>()

    /**
     * Since when this admin's phone has failed to make the family require post-quantum encryption,
     * by its own clock, and whether the person has been told; null while it isn't failing (§16.7).
     */
    var requireFailingSince: Long? = null
    var requireFailingTold = false

    /**
     * Puts right every time here that lies ahead of now ([Mend]). The position to send at once if
     * this phone's SOS is on and what it sent was dated ahead.
     */
    fun mend(m: Mend): Boolean {
        m.reports(seen, { it.ts }) { s, t -> s.copy(ts = t) }
        seenFrom.keys.retainAll(seen.keys)
        m.reports(seenBy, { it.ts }) { s, t -> s.copy(ts = t) }
        for (map in listOf(heard, heardBy)) m.reports(map, { it }) { _, t -> t }
        for (map in listOf(battery, batteryBy)) m.reports(map, { it.ts }) { b, t -> Bat(b.pct, b.charging, t, b.device) }
        m.reports(sharing, { it.ts }) { s, t -> Shared(s.how, t, s.device) }
        m.reports(sos, { maxOf(it.at, it.position?.ts ?: 0) }) { s, t ->
            SosRec(s.active, minOf(s.startedAt, t), s.position?.let { it.copy(ts = minOf(it.ts, t)) }, s.note, s.crash, s.device, s.seq, minOf(s.at, t))
        }
        m.limits(batteryAlertAt)
        for ((k, at) in grants.entries.toList()) if (at > m.now) grants[k] = 0
        profileAt = profileAt.takeIf { it <= m.now } ?: 0
        for (i in live.indices) if (live[i].at > m.now) live[i] = live[i].copy(at = m.now)
        for (i in alerts.indices) if (alerts[i].at > m.now) alerts[i] = alerts[i].copy(at = m.now)
        approx.sentAt = m.atMost(approx.sentAt)
        approx.cellSince = m.atMost(approx.cellSince)
        choiceAt = m.atMost(choiceAt)
        teens.mend(m)
        phone.mend(m)
        val mine = mySos ?: return false
        val last = maxOf(mine.startedAt, mine.sentAt, mine.last?.ts ?: 0)
        if (last <= m.now) return false
        if (mine.startedAt - m.now > Mend.DAY_MS) {
            mine.delivered = false
            mine.woken = false
        }
        mine.startedAt = m.atMost(mine.startedAt)
        mine.last = mine.last?.let { it.copy(ts = m.atMost(it.ts)) }
        mine.sentAt = 0
        mine.heardAt = m.atMost(mine.heardAt)
        return true
    }

    fun encode(): ByteArray {
        val o = LinkedHashMap<String, Json>()
        myName?.let { o["name"] = Json.Str(it) }
        o["names"] = Json.Obj(names.mapValues { Json.Str(it.value) })
        o["seen"] = Json.Obj(seen.mapValues { seenJson(it.value) })
        o["heard"] = numbers(heard)
        o["seen_by"] = Json.Obj(seenBy.mapValues { seenJson(it.value) })
        o["heard_by"] = numbers(heardBy)
        o["battery_by"] = Json.Obj(batteryBy.mapValues { it.value.encode() })
        o["seen_from"] = Json.Obj(seenFrom.mapValues { Json.Str(it.value) })
        o["device_names"] = Json.Obj(deviceNames.mapValues { Json.Str(it.value) })
        o["seqs"] = seqsJson(seqs)
        o["status_seqs"] = seqsJson(statusSeqs)
        o["profile_seqs"] = seqsJson(profileSeqs)
        o["profile_at"] = Json.Num(profileAt)
        o["profile_for"] = strings(profileFor.sorted())
        o["grants"] = numbers(grants)
        o["watching"] = strings(watching.sorted())
        o["live"] = Json.Arr(
            live.map { ask ->
                record {
                    "from" set ask.from
                    "at" set ask.at
                    "honored" set ask.honored
                }
            },
        )
        o["battery"] = Json.Obj(battery.mapValues { it.value.encode() })
        o["battery_alert_at"] = numbers(batteryAlertAt)
        o["sharing"] = Json.Obj(sharing.mapValues { it.value.encode() })
        o["sos"] = Json.Obj(sos.mapValues { (_, r) -> r.encode() })
        o["alerts"] = Json.Arr(alerts.map { it.encode() })
        o["alert_seq"] = Json.Num(alertSeq.toLong())
        o["alerts_seen"] = Json.Num(alertsSeen.toLong())
        o["alerts_taken"] = strings(alertsTaken)
        said?.let { o["said"] = it.encode() }
        o["unsaid"] = Json.Arr(unsaid.map { it.encode() })
        o["precision"] = Json.Str(precision.wire)
        o["approx"] = record {
            "reported" set approx.reported?.let { positionJson(it) }
            "sent_at" set approx.sentAt
            "cell" set approx.cell?.let { positionJson(it) }
            "cell_since" set approx.cellSince
        }
        o["links_opened"] = strings(linksOpened.sorted())
        o["history_days"] = Json.Num(historyDays.toLong())
        o["hide_names"] = Json.Bool(hideNames)
        o["units"] = Json.Str(units.wire)
        o["schedule"] = Json.Arr(
            schedule.map { w ->
                record {
                    "kind" set w.kind
                    "days" set w.days
                    "start_min" set w.startMin
                    "end_min" set w.endMin
                }
            },
        )
        o["schedule_tz"] = Json.Str(scheduleTz)
        o["choice_at"] = Json.Num(choiceAt)
        o["grant_min"] = Json.Obj(grantMin.mapValues { Json.Num(it.value.toLong()) })
        o["grant_top"] = numbers(grantTop)
        o["teens"] = teens.encode()
        o["phone"] = phone.encode()
        changesCircle?.let { circle ->
            o["changes"] = record {
                "circle" set circle
                "seq" set changesSeq
            }
        }
        o["retired_keys"] = strings(retiredKeys.sorted())
        o["differs_at"] = numbers(differsAt)
        if (forkTold.isNotEmpty()) o["fork_told"] = strings(forkTold.sorted())
        if (downgradedAt.isNotEmpty()) o["downgraded_at"] = numbers(downgradedAt)
        if (unheardAt.isNotEmpty()) o["unheard_at"] = numbers(unheardAt)
        if (unreadable.isNotEmpty()) o["unreadable"] = Json.Obj(unreadable.mapValues { (_, seen) -> numbers(seen) })
        if (unreadableAt.isNotEmpty()) o["unreadable_at"] = numbers(unreadableAt)
        if (leftOutTold.isNotEmpty()) o["left_out_told"] = strings(leftOutTold.sorted())
        requireFailingSince?.let { since ->
            o["require_failing"] = record {
                "since" set since
                "told" set requireFailingTold
            }
        }
        mySos?.let { o["my_sos"] = it.encode() }
        return Json.Obj(o).encode()
    }

    /** The people of the family and their devices: names, positions, batteries, how they share, and their SOS. */
    private fun readPeople(o: Json.Obj) {
        o["names"].fields?.forEach { (k, v) -> PlainText.line(v.str)?.let { names[k] = it } }
        o["device_names"].fields?.forEach { (k, v) -> PlainText.line(v.str)?.let { deviceNames[k] = it } }
        o["seen"].recordsInto(seen) { seenOf(it) }
        o["seen_by"].recordsInto(seenBy) { seenOf(it) }
        o["seen_from"].fields?.forEach { (k, v) -> v.str?.let { seenFrom[k] = it } }
        o["heard"].numbersInto(heard)
        o["heard_by"].numbersInto(heardBy)
        o["battery"].recordsInto(battery) { Bat.decode(it) }
        o["battery_by"].recordsInto(batteryBy) { Bat.decode(it) }
        o["battery_alert_at"].numbersInto(batteryAlertAt)
        o["sharing"].recordsInto(sharing) { Shared.decode(it) }
        o["sos"].recordsInto(sos) { SosRec.decode(it) }
        seqsOf(o["seqs"], seqs)
        seqsOf(o["status_seqs"], statusSeqs)
        seqsOf(o["profile_seqs"], profileSeqs)
    }

    /** The watches given and held, and who asked for live updates. */
    private fun readWatches(o: Json.Obj) {
        o["grants"].numbersInto(grants)
        o["grant_min"].fields?.forEach { (k, v) -> v.num?.let { grantMin[k] = it.toInt() } }
        o["grant_top"].numbersInto(grantTop)
        o["watching"].stringsInto(watching)
        o["live"].recordsInto(live) { a ->
            LiveAsk(a["from"].bytes ?: return@recordsInto null, a["at"].num ?: return@recordsInto null, a["honored"].bool ?: return@recordsInto null)
        }
    }

    private fun readAlerts(o: Json.Obj) {
        o["alerts"].recordsInto(alerts) { Alert.decode(it) }
        alertSeq = o["alert_seq"].int ?: 0
        alertsSeen = o["alerts_seen"].int ?: 0
        o["alerts_taken"].stringsInto(alertsTaken)
        said = (o["said"] as? Json.Obj)?.let { Alert.decode(it) }
        o["unsaid"].recordsInto(unsaid) { Unsaid.decode(it) }
        o["links_opened"].stringsInto(linksOpened)
    }

    /** The person's name and what they chose, with what the phone keeps to act on it. */
    private fun readChoices(o: Json.Obj) {
        myName = o.string("name")
        profileAt = o.long("profile_at") ?: 0
        profileFor = o["profile_for"].items?.mapNotNull { it.str }?.toSet() ?: emptySet()
        precision = Precision.of(o.string("precision"))
        (o["approx"] as? Json.Obj)?.let { a ->
            approx.reported = positionOf(a["reported"])
            approx.sentAt = a["sent_at"].num ?: 0
            approx.cell = positionOf(a["cell"])
            approx.cellSince = a["cell_since"].num ?: 0
        }
        hideNames = o["hide_names"].bool == true
        units = Units.of(o.string("units"))
        val windows = ArrayList<Window>()
        o["schedule"].recordsInto(windows) { w ->
            Window(
                w["kind"].int ?: return@recordsInto null, w["days"].int ?: return@recordsInto null,
                w["start_min"].int ?: return@recordsInto null, w["end_min"].int ?: return@recordsInto null,
            ).takeIf { it.isValid }
        }
        schedule = windows.take(Schedules.MAX_WINDOWS)
        scheduleTz = o.string("schedule_tz") ?: ""
        choiceAt = o.long("choice_at") ?: 0
        historyDays = o.long("history_days")?.takeIf { it in 1..History.MAX_DAYS.toLong() }?.toInt() ?: History.DEFAULT_DAYS
    }

    /** What the person has been told of the circle's changes and of its devices, so that it isn't told twice. */
    private fun readWarnings(o: Json.Obj) {
        (o["changes"] as? Json.Obj)?.let { a ->
            val circle = a["circle"].str
            val seq = a["seq"].num
            if (circle != null && seq != null) {
                changesCircle = circle
                changesSeq = seq
            }
        }
        o["retired_keys"].stringsInto(retiredKeys)
        o["differs_at"].numbersInto(differsAt)
        o["fork_told"].stringsInto(forkTold)
        o["downgraded_at"].numbersInto(downgradedAt)
        o["unheard_at"].numbersInto(unheardAt)
        o["left_out_told"].stringsInto(leftOutTold)
        o["unreadable"].fields?.forEach { (k, v) -> v.numbersInto(unreadable.getOrPut(k) { HashMap() }) }
        o["unreadable_at"].numbersInto(unreadableAt)
        (o["require_failing"] as? Json.Obj)?.let { a ->
            requireFailingSince = a["since"].num
            requireFailingTold = requireFailingSince != null && a["told"].bool == true
        }
    }

    companion object {
        fun decode(data: ByteArray): Records? {
            val o = Json.parseObject(data, Json.Limits.MESSAGE) ?: return null
            return Records().apply {
                readPeople(o)
                readWatches(o)
                readAlerts(o)
                readChoices(o)
                readWarnings(o)
                teens = TeenRec.decode(o["teens"])
                phone = PhoneRec.decode(o["phone"])
                mySos = (o["my_sos"] as? Json.Obj)?.let { MySos.decode(it) }
            }
        }

        fun positionJson(p: PositionE7): Json = record {
            "lat" set p.lat
            "lon" set p.lon
        }

        fun positionOf(j: Json?): PositionE7? {
            val o = j as? Json.Obj ?: return null
            return PositionE7(o["lat"].num ?: return null, o["lon"].num ?: return null)
        }

        fun seenJson(s: Seen): Json = record {
            "ts" set s.ts
            "lat" set s.latE7
            "lon" set s.lonE7
            "acc" set s.accM
            "bat" set s.bat
            "chg" set s.charging
            "act" set s.act
            if (s.mock) "mock" set true
        }

        fun seenOf(j: Json?): Seen? {
            val s = j as? Json.Obj ?: return null
            return Seen(
                s["ts"].num ?: return null,
                s["lat"].num ?: return null,
                s["lon"].num ?: return null,
                s["acc"].num ?: return null,
                s["bat"].num,
                s["chg"].bool,
                s["act"].str,
                s["mock"].bool == true,
            )
        }

        /** As strings: a number in JSON holds no more than 63 bits here. */
        private fun seqsJson(seqs: Map<String, ULong>): Json = Json.Obj(seqs.mapValues { Json.Str(it.value.toString()) })

        private fun seqsOf(j: Json?, to: MutableMap<String, ULong>) {
            j.fields?.forEach { (k, v) -> v.str?.toULongOrNull()?.let { to[k] = it } }
        }

    }
}

/** A battery as a phone last reported it, and that phone's device ID. */
internal class Bat(val pct: Int, val charging: Boolean?, val ts: Long, val device: String) {
    fun encode(): Json.Obj = record {
        "pct" set pct
        "chg" set charging
        "ts" set ts
        "device" set device
    }

    companion object {
        fun decode(o: Json.Obj): Bat? =
            Bat(o["pct"].int ?: return null, o["chg"].bool, o["ts"].num ?: return null, o["device"].str ?: return null)
    }
}

/** How a phone last said it shares (`sharing`, `approx` or `paused`), when, and its device ID. */
internal class Shared(val how: String, val ts: Long, val device: String) {
    fun encode(): Json.Obj = record {
        "how" set how
        "ts" set ts
        "device" set device
    }

    companion object {
        fun decode(o: Json.Obj): Shared? = Shared(o["how"].str ?: return null, o["ts"].num ?: return null, o["device"].str ?: return null)
    }
}
