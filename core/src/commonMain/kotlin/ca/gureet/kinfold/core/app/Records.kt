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
        o["battery_by"] = Json.Obj(batteryBy.mapValues { batJson(it.value) })
        o["seen_from"] = Json.Obj(seenFrom.mapValues { Json.Str(it.value) })
        o["device_names"] = Json.Obj(deviceNames.mapValues { Json.Str(it.value) })
        o["seqs"] = seqsJson(seqs)
        o["status_seqs"] = seqsJson(statusSeqs)
        o["profile_seqs"] = seqsJson(profileSeqs)
        o["profile_at"] = Json.Num(profileAt)
        o["profile_for"] = strings(profileFor.sorted())
        o["grants"] = numbers(grants)
        o["watching"] = strings(watching.sorted())
        o["live"] = Json.Arr(live.map { Json.Arr(listOf(Json.Str(b64(it.from)), Json.Num(it.at), Json.Bool(it.honored))) })
        o["battery"] = Json.Obj(battery.mapValues { batJson(it.value) })
        o["battery_alert_at"] = numbers(batteryAlertAt)
        o["sharing"] = Json.Obj(sharing.mapValues { (_, h) -> Json.Arr(listOfNotNull(Json.Str(h.how), Json.Num(h.ts), h.device?.let { Json.Str(it) })) })
        o["sos"] = Json.Obj(sos.mapValues { (_, r) -> r.encode() })
        o["alerts"] = Json.Arr(alerts.map { it.encode() })
        o["alert_seq"] = Json.Num(alertSeq.toLong())
        o["alerts_seen"] = Json.Num(alertsSeen.toLong())
        o["alerts_taken"] = strings(alertsTaken)
        said?.let { o["said"] = it.encode() }
        o["unsaid"] = Json.Arr(unsaid.map { Json.Arr(listOf(it.alert.encode(), Json.Bool(it.ring))) })
        o["precision"] = Json.Str(precision.wire)
        o["approx"] = Json.Arr(
            listOf(
                approx.reported?.let { Json.Arr(listOf(Json.Num(it.lat), Json.Num(it.lon))) } ?: Json.Null,
                Json.Num(approx.sentAt),
                approx.cell?.let { Json.Arr(listOf(Json.Num(it.lat), Json.Num(it.lon))) } ?: Json.Null,
                Json.Num(approx.cellSince),
            ),
        )
        o["links_opened"] = strings(linksOpened.sorted())
        o["history_days"] = Json.Num(historyDays.toLong())
        o["hide_names"] = Json.Bool(hideNames)
        o["units"] = Json.Str(units.wire)
        o["schedule"] = Json.Arr(schedule.map { w -> Json.Arr(listOf(w.kind, w.days, w.startMin, w.endMin).map { Json.Num(it.toLong()) }) })
        o["schedule_tz"] = Json.Str(scheduleTz)
        o["choice_at"] = Json.Num(choiceAt)
        o["grant_min"] = Json.Obj(grantMin.mapValues { Json.Num(it.value.toLong()) })
        o["grant_top"] = numbers(grantTop)
        o["teens"] = teens.encode()
        o["phone"] = phone.encode()
        changesCircle?.let { o["changes"] = Json.Arr(listOf(Json.Str(it), Json.Num(changesSeq))) }
        o["retired_keys"] = strings(retiredKeys.sorted())
        o["differs_at"] = numbers(differsAt)
        if (forkTold.isNotEmpty()) o["fork_told"] = strings(forkTold.sorted())
        if (downgradedAt.isNotEmpty()) o["downgraded_at"] = numbers(downgradedAt)
        if (unheardAt.isNotEmpty()) o["unheard_at"] = numbers(unheardAt)
        if (unreadable.isNotEmpty()) o["unreadable"] = Json.Obj(unreadable.mapValues { (_, seen) -> numbers(seen) })
        if (unreadableAt.isNotEmpty()) o["unreadable_at"] = numbers(unreadableAt)
        if (leftOutTold.isNotEmpty()) o["left_out_told"] = strings(leftOutTold.sorted())
        requireFailingSince?.let { o["require_failing"] = Json.Arr(listOf(Json.Num(it), Json.Bool(requireFailingTold))) }
        mySos?.let { o["my_sos"] = it.encode() }
        return Json.Obj(o).encode()
    }

    /** The people of the family and their devices: names, positions, batteries, how they share, and their SOS. */
    private fun readPeople(o: Json.Obj) {
        o["names"].fields?.forEach { (k, v) -> PlainText.line(v.str)?.let { names[k] = it } }
        o["device_names"].fields?.forEach { (k, v) -> PlainText.line(v.str)?.let { deviceNames[k] = it } }
        o["seen"].fields?.forEach { (k, v) -> seenOf(v)?.let { seen[k] = it } }
        o["seen_by"].fields?.forEach { (k, v) -> seenOf(v)?.let { seenBy[k] = it } }
        o["seen_from"].fields?.forEach { (k, v) -> v.str?.let { seenFrom[k] = it } }
        o["heard"].numbersInto(heard)
        o["heard_by"].numbersInto(heardBy)
        o["battery"].fields?.forEach { (k, v) -> batOf(v)?.let { battery[k] = it } }
        o["battery_by"].fields?.forEach { (k, v) -> batOf(v)?.let { batteryBy[k] = it } }
        o["battery_alert_at"].numbersInto(batteryAlertAt)
        o["sharing"].fields?.forEach { (k, v) ->
            val a = v.items ?: return@forEach
            sharing[k] = Shared(a.getOrNull(0).str ?: return@forEach, a.getOrNull(1).num ?: return@forEach, a.getOrNull(2).str)
        }
        o["sos"].fields?.forEach { (k, v) -> SosRec.decode(v)?.let { sos[k] = it } }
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
        o["live"].items?.forEach { item ->
            val a = item.items ?: return@forEach
            live.add(LiveAsk(a.getOrNull(0).bytes ?: return@forEach, a.getOrNull(1).num ?: return@forEach, a.getOrNull(2).bool == true))
        }
    }

    private fun readAlerts(o: Json.Obj) {
        o["alerts"].items?.forEach { j -> Alert.decode(j)?.let { alerts.add(it) } }
        alertSeq = maxOf(o.long("alert_seq")?.toInt() ?: 0, alerts.maxOfOrNull { it.id } ?: 0)
        alertsSeen = o.long("alerts_seen")?.toInt() ?: 0
        o["alerts_taken"].stringsInto(alertsTaken)
        said = o["said"]?.let { Alert.decode(it) }
        o["unsaid"].items?.forEach { j ->
            val a = j.items ?: return@forEach
            unsaid.add(Unsaid(Alert.decode(a.getOrNull(0) ?: return@forEach) ?: return@forEach, a.getOrNull(1).bool ?: true))
        }
        o["links_opened"].stringsInto(linksOpened)
    }

    /** The person's name and what they chose, with what the phone keeps to act on it. */
    private fun readChoices(o: Json.Obj) {
        myName = o.string("name")
        profileAt = o.long("profile_at") ?: 0
        profileFor = o["profile_for"].items?.mapNotNull { it.str }?.toSet() ?: emptySet()
        precision = Precision.of(o.string("precision"))
        o["approx"].items?.let { a ->
            approx.reported = pairOf(a.getOrNull(0))
            approx.sentAt = a.getOrNull(1).num ?: 0
            approx.cell = pairOf(a.getOrNull(2))
            approx.cellSince = a.getOrNull(3).num ?: 0
        }
        hideNames = o["hide_names"].bool == true
        units = Units.of(o.string("units"))
        schedule = o["schedule"].items?.mapNotNull { j ->
            val n = j.items?.map { it.num?.toInt() } ?: return@mapNotNull null
            if (n.size != 4 || n.any { it == null }) return@mapNotNull null
            Window(n[0]!!, n[1]!!, n[2]!!, n[3]!!).takeIf { it.isValid }
        }?.take(Schedules.MAX_WINDOWS) ?: emptyList()
        scheduleTz = o.string("schedule_tz") ?: ""
        choiceAt = o.long("choice_at") ?: 0
        historyDays = o.long("history_days")?.takeIf { it in 1..History.MAX_DAYS.toLong() }?.toInt() ?: History.DEFAULT_DAYS
    }

    /** What the person has been told of the circle's changes and of its devices, so that it isn't told twice. */
    private fun readWarnings(o: Json.Obj) {
        o["changes"].items?.let { a ->
            val circle = a.getOrNull(0).str
            val seq = a.getOrNull(1).num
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
        o["require_failing"].items?.let { a ->
            requireFailingSince = a.getOrNull(0).num
            requireFailingTold = requireFailingSince != null && a.getOrNull(1).bool == true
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
                o["my_sos"].items?.let { mySos = MySos.decode(it) }
            }
        }

        /** A position kept as its four numbers, or null where one is missing: there was none. */
        fun position(ts: Long?, latE7: Long?, lonE7: Long?, accM: Long?): Seen? =
            if (ts == null || latE7 == null || lonE7 == null || accM == null) null else Seen(ts, latE7, lonE7, accM, null, null, null)

        private fun pairOf(j: Json?): PositionE7? =
            j.items?.let { a -> a.getOrNull(0).num?.let { lat -> a.getOrNull(1).num?.let { lon -> PositionE7(lat, lon) } } }

        private fun seenJson(s: Seen): Json = Json.Obj(
            buildMap {
                put("ts", Json.Num(s.ts))
                put("lat", Json.Num(s.latE7))
                put("lon", Json.Num(s.lonE7))
                put("acc", Json.Num(s.accM))
                s.bat?.let { put("bat", Json.Num(it)) }
                s.charging?.let { put("chg", Json.Bool(it)) }
                s.act?.let { put("act", Json.Str(it)) }
                if (s.mock) put("mock", Json.Bool(true))
            },
        )

        private fun seenOf(v: Json): Seen? {
            val s = v as? Json.Obj ?: return null
            return Seen(
                s.long("ts") ?: return null,
                s.long("lat") ?: return null,
                s.long("lon") ?: return null,
                s.long("acc") ?: return null,
                s.long("bat"),
                s["chg"].bool,
                s.string("act"),
                s["mock"].bool == true,
            )
        }

        /** As strings: a number in JSON holds no more than 63 bits here. */
        private fun seqsJson(seqs: Map<String, ULong>): Json = Json.Obj(seqs.mapValues { Json.Str(it.value.toString()) })

        private fun seqsOf(j: Json?, to: MutableMap<String, ULong>) {
            j.fields?.forEach { (k, v) -> v.str?.toULongOrNull()?.let { to[k] = it } }
        }

        private fun batJson(b: Bat): Json =
            Json.Arr(listOfNotNull(Json.Num(b.pct.toLong()), orNull(b.charging), Json.Num(b.ts), b.device?.let { Json.Str(it) }))

        private fun batOf(v: Json): Bat? {
            val a = v.items ?: return null
            return Bat(
                a.getOrNull(0).num?.toInt() ?: return null,
                a.getOrNull(1).bool,
                a.getOrNull(2).num ?: return null,
                a.getOrNull(3).str,
            )
        }
    }
}

/** A battery as a phone last reported it, and that phone's device ID (null in records from before it was kept). */
internal class Bat(val pct: Int, val charging: Boolean?, val ts: Long, val device: String?)

/** How a phone last said it shares (`sharing`, `approx` or `paused`), when, and its device ID (null in records from before it was kept). */
internal class Shared(val how: String, val ts: Long, val device: String?)
