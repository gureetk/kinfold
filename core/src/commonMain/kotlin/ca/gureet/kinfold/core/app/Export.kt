// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.math.roundToLong

/**
 * What [Family.export] writes: everything the phone keeps about the person and their family, as
 * JSON indented for reading. The server holds nothing readable to export (API.md §5), so this is
 * all there is. Positions are in degrees with their accuracy in metres, and times are UTC.
 *
 * It holds where everyone has been, so it is for the person alone: nothing in it goes to the log.
 * It leaves out what would let someone act as them: keys, invite and recovery codes, and the
 * addresses of share links, whose key is in the address.
 */
object Export {
    /** The file's format, which changes when a field changes meaning or goes. */
    const val VERSION = 1L

    /** One person's positions, as the history keeps them. */
    class Positions(val account: Bytes, val name: String?, val isMe: Boolean, val points: List<Point>)

    fun write(st: FamilyState, positions: List<Positions>, nowMs: Long): String {
        val o = obj(
            "format" to str("kinfold-export"),
            "version" to Json.Num(VERSION),
            "exported_at" to time(nowMs),
            "about" to str(
                "What Kinfold keeps on the phone that made this file: you, your family, places, the positions the phone " +
                    "keeps for the days it keeps them, drives, chat and settings. Your family's server keeps nothing it can " +
                    "read. Positions are in degrees with their accuracy in metres; times are UTC.",
            ),
            "me" to obj(
                "name" to opt(st.myName),
                "devices" to arr(st.myDevices.map { obj("label" to opt(it.label), "kind" to kind(it.kind.name), "this_phone" to Json.Bool(it.thisPhone)) }),
            ),
            "family" to if (st.circleId == null) Json.Null else obj(
                "name" to opt(st.circleName),
                "people" to arr(
                    st.people.map {
                        obj(
                            "account" to id(it.accountId),
                            "name" to opt(it.name),
                            "you" to Json.Bool(it.isMe),
                            "admin" to Json.Bool(it.admin),
                            "devices" to Json.Num(it.devices.toLong()),
                            "last_heard" to optTime(it.heardAt),
                            "sharing" to opt(it.sharing),
                            "battery_percent" to (it.battery?.let { b -> Json.Num(b.toLong()) } ?: Json.Null),
                            "phone_says" to arr(it.phone.map(::str)),
                            "sos_since" to optTime(it.sos?.startedAt),
                            "teen_settings" to (it.teen?.let { t -> teen(t, st) } ?: Json.Null),
                        )
                    },
                ),
                "allows_web_browsers" to Json.Bool(st.webDevices),
                "allows_home_assistant" to Json.Bool(st.homeAssistant),
                "requires_post_quantum" to Json.Bool(st.requiresPostQuantum),
            ),
            "places" to arr(
                st.places.map {
                    obj("name" to str(it.name), "lat" to deg(it.latE7), "lon" to deg(it.lonE7), "radius_m" to Json.Num(it.radiusM), "alerts" to Json.Bool(it.alerts))
                },
            ),
            "positions" to arr(
                positions.map { p ->
                    obj(
                        "account" to id(p.account),
                        "name" to opt(p.name),
                        "you" to Json.Bool(p.isMe),
                        "points" to arr(
                            p.points.map {
                                obj("at" to time(it.ts), "lat" to deg(it.latE7), "lon" to deg(it.lonE7), "accuracy_m" to Json.Num(it.accM), "approximate" to Json.Bool(it.approx))
                            },
                        ),
                    )
                },
            ),
            "drives" to arr(
                st.drives.map {
                    obj(
                        "who" to str(it.name),
                        "yours" to Json.Bool(it.mine),
                        "start" to time(it.startMs),
                        "end" to time(it.endMs),
                        "distance_m" to Json.Num(it.distM),
                        "top_kmh" to Json.Num(DriveWords.kmh(it.topCms).toLong()),
                        "hard_brakes" to Json.Num(it.brakes.toLong()),
                        "rapid_starts" to Json.Num(it.accels.toLong()),
                        "phone_use_s" to (it.phoneS?.let { s -> Json.Num(s) } ?: Json.Null),
                        "passenger" to Json.Bool(it.passenger),
                        "from" to opt(it.fromName),
                        "to" to opt(it.toName),
                    )
                },
            ),
            "chat" to arr(
                st.chat.map {
                    obj("at" to time(it.at), "from" to str(it.name), "yours" to Json.Bool(it.mine), "text" to str(it.text), "reply_to" to opt(it.replyText))
                },
            ),
            "alerts" to arr(st.alerts.map { obj("at" to time(it.at), "title" to str(it.title), "text" to str(it.text)) }),
            "emergency_contacts" to arr(st.emergencyContacts.map { obj("name" to str(it.name), "number" to str(it.number)) }),
            "your_sos_since" to optTime(st.mySos),
            "safe_walks" to arr(
                (listOfNotNull(st.myWalk) + st.walks).map {
                    obj("who" to str(it.name), "yours" to Json.Bool(it.mine), "start" to time(it.startedMs), "end" to time(it.untilMs), "to" to opt(it.placeName), "note" to opt(it.note))
                },
            ),
            "requests_to_pause" to arr(
                (st.teen?.asks.orEmpty() + st.pauseAsks).map {
                    obj(
                        "who" to name(it.teen, st),
                        "for" to str(TeenWords.ask(it.kind)),
                        "start" to time(it.start),
                        "end" to time(it.end),
                        "note" to opt(it.note),
                        "asked_at" to time(it.at),
                        "answer" to str(it.answer.wire),
                    )
                },
            ),
            "requests_for_live_updates" to arr(st.liveAsks.map { obj("who" to name(it.from, st), "at" to time(it.at)) }),
            "muted_requests_to_check_in" to arr(
                st.people.mapNotNull { p -> p.checkIn.mutedUntil?.let { obj("who" to opt(p.name), "until" to time(it)) } },
            ),
            "told_when_this_phone_goes_quiet" to arr(st.watchers.map { name(it, st) }),
            "home_assistant" to obj(
                "sees_whether_you_are_there" to arr(
                    st.presence.shares.map { obj("owner" to str(it.owner), "yours" to Json.Bool(it.ownerIsMe), "place" to str(it.place), "with_your_name" to Json.Bool(it.withName)) },
                ),
                "yours" to arr(st.presence.mine.map { obj("place" to opt(it.place)) }),
            ),
            "arrival_checks" to arr(st.arrivalChecks.map { obj("who" to str(it.name), "place" to opt(it.placeName), "when" to str(it.text)) }),
            "share_links" to arr(
                st.links.map { obj("created" to time(it.createdAt), "ends" to time(it.expiresAt), "views" to Json.Num(it.views)) },
            ),
            "settings" to obj(
                "sharing" to str(st.precision.wire),
                "sharing_schedule" to schedule(st.schedule, st.scheduleTz),
                "history_days" to Json.Num(st.historyDays.toLong()),
                "units" to str(st.units.wire),
                "hide_names" to Json.Bool(st.hideNames),
                "place_arrivals" to Json.Bool(st.placeArrivals),
                "place_arrivals_while_approximate" to Json.Bool(st.placeArrivalsWhileApprox),
                "share_drives" to Json.Bool(st.driveSharing.share),
                "share_phone_use_on_drives" to Json.Bool(st.driveSharing.sharePhone),
                "crash_detection" to Json.Bool(st.crashDetection),
            ),
        )
        return StringBuilder().also { pretty(it, o, 0) }.append('\n').toString()
    }

    /** [ms] as an ISO 8601 time in UTC, to the second: `2026-12-04T03:05:09Z`. */
    fun utc(ms: Long): String {
        val s = ms.floorDiv(1000L)
        val days = s.floorDiv(86_400L)
        val sec = s - days * 86_400L
        // Days to a civil date (H. Hinnant, "chrono-compatible low-level date algorithms").
        val z = days + 719_468L
        val era = z.floorDiv(146_097L)
        val doe = z - era * 146_097L
        val yoe = (doe - doe / 1_460L + doe / 36_524L - doe / 146_096L) / 365L
        val doy = doe - (365L * yoe + yoe / 4L - yoe / 100L)
        val mp = (5L * doy + 2L) / 153L
        val d = doy - (153L * mp + 2L) / 5L + 1L
        val m = if (mp < 10L) mp + 3L else mp - 9L
        val y = yoe + era * 400L + if (m <= 2L) 1L else 0L
        fun two(n: Long) = n.toString().padStart(2, '0')
        return y.toString().padStart(4, '0') + "-" + two(m) + "-" + two(d) + "T" + two(sec / 3_600L) + ":" + two(sec % 3_600L / 60L) + ":" + two(sec % 60L) + "Z"
    }

    /** Someone's teen settings, in the words the screens use. */
    private fun teen(t: TeenInfo, st: FamilyState): Json = obj(
        "until" to time(t.until),
        "guardians" to arr(t.guardians.map { name(it, st) }),
        "rules" to arr(TeenWords.lines(t.rules, st.units).map { (label, value) -> str("$label: $value") }),
        "pauses_allowed" to arr(t.pauses.map { obj("for" to str(TeenWords.ask(it.kind)), "start" to time(it.start), "end" to time(it.end)) }),
    )

    private fun schedule(windows: List<Window>, tz: String): Json =
        if (windows.isEmpty()) Json.Null else obj(
            "time_zone" to str(tz),
            "windows" to arr(windows.map { obj("when" to str(TeenWords.window(it)), "sharing" to str(if (it.kind == TeenRules.PAUSE) "paused" else "approx")) }),
        )

    private fun name(account: Bytes, st: FamilyState): Json = opt(st.people.firstOrNull { it.accountId == account }?.name)

    private fun obj(vararg fields: Pair<String, Json>) = Json.Obj(linkedMapOf(*fields))

    private fun arr(items: List<Json>) = Json.Arr(items)

    private fun str(s: String) = Json.Str(s)

    private fun opt(s: String?): Json = s?.let { Json.Str(it) } ?: Json.Null

    private fun time(ms: Long) = Json.Str(utc(ms))

    private fun optTime(ms: Long?): Json = ms?.let { time(it) } ?: Json.Null

    private fun id(b: Bytes) = Json.Str(Base64Url.encode(b.toByteArray()))

    private fun kind(name: String) = Json.Str(name.lowercase())

    /** Degrees from 10⁻⁷ degrees; [pretty] writes them with as many digits as they need. */
    private fun deg(e7: Long) = Json.Dec(e7 / 1e7)

    /** [e7] in degrees, exactly: `49.2827291`, `-123`. */
    internal fun degrees(e7: Long): String {
        val sign = if (e7 < 0) "-" else ""
        val a = if (e7 < 0) -e7 else e7
        val frac = (a % 10_000_000L).toString().padStart(7, '0').trimEnd('0')
        return sign + (a / 10_000_000L) + if (frac.isEmpty()) "" else ".$frac"
    }

    private fun pretty(out: StringBuilder, v: Json, depth: Int) {
        fun indent(d: Int) {
            out.append('\n')
            repeat(d) { out.append("  ") }
        }
        when (v) {
            is Json.Obj -> {
                if (v.fields.isEmpty()) return run { out.append("{}") }
                out.append('{')
                var first = true
                for ((k, x) in v.fields) {
                    if (!first) out.append(',')
                    first = false
                    indent(depth + 1)
                    out.append(Json.Str(k).write()).append(": ")
                    pretty(out, x, depth + 1)
                }
                indent(depth)
                out.append('}')
            }
            is Json.Arr -> {
                if (v.items.isEmpty()) return run { out.append("[]") }
                out.append('[')
                v.items.forEachIndexed { i, x ->
                    if (i > 0) out.append(',')
                    indent(depth + 1)
                    pretty(out, x, depth + 1)
                }
                indent(depth)
                out.append(']')
            }
            // Only degrees are fractions here, and each came from a whole number of 10⁻⁷ degrees.
            is Json.Dec -> out.append(degrees((v.value * 1e7).roundToLong()))
            else -> out.append(v.write())
        }
    }
}
