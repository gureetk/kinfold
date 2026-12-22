// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.payload.Approx
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CancellationException
import kotlin.time.TimeSource

/** The phone's battery, as a payload carries it (§8.2 `bat`, `chg`). */
class Battery(val pct: Int, val charging: Boolean)

/** What goes up with a fix besides its position (§8.2 `loc`): its heading in degrees, the battery, the activity, and whether the fix came from a mock provider. */
class FixDetails(val headingDeg: Long?, val battery: Battery?, val activity: String?, val mock: Boolean)

/**
 * Gives [fix] to drive detection ([Drives]): every fix the engine takes, whether it goes up or not.
 * [mode] is the engine's mode after it; [Fix.atMs] is measured on the phone's elapsed clock, which
 * reads [elapsedNowMs] now. [mock] says the fix came from a simulated source.
 */
suspend fun Home.driveFix(fix: Fix, mode: Mode, elapsedNowMs: Long, mock: Boolean = false) {
    val c = loadClient() ?: return
    val ts = c.clock.now().toLong() - (elapsedNowMs - fix.atMs).coerceAtLeast(0)
    // A live view during a drive keeps the engine out of its driving mode; the speed still tells.
    val fast = mode == Mode.DRIVING || (mode == Mode.LIVE && (fix.spdCms ?: 0) >= Motion.DRIVING_CMS)
    family.teens.fixTaken(Seen(ts, fix.latE7, fix.lonE7, fix.accM, null, null, null, mock = mock))
    family.drives.fix(ts, fix.latE7, fix.lonE7, fix.accM, fix.spdCms, fast)
    if (family.drives.driving) family.crashes.fix(ts, fix.latE7, fix.lonE7, fix.accM, fix.spdCms)
}

/**
 * Sends [fix] to the family's circle as a `loc` (§8.2), with the fixes held back since the last
 * upload as its `prev`, and keeps it as this phone's own position. Open share links get it too
 * ([Family.linkFix]). [Fix.atMs] is measured on the phone's elapsed clock, which reads
 * [elapsedNowMs] now. [via] is what the log says it went by. True once the server has the family's
 * copy; if not, the app gives the fixes back to the engine ([Motion.giveBack]), to go with a later one.
 */
suspend fun Home.sendFix(fix: Fix, prev: List<Fix>, elapsedNowMs: Long, details: FixDetails, via: String): Boolean {
    val c = loadClient() ?: return false
    val id = c.circles().firstOrNull() ?: return false
    val now = c.clock.now()
    fun ts(f: Fix): ULong = now - (elapsedNowMs - f.atMs).coerceAtLeast(0).toULong()
    val seen = Seen(ts(fix).toLong(), fix.latE7, fix.lonE7, fix.accM, details.battery?.pct?.toLong(), details.battery?.charging, details.activity, mock = details.mock)
    // During an SOS each fix goes up exact, whatever the precision (§8.2 `sos`).
    // Share links get each fix as precisely as the phone shares, SOS or not (§12).
    if (family.sosOn()) {
        val sent = family.sosFix(seen)
        log("upload", listOf("type" to "sos", "via" to via, "sent" to sent))
        family.mine(seen)
        // While approximate, links get no cell during an SOS: taking one would use up the family's
        // next approximate update (§8.3), which the SOS doesn't send.
        family.linkFix(seen, null)
        return sent
    }
    // A teen's phone shares as their rules allow now (§8.4).
    val precision = family.teens.sharingNow().precision
    // Nothing taken before the phone last changed how it shares goes up after it (§8.4): a fix
    // taken while paused never goes, and one taken while approximate never goes exactly.
    val gate = family.teens.gate(precision)
    if (precision != Precision.PAUSED && !gate.allows(seen.ts)) {
        log("upload", listOf("type" to "loc", "sent" to false, "why" to "before_change"))
        family.mine(seen)
        return false
    }
    // The hour's last uploads are kept for what matters more than one position of many (API.md §3).
    // An open link has its own limit, so its viewer doesn't wait.
    if (precision == Precision.EXACT && !family.positionTurn(c)) {
        log("upload", listOf("type" to "loc", "sent" to false, "why" to "server_limit"))
        family.mine(seen)
        family.linkFix(seen, null)
        return false
    }
    when (precision) {
        // Paused: nothing goes up but heartbeats that say so (§8.4).
        Precision.PAUSED -> {
            family.mine(seen)
            return false
        }
        // Approximate: the grid cell's centre, at most every 15 minutes, a new cell only after
        // 5 minutes inside it, and no speed, heading, activity or earlier fixes (§8.3).
        Precision.APPROX -> {
            family.mine(seen)
            val cell = family.approxCell(seen) ?: return false
            val extra = LinkedHashMap<String, Json>()
            details.battery?.let {
                extra["bat"] = Json.Num(it.pct.toLong())
                extra["chg"] = Json.Bool(it.charging)
            }
            if (details.mock) extra["mock"] = Json.Bool(true)
            val payload = Payloads.loc(ts(fix), cell.lat, cell.lon, maxOf(fix.accM, Approx.MIN_ACCURACY_M.toLong()), prec = "approx", extra = extra)
            val sent = upload(c, id, "loc", payload, via, listOf("age_ms" to elapsedNowMs - fix.atMs, "prec" to "approx"))
            if (sent) {
                family.teens.positionSent(Seen(seen.ts, cell.lat, cell.lon, maxOf(fix.accM, Approx.MIN_ACCURACY_M.toLong()), null, null, null, mock = details.mock), approx = true)
                mocked(c, id, details.mock, via)
            }
            family.linkFix(seen, cell)
            return sent
        }
        Precision.EXACT -> {}
    }
    val earlier = prev.filter { gate.allows(ts(it).toLong()) }
    val extra = LinkedHashMap<String, Json>()
    fix.spdCms?.let { extra["spd"] = Json.Num(it) }
    details.headingDeg?.let { extra["hdg"] = Json.Num(((it % 360) + 360) % 360) }
    details.battery?.let {
        extra["bat"] = Json.Num(it.pct.toLong())
        extra["chg"] = Json.Bool(it.charging)
    }
    details.activity?.let { extra["act"] = Json.Str(it) }
    if (details.mock) extra["mock"] = Json.Bool(true)
    if (earlier.isNotEmpty()) {
        extra["prev"] = Json.Arr(earlier.map { Json.Arr(listOf(Json.Num(ts(it).toLong()), Json.Num(it.latE7), Json.Num(it.lonE7), Json.Num(it.accM))) })
    }
    val payload = Payloads.loc(ts(fix), fix.latE7, fix.lonE7, fix.accM, extra = extra)
    val sent = upload(c, id, "loc", payload, via, listOf("age_ms" to elapsedNowMs - fix.atMs, "prev" to earlier.size))
    if (sent) {
        family.teens.positionSent(seen, approx = false)
        mocked(c, id, details.mock, via)
    }
    family.mine(seen)
    family.linkFix(seen, null)
    return sent
}

/**
 * Sends a heartbeat to the family's circle (§8.4): the phone has no new position to send, and says
 * whether it shares exactly, approximately or not at all; a teen's also carries the granted pause's
 * ID, and whether the phone can't read its rules' time zone or lacks an epoch secret. True once the
 * server has it.
 */
suspend fun Home.sendHeartbeat(battery: Battery?, why: String, via: String): Boolean {
    val c = loadClient() ?: return false
    val id = c.circles().firstOrNull() ?: return false
    // A teen's sharing phone sends a position at least once in each silence time (§8.4): when one
    // is due, its newest fix goes first, or from a phone at rest the last it sent; with none it
    // may send, it asks the system for a fix, which goes up as it comes. The heartbeat goes too,
    // with the battery and settings of now, which a position sent again can't carry.
    if (!family.sosOn()) {
        family.teens.positionDue()?.let { due ->
            val taken = due.taken
            if (taken != null) {
                sendLatest(c, id, taken, battery, via)
            } else if (family.onLive != null && family.teens.askForFix()) {
                log("position", listOf("state" to "wanted"))
                family.onLive?.invoke(Teens.FRESH_FIX_MS, Motion.LIVE_UPLOAD_MS)
            }
        }
    }
    val extra = LinkedHashMap<String, Json>()
    battery?.let {
        extra["bat"] = Json.Num(it.pct.toLong())
        extra["chg"] = Json.Bool(it.charging)
    }
    val now = family.teens.sharingNow()
    // During an SOS the phone shares exactly, whatever it chose (§8.2 `sos`). The phone's own
    // settings come after (§8.4), with `clock` while its clock is off.
    val clockOff = c.clock.wallDriftMs()?.let { kotlin.math.abs(it) > PhoneSettings.CLOCK_OFF_MS } == true
    val phone = family.phone.mineNow().filter { it != PhoneFlag.CLOCK.wire } + listOfNotNull(PhoneFlag.CLOCK.wire.takeIf { clockOff })
    val flags = (if (family.sosOn()) listOf(Precision.EXACT.flag) + now.flags else now.heartbeatFlags) + phone
    if (!family.sosOn()) now.addTo(extra)
    val sent = upload(c, id, "hb", Payloads.heartbeat(c.clock.now(), flags, extra), via, listOf("why" to why, "flag" to flags.first()))
    if (sent && !family.sosOn()) family.teens.told(now)
    return sent
}

/**
 * Sends [taken], the newest fix the phone took while sharing or the last it sent, as a `loc` with
 * its own `ts`, before a heartbeat: exactly, or as its grid cell while approximate now or when it
 * was taken, if the approximate limits allow one now (§8.3). It carries no battery, which the
 * heartbeat does as of now. True once the server has it.
 */
private suspend fun Home.sendLatest(c: Client, id: Bytes, taken: Teens.Taken, battery: Battery?, via: String): Boolean {
    val fix = taken.fix
    val extra = LinkedHashMap<String, Json>()
    if (fix.mock) extra["mock"] = Json.Bool(true)
    val ts = fix.ts.toULong()
    val now = family.teens.sharingNow().precision
    if (now == Precision.PAUSED || (now == Precision.EXACT && taken.approx)) return false
    val fields = listOf("why" to "position_due", "again" to taken.resend)
    if (now == Precision.APPROX || taken.approx) {
        val cell = family.approxCell(fix) ?: return false
        val acc = maxOf(fix.accM, Approx.MIN_ACCURACY_M.toLong())
        val payload = Payloads.loc(ts, cell.lat, cell.lon, acc, prec = "approx", extra = extra)
        val sent = upload(c, id, "loc", payload, via, fields + ("prec" to "approx"))
        if (sent) family.teens.positionSent(Seen(fix.ts, cell.lat, cell.lon, acc, null, null, null, mock = fix.mock), approx = true)
        return sent
    }
    val sent = upload(c, id, "loc", Payloads.loc(ts, fix.latE7, fix.lonE7, fix.accM, extra = extra), via, fields)
    if (sent) {
        family.teens.positionSent(fix, approx = false)
        // A fix sent again is this phone's own position already, or an older one than it holds.
        if (!taken.resend) family.mine(fix.copy(bat = battery?.pct?.toLong(), charging = battery?.charging))
    }
    return sent
}

/**
 * The app read the phone's settings (§8.4): [flags] are those that hold now, and [zone] the time
 * zone it is set to. Its heartbeats carry them from now on, with `clock` while its own clock is
 * more than 10 minutes from trusted time; and the family hears at once of each that has just come
 * on, of battery saver going off and of a new time zone (§8.2 `evt`). The app calls it when it
 * learns of a change, and before each heartbeat.
 */
suspend fun Home.phoneSettings(flags: Set<PhoneFlag>, zone: String?, via: String) {
    val c = loadClient() ?: return
    val id = c.circles().firstOrNull() ?: return
    if (family.joining) return
    val clockOff = c.clock.wallDriftMs()?.let { kotlin.math.abs(it) > PhoneSettings.CLOCK_OFF_MS } == true
    val all = if (clockOff) flags + PhoneFlag.CLOCK else flags - PhoneFlag.CLOCK
    for ((k, detail) in family.phone.mine(all, zone)) {
        val payload = Payloads.event(c.clock.now(), k, detail)
        // Each that keeps the person's position from their family wakes the family's phones.
        val wake = if (k == "saver_on" || k == "saver_off" || k == "tz") null else Wake.NOTIFY
        upload(c, id, "evt", payload, via, listOf("k" to k), wake)
    }
}

/**
 * The person turned sharing off in the app (§8.2 `stopped`): the family hears so before the phone
 * goes quiet. True once the server has it.
 */
suspend fun Home.sharingStopped(via: String): Boolean = sharingEvent("stopped", via)

/** The person turned sharing on again (§8.2 `resume`). True once the server has it. */
suspend fun Home.sharingResumed(via: String): Boolean = sharingEvent("resume", via)

/** Until the server has the newest of the two it is owed ([Owed]): the family would take someone who stopped sharing for a phone without signal. */
private suspend fun Home.sharingEvent(k: String, via: String): Boolean {
    val c = loadClient() ?: return false
    if (c.circles().isEmpty() || family.joining) return false
    val now = c.clock.now()
    family.owed.add(Owed.Item(Owed.SHARING, Payloads.event(now, k, null), wake = k == "stopped", since = now.toLong()))
    family.owed.send(now = true)
    val sent = !family.owed.owes(Owed.SHARING)
    log("upload", listOf("type" to "evt", "k" to k, "via" to via, "sent" to sent))
    return sent
}

/** A fix went up: when it is the first from a mock provider, the family hears of it at once (§8.2 `mock`). */
private suspend fun Home.mocked(c: Client, id: Bytes, mock: Boolean, via: String) {
    if (family.phone.mock(mock)) upload(c, id, "evt", Payloads.event(c.clock.now(), "mock", null), via, listOf("k" to "mock"), Wake.NOTIFY)
}

/** Uploads one envelope to the circle, on the stream when it is open, and logs how it went. */
private suspend fun Home.upload(c: Client, id: Bytes, type: String, payload: Json.Obj, via: String, fields: List<Pair<String, Any?>>, wake: Wake? = null): Boolean {
    val started = TimeSource.Monotonic.markNow()
    return try {
        val sent = c.send(id, payload, wake = wake)
        log("upload", listOf("type" to type, "via" to via, "took_ms" to started.elapsedNow().inWholeMilliseconds, "stored" to (sent != null)) + fields)
        true
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("upload", listOf("type" to type, "via" to via, "took_ms" to started.elapsedNow().inWholeMilliseconds, "error" to describe(e)) + fields)
        false
    }
}
