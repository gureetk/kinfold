// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyEvents
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.app.Reach
import ca.gureet.kinfold.core.app.Seen as Position
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.envelope.MemoryReplayRecord
import ca.gureet.kinfold.core.envelope.Receipt
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * What a phone does with what it kept and sent while its trusted time was ahead (PROTOCOL.md §8.4),
 * once a signed time sets it back, and the order its own SOS goes out in (§8.2 *SOS*).
 */
class ClockSetBackTest {
    private val p = Primitives(platformCrypto())

    private class Host(private val c: Client, override val storage: Storage = MemoryStorage()) : FamilyHost {
        /** Run once, the next time the family asks for the client: what happens while it is on its way to send. */
        var meanwhile: (suspend () -> Unit)? = null

        override suspend fun client(): Client {
            meanwhile?.let {
                meanwhile = null
                it()
            }
            return c
        }

        override fun hasDevice(): Boolean = true

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = c.clock.now()

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private class Hooks : FamilyHooks {
        val shown = ArrayList<Alert>()

        override fun sharing(): Boolean = false

        override fun live(forMs: Long) {}

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun alert(alert: Alert) {
            shown.add(alert)
        }

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {}
    }

    /** A's phone as the app runs it, in a circle with B. */
    private inner class Phone(val t: Two) {
        val host = Host(t.a)
        val family = Family(host)
        val hooks = Hooks()

        init {
            t.a.listener = FamilyEvents(family, host, hooks, Reach { "noon" })
        }

        fun now(): Long = t.a.clock.now().toLong()

        fun at(latE7: Long, ts: Long = now()) = Position(ts, latE7, -1_231_207_000, 10, null, null, null)

        /** The server signs a time [ms] from the true one, and from the next login on again the true one. */
        suspend fun serverIsOff(ms: Long) {
            t.server.skew = ms
            t.a.login()
        }

        /** What went up from number [from] on, as B's phone reads it: its `t`, with the `state` of an SOS or the `k` of an event, and the payload. */
        suspend fun sent(from: Int = 0): List<Pair<String, Json.Obj>> = t.server.uploads.drop(from).map { raw ->
            val h = Envelope.headerOf(raw)
            val r = Envelopes.open(p, Envelope.copyFor(raw, t.b.deviceId)!!, t.a.state(t.circle)!!, t.b.deviceId, t.b.hpkeKeys, MemoryReplayRecord(), h.sentAt)
            val o = assertIs<Receipt.Accepted>(r).payload
            listOfNotNull(o.string("t"), o.string("state") ?: o.string("k")).joinToString(" ") to o
        }

        suspend fun sosSent(from: Int = 0) = sent(from).filter { it.first.startsWith("sos") }
    }

    private suspend fun phone(monotonic: (() -> Long)? = null, wall: (() -> Long)? = null): Phone = Phone(two(p, wall = wall, monotonic = monotonic)).also { it.t.a.login() }

    private suspend fun until(what: String, yes: suspend () -> Boolean) = try {
        withTimeout(10_000) { while (!yes()) delay(10) }
    } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
        throw AssertionError("not in 10 seconds: $what")
    }

    private val year = 365L * 86_400_000L
    private val school = 492_827_000L
    private val away = 493_827_000L

    // ---- the clock set back ----

    /** A phone that kept a position from a year ahead tells of no arrival for a year, unless that time is put right. */
    @Test
    fun arrivalsGoOnAfterOneWrongTime() = runBlocking<Unit> {
        val a = phone()
        assertNotNull(a.family.places.add("School", school, -1_231_207_000, 150))
        a.family.mine(a.at(away))
        a.serverIsOff(year)
        a.family.mine(a.at(away))
        a.serverIsOff(0)
        assertTrue(abs(a.now() - System.currentTimeMillis()) < 5_000, "the phone's clock is right again")
        until("the kept position is put right") { (a.family.ui.value.myPosition?.ts ?: 0) <= a.now() }
        val before = a.t.server.uploads.size
        delay(5)
        a.family.mine(a.at(school))
        assertEquals(school, a.family.ui.value.myPosition?.latE7, "where the phone is now")
        until("the arrival is told") { a.sent(before).any { it.first == "evt arrive" } }
    }

    /** An SOS started while the clock was a year ahead reached no phone: it goes out again as a start, by the right time, and on from there. */
    @Test
    fun anSosStartedByAWrongClockGoesOutAgain() = runBlocking<Unit> {
        val a = phone()
        a.serverIsOff(year)
        assertTrue(a.family.startSos(a.at(school)))
        val before = a.t.server.uploads.size
        assertEquals(listOf("sos start"), a.sosSent().map { it.first })
        a.serverIsOff(0)
        until("the start goes out again") { a.t.server.uploads.size > before }
        val again = a.sosSent(before).single()
        assertEquals("sos start", again.first)
        assertTrue(abs(again.second.long("ts")!! - a.now()) < 10_000)
        assertTrue(a.family.sosOn())
        assertTrue(a.family.endSos())
        val end = a.sosSent(before).last()
        assertEquals("sos cancel", end.first)
        assertTrue(end.second.long("ts")!! > again.second.long("ts")!!, "no earlier than what went before")
    }

    /** A few minutes ahead, the family's phones took it: it goes on as an update, at once. */
    @Test
    fun anSosFromAClockAFewMinutesAheadGoesOnAtOnce() = runBlocking<Unit> {
        val a = phone()
        a.serverIsOff(300_000)
        assertTrue(a.family.startSos(a.at(school)))
        val before = a.t.server.uploads.size
        a.serverIsOff(0)
        until("an update goes out") { a.t.server.uploads.size > before }
        assertEquals("sos update", a.sosSent(before).single().first)
    }

    /** A server that signs a time of a month ago makes everything kept lie ahead: nothing of it is forgotten. */
    @Test
    fun aServerThatSignsAnOldTimeWipesNothing() = runBlocking<Unit> {
        val a = phone()
        val b = assertNotNull(a.t.a.state(a.t.circle)!!.device(a.t.b.deviceId))
        val now = a.t.a.clock.now()
        val loc = Json.Obj(linkedMapOf("t" to Json.Str("loc"), "ts" to Json.Num(now.toLong()), "lat" to Json.Num(school), "lon" to Json.Num(1), "acc" to Json.Num(5)))
        a.family.onDelivery(Delivery(a.t.circle, b, 1, loc, now, 1UL, now, now), sharing = false)
        a.serverIsOff(-30L * 86_400_000L)
        val key = Family.b64(a.t.b.accountId)
        until("the kept position is put right") { (a.family.rec.seen[key]?.ts ?: 0) <= a.now() }
        assertEquals(school, a.family.rec.seen[key]?.latE7)
    }

    // ---- a device that is gone ----

    /** What a device said that isn't in the circle any more, such as a stolen one, goes with it. */
    @Test
    fun whatARemovedDeviceSaidGoesWithIt() = runBlocking<Unit> {
        val a = phone()
        val t = a.t
        val b = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId))
        val gone = Device(Bytes.of(ByteArray(16) { 9 }), t.b.accountId, Bytes.of(ByteArray(32)), DeviceKind.TABLET, null, null, t.b.accountId)
        fun said(by: Device, seq: ULong, what: String, lat: Long, state: String? = null, bat: Long? = null): Delivery {
            val now = t.a.clock.now()
            val fields = linkedMapOf<String, Json>("t" to Json.Str(what), "ts" to Json.Num(now.toLong()), "lat" to Json.Num(lat), "lon" to Json.Num(1), "acc" to Json.Num(5))
            state?.let { fields["state"] = Json.Str(it) }
            bat?.let { fields["bat"] = Json.Num(it) }
            return Delivery(t.circle, by, 1, Json.Obj(fields), now, seq, now, now)
        }
        a.family.onDelivery(said(b, 1UL, "loc", school, bat = 50), sharing = false)
        delay(5)
        a.family.onDelivery(said(gone, 1UL, "loc", away, bat = 5), sharing = false)
        a.family.onDelivery(said(gone, 2UL, "sos", away, state = "start"), sharing = false)
        a.family.refresh()
        val person = a.family.ui.value.people.first { !it.isMe }
        assertNull(person.sos)
        assertEquals(school, person.seen?.latE7, "their own phone's position shows")
        assertEquals(50, a.family.rec.battery[Family.b64(t.b.accountId)]?.pct)
        a.family.onDelivery(said(b, 2UL, "sos", school, state = "start"), sharing = false)
        assertEquals(2, a.hooks.shown.count { it.kind == AlertKind.SOS })
    }

    // ---- walks and drives, whose times belong together ----

    /** From a clock 10 minutes ahead: a walk of 12 hours still counts, one that is older doesn't replace it, and two reports of one drive are one. */
    @Test
    fun walksAndDrivesFromAClockAheadKeepTheirLength() = runBlocking<Unit> {
        val a = phone()
        val t = a.t
        val b = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId))
        val ahead = 600_000L
        val halfADay = 12 * 3_600_000L
        suspend fun say(seq: ULong, vararg fields: Pair<String, Json>) {
            val now = t.a.clock.now()
            a.family.onDelivery(Delivery(t.circle, b, 1, Json.Obj(linkedMapOf(*fields)), now + ahead.toULong(), seq, now, now), sharing = false)
        }
        suspend fun walk(seq: ULong, id: Byte) {
            val ts = a.now() + ahead
            say(seq, "t" to Json.Str("walk"), "id" to Json.Str(Base64Url.encode(ByteArray(8) { id })), "state" to Json.Str("start"), "ts" to Json.Num(ts), "until" to Json.Num(ts + halfADay))
        }
        walk(5UL, 5)
        walk(4UL, 4)
        val walk = a.family.ui.value.walks.single()
        assertTrue(walk.startedMs <= a.now())
        assertEquals(halfADay, walk.untilMs - walk.startedMs)
        assertEquals(1, a.hooks.shown.count { it.kind == AlertKind.WALK })

        val start = a.now() - 1_200_000
        for (seq in listOf(6UL, 7UL)) {
            say(
                seq, "t" to Json.Str("evt"), "k" to Json.Str("drive_end"), "ts" to Json.Num(start + 1_500_000), "start" to Json.Num(start),
                "dist" to Json.Num(9_000), "top" to Json.Num(2_000), "brakes" to Json.Num(0), "accels" to Json.Num(0),
            )
            delay(5)
        }
        val drive = a.family.ui.value.drives.single()
        assertEquals(1_500_000, drive.endMs - drive.startMs)
        assertTrue(drive.endMs <= a.now())
    }

    // ---- the order an SOS goes out in ----

    /** An update on its way as the person ends the SOS isn't sealed after the end. */
    @Test
    fun noUpdateIsSealedAfterTheEnd() = runBlocking<Unit> {
        var ahead = 0L
        val a = phone(monotonic = { System.nanoTime() / 1_000_000 + ahead })
        assertTrue(a.family.startSos(a.at(school)))
        ahead += Family.SOS_EVERY_MS
        a.host.meanwhile = { assertTrue(a.family.endSos()) }
        a.family.sosFix(a.at(away))
        assertEquals(listOf("sos start", "sos cancel"), a.sosSent().map { it.first })
    }

    /** The first start still on its way as the person ends that SOS and starts another: the second's start goes until it is there. */
    @Test
    fun aSecondSosIsntTakenForSentWhenTheFirstIs() = runBlocking<Unit> {
        val a = phone()
        val arrived = CompletableDeferred<Unit>()
        val go = CompletableDeferred<Unit>()
        var posts = 0
        a.t.server.before = { path, _ ->
            if (path.endsWith("/envelopes")) {
                when (posts++) {
                    0 -> {
                        arrived.complete(Unit)
                        go.await()
                        null
                    }
                    2 -> HttpResponse(503, emptyMap(), """{"error":"unavailable"}""".encodeToByteArray())
                    else -> null
                }
            } else {
                null
            }
        }
        val first = async { a.family.startSos(a.at(school)) }
        arrived.await()
        assertTrue(a.family.endSos())
        delay(5)
        assertEquals(false, a.family.startSos(a.at(school)), "the server didn't take the second start")
        go.complete(Unit)
        first.await()
        assertTrue(a.family.sosFix(a.at(away)))
        assertEquals("sos start", a.sosSent().last().first)
    }

    // ---- watches ----

    /** Each watch ends by itself: one the server refuses is tried again later, and doesn't keep the others on. */
    @Test
    fun oneWatchTheServerRefusesToEndDoesntKeepTheOthers() = runBlocking<Unit> {
        val a = phone()
        val refused = Family.b64(a.t.b.accountId)
        val other = Base64Url.encode(ByteArray(16) { 0xff.toByte() })
        for (key in listOf(refused, other)) {
            a.family.rec.grants[key] = a.now()
            a.family.rec.grantTop[key] = a.now()
        }
        val asked = ArrayList<String>()
        a.t.server.before = { path, request ->
            when {
                !path.contains("/watches") -> null
                request.method == "GET" -> HttpResponse(200, emptyMap(), "[]".encodeToByteArray())
                refused in path -> HttpResponse(500, emptyMap(), """{"error":"internal"}""".encodeToByteArray())
                else -> HttpResponse(204, emptyMap(), ByteArray(0)).also { asked.add(path) }
            }
        }
        a.family.setWatchConsent(false)
        assertEquals(1, asked.count { other in it })
        assertEquals(setOf(refused), a.family.rec.grants.keys.toSet())
    }
}
