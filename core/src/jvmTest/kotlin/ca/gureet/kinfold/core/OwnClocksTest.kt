// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyEvents
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.app.Reach
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.SilenceAlert
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.StreamConnection
import ca.gureet.kinfold.core.client.WebSocket
import ca.gureet.kinfold.core.client.WebSocketClosed
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.syncObjects
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.objects.StoredObject
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.server.ServerInfo
import ca.gureet.kinfold.core.wire.Base64Url
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * What a phone tells its person because nothing happened, counted by its own clocks beside trusted
 * time (PROTOCOL.md §8.4), so that a server that holds its clock, closes every stream or says that a
 * quiet was told already can't keep it from them: a teen's phone gone quiet, a walk that ran late, a
 * "not there by" check, and older places under cover of repair mode.
 */
class OwnClocksTest {
    private val p = Primitives(platformCrypto())

    private class Host(private val c: Client, override val storage: Storage = MemoryStorage()) : FamilyHost {
        override suspend fun client(): Client = c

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

        override fun live(forMs: Long, everyMs: Long) {}

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun alert(alert: Alert) {
            shown.add(alert)
        }

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {}
    }

    private object Socket : WebSocket {
        override suspend fun receive(): ByteArray = throw WebSocketClosed(1000)

        override suspend fun send(message: ByteArray) {}

        override fun close(code: Int) {}
    }

    private companion object {
        const val LAT = 492_827_000L
        const val LON = -1_231_207_000L
    }

    /** What the test moves the phone's own clocks by, from the machine's. */
    private class Clocks(var elapsed: Long = 0L, var wallOff: Long = 0L)

    /** A's phone as the app runs it, in a circle with B, a teen it is a guardian of. */
    private inner class Phone(val t: Two, val clocks: Clocks) {
        val storage = MemoryStorage()
        var hooks = Hooks()
        lateinit var family: Family
        private var seq = 0UL

        init {
            restart()
        }

        /** The app starts again: what it held in memory is gone, and so is its stream. */
        fun restart() {
            val host = Host(t.a, storage)
            family = Family(host)
            hooks = Hooks()
            t.a.listener = FamilyEvents(family, host, hooks, Reach { "noon" })
            t.a.connection = null
        }

        fun now(): Long = t.a.clock.now().toLong()

        suspend fun stream(open: Boolean) {
            t.a.connection = if (open) StreamConnection(Socket) else null
            t.a.listener.stream(if (open) StreamChange.Connected else StreamChange.Disconnected(1006, 1_000, 0))
        }

        /** The stream opens, and brings what waited. */
        suspend fun connect() {
            stream(true)
            t.a.listener.caughtUp()
        }

        /** B's phone sent [payload], which the server says it got at [receivedAt]. */
        suspend fun hears(vararg payload: Pair<String, Json>, receivedAt: Long = now()) {
            val b = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId))
            val at = receivedAt.toULong()
            val o = Json.Obj(linkedMapOf("ts" to Json.Num(receivedAt), *payload))
            family.onDelivery(Delivery(t.circle, b, 1, o, at, ++seq, at, now().toULong()), sharing = false)
        }

        suspend fun heartbeat(receivedAt: Long = now()) = hears("t" to Json.Str("hb"), "flags" to Json.Arr(listOf(Json.Str("sharing"))), receivedAt = receivedAt)

        /** A position at the place of [check]. */
        suspend fun position() = hears("t" to Json.Str("loc"), "lat" to Json.Num(LAT), "lon" to Json.Num(LON), "acc" to Json.Num(5))

        fun alerts(kind: AlertKind): List<Alert> = hooks.shown.filter { it.kind == kind }

        /** [minutes] go by on the phone's own clocks, [step] at a time; [each] runs after each step, and then the app's keepalive looks. */
        suspend fun wait(minutes: Int, step: Int = 10, each: suspend () -> Unit) {
            repeat(minutes / step) {
                clocks.elapsed += step * 60_000L
                each()
                family.teens.maintain()
                family.checkDeadlines()
            }
        }

        /** An honest server's clock goes on as the phone's does. */
        fun honest() {
            t.server.skew = clocks.elapsed
        }

        /** The server signs the time it first told, over and over. */
        suspend fun held() = t.a.login()
    }

    private suspend fun phone(): Phone {
        val clocks = Clocks()
        val t = two(
            p,
            teenForMs = 300 * 86_400_000L,
            wall = { System.currentTimeMillis() + clocks.elapsed + clocks.wallOff },
            monotonic = { System.nanoTime() / 1_000_000 + clocks.elapsed },
        )
        return Phone(t, clocks).also { it.t.a.login() }
    }

    // ---- a teen's phone gone quiet (the default silence time: 60 minutes) ----

    @Test
    fun aQuietIsToldOnceWhateverTheServerDoesWithItsClock() = runBlocking<Unit> {
        for (holds in listOf(false, true)) {
            val a = phone()
            a.connect()
            a.heartbeat()
            a.wait(50) { if (holds) a.held() else a.honest() }
            assertEquals(0, a.alerts(AlertKind.QUIET).size, "not yet")
            a.wait(20) { if (holds) a.held() else a.honest() }
            assertEquals(1, a.alerts(AlertKind.QUIET).size, "after its silence time, holds=$holds")
            a.wait(3 * 24 * 60, step = 60) { if (holds) a.held() else a.honest() }
            assertEquals(1, a.alerts(AlertKind.QUIET).size, "once for each quiet")
            // It speaks again, and the next quiet is told too.
            a.position()
            a.wait(80) { if (holds) a.held() else a.honest() }
            assertEquals(2, a.alerts(AlertKind.QUIET).size)
        }
    }

    @Test
    fun aServerThatClosesEveryStreamKeepsNothingQuiet() = runBlocking<Unit> {
        val a = phone()
        a.stream(true)
        a.heartbeat()
        repeat(60) {
            a.clocks.elapsed += 100_000
            a.honest()
            a.family.teens.maintain()
            a.stream(false)
            a.clocks.elapsed += 1_000
            a.stream(true)
            if (a.clocks.elapsed < 60 * 60_000L) assertEquals(0, a.alerts(AlertKind.QUIET).size)
        }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
    }

    /** The person sets the phone's clock back by ten hours during the quiet, on a server that holds its own: the monotonic clock counts on. */
    @Test
    fun aWallClockSetBackLosesNothing() = runBlocking<Unit> {
        val a = phone()
        a.connect()
        a.heartbeat()
        a.wait(30) { a.held() }
        a.clocks.wallOff = -10 * 3_600_000L
        a.wait(40) { a.held() }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
        // Nor does an app that starts again after that, whose monotonic readings are gone.
        a.heartbeat()
        a.wait(30) { a.held() }
        a.clocks.wallOff -= 10 * 3_600_000L
        a.wait(10) { a.held() }
        a.family.flush()
        a.restart()
        a.connect()
        a.wait(40) { a.held() }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
    }

    @Test
    fun aQuietGoesOnAcrossARestart() = runBlocking<Unit> {
        val a = phone()
        a.connect()
        a.heartbeat()
        a.wait(40) { a.held() }
        a.family.flush()
        a.restart()
        a.clocks.elapsed += 20 * 60_000L
        a.held()
        a.connect()
        // By the wall clock, which counts ten minutes less.
        a.wait(20) { a.held() }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
        // And one that was told isn't told again.
        a.family.flush()
        a.restart()
        a.connect()
        a.wait(120) { a.held() }
        assertEquals(0, a.alerts(AlertKind.QUIET).size)
    }

    /** The server's word that a quiet was told: it counts only for one this phone sees too (§14.1). */
    @Test
    fun aSilenceAlertDoesNotUseUpThePhonesOwn() = runBlocking<Unit> {
        val a = phone()
        a.connect()
        a.heartbeat()
        a.clocks.elapsed += 5_000
        a.honest()
        fun alert() = SilenceAlert(a.t.circle, a.t.b.deviceId, a.now().toULong(), a.now().toULong())
        a.t.a.listener.silence(alert())
        a.wait(70) { a.honest() }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
        // The phone sees this one itself before it looks: the server told of it, and one alert is enough.
        a.heartbeat()
        a.clocks.elapsed += 62 * 60_000L
        a.honest()
        a.t.a.listener.silence(alert())
        a.wait(120) { a.honest() }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
    }

    /** A guardian's phone that was offline waits for what the server kept for it. */
    @Test
    fun aGuardiansOwnGapIsNotTheTeens() = runBlocking<Unit> {
        val a = phone()
        a.connect()
        a.heartbeat()
        a.stream(false)
        a.clocks.elapsed += 5 * 3_600_000L
        a.honest()
        a.family.teens.maintain()
        assertEquals(0, a.alerts(AlertKind.QUIET).size, "offline")
        a.stream(true)
        a.family.teens.maintain()
        a.heartbeat(receivedAt = a.now() - 20 * 60_000L)
        a.t.a.listener.caughtUp()
        a.wait(30) { a.honest() }
        assertEquals(0, a.alerts(AlertKind.QUIET).size, "it was heard 20 minutes before")
        a.wait(20) { a.honest() }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
        // What only waited on its way belongs to the same quiet.
        a.heartbeat(receivedAt = a.now() - 62 * 60_000L)
        a.wait(60) { a.honest() }
        assertEquals(1, a.alerts(AlertKind.QUIET).size)
    }

    /** The app stopped its stream itself, which nothing says, and opens another hours later. */
    @Test
    fun aStreamTheAppStoppedIsNoContact() = runBlocking<Unit> {
        val a = phone()
        a.connect()
        a.heartbeat()
        a.t.a.connection = null
        a.clocks.elapsed += 5 * 3_600_000L
        a.honest()
        a.family.teens.maintain()
        a.stream(true)
        a.family.teens.maintain()
        assertEquals(0, a.alerts(AlertKind.QUIET).size)
        a.heartbeat(receivedAt = a.now() - 20 * 60_000L)
        a.wait(30) { a.honest() }
        assertEquals(0, a.alerts(AlertKind.QUIET).size)
    }

    /** A teen's phone that talks but sends no position, on a server that says it got everything at one time. */
    @Test
    fun noPositionIsToldOnAHeldClock() = runBlocking<Unit> {
        val a = phone()
        a.connect()
        a.position()
        a.wait(60) {
            a.held()
            a.heartbeat()
        }
        assertEquals(0, a.alerts(AlertKind.QUIET).size)
        a.wait(30) {
            a.held()
            a.heartbeat()
        }
        assertEquals(listOf("sends no position"), a.alerts(AlertKind.QUIET).map { it.title.substringAfter("phone ") })
    }

    // ---- safe walks ----

    private suspend fun Phone.walk(state: String, minutes: Int = 0, id: Byte = 1) = hears(
        "t" to Json.Str("walk"),
        "id" to Json.Str(Base64Url.encode(ByteArray(8) { id })),
        "state" to Json.Str(state),
        *(if (state == "start") arrayOf("until" to Json.Num(now() + minutes * 60_000L)) else emptyArray()),
    )

    @Test
    fun aLateWalkIsToldOnAHeldClock() = runBlocking<Unit> {
        val a = phone()
        a.walk("start", 30)
        a.wait(30) { a.held() }
        assertEquals(0, a.alerts(AlertKind.WALK_LATE).size)
        a.wait(10) { a.held() }
        assertEquals(1, a.alerts(AlertKind.WALK_LATE).size)
        assertTrue(a.family.ui.value.walks.single().late)
        a.walk("end")
        // One with more time, across a restart: the wall clock counts, ten minutes less.
        a.walk("start", 30, id = 2)
        a.wait(20) { a.held() }
        a.walk("start", 40, id = 2)
        a.wait(20) { a.held() }
        a.restart()
        a.wait(20) { a.held() }
        assertEquals(0, a.alerts(AlertKind.WALK_LATE).size)
        a.wait(20) { a.held() }
        assertEquals(1, a.alerts(AlertKind.WALK_LATE).size)
        a.wait(13 * 60, step = 60) { a.held() }
        assertEquals(1, a.alerts(AlertKind.WALK_LATE).size)
        a.family.refresh()
        assertEquals(0, a.family.ui.value.walks.size, "over")
    }

    @Test
    fun thePersonsOwnWalkEndsOnAHeldClock() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.family.walks.start(30, null, null))
        a.wait(20) { a.held() }
        assertEquals(0, a.alerts(AlertKind.WALK_CHECK).size)
        a.wait(20) { a.held() }
        assertEquals(1, a.alerts(AlertKind.WALK_CHECK).size)
        assertTrue(a.family.walks.sharingExactly(a.family.moment()), "until the person says so, or 12 hours")
        a.clocks.elapsed += 12 * 3_600_000L
        a.held()
        assertFalse(a.family.walks.sharingExactly(a.family.moment()))
        a.family.checkDeadlines()
        a.family.refresh()
        assertNull(a.family.ui.value.myWalk)
    }

    /** A server whose clock was ahead signs the right time: the phone's own count goes by that from then on, and tells no one too early. */
    @Test
    fun aClockSetRightMakesNoWalkLate() = runBlocking<Unit> {
        val a = phone()
        a.t.server.skew = 20 * 60_000L
        a.t.a.login()
        a.walk("start", 30)
        a.t.server.skew = 0
        a.t.a.login()
        a.family.mendTimes()
        a.wait(30) { a.honest() }
        assertEquals(0, a.alerts(AlertKind.WALK_LATE).size)
        a.wait(10) { a.honest() }
        assertEquals(1, a.alerts(AlertKind.WALK_LATE).size)
    }

    // ---- "not there by" checks ----

    private fun minuteOfDay(ms: Long): Int = (ms.mod(86_400_000L) / 60_000L).toInt()

    private suspend fun Phone.check(inMinutes: Int) {
        val place = assertNotNull(family.places.add("School", LAT, LON, 150))
        assertTrue(family.arrivalChecks.add(t.b.accountId, place.id, 127, minuteOfDay(now() + inMinutes * 60_000L), "UTC"))
    }

    @Test
    fun aCheckFallsDueEachDayOnAHeldClock() = runBlocking<Unit> {
        val a = phone()
        a.check(60)
        for (day in 1..3) {
            a.wait(50) { a.held() }
            assertEquals(day - 1, a.alerts(AlertKind.NOT_THERE).size, "day $day")
            a.wait(20) { a.held() }
            assertEquals(day, a.alerts(AlertKind.NOT_THERE).size, "day $day")
            a.wait(24 * 60 - 70) { a.held() }
        }
        // The server's clock goes on: today's comes once more, by trusted time, and then once a day.
        a.restart()
        a.honest()
        a.t.a.login()
        a.wait(50) { a.honest() }
        val before = a.alerts(AlertKind.NOT_THERE).size
        a.wait(20) { a.honest() }
        assertEquals(before + 1, a.alerts(AlertKind.NOT_THERE).size)
        a.wait(24 * 60) { a.honest() }
        assertEquals(before + 2, a.alerts(AlertKind.NOT_THERE).size)
    }

    /** Word from before the last day says nothing of now, though the held clock calls it fresh. */
    @Test
    fun oldWordDoesNotAnswerACheckOnAHeldClock() = runBlocking<Unit> {
        val a = phone()
        a.check(60)
        a.position()
        a.wait(70) { a.held() }
        assertEquals(0, a.alerts(AlertKind.NOT_THERE).size, "there")
        a.wait(24 * 60) { a.held() }
        assertEquals(1, a.alerts(AlertKind.NOT_THERE).size, "nothing since yesterday")
    }

    /** The person sets their clock ahead: what that brings too early, or too late to tell, still comes at its time. */
    @Test
    fun aClockSetAheadLosesNoCheck() = runBlocking<Unit> {
        for (ahead in listOf(2, 5)) {
            val a = phone()
            a.check(60)
            a.clocks.wallOff = ahead * 3_600_000L
            a.wait(50) { a.honest() }
            val early = a.alerts(AlertKind.NOT_THERE).size
            assertEquals(if (ahead == 2) 1 else 0, early)
            a.wait(20) { a.honest() }
            assertEquals(early + 1, a.alerts(AlertKind.NOT_THERE).size)
            a.wait(3 * 24 * 60, step = 30) { a.honest() }
            assertEquals(early + 4, a.alerts(AlertKind.NOT_THERE).size, "once a day from then on")
        }
    }

    // ---- repair mode ----

    /** A server may say that it is in repair mode for good: it explains older places for 72 hours, and not again for a month. */
    @Test
    fun repairModeExplainsOlderPlacesForThreeDays() = runBlocking<Unit> {
        val a = phone()
        val place = assertNotNull(a.family.places.add("School", LAT, LON, 150))
        assertNotNull(a.family.places.change(place, "Old school", LAT, LON, 150))
        val old = a.t.server.objects.first()
        assertEquals(2, a.t.server.objects.size)
        val now = a.now().toULong()
        val info = ServerInfo.sign(p, a.t.server.signingKey, TEST_URL, now, now + 86_400_000UL * 365UL)
        var repair = true
        a.t.server.before = { path, request ->
            when {
                path == "/.well-known/kinfold" -> HttpResponse(
                    200, emptyMap(),
                    """{"server_info":"${Base64Url.encode(info.encode())}","api":{"min":1,"max":1},"features":[],"repair":$repair}""".encodeToByteArray(),
                )
                path.endsWith("/objects/${Base64Url.encode(StoredObject.parse(old).objectId.toByteArray())}") -> HttpResponse(200, emptyMap(), old)
                path.contains("/objects") && request.method == "GET" -> HttpResponse(200, mapOf("Kinfold-Cursor" to "x"), frames(old))
                path.contains("/objects") -> HttpResponse(200, emptyMap(), """{"rev":2}""".encodeToByteArray())
                else -> null
            }
        }
        suspend fun told(): Int {
            a.honest()
            a.t.a.checkServer()
            a.t.a.syncObjects(a.t.circle)
            return a.alerts(AlertKind.PLACE_TROUBLE).size
        }
        val hour = 3_600_000L
        assertEquals(0, told())
        a.clocks.elapsed = 71 * hour
        assertEquals(0, told())
        a.clocks.elapsed = 73 * hour
        assertEquals(1, told())
        // Off and on again gains the server nothing.
        repair = false
        a.t.a.checkServer()
        repair = true
        a.clocks.elapsed = 100 * hour
        assertEquals(2, told())
        // A month after the first, it may have been restored again.
        a.clocks.elapsed = 31 * 24 * hour
        assertEquals(2, told())
        a.clocks.elapsed += 73 * hour
        assertEquals(3, told())
    }
}
