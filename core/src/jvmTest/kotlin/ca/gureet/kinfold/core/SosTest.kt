// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.crypto.Primitives
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * An SOS reaches the family whatever the phone did before it, and so does its end (PROTOCOL.md
 * §8.2 *SOS*), when the server refuses uploads or wake-ups (API.md §3) and when the phone has no
 * connection. The server here is one in memory whose limits the test sets, and time is the test's.
 */
class SosTest {
    private val p = Primitives(platformCrypto())
    private val school = 492_827_000L

    private var server: LyingServer? = null

    /** How far time is ahead of the computer's. */
    private var ahead = 0L
        set(ms) {
            field = ms
            server?.skew = ms
        }

    /** The uploads the server refused. */
    private var refused = 0

    private suspend fun phone(): FamilyPhone = FamilyPhone(p, two(p, monotonic = { System.nanoTime() / 1_000_000 + ahead })).also {
        server = it.t.server
        it.t.a.login()
    }

    /** Refuses the uploads [which] says for [forS] seconds from now on, as the server does past a limit. */
    private fun FamilyPhone.refuses(forS: Long, which: (HttpRequest) -> Boolean) {
        val until = now() + forS * 1000
        t.server.before = { path, request ->
            val left = (until - now() + 999) / 1000
            if (left > 0 && path.endsWith("/envelopes") && which(request)) {
                refused++
                HttpResponse(429, mapOf("Retry-After" to left.toString()), """{"error":"rate_limited"}""".encodeToByteArray())
            } else {
                null
            }
        }
    }

    private fun wakes(r: HttpRequest) = r.headers["Kinfold-Wake"] == Wake.NOTIFY.header

    /** No upload leaves the phone, which knows that. */
    private fun FamilyPhone.offline() {
        t.server.before = { path, _ -> if (path.endsWith("/envelopes")) throw TransportException("no connection", unsent = true) else null }
    }

    /** The server takes uploads, and their answers get lost. */
    private fun FamilyPhone.losesAnswers() {
        t.server.before = { path, request ->
            if (path.endsWith("/envelopes")) {
                t.server.uploads.add(request.body!!)
                throw TransportException("no answer in time")
            }
            null
        }
    }

    private fun FamilyPhone.online() {
        t.server.before = { _, _ -> null }
    }

    private suspend fun until(what: String, yes: suspend () -> Boolean) = try {
        withTimeout(10_000) { while (!yes()) delay(10) }
    } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
        throw AssertionError("not in 10 seconds: $what")
    }

    /** [seconds] of an SOS with a fix every five. */
    private suspend fun FamilyPhone.fixes(seconds: Int) = repeat(seconds / 5) {
        ahead += 5_000
        family.sosFix(at(school + it))
    }

    private suspend fun FamilyPhone.states(from: Int = 0) = sosSent(from).map { it.first.removePrefix("sos ") }

    @Test
    fun itGoesUpPastTheHoursWakeUps() = runBlocking<Unit> {
        val a = phone()
        a.refuses(600, ::wakes)
        assertTrue(a.family.startSos(a.at(school)), "the family has it")
        assertEquals(listOf("start"), a.states())
        assertTrue(a.family.ui.value.mySosUnwoken, "the person is told that phones that are asleep didn't ring")
        assertEquals(1, refused)
        // It doesn't ask again before the server said it could, since each try counts against the phone.
        a.fixes(580)
        assertEquals(1, refused)
        assertTrue(a.states().size > 30, "and its position goes on going up")
        var woke = 0
        a.t.server.before = { path, r -> null.also { if (path.endsWith("/envelopes") && wakes(r)) woke++ } }
        a.fixes(60)
        assertEquals(1, woke, "then it asks once more")
        assertFalse(a.family.ui.value.mySosUnwoken)
        assertTrue(a.family.endSos())
        assertEquals("cancel", a.states().last())
    }

    /** What went up of an SOS: its state, and where it said the person was. */
    private suspend fun FamilyPhone.told() = sosSent().map { (what, p) -> what.removePrefix("sos ") to p.long("lat") }

    /** Nobody waits for a position: the start goes without one, and the first follows as soon as there is one, not at the next turn. */
    @Test
    fun itStartsWithoutAPosition() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.family.startSos(null))
        assertEquals(listOf<Pair<String, Long?>>("start" to null), a.told())
        assertEquals(setOf("t", "ts", "state"), a.sosSent().single().second.fields.keys)
        assertTrue(a.family.ui.value.mySosNoPlace)
        ahead += 1_000
        assertTrue(a.family.sosFix(a.at(school)))
        assertFalse(a.family.ui.value.mySosNoPlace)
        ahead += 1_000
        assertFalse(a.family.sosFix(a.at(school + 1)), "the ones after it take their turns")
        ahead += Family.SOS_EVERY_MS
        assertTrue(a.family.sosFix(a.at(school + 2)))
        assertEquals(listOf("start" to null, "update" to school, "update" to school + 2), a.told())
        assertEquals(1, a.sent().count { it.first == "sos start" })
    }

    /** One that says where the person was an hour ago is followed by where they are as soon as the phone knows, one that is a few seconds old isn't. */
    @Test
    fun theFirstNewPositionDoesntWaitItsTurn() = runBlocking<Unit> {
        for (ageMs in listOf(3_600_000L, 5_000L)) {
            val a = phone()
            assertTrue(a.family.startSos(a.at(school, a.now() - ageMs)))
            ahead += 1_000
            assertEquals(ageMs > 60_000, a.family.sosFix(a.at(school + 1)))
            a.family.endSos()
        }
    }

    /** The newest position the app took itself is better than an older one of the phone's, or none. */
    @Test
    fun itStartsWithTheLastPositionTheAppTook() = runBlocking<Unit> {
        val a = phone()
        a.family.mine(a.at(school, a.now() - 600_000))
        a.family.refresh()
        assertTrue(a.family.startSos(a.at(1, a.now() - 3_600_000)))
        assertTrue(a.family.endSos())
        assertTrue(a.family.startSos(null))
        assertEquals(listOf("start" to school, "cancel" to school, "start" to school), a.told())
    }

    /** A position that comes while the start is on its way doesn't start the SOS twice, and goes right after it. */
    @Test
    fun aPositionWhileTheStartIsOnItsWay() = runBlocking<Unit> {
        val a = phone()
        var once = true
        a.t.server.before = { path, _ ->
            if (path.endsWith("/envelopes") && once) {
                once = false
                assertFalse(runBlocking { a.family.sosFix(a.at(school)) })
            }
            null
        }
        assertTrue(a.family.startSos(null))
        assertEquals(listOf("start" to null, "update" to school), a.told())
    }

    /** The app hears when its SOS starts and when it is over, by its person or because the family is gone. */
    @Test
    fun theAppHearsWhenItStartsAndWhenItIsOver() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.family.startSos(null))
        assertTrue(a.family.endSos())
        assertEquals(listOf(true, false), a.hooks.sos)
        a.family.remove(a.t.b.accountId)
        assertTrue(a.family.startSos(a.at(school)))
        a.family.leave()
        assertEquals(listOf(true, false, true, false), a.hooks.sos)
        assertFalse(a.family.sosOn())
    }

    @Test
    fun itKeepsTryingWhileTheServerTakesNothing() = runBlocking<Unit> {
        val a = phone()
        a.refuses(300) { true }
        assertFalse(a.family.startSos(a.at(school)))
        assertFalse(a.family.ui.value.mySosSent)
        a.fixes(290)
        assertTrue(refused in 10..22, "about every 15 seconds, and one request each time: $refused")
        assertEquals(emptyList(), a.states())
        a.fixes(30)
        assertEquals("start", a.states().first())
        assertTrue(a.family.ui.value.mySosSent)
    }

    /** A phone that lies still gets no fix: its rounds send the start again. */
    @Test
    fun aStartThatFailedGoesWithoutANewPosition() = runBlocking<Unit> {
        val a = phone()
        a.offline()
        assertFalse(a.family.startSos(a.at(school)))
        a.online()
        a.family.checkDeadlines()
        assertEquals(listOf("start"), a.states())
        assertTrue(a.family.ui.value.mySosSent)
    }

    @Test
    fun anEndWithoutAConnectionGoesLater() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.family.startSos(a.at(school)))
        a.offline()
        assertFalse(a.family.endSos())
        assertEquals(null, a.family.ui.value.mySos)
        assertTrue(a.family.ui.value.mySosEndOwed)
        val ended = a.now()
        // The app is stopped and started again before there is a connection.
        ahead += 3_600_000
        val again = a.startedAgain()
        again.family.refresh()
        assertTrue(again.family.ui.value.mySosEndOwed)
        again.online()
        again.family.checkDeadlines()
        val (what, end) = again.sosSent().last()
        assertEquals("sos cancel", what)
        assertTrue(end.long("ts")!! <= ended, "it keeps the time the SOS ended at")
        assertFalse(again.family.ui.value.mySosEndOwed)
        again.family.checkDeadlines()
        assertEquals(listOf("start", "cancel"), again.states(), "once")
    }

    /** Every upload shows that the server is there again, a heartbeat's too. */
    @Test
    fun anOwedEndGoesRightAfterAnotherUpload() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.family.startSos(a.at(school)))
        a.offline()
        assertFalse(a.family.endSos())
        a.online()
        a.t.a.send(a.t.circle, Payloads.heartbeat(a.t.a.clock.now(), emptyList()))
        until("the end goes") { a.states().last() == "cancel" }
    }

    @Test
    fun nothingGoesForAnSosThatNeverLeftThePhone() = runBlocking<Unit> {
        val a = phone()
        a.offline()
        assertFalse(a.family.startSos(a.at(school)))
        assertTrue(a.family.endSos(), "there is nothing to tell")
        a.online()
        a.family.checkDeadlines()
        assertEquals(emptyList(), a.states())
        assertFalse(a.family.ui.value.mySosEndOwed)
    }

    /** The family may have a start whose answer got lost, and so has to hear of its end. */
    @Test
    fun aStartWhoseAnswerGotLostIsEndedToo() = runBlocking<Unit> {
        val a = phone()
        a.losesAnswers()
        assertFalse(a.family.startSos(a.at(school)))
        assertFalse(a.family.ui.value.mySosSent)
        assertFalse(a.family.endSos())
        a.online()
        a.family.checkDeadlines()
        assertEquals("cancel", a.states().last())
    }

    /** The end still owed for one SOS doesn't end the next. */
    @Test
    fun aNewSosTakesThePlaceOfAnOwedEnd() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.family.startSos(a.at(school)))
        a.offline()
        assertFalse(a.family.endSos())
        assertFalse(a.family.startSos(a.at(school)))
        assertFalse(a.family.ui.value.mySosEndOwed)
        // To the family the first still goes on, so the second's end is news to them though its start never went.
        assertFalse(a.family.endSos())
        assertFalse(a.family.startSos(a.at(school)))
        a.online()
        a.family.checkDeadlines()
        assertEquals(listOf("start", "start"), a.states())
        assertTrue(a.family.sosOn())
        assertTrue(a.family.endSos())
        assertEquals(listOf("start", "start", "cancel"), a.states())
    }

    /** By then no phone shows the SOS any more. */
    @Test
    fun anOwedEndLapses() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.family.startSos(a.at(school)))
        a.offline()
        assertFalse(a.family.endSos())
        ahead += Family.SOS_LASTS_MS + 60_000
        a.online()
        a.family.checkDeadlines()
        assertEquals(listOf("start"), a.states())
        a.family.refresh()
        assertFalse(a.family.ui.value.mySosEndOwed)
    }

    /** Forty arrivals and messages leave wake-ups for an SOS, which the server gives at most sixty of an hour. */
    @Test
    fun theOrdinaryLeavesWakeUpsForAnSos() = runBlocking<Unit> {
        val a = phone()
        var woke = 0
        a.t.server.before = { path, r -> null.also { if (path.endsWith("/envelopes") && wakes(r)) woke++ } }
        repeat(70) { assertTrue(a.family.chat.send("message $it")) }
        // Some of the hour's forty for this went as the circle was made.
        assertTrue(woke in 35..40, "$woke")
        assertEquals(70, a.sent().count { it.first == "chat" }, "the others went without")
        val before = woke
        assertTrue(a.family.startSos(a.at(school)))
        assertEquals(before + 1, woke)
        assertFalse(a.family.ui.value.mySosUnwoken)
    }

    /** What the phone does by itself just as an SOS starts doesn't take the start's turn: the person would hear that it failed. */
    @Test
    fun theStartIsNotTakenOverByTheBackground() = runBlocking<Unit> {
        val a = phone()
        a.host.meanwhile { withTimeoutOrNull(2_000) { a.family.catchUp() } }
        assertTrue(a.family.startSos(a.at(school)))
        assertEquals(listOf("start"), a.states())
        // One that fails is tried again from the background, as ever.
        assertTrue(a.family.endSos())
        a.offline()
        assertFalse(a.family.startSos(a.at(school)))
        a.online()
        a.family.catchUp()
        assertEquals(listOf("start", "cancel", "start"), a.states())
    }
}
