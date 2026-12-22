// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.app.LinkEnd
import ca.gureet.kinfold.core.app.LinkWords
import ca.gureet.kinfold.core.app.Seen
import ca.gureet.kinfold.core.app.SharedLink
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Shares
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.createShare
import ca.gureet.kinfold.core.client.endShare
import ca.gureet.kinfold.core.client.finishShares
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.postShare
import ca.gureet.kinfold.core.client.shares
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A share link ends when its person says and when its time is up by any of the phone's own clocks
 * (PROTOCOL.md §12): a server that holds its clock, or won't take the end, gets nothing more. And
 * a phone that has stopped sending to its family sends its links nothing either.
 */
class LinksEndTest {
    private val p = Primitives(platformCrypto())

    private companion object {
        const val HOUR = 3_600_000L
        const val MINUTE = 60_000L
        const val LAT = 492_827_000L
        const val LON = -1_231_207_000L
    }

    private class Host(private val phone: () -> Client, override val storage: Storage) : FamilyHost {
        val logged = ArrayList<Pair<String, Map<String, Any?>>>()

        override suspend fun client(): Client = phone()

        override fun hasDevice(): Boolean = true

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            logged.add(event to fields.toMap())
        }

        override fun now(): ULong = phone().clock.now()

        override fun timeOfDay(ms: Long): String = "noon"

        fun links(state: String): Int = logged.count { it.first == "link" && it.second["state"] == state }
    }

    /** A's phone in a family of two, on a server with share links that may refuse to end one, and may hold its clock. */
    private inner class Phone {
        /** By how much the test moves the phone's own clocks, and the wall clock alone. */
        var elapsed = 0L
        var wallOff = 0L

        /** How the server answers a DELETE: null for no answer at all. */
        var ending: Int? = 204
        var making = 201
        var deletes = 0

        /** The links open on the server, and how many updates it got. */
        val open = LinkedHashSet<String>()
        var updates = 0

        /** The server's clock goes on as the phone's does, unless it holds it. */
        var holds = false

        lateinit var t: Two
        lateinit var c: Client
        lateinit var host: Host
        lateinit var family: Family

        suspend fun start(): Phone {
            t = two(p, wall = { wall() }, monotonic = { mono() })
            t.server.before = ::answer
            c = t.a
            host = Host({ c }, t.storage)
            family = Family(host)
            c.login()
            return this
        }

        private fun wall() = System.currentTimeMillis() + elapsed + wallOff

        private fun mono() = System.nanoTime() / 1_000_000 + elapsed

        /** The app starts again, with nothing but its files; [reboot] sets the monotonic clock back too. */
        suspend fun restart(reboot: Boolean = false) {
            val off = if (reboot) mono() - 5_000 else 0L
            c = assertNotNull(Client.load(p, t.server, t.storage, monotonic = { mono() - off }, wall = { wall() }))
            host = Host({ c }, t.storage)
            family = Family(host)
        }

        private fun answer(path: String, request: HttpRequest): HttpResponse? {
            if (!path.startsWith("/v1/shares")) return null
            fun say(status: Int, body: String = "") = HttpResponse(status, mapOf("Kinfold-Time" to (System.currentTimeMillis() + t.server.skew).toString()), body.encodeToByteArray())
            val id = path.removePrefix("/v1/shares").trim('/').substringBefore('/')
            return when {
                request.method == "DELETE" -> {
                    deletes++
                    val status = ending ?: throw TransportException("no answer")
                    if (status in listOf(204, 404, 410)) open.remove(id)
                    if (status == 204) say(204) else say(status, """{"error":"internal"}""")
                }
                path.endsWith("/updates") -> if (id in open) say(204).also { updates++ } else say(410, """{"error":"gone"}""")
                request.method == "GET" -> if (id in open) say(200, """{"expires_at":${t.server.skew + System.currentTimeMillis() + HOUR},"views":0}""") else say(410, """{"error":"gone"}""")
                making == 201 -> {
                    open.add(Json.parseObject(request.body!!, Json.Limits.MESSAGE)!!.string("link_id")!!)
                    say(201, "{}")
                }
                else -> say(making, """{"error":"internal"}""")
            }
        }

        /** [ms] go by. */
        suspend fun wait(ms: Long) {
            elapsed += ms
            if (!holds) t.server.skew += ms
            c.login() // the time the server signs now
        }

        /** The phone takes a fix, which each open link gets. How many updates the server took. */
        suspend fun fix(): Int {
            val before = updates
            val ts = c.clock.now().toLong()
            elapsed += Shares.EVERY_MS // so that no test waits for a link's turn
            if (!holds) t.server.skew += Shares.EVERY_MS
            family.linkFix(Seen(ts, LAT, LON, 5L, null, null, null), null)
            return updates - before
        }

        suspend fun link(lastsMs: Long = HOUR): SharedLink = assertNotNull(family.createLink(lastsMs, null))
    }

    private suspend fun phone(holds: Boolean = false): Phone = Phone().also {
        it.start()
        it.holds = holds
    }

    // ---- its time is up ----

    @Test
    fun aLinkEndsOnTimeWhateverTheServersClockSays() = runBlocking<Unit> {
        for (holds in listOf(false, true)) {
            val a = phone(holds)
            a.link()
            repeat(5) {
                a.wait(10 * MINUTE)
                assertEquals(1, a.fix(), "within its hour, holds=$holds")
            }
            a.wait(11 * MINUTE)
            repeat(3) {
                assertEquals(0, a.fix(), "after its hour, holds=$holds")
                a.wait(24 * HOUR / 3)
            }
            a.family.refresh()
            assertEquals(emptyList(), a.family.ui.value.links)
        }
    }

    /** Nor does the client post to one that its caller still holds; and the server is asked to end what it won't by itself. */
    @Test
    fun aServerThatHoldsItsClockIsAskedToEndTheLink() = runBlocking<Unit> {
        val a = phone(holds = true)
        a.link()
        val held = a.c.shares().single()
        assertTrue(a.c.postShare(held, Json.Obj(emptyMap())))
        a.wait(61 * MINUTE)
        assertFalse(a.c.postShare(held, Json.Obj(emptyMap())))
        assertEquals(1, a.updates)
        assertEquals(1, a.open.size)
        a.family.maintain("test")
        assertEquals(1, a.deletes)
        assertEquals(0, a.open.size)
        a.family.maintain("test")
        assertEquals(1, a.deletes, "once it has, it isn't asked again")
        assertNull(a.t.storage.read(Names.LINKS)?.takeIf { it.size > 1 }, "and the secret is gone")
    }

    /** By the wall clock, which goes on while the phone is off, and by what had passed before. */
    @Test
    fun aRestartGivesALinkNoMoreTime() = runBlocking<Unit> {
        for (reboot in listOf(false, true)) {
            val a = phone(holds = true)
            a.link()
            a.wait(30 * MINUTE)
            assertEquals(1, a.fix())
            a.restart(reboot)
            a.wait(20 * MINUTE)
            assertEquals(1, a.fix(), "50 minutes, reboot=$reboot")
            a.restart(reboot)
            a.wait(11 * MINUTE)
            assertEquals(0, a.fix(), "61 minutes, reboot=$reboot")
        }
    }

    @Test
    fun aWallClockSetBackGivesALinkNoMoreTime() = runBlocking<Unit> {
        val a = phone(holds = true)
        a.link()
        a.wait(30 * MINUTE)
        a.wallOff = -10 * HOUR
        assertEquals(1, a.fix())
        a.wait(20 * MINUTE)
        assertEquals(1, a.fix())
        // What had passed is kept across a restart too, and counts on by the clock that was set back.
        a.restart()
        a.wait(5 * MINUTE)
        assertEquals(1, a.fix())
        a.wait(6 * MINUTE)
        assertEquals(0, a.fix())
    }

    /** One set ahead ends it early: the safe side. */
    @Test
    fun aWallClockSetAheadEndsALinkEarly() = runBlocking<Unit> {
        val a = phone()
        a.link()
        a.wait(MINUTE)
        assertEquals(1, a.fix())
        a.wallOff = HOUR
        assertEquals(0, a.fix())
        a.family.maintain("test")
        assertEquals(0, a.open.size)
    }

    /** Made while the server's clock was days ahead, and so with an end that lies days ahead once the clock is right. */
    @Test
    fun aLinkMadeAtAWrongTimeLastsNoLonger() = runBlocking<Unit> {
        val a = phone()
        a.t.server.skew = 5 * 24 * HOUR
        a.c.login()
        a.link()
        assertEquals(1, a.fix())
        a.t.server.skew = a.elapsed
        a.c.login()
        a.wait(50 * MINUTE)
        assertEquals(1, a.fix())
        a.wait(11 * MINUTE)
        assertEquals(0, a.fix())
    }

    // ---- its person ends it ----

    @Test
    fun aLinkEndsHereWhateverTheServerAnswers() = runBlocking<Unit> {
        for (answer in listOf(500, 503, null)) {
            val a = phone()
            val link = a.link()
            assertEquals(1, a.fix())
            a.ending = answer
            assertEquals(LinkEnd.HERE, a.family.endLink(link.linkId), "$answer")
            assertEquals(emptyList(), a.family.ui.value.links)
            assertEquals(0, a.host.links("ended_here"))
            assertEquals(0, a.fix(), "nothing goes to it")
            a.restart()
            assertEquals(0, a.fix(), "nor after a restart")
            a.family.maintain("test")
            assertEquals(1, a.open.size, "the server still won't")
            a.ending = 204
            a.family.maintain("test")
            assertEquals(0, a.open.size, "and then does")
            assertEquals(1, a.host.links("ended_here"))
            val asked = a.deletes
            a.family.maintain("test")
            assertEquals(asked, a.deletes)
        }
    }

    @Test
    fun aLinkTheServerHasEndedIsEnded() = runBlocking<Unit> {
        for (answer in listOf(204, 404, 410)) {
            val a = phone()
            val link = a.link()
            a.ending = answer
            assertEquals(LinkEnd.ENDED, a.family.endLink(link.linkId))
            assertEquals(1, a.host.links("ended_here"))
            assertEquals(0, a.c.finishShares())
            assertEquals(1, a.deletes, "$answer needs no second ask")
        }
    }

    /** The server isn't asked without end: a day after the link's own time it is let go. */
    @Test
    fun theAskingEnds() = runBlocking<Unit> {
        val a = phone(holds = true)
        val link = a.link()
        a.ending = 500
        a.family.endLink(link.linkId)
        a.wait(24 * HOUR)
        a.c.finishShares()
        assertEquals(2, a.deletes)
        a.wait(2 * HOUR)
        a.c.finishShares()
        assertEquals(2, a.deletes)
        assertEquals(0, a.fix())
    }

    /** A fix waits its turn, and the person ends the link meanwhile. */
    @Test
    fun aPositionThatWaitedDoesNotGoToAnEndedLink() = runBlocking<Unit> {
        val a = phone()
        a.link()
        val held = a.c.shares().single()
        a.ending = null
        assertFalse(a.c.endShare(held))
        assertFalse(a.c.postShare(held, Json.Obj(emptyMap())))
        assertEquals(0, a.updates)
        // One that ended here leaves the others be.
        a.link()
        assertEquals(1, a.fix())
    }

    /** A link the server may have made after all, for its answer was lost, is ended too. */
    @Test
    fun aLinkThatCouldNotBeMadeIsEnded() = runBlocking<Unit> {
        val a = phone()
        a.making = 500
        a.ending = 500
        assertNull(a.family.createLink(HOUR, null))
        assertEquals(emptyList(), a.c.shares())
        assertEquals(1, a.deletes)
        // And asked for again before the next, which might not fit beside it.
        a.making = 201
        a.ending = 204
        a.link()
        assertEquals(2, a.deletes)
        assertEquals(1, a.c.shares().size)
    }

    // ---- the file it was in ----

    /** `shares`, as phones kept it before: each link goes on for what is left of it, a day at most. */
    @Test
    fun linksFromBeforeGoOn() = runBlocking<Unit> {
        val a = phone(holds = true)
        val now = a.c.clock.now()
        val hour = p.random(16)
        val far = p.random(16)
        a.t.storage.write(
            Names.SHARES,
            encode {
                for ((secret, lasts) in listOf(hour to HOUR, far to 9 * 24 * HOUR)) {
                    bytes(secret)
                    u64(now)
                    u64(now + lasts.toULong())
                }
            },
        )
        a.restart()
        val links = a.c.shares()
        assertEquals(listOf(hour.toList(), far.toList()), links.map { it.secret.toByteArray().toList() })
        assertNull(a.t.storage.read(Names.SHARES))
        for (l in links) a.open.add(Base64Url.encode(l.linkId.toByteArray()))
        assertEquals(2, a.fix())
        a.wait(61 * MINUTE)
        assertEquals(1, a.fix(), "the hour is over")
        a.restart()
        a.wait(23 * HOUR)
        assertEquals(0, a.fix(), "and so is a day")
    }

    // ---- a phone that has stopped sending ----

    /** The server serves less of the family's log than the phone has verified: the family gets nothing, and neither does a link. */
    @Test
    fun aPhoneThatHasStoppedSendingFeedsNoLink() = runBlocking<Unit> {
        val a = phone()
        a.link()
        assertEquals(1, a.fix())
        val whole = a.t.storage.read(Names.log(a.t.circle))!!
        a.t.storage.write(Names.log(a.t.circle), frames(*a.c.entries(a.t.circle).take(1).toTypedArray()))
        a.t.server.serve = 1
        a.restart()
        a.c.catchUp()
        assertEquals(0, a.fix())
        assertFailsWith<ClientException> { a.c.postShare(a.c.shares().single(), Json.Obj(emptyMap())) }
        assertFailsWith<ClientException> { a.c.createShare(HOUR) }
        assertEquals(1, a.updates)
        a.family.refresh()
        assertEquals(1, a.family.ui.value.links.size, "it stays open")
        assertEquals(LinkWords.notes(stopped = true, clocksApart = false), a.family.ui.value.linkNotes)
        // The server serves the rest again.
        a.t.storage.write(Names.log(a.t.circle), whole)
        a.t.server.serve = null
        a.restart()
        a.c.catchUp()
        assertEquals(1, a.fix())
        a.family.refresh()
        assertEquals(emptyList(), a.family.ui.value.linkNotes)
    }

    @Test
    fun theLinksScreenSaysWhenTheClocksAreApart() = runBlocking<Unit> {
        val a = phone()
        a.family.refresh()
        assertEquals(emptyList(), a.family.ui.value.linkNotes)
        a.wallOff = 11 * MINUTE
        a.family.refresh()
        assertEquals(LinkWords.notes(stopped = false, clocksApart = true), a.family.ui.value.linkNotes)
        assertEquals(1, a.family.ui.value.linkNotes.size)
        assertNull(LinkWords.ended(LinkEnd.ENDED))
    }
}
