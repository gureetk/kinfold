// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.Fix
import ca.gureet.kinfold.core.app.FixDetails
import ca.gureet.kinfold.core.app.Home
import ca.gureet.kinfold.core.app.Motion
import ca.gureet.kinfold.core.app.Platform
import ca.gureet.kinfold.core.app.Seen as Position
import ca.gureet.kinfold.core.app.sendFix
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.crypto.Primitives
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * More than an hour of positions, by the test's clock, against a server with the limits it has
 * unless its operator sets others (API.md §3): it never has to refuse any, and an SOS goes up at
 * any moment of it.
 */
class HourOfPositionsTest {
    private val p = Primitives(platformCrypto())
    private var ahead = 0L

    private inner class Phone(val t: Two) : Platform, FamilyHooks {
        val motion = Motion()
        val notified = ArrayList<Alert>()

        override fun hasDevice(): Boolean = true

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun timeOfDay(ms: Long): String = "noon"

        override fun wallMs(): Long = System.currentTimeMillis()

        override fun sharing(): Boolean = true

        override fun live(forMs: Long, everyMs: Long) {
            motion.live(ahead, forMs, everyMs)
        }

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun alert(alert: Alert) {
            notified.add(alert)
        }

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {}

        val home = Home(p, t.server, MemoryStorage(), this, this).also { it.load = { t.a } }

        /** Uploads and wake-ups by the clock's minute and hour, and how many the server refused. */
        val uploads = HashMap<Long, Int>()
        val wakes = HashMap<Long, Int>()
        val hour = HashMap<Long, Int>()
        var refused = 0

        init {
            t.server.before = { path, request ->
                t.server.skew = ahead
                if (!path.endsWith("/envelopes")) {
                    null
                } else {
                    val now = home.now().toLong()
                    val u = uploads.merge(now / 60_000, 1, Int::plus)!!
                    val h = hour.merge(now / 3_600_000, 1, Int::plus)!!
                    val w = if (request.headers["Kinfold-Wake"] == Wake.NOTIFY.header) wakes.merge(now / 3_600_000, 1, Int::plus)!! else 0
                    if (u > 20 || h > 600 || w > 60) {
                        refused++
                        HttpResponse(429, mapOf("Retry-After" to "60"), """{"error":"rate_limited"}""".encodeToByteArray())
                    } else {
                        null
                    }
                }
            }
        }

        /** [minutes] of fixes, one every [everyMs], each handed on as the apps do. */
        suspend fun walkFor(minutes: Int, everyMs: Long, eachMinute: suspend () -> Unit) {
            val end = ahead + minutes * 60_000L
            var next = ahead
            while (ahead < end) {
                if (ahead >= next) {
                    next += 60_000
                    eachMinute()
                }
                ahead += everyMs
                val fix = Fix(ahead, 492_827_000 + ahead / 100, -1_231_207_000, 10, 120)
                val step = motion.add(fix)
                if (step.upload && !home.sendFix(fix, step.prev, ahead, FixDetails(null, null, null, false), "test")) motion.giveBack(fix, step.prev)
            }
        }

        suspend fun sos(): Boolean = home.family.startSos(Position(home.now().toLong(), 492_827_000, -1_231_207_000, 10, null, null, null))
    }

    private suspend fun phone(): Phone = Phone(two(p, monotonic = { System.nanoTime() / 1_000_000 + ahead })).also {
        it.t.a.login()
        it.home.loadClient()
    }

    /** Forgetting to end a safe walk mustn't use up what an SOS needs (PROTOCOL.md §8.2 *Safe walks*). */
    @Test
    fun aSafeWalkThatRunsLate() = runBlocking<Unit> {
        val a = phone()
        assertTrue(a.home.family.walks.start(1, null, null))
        // Long enough to hold a whole hour by the clock, whenever the test runs.
        a.walkFor(125, everyMs = 2_500) { a.home.family.walks.tick() }
        assertEquals(1, a.notified.count { it.kind == AlertKind.WALK_CHECK })
        assertEquals(0, a.refused)
        assertTrue(a.uploads.values.max() <= 5, "about one every 15 seconds: ${a.uploads.values.max()} in a minute")
        assertTrue(a.hour.values.max() in 200..280, "${a.hour.values.max()} in an hour")
        assertTrue(a.sos())
        assertFalse(a.home.family.ui.value.mySosUnwoken)
        assertEquals(0, a.refused)
    }

    /** Someone who looks at the family's map for an hour gets a position every five seconds at first, and fewer as the hour fills. */
    @Test
    fun someoneLooksOnForAnHour() = runBlocking<Unit> {
        val a = phone()
        a.walkFor(125, everyMs = 2_500) { a.live(120_000, Motion.LIVE_UPLOAD_MS) }
        assertEquals(0, a.refused)
        assertTrue(a.uploads.values.max() in 11..13, "${a.uploads.values.max()} in a minute")
        assertTrue(a.uploads.values.min() >= 1, "never none for a minute")
        assertTrue(a.hour.values.max() <= 500, "${a.hour.values.max()} in an hour")
        assertTrue(a.sos())
        assertEquals(0, a.refused)
        // The ones that didn't go up are in the `prev` of those that did, or still wait.
        assertTrue(a.motion.add(Fix(ahead + 5_000, 492_827_000, -1_231_207_000, 10, 120)).prev.size <= Motion.MAX_PREV)
    }
}
