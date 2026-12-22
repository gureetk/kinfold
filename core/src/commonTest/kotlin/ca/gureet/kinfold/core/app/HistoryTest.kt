// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The history each phone keeps of the family's positions, and the timeline made of a day of it. */
class HistoryTest {
    private val day = History.DAY_MS
    private val start = 20_000L * day + 8 * 3_600_000L

    /** Two accounts, as the history names them: their IDs in hex. */
    private val A = "0a".repeat(16)
    private val B = "0b".repeat(16)

    private fun p(ts: Long, lat: Long = 491_000_000, lon: Long = -1_231_000_000, acc: Long = 10, approx: Boolean = false) = Point(ts, lat, lon, acc, approx)

    @Test
    fun keepsPointsInOrderOncePerTime() = blocking {
        var t = start
        val storage = MemoryStorage()
        val h = History(storage) { t }
        h.add(A, listOf(p(start - 60_000), p(start - 180_000), p(start - 120_000)))
        h.add(A, listOf(p(start - 120_000, lat = 1)))
        assertEquals(listOf(start - 180_000, start - 120_000, start - 60_000), h.points(A, 0, Long.MAX_VALUE).map { it.ts })
        assertEquals(491_000_000, h.points(A, 0, Long.MAX_VALUE)[1].latE7, "the first point at a time stays")
        assertEquals(emptyList(), h.points(B, 0, Long.MAX_VALUE))

        // Nothing is written until half a minute has passed, or the history is flushed.
        assertEquals(null, storage.read(History.nameOf(A, start / day)))
        t += History.SAVE_EVERY_MS
        h.add(A, listOf(p(t)))
        val again = History(storage) { t }
        assertEquals(4, again.points(A, 0, Long.MAX_VALUE).size)
        assertEquals(listOf(start / day), again.daysWith(A))
    }

    @Test
    fun dropsPointsFromTheFutureAndBeforeTheLongestHistory() = blocking {
        val h = History(MemoryStorage()) { start }
        h.add(A, listOf(p(start + 11 * 60_000), p(start - 31 * day), p(start + 60_000), p(start - 29 * day)))
        assertEquals(listOf(start - 29 * day, start + 60_000), h.points(A, 0, Long.MAX_VALUE).map { it.ts })
    }

    @Test
    fun splitsDaysAndReadsAcrossThem() = blocking {
        val storage = MemoryStorage()
        val h = History(storage) { start + 2 * day }
        val ts = listOf(start - day, start - 1, start, start + day + 5)
        h.add(A, ts.map { p(it) })
        h.flush()
        assertEquals(listOf(start / day - 1, start / day, start / day + 1), h.daysWith(A))
        assertEquals(listOf(start - 1, start), h.points(A, start - 1, start + 1).map { it.ts })
        assertEquals(ts, History(storage) { start + 2 * day }.points(A, 0, Long.MAX_VALUE).map { it.ts })
    }

    /** A day someone looked at is read again after a while, and one that gets points stays in memory. */
    @Test
    fun daysNobodyUsesLeaveTheMemory() = blocking {
        var t = start
        val reads = ArrayList<String>()
        val under = MemoryStorage()
        val storage = object : Storage by under {
            override fun read(name: String): ByteArray? = under.read(name).also { reads.add(name) }
        }
        val h = History(storage) { t }
        h.add(A, listOf(p(start - 3 * day), p(start)))
        h.flush()
        val old = History.nameOf(A, start / day - 3)
        reads.clear()
        assertEquals(1, h.points(A, start - 3 * day, start - 3 * day + 1).size)
        assertTrue(old !in reads, "just written, it is still there")
        repeat(40) {
            t += 30_000
            h.add(A, listOf(p(t)))
        }
        reads.clear()
        assertEquals(1, h.points(A, start - 3 * day, start - 3 * day + 1).size)
        assertTrue(old in reads, "twenty minutes later it isn't")
        assertEquals(41, h.points(A, start, Long.MAX_VALUE).size)
    }

    @Test
    fun mergesWhatAnotherProcessWrote() = blocking {
        val storage = MemoryStorage()
        val app = History(storage) { start }
        val extension = History(storage) { start }
        app.add(A, listOf(p(start - 3_000)))
        extension.add(A, listOf(p(start - 2_000)))
        extension.flush()
        app.add(A, listOf(p(start - 1_000)))
        app.flush()
        assertEquals(listOf(start - 3_000, start - 2_000, start - 1_000), History(storage) { start }.points(A, 0, Long.MAX_VALUE).map { it.ts })
        extension.reload()
        assertEquals(3, extension.points(A, 0, Long.MAX_VALUE).size)
    }

    @Test
    fun forgetsOldDays() = blocking {
        var t = start
        val storage = MemoryStorage()
        val h = History(storage) { t }
        h.add(A, (0..9).map { p(start - it * day) })
        h.add(B, (0..9).map { p(start - it * day) })
        h.flush()
        t = start + day / 2
        assertEquals(10 - 3 + 10 - 8, h.prune { if (it == A) 2 else 7 })
        assertEquals(3, h.daysWith(A).size, "the limit's day stays whole")
        assertEquals(8, h.daysWith(B).size)
        assertEquals(null, storage.read(History.nameOf(A, start / day - 5)))
        h.forget(B)
        assertEquals(emptyList(), h.daysWith(B))
        assertEquals(3, History(storage) { t }.daysWith(A).size)
    }

    @Test
    fun survivesADamagedEnd() {
        val data = History.encodeDay(listOf(p(1), p(2)))
        assertEquals(listOf(1L, 2L), History.decodeDay(data + byteArrayOf(1, 2, 3))?.map { it.ts })
        assertEquals(listOf(Point(5, -900_000_000, -1_800_000_000, 3_000, true)), History.decodeDay(History.encodeDay(listOf(Point(5, -900_000_000, -1_800_000_000, 3_000, true)))))
        assertEquals(null, History.decodeDay(byteArrayOf(9)))
    }

    // ---- the timeline ----

    /** A point [m] metres north of the first place, [min] minutes into the day. */
    private fun at(min: Int, m: Long = 0, acc: Long = 10) = p(start + min * 60_000L, lat = 491_000_000 + m * 90, acc = acc)

    @Test
    fun aDayIsStaysAndMoves() {
        val points = (0..20).map { at(it) } + // home for 20 minutes
            (21..30).map { at(it, (it - 20) * 300L) } + // 3 km north in 10 minutes
            (31..60).map { at(it, 3_000 + (it % 3) * 20L) } // school, 20 m of drift
        val segments = Timeline.of(points)
        assertEquals(listOf("Stay", "Move", "Stay"), segments.map { it::class.simpleName })
        val (home, move, school) = segments
        home as Stay
        move as Move
        school as Stay
        assertEquals(start to start + 20 * 60_000L, home.from to home.to)
        assertEquals(home.to, move.from)
        assertEquals(school.from, move.to)
        assertTrue(move.distanceM in 2_900..3_100, "${move.distanceM}")
        assertTrue(distanceM(school.latE7, school.lonE7, at(0, 3_020).latE7, at(0).lonE7) < 30)
        assertTrue(school.radiusM < 40)
    }

    @Test
    fun aShortStopIsPartOfTheMove() {
        val points = (0..10).map { at(it) } + (11..13).map { at(it, 1_000) } + (14..30).map { at(it, 2_000) }
        assertEquals(listOf("Stay", "Move", "Stay"), Timeline.of(points).map { it::class.simpleName })
    }

    @Test
    fun aGapAtOnePlaceIsOneStayAndStrayFixesAreLeftOut() {
        val points = (0..10).map { at(it) } + at(11, 2_000, acc = 900) + (40..50).map { at(it, 30) }
        val segments = Timeline.of(points)
        assertEquals(1, segments.size)
        assertEquals(start to start + 50 * 60_000L, segments[0].from to segments[0].to)
    }

    @Test
    fun approximatePointsStayInTheirCell() {
        val cell = { min: Int, lat: Long -> p(start + min * 60_000L, lat = lat, acc = 2_000, approx = true) }
        val points = listOf(cell(0, 491_000_000), cell(15, 491_000_000), cell(30, 491_200_000), cell(45, 491_200_000), cell(60, 491_200_000))
        val segments = Timeline.of(points)
        assertEquals(listOf("Stay", "Move", "Stay"), segments.map { it::class.simpleName })
        assertTrue((segments[0] as Stay).approx)
    }

    @Test
    fun namesEachDayByTheAccountInHex() = blocking {
        val h = History(MemoryStorage()) { start }
        assertFailsWith<IllegalArgumentException> { h.add("AAAA_w", listOf(p(start))) }
        assertFailsWith<IllegalArgumentException> { h.add("abc", listOf(p(start))) }
        h.add(A, listOf(p(start)))
        assertEquals("app-hist-$A-${start / day}", History.nameOf(A, start / day))
        assertTrue(History.nameOf(A, start / day).length <= 80)
    }

    // ---- in the family ----

    private class Host(override val storage: Storage = MemoryStorage()) : FamilyHost {
        var t = 1_800_000_000_000UL

        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = t

        override fun timeOfDay(ms: Long): String = "noon"
    }

    @Test
    fun theFamilyKeepsWhatArrivesForTheDaysChosen() = blocking {
        val host = Host()
        val family = Family(host)
        val alice = Bytes.of(ByteArray(16) { 2 })
        val device = Device(Bytes.of(ByteArray(16) { 3 }), alice, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, alice)
        val t = host.t.toLong()
        var seq = 0UL
        suspend fun deliver(vararg fields: Pair<String, Json>) =
            family.onDelivery(Delivery(Bytes.of(ByteArray(16) { 1 }), device, 0, Json.Obj(linkedMapOf(*fields)), host.t, ++seq, host.t, host.t), sharing = false)
        fun pos(ts: Long, lat: Long) = arrayOf("ts" to Json.Num(ts), "lat" to Json.Num(lat), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10))
        fun prev(ts: Long, lat: Long) = Json.Arr(listOf(Json.Num(ts), Json.Num(lat), Json.Num(-1_231_000_000), Json.Num(12)))

        // A `loc` with its earlier fixes, an older one that fills in, a check-in and an SOS.
        deliver("t" to Json.Str("loc"), *pos(t - 60_000, 491_000_300), "prec" to Json.Str("exact"), "prev" to Json.Arr(listOf(prev(t - 120_000, 491_000_100), prev(t - 90_000, 491_000_200))))
        deliver("t" to Json.Str("loc"), *pos(t - 150_000, 491_000_000), "prec" to Json.Str("exact"))
        deliver("t" to Json.Str("checkin"), *pos(t - 30_000, 491_000_400))
        deliver("t" to Json.Str("sos"), "state" to Json.Str("start"), *pos(t - 10_000, 491_000_500))
        deliver("t" to Json.Str("loc"), *pos(t - 5_000, 491_000_000), "prec" to Json.Str("approx"))
        val points = family.history(alice, 0, Long.MAX_VALUE)
        assertEquals(listOf(-150_000L, -120_000, -90_000, -60_000, -30_000, -10_000, -5_000), points.map { it.ts - t })
        assertEquals(listOf(false, false, false, false, false, false, true), points.map { it.approx })
        assertEquals(1, family.timeline(alice, 0, Long.MAX_VALUE).size)

        // Fewer days: what is older goes, from the history and from the phone.
        host.t += 3UL * History.DAY_MS.toULong()
        deliver("t" to Json.Str("loc"), *pos(host.t.toLong(), 491_000_000), "prec" to Json.Str("exact"))
        assertEquals(8, family.history(alice, 0, Long.MAX_VALUE).size)
        assertTrue(family.setHistoryDays(2))
        assertEquals(2, family.ui.value.historyDays)
        assertEquals(1, family.history(alice, 0, Long.MAX_VALUE).size)
        family.flush()
        assertEquals(null, host.storage.read(History.nameOf(alice.hex, (t - 60_000) / History.DAY_MS)))

        // The choice is kept.
        assertEquals(2, Family(host).ui.value.historyDays)
    }
}
