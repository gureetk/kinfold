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
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Reports whose times lie ahead of now (PROTOCOL.md §8.2 *Times that lie ahead*), and the order an
 * SOS goes by (§8.2 *SOS*): neither a device that isn't its person's any more, nor a clock that was
 * wrong once, holds back what the person's phone says after it.
 */
class ReportsAheadTest {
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

    private val circle = Bytes.of(ByteArray(16) { 1 })
    private val alice = Bytes.of(ByteArray(16) { 2 })
    private val phone = device(3, DeviceKind.PHONE)
    private val tablet = device(4, DeviceKind.TABLET)
    private val key = Family.b64(alice)
    private var seq = 0L

    private fun device(id: Byte, kind: DeviceKind) = Device(Bytes.of(ByteArray(16) { id }), alice, Bytes.of(ByteArray(32)), kind, null, null, alice)

    /** An envelope from [by], sealed at [sentAt] and opened at [openedAt]. */
    private fun said(by: Device, sentAt: ULong, openedAt: ULong, vararg fields: Pair<String, Json>, seq: Long = ++this.seq) =
        Delivery(circle, by, 1, Json.Obj(linkedMapOf(*fields)), sentAt, seq.toULong(), sentAt, openedAt)

    private fun pos(ts: Long, lat: Long = 491_000_000) =
        arrayOf("ts" to Json.Num(ts), "lat" to Json.Num(lat), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10))

    private fun loc(ts: Long, lat: Long, bat: Long = 80) =
        arrayOf("t" to Json.Str("loc"), *pos(ts, lat), "prec" to Json.Str("exact"), "bat" to Json.Num(bat), "chg" to Json.Bool(false))

    private fun sos(state: String, ts: Long, lat: Long = 491_000_000) = arrayOf("t" to Json.Str("sos"), "state" to Json.Str(state), *pos(ts, lat))

    /** A family, and the titles of what it told its person. */
    private fun family(host: Host): Pair<Family, ArrayList<Alert>> {
        val f = Family(host)
        val told = ArrayList<Alert>()
        f.onAlert = { told.add(it) }
        return f to told
    }

    private val ArrayList<Alert>.kinds get() = map { it.kind }

    private suspend fun Family.hears(d: Delivery) = onDelivery(d, sharing = false)

    private val far = (1L shl 53) - 1
    private val day = 86_400_000UL

    // ---- one time far ahead ----

    @Test
    fun anEndDatedFarAheadDoesntHideTheNextSos() = blocking {
        val host = Host()
        val (f, told) = family(host)
        f.hears(said(tablet, host.t, host.t, *sos("cancel", far)))
        assertTrue(told.isEmpty())
        host.t += 30UL * day
        f.hears(said(phone, host.t, host.t, *sos("start", host.t.toLong(), 492_000_000)))
        assertEquals(listOf(AlertKind.SOS), told.kinds)
        assertEquals(492_000_000L, f.rec.sos[key]?.position?.latE7)
    }

    @Test
    fun anSosDatedFarAheadCanBeEndedFromAnotherDevice() = blocking {
        val host = Host()
        val (f, told) = family(host)
        f.hears(said(tablet, host.t, host.t, *sos("start", far)))
        assertEquals(host.t.toLong(), f.rec.sos[key]?.startedAt)
        host.t += 60_000UL
        f.hears(said(phone, host.t, host.t, *sos("cancel", host.t.toLong())))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED), told.kinds)
        assertEquals(false, f.rec.sos[key]?.active)
    }

    @Test
    fun aReportDatedFarAheadDoesntHoldBackLaterOnes() = blocking {
        val host = Host()
        val (f, _) = family(host)
        f.hears(said(tablet, host.t, host.t, *loc(far, 100_000_000)))
        f.hears(said(tablet, host.t, host.t, "t" to Json.Str("hb"), "ts" to Json.Num(far), "flags" to Json.Arr(listOf(Json.Str("paused")))))
        assertEquals(host.t.toLong(), f.rec.heard[key])
        host.t += 60_000UL
        f.hears(said(phone, host.t, host.t, *loc(host.t.toLong(), 492_000_000, bat = 30)))
        assertEquals(492_000_000L, f.rec.seen[key]?.latE7)
        assertEquals(30, f.rec.battery[key]?.pct)
        assertEquals("sharing", f.rec.sharing[key]?.how)
        assertEquals(host.t.toLong(), f.rec.heard[key])
    }

    /** A phone whose own clock was a year ahead for a while, and is right again. */
    @Test
    fun aPhoneWhoseClockWasAheadIsHeardOnceItIsRight() = blocking {
        val host = Host()
        val (f, told) = family(host)
        val year = 365L * day.toLong()
        val t = host.t.toLong()
        f.hears(said(phone, host.t, host.t, *loc(t + year, 100_000_000)))
        f.hears(said(phone, host.t, host.t, *sos("start", t + year)))
        f.hears(said(phone, host.t, host.t, *sos("cancel", t + year + 1_000)))
        host.t += day
        f.hears(said(phone, host.t, host.t, *loc(host.t.toLong(), 492_000_000)))
        f.hears(said(phone, host.t, host.t, *sos("start", host.t.toLong(), 492_000_000)))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED, AlertKind.SOS), told.kinds)
        assertEquals(492_000_000L, f.rec.seen[key]?.latE7)
        assertEquals(492_000_000L, f.rec.seenBy[Family.b64(phone.id)]?.latE7)
    }

    // ---- the order of an SOS ----

    /**
     * A start is dated by its position, which may be from before the last SOS ended: the newest the
     * phone has, indoors or a few seconds after a press by mistake. The family hears it all the same.
     */
    @Test
    fun aSecondSosWithAPositionFromTheFirstRings() = blocking {
        val host = Host()
        val (f, told) = family(host)
        val t = host.t
        f.hears(said(phone, t, t, *sos("start", t.toLong() - 5_000)))
        host.t = t + 10_000UL
        f.hears(said(phone, host.t, host.t, *sos("cancel", host.t.toLong())))
        host.t = t + 50_000UL
        f.hears(said(phone, host.t, host.t, *sos("start", t.toLong() + 8_000, 492_000_000)))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED, AlertKind.SOS), told.kinds)
        val on = assertNotNull(f.rec.sos[key])
        assertTrue(on.active)
        assertEquals(host.t.toLong(), on.startedAt, "it started when it was sent")
        assertEquals(t.toLong() + 8_000, on.position?.ts, "its position is as old as it is")
    }

    /** A phone that doesn't know where it is says so by leaving it out, and what it said before stays as it was. */
    @Test
    fun anSosWithoutAPositionRings() = blocking {
        val host = Host()
        val (f, told) = family(host)
        val t = host.t
        fun nowhere(state: String, ts: Long) = arrayOf("t" to Json.Str("sos"), "state" to Json.Str(state), "ts" to Json.Num(ts))
        f.hears(said(phone, t, t, *loc(t.toLong(), 492_000_000), seq = 1))
        host.t = t + 600_000UL
        f.hears(said(phone, host.t, host.t, *nowhere("start", host.t.toLong()), seq = 2))
        val alert = told.single()
        assertEquals(AlertKind.SOS, alert.kind)
        assertTrue("doesn't know where they are" in alert.text && "Open Kinfold to see" !in alert.text, alert.text)
        assertTrue(assertNotNull(f.rec.sos[key]).active)
        assertNull(f.rec.sos[key]?.position)
        assertEquals(t.toLong(), f.rec.seen[key]?.ts, "where they were last is still from before")
        assertEquals(host.t.toLong(), f.rec.heard[key])
        assertEquals(1, f.history(alice, 0, host.t.toLong() + 1).size, "nor is there anything new in the history")
        // It finds itself, loses itself again, and ends the SOS without knowing where.
        host.t += 20_000UL
        f.hears(said(phone, host.t, host.t, *sos("update", host.t.toLong(), 493_000_000), seq = 3))
        assertEquals(493_000_000L, f.rec.seen[key]?.latE7)
        host.t += 20_000UL
        f.hears(said(phone, host.t, host.t, *nowhere("update", host.t.toLong()), seq = 4))
        assertEquals(493_000_000L, f.rec.sos[key]?.position?.latE7, "the last it knew")
        // Half a position is none.
        host.t += 20_000UL
        f.hears(said(phone, host.t, host.t, *nowhere("update", host.t.toLong()), "lat" to Json.Num(1), seq = 5))
        assertEquals(493_000_000L, f.rec.sos[key]?.position?.latE7)
        val kept = assertNotNull(SosRec.decode(f.rec.sos[key]!!.encode()))
        assertEquals(493_000_000L, kept.position?.latE7)
        host.t += 20_000UL
        f.hears(said(phone, host.t, host.t, *nowhere("cancel", host.t.toLong()), seq = 6))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED), told.kinds)
        assertNull(assertNotNull(SosRec.decode(f.rec.sos[key]!!.encode())).position)
    }

    @Test
    fun anSosFromTheTabletAfterThePhonesEndedRings() = blocking {
        val host = Host()
        val (f, told) = family(host)
        val t = host.t
        f.hears(said(phone, t, t, *sos("start", t.toLong()), seq = 500))
        host.t = t + 10_000UL
        f.hears(said(phone, host.t, host.t, *sos("cancel", host.t.toLong()), seq = 501))
        host.t = t + 20_000UL
        // The tablet numbers its envelopes by itself, and its position is an hour old.
        f.hears(said(tablet, host.t, host.t, *sos("start", t.toLong() - 3_600_000), seq = 7))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED, AlertKind.SOS), told.kinds)
        // What the phone sent before that and arrives now changes nothing.
        f.hears(said(phone, t + 15_000UL, host.t, *sos("cancel", t.toLong() + 15_000), seq = 502))
        assertEquals(true, f.rec.sos[key]?.active)
        // The phone ends it, for the person.
        host.t = t + 30_000UL
        f.hears(said(phone, host.t, host.t, *sos("cancel", host.t.toLong()), seq = 503))
        assertEquals(false, f.rec.sos[key]?.active)
    }

    /** From a clock 20 seconds ahead, all opened in one millisecond: their counted times are the same, and their order holds. */
    @Test
    fun messagesOpenedInTheSameMillisecondKeepTheirOrder() = blocking {
        val host = Host()
        val (f, told) = family(host)
        val now = host.t
        for ((state, at) in listOf("start" to 9_000UL, "cancel" to 12_000UL, "start" to 15_000UL, "cancel" to 19_000UL)) {
            f.hears(said(phone, now + at, now, *sos(state, (now + at).toLong())))
        }
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED, AlertKind.SOS, AlertKind.SOS_ENDED), told.kinds)
        assertEquals(false, f.rec.sos[key]?.active)
        f.hears(said(phone, now + 20_000UL, now, *sos("start", (now + 20_000UL).toLong())))
        assertEquals(true, f.rec.sos[key]?.active)
    }

    /** A phone of an earlier version may seal an update just after the end: only a position from after the end starts the SOS again. */
    @Test
    fun anUpdateSealedAfterTheEndDoesntStartItAgain() = blocking {
        val host = Host()
        val (f, told) = family(host)
        val t = host.t
        f.hears(said(phone, t, t, *sos("start", t.toLong())))
        host.t = t + 20_000UL
        f.hears(said(phone, host.t, host.t, *sos("cancel", host.t.toLong())))
        f.hears(said(phone, host.t + 5UL, host.t + 5UL, *sos("update", t.toLong() + 19_900)))
        assertEquals(false, f.rec.sos[key]?.active)
        host.t = t + 40_000UL
        f.hears(said(phone, host.t, host.t, *sos("update", host.t.toLong())))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED, AlertKind.SOS), told.kinds)
    }

    /** Records from before the envelope was kept: the SOS counts as sent when its position was taken. */
    @Test
    fun anSosKeptByAnEarlierVersionStillEnds() = blocking {
        val host = Host()
        val t = host.t.toLong()
        host.storage.write(Family.FILE, """{"precision":"exact","sos":{"$key":[true,${t - 60_000},${t - 1_000},491000000,-1231000000,10,null,false]}}""".encodeToByteArray())
        val (f, told) = family(host)
        f.hears(said(phone, host.t, host.t, *sos("cancel", t)))
        assertEquals(listOf(AlertKind.SOS_ENDED), told.kinds)
        f.flush()
        val kept = assertNotNull(Family(host).also { it.refresh() }.rec.sos[key])
        assertEquals(Family.b64(phone.id), kept.device)
        assertEquals(1UL, kept.seq)
        assertEquals(t, kept.at)
    }

    // ---- what came late ----

    /** An SOS the server kept back says so; one just sent doesn't, however old its position. */
    @Test
    fun anSosThatCameLateSaysSo() = blocking {
        val host = Host()
        val (f, told) = family(host)
        f.hears(said(phone, host.t, host.t, *sos("start", host.t.toLong() - 7_200_000)))
        assertFalse("late" in told.single().text, told.single().text)
        assertEquals(true, f.rec.sos[key]?.goesOn(host.t.toLong()))

        val (g, late) = family(Host())
        g.hears(said(phone, host.t - 21UL * day, host.t, *sos("start", (host.t - 21UL * day).toLong())))
        assertEquals("SOS from Someone in your family", late.single().title)
        assertTrue("21 days ago" in late.single().text && "reached this phone late" in late.single().text, late.single().text)
        assertEquals(false, g.rec.sos[key]?.goesOn(host.t.toLong()), "it isn't shown as going on")
        g.hears(said(phone, host.t - 3UL * day, host.t, "t" to Json.Str("checkin"), *pos((host.t - 3UL * day).toLong()), "note" to Json.Str("At school")))
        assertTrue("3 days ago" in late.last().text && "At school" in late.last().text, late.last().text)
    }

    // ---- times kept from before ----

    /** Times that an earlier version kept as they came: up to a day ahead they count as now, and further ahead they are forgotten. */
    @Test
    fun keptTimesAheadArePutRight() = blocking {
        val host = Host()
        val t = host.t.toLong()
        val hour = 3_600_000L
        val bob = Family.b64(Bytes.of(ByteArray(16) { 9 }))
        val dev = Family.b64(phone.id)
        val year = t + 365 * day.toLong()
        host.storage.write(
            Family.FILE,
            (
                """{"precision":"exact","seen":{"$key":{"ts":${t + hour},"lat":1,"lon":2,"acc":3},"$bob":{"ts":$year,"lat":1,"lon":2,"acc":3}},"seen_from":{"$key":"$dev","$bob":"x"},"heard":{"$key":${t + hour},"$bob":$year},""" +
                    """"battery_alert_at":{"$key":$year},"profile_at":$year,"sos":{"$key":[true,${t + hour - 5},${t + hour},1,2,3,null,false],"$bob":[true,$year,$year,1,2,3,null,false]}}"""
                ).encodeToByteArray(),
        )
        val f = Family(host)
        f.mendTimes()
        assertEquals(mapOf(key to t), f.rec.seen.mapValues { it.value.ts })
        assertEquals(setOf(key), f.rec.seenFrom.keys.toSet())
        assertEquals(mapOf(key to t), f.rec.heard.toMap())
        assertTrue(f.rec.batteryAlertAt.isEmpty())
        assertEquals(0L, f.rec.profileAt)
        assertEquals(setOf(key), f.rec.sos.keys.toSet())
        assertEquals(t, f.rec.sos[key]?.at)
        // The next one from the phone counts, and it survives a restart.
        host.t += 1_000UL
        f.hears(said(phone, host.t, host.t, *sos("cancel", host.t.toLong())))
        f.flush()
        val again = Family(host).also { it.refresh() }
        assertEquals(false, again.rec.sos[key]?.active)
        assertNull(again.rec.seen[bob])
    }
}
