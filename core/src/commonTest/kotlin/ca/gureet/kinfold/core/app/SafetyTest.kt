// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Approx
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PositionE7
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Phase 2's first rules, shared by both apps: check-ins, SOS, low-battery alerts, the alerts list,
 * and how precisely a phone shares (PROTOCOL.md §8.2 to §8.4).
 */
class SafetyTest {
    private class Host(override val storage: Storage = MemoryStorage()) : FamilyHost {
        var t = 1_800_000_000_000UL
        val lines = ArrayList<String>()

        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            lines.add(LogLines.format(t, event, fields))
        }

        override fun now(): ULong = t

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private val circle = Bytes.of(ByteArray(16) { 1 })
    private val alice = Bytes.of(ByteArray(16) { 2 })
    private val aliceDevice = Device(Bytes.of(ByteArray(16) { 3 }), alice, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, alice)
    private var seq = 0L

    private fun delivery(at: ULong, vararg fields: Pair<String, Json>) = sent(++seq, at, *fields)

    private fun sent(seq: Long, at: ULong, vararg fields: Pair<String, Json>, device: Device = aliceDevice) =
        Delivery(circle, device, 0, Json.Obj(linkedMapOf(*fields)), at, seq.toULong(), at, at)

    private fun pos(ts: Long) = arrayOf("ts" to Json.Num(ts), "lat" to Json.Num(491_000_000), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10))

    private fun family(host: Host): Pair<Family, ArrayList<Alert>> {
        val f = Family(host)
        val shown = ArrayList<Alert>()
        f.onAlert = { shown.add(it) }
        return f to shown
    }

    @Test
    fun checkInsAndSosRaiseAlerts() = blocking {
        val host = Host()
        val (family, shown) = family(host)
        val t = host.t.toLong()
        family.onDelivery(delivery(host.t, "t" to Json.Str("profile"), "name" to Json.Str("Alice")), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("checkin"), *pos(t), "note" to Json.Str("  At school\u0007  ")), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("sos"), "state" to Json.Str("start"), *pos(t + 1_000)), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("sos"), "state" to Json.Str("update"), *pos(t + 2_000)), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("sos"), "state" to Json.Str("cancel"), *pos(t + 3_000)), sharing = false)
        assertEquals(
            listOf(AlertKind.CHECK_IN to "Alice checked in", AlertKind.SOS to "SOS from Alice", AlertKind.SOS_ENDED to "Alice ended the SOS"),
            shown.map { it.kind to it.title },
        )
        assertEquals("At school", shown[0].text, "trimmed, without control characters")
        assertTrue(shown[1].kind.urgent)
        assertEquals(shown[1].tag, shown[2].tag, "an SOS and its end replace each other's notification")
        family.refresh()
        assertEquals(listOf(3, 2, 1), family.ui.value.alerts.map { it.id }, "newest first")
        assertEquals(3, family.ui.value.unseenAlerts)
        family.alertsSeen()
        assertEquals(0, family.ui.value.unseenAlerts)
        // Nothing of a position reaches the log.
        assertTrue(host.lines.none { "491" in it || "-123" in it || "school" in it }, host.lines.joinToString("\n"))
    }

    @Test
    fun theNewestSosCounts() = blocking {
        val host = Host()
        val (family, shown) = family(host)
        val t = host.t.toLong()
        // An update for an SOS this phone never heard start counts as its start.
        family.onDelivery(delivery(host.t, "t" to Json.Str("sos"), "state" to Json.Str("update"), *pos(t)), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("sos"), "state" to Json.Str("cancel"), *pos(t + 2_000)), sharing = false)
        // A start sent before the end, arriving after it, changes nothing.
        family.onDelivery(sent(0, host.t, "t" to Json.Str("sos"), "state" to Json.Str("start"), *pos(t + 1_000)), sharing = false)
        // An end with no SOS going on raises no alert.
        family.onDelivery(delivery(host.t, "t" to Json.Str("sos"), "state" to Json.Str("cancel"), *pos(t + 3_000)), sharing = false)
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS_ENDED), shown.map { it.kind })
        assertEquals("Someone in your family", shown[0].title.removePrefix("SOS from "), "no profile yet")
    }

    @Test
    fun lowBatteryAlertsOnceWhenItFalls() = blocking {
        val host = Host()
        val (family, shown) = family(host)
        val t = host.t.toLong()
        fun hb(ts: Long, bat: Int, chg: Boolean) = delivery(
            host.t,
            "t" to Json.Str("hb"),
            "ts" to Json.Num(ts),
            "flags" to Json.Arr(listOf(Json.Str("sharing"))),
            "bat" to Json.Num(bat.toLong()),
            "chg" to Json.Bool(chg),
        )
        family.onDelivery(hb(t, 40, false), sharing = false)
        family.onDelivery(hb(t + 1_000, 14, true), sharing = false) // charging: not low
        family.onDelivery(hb(t + 2_000, 13, false), sharing = false) // low
        family.onDelivery(hb(t + 3_000, 12, false), sharing = false) // still low: no second alert
        family.onDelivery(hb(t + 4_000, 50, true), sharing = false)
        family.onDelivery(hb(t + 5_000, 11, false), sharing = false) // low again, but within 6 hours
        assertEquals(1, shown.count { it.kind == AlertKind.BATTERY })
        assertEquals("13% and not charging.", shown.single().text)
        // A report hours old raises none.
        val other = Host()
        val (f2, shown2) = family(other)
        f2.onDelivery(hb(other.t.toLong() - 2 * 3_600_000, 5, false), sharing = false)
        assertTrue(shown2.isEmpty())
        f2.refresh()
    }

    @Test
    fun pausingIsListedNotNotified() = blocking {
        val host = Host()
        val (family, shown) = family(host)
        val t = host.t.toLong()
        fun hb(ts: Long, flag: String) = delivery(host.t, "t" to Json.Str("hb"), "ts" to Json.Num(ts), "flags" to Json.Arr(listOf(Json.Str(flag))))
        family.onDelivery(hb(t, "sharing"), sharing = false)
        family.onDelivery(hb(t + 1_000, "paused"), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("loc"), *pos(t + 2_000), "prec" to Json.Str("approx")), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("loc"), *pos(t + 3_000), "prec" to Json.Str("exact")), sharing = false)
        assertTrue(shown.isEmpty(), "listed only")
        family.refresh()
        assertEquals(
            listOf("Someone in your family shares their location again", "Someone in your family shares an approximate location", "Someone in your family paused sharing"),
            family.ui.value.alerts.map { it.title },
        )
    }

    /**
     * One phone's reports count in the order its envelopes were sent (§7.6), even when the times
     * they carry are equal; across a person's phones, the later time counts.
     */
    @Test
    fun aPhonesReportsCountInTheOrderItSentThem() = blocking {
        val host = Host()
        val (family, _) = family(host)
        val t = host.t.toLong()
        fun hb(device: Device, seq: Long, ts: Long, flag: String, bat: Int) = Delivery(
            circle,
            device,
            0,
            Json.Obj(linkedMapOf("t" to Json.Str("hb"), "ts" to Json.Num(ts), "flags" to Json.Arr(listOf(Json.Str(flag))), "bat" to Json.Num(bat.toLong()))),
            host.t,
            seq.toULong(),
            host.t,
            host.t,
        )
        val rec = { Records.decode(host.storage.read(Family.FILE)!!)!! }
        family.onDelivery(hb(aliceDevice, 10, t, "paused", 50), sharing = false)
        family.onDelivery(hb(aliceDevice, 11, t, "sharing", 49), sharing = false) // the same time, sent after
        family.flush()
        assertEquals("sharing", rec().sharing.values.single().how)
        assertEquals(49, rec().battery.values.single().pct)
        family.onDelivery(hb(aliceDevice, 9, t + 5_000, "paused", 10), sharing = false) // sent before, arriving late
        family.flush()
        assertEquals("sharing", rec().sharing.values.single().how)
        assertEquals(49, rec().battery.values.single().pct)
        // Alice's tablet: a report sent earlier than her phone's last changes nothing; a later one does.
        val tablet = Device(Bytes.of(ByteArray(16) { 4 }), alice, Bytes.of(ByteArray(32)), DeviceKind.TABLET, null, null, alice)
        family.onDelivery(hb(tablet, 1, t - 1_000, "paused", 80), sharing = false)
        family.flush()
        assertEquals("sharing", rec().sharing.values.single().how)
        host.t += 1_000UL
        family.onDelivery(hb(tablet, 2, t + 1_000, "approx", 80), sharing = false)
        family.flush()
        assertEquals("approx", rec().sharing.values.single().how)
        assertEquals(80, rec().battery.values.single().pct)
    }

    @Test
    fun recordsSurviveARestart() = blocking {
        val host = Host()
        val (family, _) = family(host)
        val t = host.t.toLong()
        family.onDelivery(delivery(host.t, "t" to Json.Str("sos"), "state" to Json.Str("start"), *pos(t), "note" to Json.Str("Help")), sharing = false)
        family.onDelivery(delivery(host.t, "t" to Json.Str("hb"), "ts" to Json.Num(t), "flags" to Json.Arr(listOf(Json.Str("paused"))), "bat" to Json.Num(9)), sharing = false)
        family.flush()
        val again = Family(host)
        again.refresh()
        assertEquals(listOf(AlertKind.BATTERY, AlertKind.SOS), again.ui.value.alerts.map { it.kind })
        // A new alert after the restart takes the next number.
        again.onDelivery(delivery(host.t, "t" to Json.Str("checkin"), *pos(t + 1)), sharing = false)
        again.refresh()
        assertEquals(listOf(3, 2, 1), again.ui.value.alerts.map { it.id })
        val rec = Records.decode(host.storage.read(Family.FILE)!!)!!
        assertEquals("Help", rec.sos.values.single().note)
        assertEquals("paused", rec.sharing.values.single().how)
        assertEquals(9, rec.battery.values.single().pct)
    }

    @Test
    fun liveViewOnlyWhileSharingExactly() = blocking<Unit> {
        val host = Host()
        val (family, _) = family(host)
        val ask = delivery(host.t, "t" to Json.Str("sig"), "k" to Json.Str("live_req"))
        assertTrue(family.setPrecision(Precision.APPROX))
        assertNull(family.onDelivery(ask, sharing = true))
        assertEquals(Precision.APPROX, Family(host).precision(), "kept for the next start")
        assertTrue(family.setPrecision(Precision.EXACT))
        assertNotNull(family.onDelivery(ask, sharing = true))
    }

    @Test
    fun approximateSharingKeepsTheGridsRules() {
        val gate = ApproxGate()
        val home = PositionE7(436_612_345, -794_098_765)
        val minute = 60_000L
        var now = 1_800_000_000_000L
        // The first cell is reported only after 5 minutes inside it.
        assertNull(gate.next(home, now))
        now += 4 * minute
        assertNull(gate.next(home, now))
        now += minute
        assertEquals(Approx.snap(home), gate.next(home, now))
        // Then at most one every 15 minutes, even in the same cell.
        now += 14 * minute
        assertNull(gate.next(home, now))
        now += minute
        assertEquals(Approx.snap(home), gate.next(home, now))
        // A new cell: the old one is still the one reported until 5 minutes have passed in the new.
        val away = PositionE7(home.lat + 3 * Approx.CELL_E7, home.lon)
        now += 15 * minute
        assertEquals(Approx.snap(home), gate.next(away, now))
        now += 15 * minute
        assertEquals(Approx.snap(away), gate.next(away, now))
        // A break resets the 5 minutes: home, then one fix away, then home again 11 minutes later.
        now += 15 * minute
        assertEquals(Approx.snap(away), gate.next(home, now), "home only since now")
        now += 4 * minute
        assertNull(gate.next(away, now))
        now += 11 * minute
        assertEquals(Approx.snap(away), gate.next(home, now), "home again only since now, not for 15 minutes")
        // A clock that went back doesn't open the gate early.
        assertNull(gate.next(away, now - 10 * minute))
        assertFalse(gate.reported == null)
    }
}
