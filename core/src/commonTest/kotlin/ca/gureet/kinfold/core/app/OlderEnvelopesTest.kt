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
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * An envelope with a lower number never replaces what a higher one from the same device set
 * (PROTOCOL.md §7.6), in the run of the app that took the higher one and in every later one: a
 * server chooses when it gives each.
 */
class OlderEnvelopesTest {
    private class Host(override val storage: Storage = MemoryStorage()) : FamilyHost {
        val t = 1_800_000_000_000UL

        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = t

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private val host = Host()
    private val now = host.t.toLong()
    private val minute = 60_000L
    private val alice = Bytes.of(ByteArray(16) { 2 })
    private val key = Family.b64(alice)
    private val phone = device(3, DeviceKind.PHONE)
    private val tablet = device(4, DeviceKind.TABLET)
    private val told = ArrayList<AlertKind>()

    private fun device(id: Byte, kind: DeviceKind) = Device(Bytes.of(ByteArray(16) { id }), alice, Bytes.of(ByteArray(32)), kind, null, null, alice)

    /** The app, started on the files as the last run left them. */
    private fun started() = Family(host).also { f -> f.onAlert = { told.add(it.kind) } }

    private suspend fun Family.hears(seq: Long, vararg fields: Pair<String, Json>, by: Device? = null) {
        val at = host.now()
        onDelivery(Delivery(Bytes.of(ByteArray(16) { 1 }), by ?: this@OlderEnvelopesTest.phone, 1, Json.Obj(linkedMapOf(*fields)), at - 100UL + seq.toULong(), seq.toULong(), at, at), sharing = false)
    }

    private fun hb(ts: Long, bat: Long, vararg flags: String) =
        arrayOf("t" to Json.Str("hb"), "ts" to Json.Num(ts), "flags" to Json.Arr(flags.map { Json.Str(it) }), "bat" to Json.Num(bat), "chg" to Json.Bool(false))

    private fun loc(ts: Long, lat: Long) =
        arrayOf("t" to Json.Str("loc"), "ts" to Json.Num(ts), "lat" to Json.Num(lat), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10), "prec" to Json.Str("exact"))

    private fun profile(name: String) = arrayOf<Pair<String, Json>>("t" to Json.Str("profile"), "name" to Json.Str(name))

    /** The older heartbeat carries the later time: only its number says that it is older. */
    @Test
    fun anOlderStatusChangesNothing() = blocking {
        val one = started()
        one.hears(10, *hb(now - 5 * minute, 80, "sharing"))
        one.hears(9, *hb(now - minute, 12, "paused", "loc_off"))
        one.flush()
        // The app starts again, as an iPhone's extension does with every push.
        val again = started()
        again.hears(8, *hb(now - minute, 12, "paused", "loc_off"))
        for (f in listOf(one, again)) {
            assertEquals("sharing", f.rec.sharing[key]?.how)
            assertEquals(80, f.rec.battery[key]?.pct)
            assertEquals(80, f.rec.batteryBy[Family.b64(phone.id)]?.pct)
            assertEquals(emptySet(), f.rec.phone.by[Family.b64(phone.id)]?.flags)
        }
        assertEquals(emptyList(), told)

        // What the phone says next counts, whatever time it carries.
        again.hears(11, *hb(now - 6 * minute, 70, "approx"))
        assertEquals("approx", again.rec.sharing[key]?.how)
        assertEquals(70, again.rec.battery[key]?.pct)
    }

    @Test
    fun anOlderPositionChangesNothingAfterARestart() = blocking {
        val one = started()
        one.hears(10, *loc(now - 5 * minute, 491_000_000))
        one.flush()
        val again = started()
        again.hears(9, *loc(now - minute, 492_000_000))
        assertEquals(491_000_000L, again.latestFrom(phone.id)?.latE7)
        assertEquals(491_000_000L, again.rec.seen[key]?.latE7)
        // The first position after a restart counts by its number too, from a clock that was put right.
        again.hears(11, *loc(now - 10 * minute, 493_000_000))
        assertEquals(493_000_000L, again.latestFrom(phone.id)?.latE7)
        assertEquals(493_000_000L, again.rec.seen[key]?.latE7)
    }

    @Test
    fun anOlderNameChangesNothing() = blocking {
        val one = started()
        one.hears(20, *profile("Alice Smith"))
        one.hears(5, *profile("Old name"))
        assertEquals("Alice Smith", one.nameOf(alice))
        val again = started()
        again.hears(6, *profile("Old name"))
        assertEquals("Alice Smith", again.nameOf(alice))
        // Handed over a second time after a crash, it sets the same again.
        again.hears(20, *profile("Alice Smith"))
        again.hears(21, *profile("Alice Jones"))
        assertEquals("Alice Jones", again.nameOf(alice))
        // The numbers of another of her devices say nothing about this one's.
        again.hears(3, *profile("Alice J."), by = tablet)
        assertEquals("Alice J.", again.nameOf(alice))
    }

    /** An SOS that comes once more, since the app was stopped before it was done with it, is told once more: the first time it may not have been. */
    @Test
    fun anSosHandedOverAgainIsToldAgain() = blocking {
        fun sos(state: String) =
            arrayOf("t" to Json.Str("sos"), "state" to Json.Str(state), "ts" to Json.Num(now), "lat" to Json.Num(491_000_000), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10))
        val one = started()
        one.hears(10, *sos("start"))
        val again = started()
        again.hears(10, *sos("start"))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS), told)
        assertEquals(true, again.rec.sos[key]?.active)
        // An older one still isn't, nor does an update start another.
        again.hears(9, *sos("start"))
        again.hears(11, *sos("update"))
        again.hears(11, *sos("update"))
        assertEquals(2, told.size)
        again.hears(12, *sos("cancel"))
        started().hears(12, *sos("cancel"))
        assertEquals(listOf(AlertKind.SOS, AlertKind.SOS, AlertKind.SOS_ENDED, AlertKind.SOS_ENDED), told)
    }

    /** Records from before the numbers were kept go by the times until each device's next envelope. */
    @Test
    fun recordsWithoutNumbersGoByTheirTimes() = blocking {
        val one = started()
        one.hears(10, *loc(now - 5 * minute, 491_000_000), "bat" to Json.Num(80))
        one.hears(11, *hb(now - 5 * minute, 80, "sharing"))
        one.flush()
        val file = assertNotNull(Json.parseObject(assertNotNull(host.storage.read("app-family")), Json.Limits.MESSAGE)).fields
        val by = ((file["phone"] as Json.Obj).fields["by"] as Json.Obj).fields.mapValues { Json.Arr((it.value as Json.Arr).items.take(5)) }
        val before = file - setOf("seqs", "status_seqs", "profile_seqs") + ("phone" to Json.Obj((file["phone"] as Json.Obj).fields + ("by" to Json.Obj(by))))
        host.storage.write("app-family", Json.Obj(before).encode())

        val again = started()
        assertNull(again.rec.phone.by[Family.b64(phone.id)]?.seq)
        again.hears(12, *loc(now - 6 * minute, 492_000_000))
        assertEquals(491_000_000L, again.latestFrom(phone.id)?.latE7)
        again.hears(13, *loc(now - 7 * minute, 493_000_000))
        assertEquals(493_000_000L, again.latestFrom(phone.id)?.latE7)
    }
}
