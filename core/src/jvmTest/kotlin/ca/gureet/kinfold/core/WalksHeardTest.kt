// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** What a phone makes of others' safe walks and arrivals that come late, twice or out of order (PROTOCOL.md §8.2), and that it loses none of its own. */
class WalksHeardTest {
    private val p = Primitives(platformCrypto())
    private val minute = 60_000L

    private suspend fun phone(): FamilyPhone = FamilyPhone(p, two(p)).also { it.t.a.login() }

    private var seq = 100UL

    private suspend fun FamilyPhone.hear(vararg fields: Pair<String, Json>) {
        val b = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId))
        val at = t.a.clock.now()
        family.onDelivery(Delivery(t.circle, b, 1, Json.Obj(linkedMapOf(*fields)), at, seq++, at, at), sharing = false)
        family.refresh()
    }

    private suspend fun FamilyPhone.walk(state: String, id: Int, ts: Long, until: Long? = null) {
        val fields = arrayListOf<Pair<String, Json>>("t" to Json.Str("walk"), "id" to Json.Str(Base64Url.encode(ByteArray(8) { id.toByte() })), "ts" to Json.Num(ts), "state" to Json.Str(state))
        until?.let { fields.add("until" to Json.Num(it)) }
        hear(*fields.toTypedArray())
    }

    private fun FamilyPhone.rang(kind: AlertKind) = hooks.shown.count { it.kind == kind }

    /** The end of a walk whose start failed can overtake a start that waited somewhere, as at a relay. */
    @Test
    fun aStartAfterItsWalksEndBeginsNothing() = runBlocking<Unit> {
        val a = phone()
        // Long enough ago that none of the times below lies ahead of the phone's own, which would move it.
        val now = a.now() - 1_000
        a.walk("end", 1, now)
        a.walk("start", 1, now - 5, until = now + 30 * minute)
        assertEquals(0, a.family.ui.value.walks.size)
        assertEquals(0, a.rang(AlertKind.WALK))
        // Another one does.
        a.walk("start", 2, now, until = now + 30 * minute)
        assertEquals(1, a.family.ui.value.walks.size)
        // Told once more, the same walk isn't news, and more time for it is.
        a.walk("start", 2, now + 1, until = now + 30 * minute)
        assertEquals(1, a.rang(AlertKind.WALK))
        a.walk("start", 2, now + 2, until = now + 45 * minute)
        assertEquals(1, a.family.ui.value.walks.size)
        assertEquals(now + 45 * minute, a.family.ui.value.walks.single().untilMs)
        a.walk("end", 2, now + 3)
        a.walk("start", 2, now + 4, until = now + 45 * minute)
        assertEquals(0, a.family.ui.value.walks.size)
    }

    /** A walk heard of hours after it was to end tells nobody to worry with a sound for its start. */
    @Test
    fun aWalkLongOverBeginsNothing() = runBlocking<Unit> {
        val a = phone()
        val now = a.now()
        a.walk("start", 1, now - 14 * 60 * minute, until = now - 13 * 60 * minute)
        assertEquals(0, a.family.ui.value.walks.size)
        assertEquals(0, a.rang(AlertKind.WALK))
    }

    /** An app stopped in the middle of an upload still tells of the arrival. */
    @Test
    fun anArrivalOutlastsTheApp() = runBlocking<Unit> {
        val a = phone()
        val school = 492_827_000L
        assertNotNull(a.family.places.add("School", school, -1_231_207_000, 150))
        a.family.mine(a.at(school + 1_000_000))
        a.t.server.before = { path, _ -> if (path.endsWith("/envelopes")) throw TransportException("no connection", unsent = true) else null }
        a.family.mine(a.at(school))
        a.t.server.before = { _, _ -> null }
        val before = a.t.server.uploads.size
        val again = a.startedAgain()
        again.family.checkDeadlines()
        assertEquals(1, again.sent(before).count { it.first == "evt arrive" })
        again.family.checkDeadlines()
        assertEquals(1, again.sent(before).count { it.first == "evt arrive" })
    }

    @Test
    fun aRepeatedArrivalIsToldOnce() = runBlocking<Unit> {
        val a = phone()
        val ts = a.now() - 1_000
        repeat(2) { a.hear("t" to Json.Str("evt"), "k" to Json.Str("arrive"), "ts" to Json.Num(ts)) }
        assertEquals(1, a.rang(AlertKind.PLACE))
        a.hear("t" to Json.Str("evt"), "k" to Json.Str("arrive"), "ts" to Json.Num(ts + 1))
        assertEquals(2, a.rang(AlertKind.PLACE))
        // As after a restart.
        a.family.save()
        val again = a.startedAgain()
        again.hear("t" to Json.Str("evt"), "k" to Json.Str("arrive"), "ts" to Json.Num(ts))
        assertEquals(0, again.rang(AlertKind.PLACE))
        assertTrue(again.family.ui.value.alerts.count { it.kind == AlertKind.PLACE } == 2)
    }
}
