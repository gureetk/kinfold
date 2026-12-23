// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.b64
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.crypto.Primitives
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * A guardian's phone watches that a teen's phone, while it says that it shares, sends positions
 * (PROTOCOL.md §8.4). What a heartbeat says of that goes by its number (§7.6), so that a server
 * can't end the watch with an old one it kept back, from when the teen had paused.
 */
class TeenReportOrderTest {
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

    @Test
    fun anOldPauseDoesNotEndTheWatch() = runBlocking<Unit> {
        val t = two(p, teenForMs = 30 * 86_400_000L)
        val teen = assertNotNull(t.a.state(t.circle)!!.device(t.b.deviceId))
        val dev = b64(teen.id)
        val host = Host(t.a)
        val now = host.now()

        suspend fun Family.hears(seq: Long, flag: String, receivedAt: ULong) =
            onDelivery(Delivery(t.circle, teen, 1, Payloads.heartbeat(now, listOf(flag)), now, seq.toULong(), receivedAt, now), sharing = false)

        val one = Family(host)
        one.hears(10, "sharing", now - 5_000UL)
        val owedSince = one.rec.teens.posFrom[dev]
        one.hears(9, "paused", now)
        assertEquals("sharing", one.rec.teens.said[dev])
        assertEquals(owedSince, one.rec.teens.posFrom[dev])
        one.flush()

        val again = Family(host)
        again.hears(8, "paused", now)
        assertEquals("sharing", again.rec.teens.said[dev])
        assertEquals(owedSince, again.rec.teens.posFrom[dev])
        again.hears(11, "paused", now)
        assertEquals("paused", again.rec.teens.said[dev])
    }
}
