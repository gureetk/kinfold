// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ServerApi
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Trusted time and the highest time (PROTOCOL.md §8.4) against a server that moves its clock:
 * an envelope the replay record forgot is one the phone refuses, and a time forged without the
 * server key neither sets a phone's clock back nor makes it take new envelopes for old ones.
 */
class SignedTimeTest {
    private val p = Primitives(platformCrypto())

    /** B's SOS, sealed to A's phone at [sentAt], as the record the server delivers. */
    private suspend fun sos(t: Two, sentAt: ULong, seq: ULong): ByteArray {
        val st = t.a.state(t.circle)!!
        val payload = Json.Obj(mapOf("t" to Json.Str("sos"), "ts" to Json.Num(sentAt.toLong()), "state" to Json.Str("start")))
        val env = Envelope.seal(
            p, t.b.signing,
            EnvelopeHeader(EnvelopeHeader.CIRCLE, t.circle, t.b.deviceId, seq, sentAt, 3_600L, st.head),
            listOf(st.device(t.a.keys.deviceId)!!),
            payload.encode(),
            st.device(t.b.deviceId)!!.pq,
        )
        return encode {
            u64(sentAt)
            bytes(Envelope.copyFor(env, t.a.keys.deviceId)!!) // what the server delivers: the envelope and this device's body
        }
    }

    /**
     * A server that signs a time 33 days ahead for one start of the app, and the true time from the
     * next, can't deliver an old SOS again: the pair left the replay record by the highest time,
     * and by the same time the SOS is `expired`.
     */
    @Test
    fun aServerThatMovesItsClockCantReplayAnEnvelope() = runBlocking {
        val t = two(p)
        t.a.login()
        val record = sos(t, t.a.clock.now(), 1UL)
        t.a.receive(record)
        t.a.receive(record)
        assertEquals(1, t.saw.delivered.size, "the second copy is dropped")

        t.server.skew = 33L * 86_400_000L
        assertNotNull(Client.load(p, t.server, t.storage)).also { it.login() }.sync(t.circle)
        t.server.skew = 0L
        val later = assertNotNull(Client.load(p, t.server, t.storage))
        val saw = Seen()
        later.listener = saw
        later.login()
        later.sync(t.circle)
        later.receive(record)
        assertTrue(saw.delivered.isEmpty(), "the old SOS isn't delivered again")
        assertEquals(listOf("expired"), saw.refused.map { it.code })
    }

    /**
     * A server whose clock isn't set yet answers 503, and one that hasn't been updated says its
     * time with it: a phone takes none from a 503 (API.md §2), and goes on by the time it had.
     */
    @Test
    fun aServerWithoutASetClockMovesNoPhonesTime() = runBlocking {
        val t = two(p)
        t.a.login()
        val before = t.a.clock.now()
        t.server.unsignedSkew = 10L * 3_600_000L
        t.server.unavailable = true
        assertEquals(503, assertFailsWith<ApiException> { t.a.sync(t.circle) }.status)
        val moved = t.a.clock.now() - before
        assertTrue(moved < 60_000UL, "a 503 moved trusted time by $moved ms")
        val fresh = TrustedClock(saved = before)
        assertFailsWith<ApiException> { ServerApi(t.server, TEST_URL, fresh).discovery() }
        assertFalse(fresh.hasHeard, "a new process has heard no time either")
    }

    /**
     * Someone who answers for the server without its key can move a phone's clock forward, but
     * not back, and doesn't raise the highest time: envelopes sent now are still taken, and the
     * next signed time brings trusted time back.
     */
    @Test
    fun anUnsignedTimeAheadNeitherStaysNorExpiresEnvelopes() = runBlocking {
        val t = two(p)
        t.a.login()
        val trueNow = t.a.clock.now()
        t.server.unsignedSkew = 40L * 86_400_000L
        t.a.sync(t.circle)
        assertTrue(t.a.clock.now() > trueNow + 39UL * 86_400_000UL, "an unsigned time moves it forward")
        assertTrue(t.a.clock.highest() < trueNow + 86_400_000UL, "but doesn't raise the highest time")
        t.a.receive(sos(t, trueNow, 1UL))
        assertEquals(listOf("sos"), t.saw.delivered.map { it.payload.string("t") }, "an envelope sent now is taken")
        // The session looks ended by the time forced ahead, so the phone logs in again, and the
        // signed time brings trusted time back.
        t.server.unsignedSkew = 0L
        t.a.login()
        assertTrue(t.a.clock.now() < trueNow + 86_400_000UL, "the next signed time sets it back")
        val before = t.a.clock.now()
        t.server.unsignedSkew = -40L * 86_400_000L
        t.a.sync(t.circle)
        assertTrue(t.a.clock.now() >= before, "an unsigned time doesn't")
    }
}
