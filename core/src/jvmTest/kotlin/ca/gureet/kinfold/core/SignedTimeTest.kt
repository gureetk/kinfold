// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.ServerApi
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.push.PushMessage
import ca.gureet.kinfold.core.push.PushReceipt
import ca.gureet.kinfold.core.push.Pushes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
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
     * Someone who answers for the server without its key can move a phone's clock 10 minutes
     * forward and no more, not back, and doesn't raise the highest time: envelopes sent now are
     * still taken. A time further off, either way, makes the phone ask for a signed one, at most
     * once in 10 minutes, and that one puts its clock right.
     */
    @Test
    fun anUnsignedTimeMovesThePhonesClockTenMinutesAtMost() = runBlocking {
        val t = two(p)
        t.a.login()
        val trueNow = t.a.clock.now()
        val minute = 60_000UL
        val logins = t.server.challenges
        t.server.unsignedSkew = 40L * 86_400_000L
        t.a.sync(t.circle)
        assertTrue(t.a.clock.now() < trueNow + minute, "a time 40 days ahead isn't taken")
        assertEquals(logins + 1, t.server.challenges, "the phone asks for a signed time at once")
        repeat(5) { t.a.sync(t.circle) }
        assertEquals(logins + 1, t.server.challenges, "and then not again for 10 minutes")

        t.server.unsignedSkew = 9L * 60_000L
        t.a.sync(t.circle)
        assertTrue(t.a.clock.now() > trueNow + 8UL * minute, "one nine minutes ahead is")
        assertTrue(t.a.clock.highest() < trueNow + minute, "but doesn't raise the highest time")
        t.a.receive(sos(t, trueNow, 1UL))
        assertEquals(listOf("sos"), t.saw.delivered.map { it.payload.string("t") }, "an envelope sent now is taken")
        t.server.unsignedSkew = 0L
        t.a.login()
        assertTrue(t.a.clock.now() < trueNow + minute, "the next signed time sets it back")

        val before = t.a.clock.now()
        t.server.unsignedSkew = -40L * 86_400_000L
        t.a.sync(t.circle)
        assertTrue(t.a.clock.now() >= before, "an unsigned time doesn't")
    }

    /**
     * A phone whose saved time is far ahead, as one time from a server without a set clock could
     * leave it before, is put right by the first call it makes, and so is what it keeps.
     */
    @Test
    fun aSavedTimeFarAheadIsPutRightAtTheFirstCall() = runBlocking {
        val t = two(p)
        t.a.login()
        val trueNow = t.a.clock.now()
        val tenHours = 36_000_000UL
        t.storage.write(Names.CLOCK, encode { u64(trueNow + tenHours); u64(trueNow) }) // as versions without a signed clock wrote it
        val later = assertNotNull(Client.load(p, t.server, t.storage))
        assertTrue(later.clock.now() >= trueNow + tenHours)
        later.sync(t.circle)
        assertTrue(later.clock.now() < trueNow + 60_000UL)
        val next = assertNotNull(Client.load(p, t.server, t.storage))
        assertTrue(next.clock.now() < trueNow + 60_000UL, "the next process starts right")
    }

    /** [push], a push of [type] that the server signed at [sentAt], sealed to A's phone. */
    private suspend fun sealed(t: Two, type: Int, sentAt: ULong, body: ByteArray): ByteArray {
        val push = Pushes.make(p, t.server.signingKey, t.a.keys.deviceId, type, sentAt, body)
        return Pushes.seal(p, push, t.a.keys.deviceId, t.a.keys.encryption.publicKey)
    }

    /**
     * An SOS that comes as a push to a phone whose own clock is half an hour behind, in a process
     * the push started, which has heard no server yet, as an iPhone's extension is: the phone asks
     * for the server's signed time, judges the push by it, and shows the SOS (§14.2).
     */
    @Test
    fun aPushIsJudgedByASignedTimeWhenTheClockIsOff() = runBlocking {
        val t = two(p)
        t.a.login()
        val now = t.a.clock.now()
        val halfAnHour = 1_800_000L
        // The app last ran an hour ago, by a clock that was wrong already.
        t.storage.write(Names.CLOCK, encode { u64(now - 3_600_000UL); u64(now - 3_600_000UL); u64(now - 3_600_000UL) })
        val record = sos(t, now, 1UL)
        val push = sealed(t, Pushes.RECORDS, now, Pushes.recordsBody(listOf(PushMessage.Record(now, record.copyOfRange(8, record.size)))))

        val woken = assertNotNull(Client.load(p, t.server, t.storage) { System.currentTimeMillis() - halfAnHour })
        val saw = Seen()
        woken.listener = saw
        val logins = t.server.challenges
        assertIs<PushReceipt.Opened>(woken.pushed(push))
        assertEquals(logins + 1, t.server.challenges)
        assertEquals(listOf("sos"), saw.delivered.map { it.payload.string("t") })
    }

    /**
     * A push the server signed two hours ago, held back on its way, to a phone whose clock is
     * right: the phone fetches its inbox, where the SOS still is, and uses nothing of the push. It
     * doesn't log in for each such push.
     */
    @Test
    fun aLatePushOnlyWakesThePhone() = runBlocking {
        val t = two(p)
        t.a.login()
        val now = t.a.clock.now()
        val twoHours = 7_200_000UL
        t.server.inbox.add(sos(t, now - twoHours, 1UL))
        val silence = Pushes.silenceBody(t.circle, t.b.deviceId, now - 3UL * twoHours)
        val woken = assertNotNull(Client.load(p, t.server, t.storage))
        val saw = Seen()
        woken.listener = saw
        val logins = t.server.challenges
        assertIs<PushReceipt.Late>(woken.pushed(sealed(t, Pushes.SILENCE, now - twoHours, silence)))
        assertEquals(listOf("sos"), saw.delivered.map { it.payload.string("t") }, "what the inbox holds")
        assertTrue(saw.silences.isEmpty(), "and nothing of the push")
        assertIs<PushReceipt.Late>(woken.pushed(sealed(t, Pushes.SILENCE, now - twoHours, silence)))
        assertEquals(1, saw.delivered.size)
        assertEquals(logins + 1, t.server.challenges, "one login serves for 10 minutes")
        // One the server didn't sign is dropped, whatever its time says, and fetches nothing.
        val gets = t.server.inboxGets
        val forged = Pushes.make(p, p.crypto.ed25519(ByteArray(32) { 8 }), t.a.keys.deviceId, Pushes.SILENCE, now - twoHours, silence)
        assertIs<PushReceipt.Dropped>(woken.pushed(Pushes.seal(p, forged, t.a.keys.deviceId, t.a.keys.encryption.publicKey)))
        assertEquals(gets, t.server.inboxGets)
        assertEquals(logins + 1, t.server.challenges)
    }
}
