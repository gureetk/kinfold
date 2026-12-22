// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Backoff
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.ServerApi
import ca.gureet.kinfold.core.client.SilenceAlert
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.client.WebSocket
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.framesLenient
import ca.gureet.kinfold.core.client.grantOf
import ca.gureet.kinfold.core.client.percentEncode
import ca.gureet.kinfold.core.client.unframe
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.IdentityChain
import ca.gureet.kinfold.core.identity.IdentityLink
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.push.PushMessage
import ca.gureet.kinfold.core.push.PushReceipt
import ca.gureet.kinfold.core.push.Pushes
import ca.gureet.kinfold.core.push.WatchGrant
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The parts of the client layer that need no server: trusted time, the backoff, frames, device
 * keys, payloads, pushes that come on the stream and the API's errors. ClientServerTest, on the
 * JVM, runs the rest against a real server.
 */
class ClientTest {
    /** A classical device's, wherever the tests run, so that stored keys have the same shape everywhere. */
    private val p = Primitives(ClassicalCrypto(platformCrypto()))

    @Test
    fun trustedTimeCountsOnFromTheServer() {
        var mono = 1_000L
        var wall = 5_000L
        val clock = TrustedClock(saved = 9_000UL, monotonic = { mono }, wall = { wall })
        // Before the server is heard: the later of the wall clock and the time saved (PROTOCOL.md §8.4).
        assertEquals(9_000UL, clock.now())
        wall = 20_000L
        assertEquals(20_000UL, clock.now())
        clock.observe(100_000UL)
        mono += 2_500
        assertEquals(102_500UL, clock.now())
        assertFalse(clock.askForSigned(), "a device that can't log in yet takes the first time it hears")
        // From then on the wall clock doesn't count, whatever the person sets it to.
        wall = 0L
        assertEquals(102_500UL, clock.now())
        // What is saved for the next process is trusted time now, not the server time it counts from.
        assertEquals(102_500UL, clock.lastServerTime)
        assertTrue(clock.hasHeard)
    }

    /**
     * A time heard behind trusted time, from an answer that took longer to be read than the last,
     * never sets it back: a phone's reports must carry times that only go forward. An unsigned time
     * never sets it back at all; a signed one more than a minute behind means the server's clock
     * went back, and is followed (PROTOCOL.md §8.4).
     */
    @Test
    fun trustedTimeStepsBackOnlyOnASignedTime() {
        var mono = 0L
        val clock = TrustedClock(monotonic = { mono }, wall = { 0L })
        clock.observe(100_000UL)
        mono += 1_000
        assertEquals(101_000UL, clock.now())
        clock.observe(100_700UL) // left the server earlier, read late
        assertEquals(101_000UL, clock.now())
        assertEquals(101_000UL, clock.lastServerTime)
        clock.observe(101_200UL)
        assertEquals(101_200UL, clock.now())
        mono += 1_000
        clock.observe(102_200UL - 60_001UL)
        assertEquals(102_200UL, clock.now(), "an unsigned time never sets it back")
        clock.observeSigned(102_200UL - 30_000UL)
        assertEquals(102_200UL, clock.now(), "a signed one less than a minute behind is a late answer")
        clock.observeSigned(102_200UL - 60_001UL)
        assertEquals(42_199UL, clock.now())

        // A new process, which has heard nothing yet, takes no unsigned time behind the one saved,
        // nor behind its wall clock: no unsigned time is a way back.
        val next = TrustedClock(saved = 500_000UL, monotonic = { mono }, wall = { 0L }, registered = true)
        next.observe(400_000UL)
        assertEquals(500_000UL, next.now(), "the first unsigned time is no way back")
        assertFalse(next.hasHeard)
        next.observe(600_000UL)
        assertEquals(600_000UL, next.now())
        val later = TrustedClock(saved = 500_000UL, monotonic = { mono }, wall = { 700_000L }, registered = true)
        later.observe(600_000UL)
        assertFalse(later.hasHeard, "an unsigned time behind the wall clock")
        assertEquals(700_000UL, later.now())

        // A device that isn't registered yet takes the first time whatever its wall clock says, but not behind one saved.
        val fresh = TrustedClock(saved = 500_000UL, monotonic = { mono }, wall = { 9_000_000L })
        fresh.observe(400_000UL)
        assertFalse(fresh.hasHeard)
        fresh.observe(600_000UL)
        assertEquals(600_000UL, fresh.now())

        // A time past 2^63 is never taken, and adding the time since can't wrap around.
        val edge = TrustedClock(monotonic = { mono }, wall = { 0L })
        edge.observe(ULong.MAX_VALUE)
        assertFalse(edge.hasHeard)
        edge.observe(Long.MAX_VALUE.toULong() - 10UL)
        mono += 1_000
        assertEquals(Long.MAX_VALUE.toULong(), edge.now(), "it stops at the last time")
        edge.observe(5_000UL)
        assertEquals(Long.MAX_VALUE.toULong(), edge.now(), "and an unsigned time still can't set it back")
    }

    /**
     * Unsigned times move trusted time at most 10 minutes ahead of the last signed one plus the
     * time since (PROTOCOL.md §8.4): not in one step, not in many small ones, and not from one
     * process to the next. One further ahead calls for a signed time, once in 10 minutes.
     */
    @Test
    fun unsignedTimesMoveTrustedTimeAtMostTenMinutesAhead() {
        val start = 1_800_000_000_000UL
        val minute = 60_000UL
        var mono = 0L
        var wall = start.toLong()
        val clock = TrustedClock(monotonic = { mono }, wall = { wall }, registered = true)
        clock.observeSigned(start)
        clock.observe(start + 600UL * minute)
        assertEquals(start, clock.now(), "ten hours ahead isn't taken")
        assertTrue(clock.askForSigned(), "it calls for a signed time")
        assertFalse(clock.askForSigned(), "once")
        clock.observeSigned(start)

        var t = start
        repeat(67) {
            t += 9UL * minute
            clock.observe(t)
        }
        assertEquals(start + 9UL * minute, clock.now(), "nor ten hours in steps of nine minutes")
        assertFalse(clock.askForSigned(), "asked less than 10 minutes ago")
        mono += 600_000L
        assertTrue(clock.askForSigned(), "the call stands until it is answered")
        clock.observe(start + 20UL * minute) // the signed clock has run 10 minutes since
        assertEquals(start + 20UL * minute, clock.now())

        // Each new process starts from the signed clock the last one kept, not from trusted time.
        var trusted = clock.lastServerTime
        val signed = assertNotNull(clock.signedToSave())
        assertEquals(start + 10UL * minute, signed)
        wall = 0L
        repeat(10) {
            val next = TrustedClock(trusted, monotonic = { mono }, wall = { wall }, savedSigned = signed, registered = true)
            next.observe(next.now() + 9UL * minute)
            trusted = next.lastServerTime
            assertNull(next.signedToSave(), "a process that took no signed time has none to keep")
        }
        assertEquals(start + 20UL * minute, trusted, "restarts add nothing")
    }

    /**
     * The limit costs an honest server nothing (§8.4): the signed clock runs on through a sleep of
     * days, and in a new process whose wall clock is wrong the first time heard calls for a signed
     * one, which puts trusted time right.
     */
    @Test
    fun anHonestTimeIsTakenAfterASleepAndPutsAWrongWallClockRight() {
        val now = 1_800_000_000_000UL
        val hour = 3_600_000UL
        val threeDays = 72UL * hour
        var mono = 0L
        val slept = TrustedClock(monotonic = { mono }, wall = { 0L }, registered = true)
        slept.observeSigned(now)
        mono += threeDays.toLong()
        slept.observe(now + threeDays + 1_000UL)
        assertEquals(now + threeDays + 1_000UL, slept.now())
        assertFalse(slept.askForSigned())

        for (wrong in listOf(now - 3UL * hour, now + 3UL * hour, now + 120_000UL)) {
            val clock = TrustedClock(saved = now - 24UL * hour, monotonic = { mono }, wall = { wrong.toLong() }, registered = true)
            clock.observe(now)
            assertEquals(wrong, clock.now(), "an unsigned time doesn't move it")
            assertTrue(clock.askForSigned(), "but calls for a signed one")
            clock.observeSigned(now)
            assertEquals(now, clock.now())
            clock.observe(now + 1UL)
            assertFalse(clock.askForSigned())
        }
        // A saved time that was once pushed ahead is found out the same way.
        val pushed = TrustedClock(saved = now + 10UL * hour, monotonic = { mono }, wall = { now.toLong() }, registered = true)
        pushed.observe(now)
        assertTrue(pushed.askForSigned())
        pushed.observeSigned(now)
        assertEquals(now, pushed.now())
    }

    /**
     * The highest time rises only on a signed time and the monotonic time since, never falls, and
     * is kept from one process to the next as the later of what each saw.
     */
    @Test
    fun theHighestTimeRisesOnlyOnTheServersSignature() {
        var mono = 0L
        val clock = TrustedClock(monotonic = { mono }, wall = { 0L }, savedHighest = 50_000UL)
        assertEquals(50_000UL, clock.highest())
        clock.observe(10_000_000UL)
        assertEquals(50_000UL, clock.highest(), "an unsigned time doesn't raise it")
        clock.observeSigned(100_000UL)
        assertEquals(100_000UL, clock.highest())
        mono += 5_000
        assertEquals(105_000UL, clock.highest())
        clock.observeSigned(40_000UL)
        assertEquals(40_000UL, clock.now(), "trusted time follows the signed step back")
        assertEquals(105_000UL, clock.highest(), "the highest time doesn't")
        mono += 5_000
        assertEquals(105_000UL, clock.highest(), "it stands still, and doesn't run on from a time the server took back")
        clock.observeSigned(104_000UL)
        mono += 3_000
        assertEquals(107_000UL, clock.highest(), "until signed time has passed it")
        clock.raiseHighest(90_000UL)
        assertEquals(107_000UL, clock.highest())
        clock.raiseHighest(200_000UL)
        assertEquals(200_000UL, clock.highestToSave())
    }

    @Test
    fun backoffDoublesToFiveMinutesWithJitter() {
        val b = Backoff(Random(1))
        repeat(14) { i ->
            val base = minOf(1_000L shl minOf(i, 9), 300_000L)
            assertTrue(b.next() in base / 2..base, "wait $i")
        }
        b.reset()
        assertTrue(b.next() in 500L..1_000L)
        assertTrue(b.next(60_000L) >= 60_000L)
    }

    @Test
    fun framesRoundTripAndRefuseWhatDoesNotFit() {
        val parts = listOf(byteArrayOf(1, 2, 3), ByteArray(0), ByteArray(300) { it.toByte() })
        val body = frames(*parts.toTypedArray())
        assertEquals(parts.map { it.toList() }, unframe(body).map { it.toList() })
        assertFailsWith<ClientException> { unframe(body.copyOf(body.size - 1)) }
        assertFailsWith<ClientException> { unframe(body + byteArrayOf(0, 0)) }
        // What storage keeps: whole frames, without a last one a crash cut off.
        assertEquals(parts.map { it.toList() }, framesLenient(body + byteArrayOf(0, 0, 1)).map { it.toList() })
        assertEquals(2, framesLenient(body.copyOf(body.size - 1)).size)
    }

    @Test
    fun aQueryKeepsOnlyUnreservedCharacters() {
        assertEquals("aZ09-._~%2F%3D%20%C3%A9%25", percentEncode("aZ09-._~/= é%"))
    }

    @Test
    fun deviceKeysAreValidAndSurviveStorage() = sync {
        val now = 1_794_571_200_000UL
        val k = DeviceKeys.create(p, DeviceKind.PHONE, now)
        assertTrue(k.cert.isWellFormed(p))
        assertEquals(k.accountId, k.cert.accountId)
        assertTrue(k.bundle.isValidFor(p, k.cert.dskPub, k.accountId))
        assertTrue(k.bundle.isCurrentAt(now))
        assertEquals(KeyBundle.MAX_LIFE_MS, k.bundle.notAfter - k.bundle.notBefore)
        val back = DeviceKeys.decode(p, k.encode())
        assertEquals(k.deviceId, back.deviceId)
        assertEquals(k.accountId, back.accountId)
        assertEquals(k.keyId, back.keyId)
        assertContentEquals(k.cert.encode(), back.cert.encode())
        assertContentEquals(k.bundle.encode(), back.bundle.encode())
        assertContentEquals(k.identityPub, back.identityPub)
        assertContentEquals(k.encryption.publicKey, back.encryption.publicKey)
        assertFailsWith<ProtocolException> { DeviceKeys.decode(p, k.encode() + byteArrayOf(0)) }
        assertFailsWith<ProtocolException> { DeviceKeys.decode(p, byteArrayOf(6) + k.encode().copyOfRange(1, k.encode().size)) }
    }

    @Test
    fun theIdentityKeyIsKeptSealed() = sync {
        val now = 1_794_571_200_000UL
        val vault = TestVault()
        val seed = p.random(32)
        val k = DeviceKeys.create(p, DeviceKind.PHONE, now, seed, vault)
        // §4.1: what is stored holds the seed only as the vault sealed it, and the public key.
        assertTrue(k.identitySealed)
        assertFalse(contains(k.encode(), seed), "the stored keys don't hold the seed")
        assertContentEquals(p.crypto.ed25519(seed).publicKey, k.identityPub)
        val back = DeviceKeys.decode(p, k.encode())
        assertTrue(back.identitySealed)
        assertEquals(k.accountId, back.accountId)
        assertContentEquals(k.encode(), back.encode())
        assertTrue(vault.opened.isEmpty(), "keeping and loading the keys asks nobody")
        // Without a lock the seed is kept as it is, and sealed once there is one.
        vault.canSeal = false
        val plain = DeviceKeys.create(p, DeviceKind.PHONE, now, seed, vault)
        assertFalse(plain.identitySealed)
        assertTrue(contains(plain.encode(), seed))
        // A stored seed that isn't the key's doesn't load.
        val wrong = plain.encode()
        wrong[5] = (wrong[5].toInt() xor 1).toByte()
        assertFailsWith<ProtocolException> { DeviceKeys.decode(p, wrong) }
    }

    private fun contains(data: ByteArray, part: ByteArray): Boolean = (0..data.size - part.size).any { i -> part.indices.all { data[i + it] == part[it] } }

    /**
     * [k]'s record, with no retired keys, as an older format kept it: format 4 without the flag
     * for an X-Wing key after the encryption key; before that, the seed in place of the sealed
     * key and its public half too, and [cut] bytes fewer at the end.
     */
    private fun legacy(k: DeviceKeys, format: Int, cut: Int): ByteArray {
        val e = k.encode()
        assertEquals(listOf(5, 0, 33, 0, 0), e.slice(listOf(0, 2, 3, 4, 133)).map { it.toInt() }, "format 5, a seed kept as it is, no X-Wing key")
        if (format == 4) return byteArrayOf(4) + e.copyOfRange(1, 133) + e.copyOfRange(134, e.size)
        return byteArrayOf(format.toByte(), e[1]) + e.copyOfRange(5, 37) + e.copyOfRange(69, 133) + e.copyOfRange(134, e.size - cut)
    }

    @Test
    fun aNewIdentityKeyKeepsTheAccountAndItsChain() = sync {
        val now = 1_794_571_200_000UL
        val first = p.random(32)
        val k = DeviceKeys.create(p, DeviceKind.PHONE, now, first)
        val seed = p.random(32)
        val link = IdentityLink.create(p, k.accountId, p.crypto.ed25519(first), p.crypto.ed25519(seed))
        val r = k.withIdentity(p, seed, IdentityChain(listOf(link)), IdentityVault.NONE, now + 1000UL)
        // §4.3: the same account, device and keys; a certificate under the new key, which the chain proves.
        assertEquals(k.accountId, r.accountId)
        assertEquals(k.deviceId, r.deviceId)
        assertEquals(k.keyId, r.keyId)
        assertEquals(Bytes.of(p.crypto.ed25519(seed).publicKey), r.cert.ikPub)
        assertTrue(r.cert.isWellFormed(p))
        assertTrue(r.chain.provesAccountOf(p, r.cert))
        val back = DeviceKeys.decode(p, r.encode())
        assertEquals(k.accountId, back.accountId)
        assertContentEquals(r.chain.encode(), back.chain.encode())
        assertContentEquals(r.identityPub, back.identityPub)
        // A chain that doesn't extend the device's own, or doesn't end in the key, is refused.
        assertFailsWith<ProtocolException> { r.withIdentity(p, seed, IdentityChain(listOf(link)), IdentityVault.NONE, now) }
        val other = p.random(32)
        val stray = IdentityLink.create(p, k.accountId, p.crypto.ed25519(p.random(32)), p.crypto.ed25519(other))
        assertFailsWith<ProtocolException> { r.withIdentity(p, other, IdentityChain(listOf(link, stray)), IdentityVault.NONE, now) }
        assertFailsWith<ProtocolException> { k.withIdentity(p, other, IdentityChain(listOf(link)), IdentityVault.NONE, now) }
        // Stored keys whose chain doesn't end in their key don't load.
        val bad = r.encode()
        bad[bad.size - 1] = (bad[bad.size - 1].toInt() xor 1).toByte()
        assertFailsWith<ProtocolException> { DeviceKeys.decode(p, bad) }
    }

    @Test
    fun aRotatedKeyKeepsTheOldOneForAWhile() = sync {
        val day = 86_400_000UL
        val now = 1_794_571_200_000UL
        val k = DeviceKeys.create(p, DeviceKind.PHONE, now)
        val r = k.rotated(p, now + 7UL * day)
        // A new encryption key and a two-week bundle for it (§4.5), the same device and account.
        assertTrue(r.keyId != k.keyId)
        assertEquals(k.deviceId, r.deviceId)
        assertTrue(r.bundle.isValidFor(p, r.cert.dskPub, r.accountId))
        assertTrue(r.bundle.isCurrentAt(now + 7UL * day))
        assertEquals(DeviceKeys.ROTATED_LIFE_MS, r.bundle.notAfter - r.bundle.notBefore)
        // Both keys open what was wrapped to them; the old one is retired, last current at the rotation.
        assertEquals(setOf(k.keyId, r.keyId), r.hpkeKeys.keys)
        assertContentEquals(k.encryption.publicKey, r.hpkeKeys.getValue(k.keyId).x25519.publicKey)
        assertEquals(listOf(now + 7UL * day), r.retired.map { it.lastCurrentAt })
        // Kept in storage, retired key and all.
        val back = DeviceKeys.decode(p, r.encode())
        assertEquals(r.keyId, back.keyId)
        assertEquals(setOf(k.keyId, r.keyId), back.hpkeKeys.keys)
        assertEquals(r.retired.map { it.lastCurrentAt }, back.retired.map { it.lastCurrentAt })
        // A device kept before the identity key could be sealed reads as one whose key isn't
        // sealed yet; one kept before the chain was kept, as one with none; one kept before keys
        // were retired, as one with no retired keys either. The last bytes are the retired count
        // and an empty chain's length.
        val first = k.encode()
        assertEquals(listOf(0, 0, 0), first.takeLast(3).map { it.toInt() })
        val classical = DeviceKeys.decode(p, legacy(k, 4, 0))
        assertEquals(k.keyId, classical.keyId)
        assertNull(classical.encryptionPq)
        assertContentEquals(first, classical.encode(), "read back, it is kept as format 5")
        val plain = DeviceKeys.decode(p, legacy(k, 3, 0))
        assertEquals(k.keyId, plain.keyId)
        assertFalse(plain.identitySealed)
        assertContentEquals(k.identityPub, plain.identityPub)
        assertContentEquals(first, plain.encode(), "read back, it is kept as format 5")
        val noChain = DeviceKeys.decode(p, legacy(k, 2, 2))
        assertEquals(k.keyId, noChain.keyId)
        assertTrue(noChain.chain.links.isEmpty())
        val old = DeviceKeys.decode(p, legacy(k, 1, 3))
        assertEquals(k.keyId, old.keyId)
        assertEquals(emptyList(), old.retired)
        // 32 days after it was last current the old key goes, unless a log still holds it.
        val rotatedAt = now + 7UL * day
        assertEquals(1, r.withRetired(emptySet(), rotatedAt + 31UL * day).retired.size)
        assertEquals(0, r.withRetired(emptySet(), rotatedAt + 33UL * day).retired.size)
        val held = r.withRetired(setOf(k.keyId), rotatedAt + 33UL * day)
        assertEquals(listOf(rotatedAt + 33UL * day), held.retired.map { it.lastCurrentAt })
        assertTrue(r.withRetired(setOf(k.keyId), rotatedAt + 60_000UL) === r, "no change within the hour")
        // A mark ahead of the time it is judged by, as one made from a server time pushed forward,
        // is brought back to that time, whether a log still holds the key or not.
        val early = rotatedAt - 10UL * day
        assertEquals(listOf(early), r.withRetired(emptySet(), early).retired.map { it.lastCurrentAt })
        assertEquals(listOf(early), r.withRetired(setOf(k.keyId), early).retired.map { it.lastCurrentAt })
        assertEquals(0, r.withRetired(emptySet(), early).withRetired(emptySet(), early + 33UL * day).retired.size)
    }

    @Test
    fun aRecordFromBeforeXWingKeepsItsRetiredKeys() = sync {
        val now = 1_794_571_200_000UL
        val r = DeviceKeys.create(p, DeviceKind.PHONE, now).rotated(p, now + 1000UL)
        // Format 4 had no flag for an X-Wing key, after the encryption key or after a retired key.
        val e = r.encode()
        assertEquals(listOf(5, 0, 1, 0, 0, 0), e.slice(listOf(0, 133, e.size - 44, e.size - 3, e.size - 2, e.size - 1)).map { it.toInt() })
        val four = byteArrayOf(4) + e.copyOfRange(1, 133) + e.copyOfRange(134, e.size - 3) + e.copyOfRange(e.size - 2, e.size)
        val back = DeviceKeys.decode(p, four)
        assertEquals(r.hpkeKeys.keys, back.hpkeKeys.keys)
        assertContentEquals(e, back.encode())
    }

    @Test
    fun aDeviceWithXWingKeepsAnXWingKey() = sync {
        val day = 86_400_000UL
        val now = 1_794_571_200_000UL
        val pq = Primitives(TestXWingCrypto(platformCrypto()))
        // A platform that passes the self-test (§4.4) makes a bundle with an X-Wing key, and a
        // wrap to it with suite 0x0002 opens with the key kept beside the X25519 one.
        val k = DeviceKeys.create(pq, DeviceKind.PHONE, now)
        assertTrue(k.bundle.pq)
        assertTrue(k.bundle.isValidFor(pq, k.cert.dskPub, k.accountId))
        val first = k.bundle.pqPub.toByteArray()
        assertTrue(opens(k.hpkeKeys.getValue(k.keyId), first))
        assertFalse(opens(DeviceKeys.create(pq, DeviceKind.PHONE, now).hpkeKeys.values.single(), first), "another device's key opens nothing")
        // Kept in storage: the seed, beside the bundle that holds its public key.
        val back = DeviceKeys.decode(pq, k.encode())
        assertContentEquals(k.encode(), back.encode())
        assertTrue(opens(back.hpkeKeys.getValue(k.keyId), first))
        // The next bundle has a new X-Wing key; the old one is retired with its X25519 key, and opens what was wrapped to it.
        val r = k.rotated(pq, now + 7UL * day)
        assertTrue(r.bundle.pq)
        assertNotEquals(k.bundle.pqPub, r.bundle.pqPub)
        val stored = DeviceKeys.decode(pq, r.encode())
        assertContentEquals(r.encode(), stored.encode())
        assertTrue(opens(stored.hpkeKeys.getValue(k.keyId), first))
        assertTrue(opens(stored.hpkeKeys.getValue(r.keyId), r.bundle.pqPub.toByteArray()))
        // A device that can no longer use X-Wing, on a system without it or after an update that
        // broke it, loads its keys but opens no X-Wing wrap, and makes no bundle without an X-Wing
        // key: it has to be removed and added again.
        val broken = Primitives(BrokenXWingCrypto(platformCrypto()))
        for (q in listOf(p, broken)) {
            val lost = DeviceKeys.decode(q, r.encode())
            assertEquals(r.keyId, lost.keyId)
            assertFalse(opens(lost.hpkeKeys.getValue(r.keyId), r.bundle.pqPub.toByteArray()))
            assertFailsWith<PostQuantumLostException> { lost.rotated(q, now + 14UL * day) }
        }
        assertNull(DeviceKeys.decode(p, r.encode()).encryptionPq)
        // A classical device gains an X-Wing key with its next bundle once its platform passes;
        // a platform that fails the self-test makes classical bundles.
        val c = DeviceKeys.create(p, DeviceKind.PHONE, now)
        assertFalse(c.bundle.pq)
        assertTrue(c.rotated(pq, now + day).bundle.pq)
        assertFalse(DeviceKeys.create(broken, DeviceKind.PHONE, now).bundle.pq)
        assertFalse(c.rotated(broken, now + day).bundle.pq)
    }

    /** Whether [key] opens a secret sealed to the X-Wing key [pqPub] with suite 0x0002. */
    private suspend fun opens(key: DeviceKey, pqPub: ByteArray): Boolean {
        val info = "kinfold test".encodeToByteArray()
        val secret = p.random(32)
        val sealed = TestXWingCrypto(platformCrypto()).xwing.seal(pqPub, info, secret)
        return key.open(Protocol.SUITE_XWING, sealed.enc, info, sealed.ciphertext)?.contentEquals(secret) == true
    }

    @Test
    fun aWelcomeCarriesTheNewestRunOfSecrets() {
        val head = Bytes.of(ByteArray(32) { 3 })
        val s = { b: Int -> ByteArray(32) { b.toByte() } }
        val w = Payloads.welcome(mapOf(0L to s(1), 1L to s(2), 3L to s(3)), head)
        assertEquals(3L, w.long("first"))
        assertEquals(listOf(Base64Url.encode(s(3))), (w["epochs"] as Json.Arr).items.map { (it as Json.Str).value })
        val w2 = Payloads.welcome(mapOf(0L to s(1), 1L to s(2)), head)
        assertEquals(0L, w2.long("first"))
        assertEquals(2, (w2["epochs"] as Json.Arr).items.size)
        assertNotNull(Json.parsePayload(w.encode()))
        val many = (0L until 300L).associateWith { s(it.toInt()) }
        val w3 = Payloads.welcome(many, head)
        assertEquals(44L, w3.long("first"))
        assertEquals(256, (w3["epochs"] as Json.Arr).items.size)
    }

    @Test
    fun aRefreshCarriesTheRunFromTheOldestEpochAskedFor() {
        val head = Bytes.of(ByteArray(32) { 3 })
        val s = { b: Int -> ByteArray(32) { b.toByte() } }
        val held = mapOf(0L to s(1), 1L to s(2), 2L to s(3), 4L to s(4))
        val r = assertNotNull(Payloads.refresh(held, listOf(4L, 1L), head))
        assertEquals("refresh", r.string("t"))
        assertEquals(1L, r.long("first"))
        assertEquals(listOf(s(2), s(3)).map { Base64Url.encode(it) }, (r["epochs"] as Json.Arr).items.map { (it as Json.Str).value })
        assertNotNull(Json.parsePayload(r.encode()))
        // Asked only for epochs it lacks, a device has nothing to answer.
        assertNull(Payloads.refresh(held, listOf(3L, 5L), head))
        val many = (0L until 300L).associateWith { s(it.toInt()) }
        assertEquals(256, (Payloads.refresh(many, listOf(10L), head)!!["epochs"] as Json.Arr).items.size)

        val req = Payloads.refreshRequest(listOf(3L, 5L))
        assertEquals(listOf(3L, 5L), (req["epochs"] as Json.Arr).items.map { (it as Json.Num).value })
        assertNotNull(Json.parsePayload(req.encode()))
    }

    @Test
    fun aGrantTravelsInItsPayload() = sync {
        val dsk = p.crypto.ed25519(ByteArray(32) { 5 })
        val grant = WatchGrant.issue(p, dsk, Bytes.of(ByteArray(16) { 1 }), Bytes.of(ByteArray(16) { 2 }), Bytes.of(ByteArray(16) { 3 }), 60, 1_000UL, 2_000UL)
        val back = assertNotNull(grantOf(Json.parsePayload(Payloads.watchGrant(grant).encode())!!))
        assertContentEquals(grant.encode(), back.encode())
        assertNull(grantOf(Payloads.liveRequest()))
    }

    @Test
    fun aPushOnTheStreamIsCheckedLikeASealedOne() = sync {
        val server = p.crypto.ed25519(ByteArray(32) { 9 })
        val serverKey = Bytes.of(server.publicKey)
        val device = Bytes.of(ByteArray(16) { 4 })
        val sentAt = 1_794_571_200_000UL
        val body = Pushes.silenceBody(Bytes.of(ByteArray(16) { 1 }), Bytes.of(ByteArray(16) { 2 }), 77UL)
        val push = Pushes.make(p, server, device, Pushes.SILENCE, sentAt, body)
        val opened = assertIs<PushReceipt.Opened>(Pushes.openSigned(p, push, device, serverKey, sentAt + 600_000UL))
        assertEquals(77UL, assertIs<PushMessage.Silence>(opened.message).lastSeenAt)
        fun dropped(r: PushReceipt) = assertIs<PushReceipt.Dropped>(r).reason
        val other = Bytes.of(p.crypto.ed25519(ByteArray(32) { 8 }).publicKey)
        assertEquals(PushReceipt.Drop.BAD_SIGNATURE, dropped(Pushes.openSigned(p, push, Bytes.of(ByteArray(16) { 5 }), serverKey, sentAt)))
        assertEquals(PushReceipt.Drop.BAD_SIGNATURE, dropped(Pushes.openSigned(p, push, device, other, sentAt)))
        assertEquals(PushReceipt.Drop.BAD_TIME, dropped(Pushes.openSigned(p, push, device, serverKey, sentAt + 600_001UL)))
        assertEquals(PushReceipt.Drop.MALFORMED, dropped(Pushes.openSigned(p, push.copyOf(push.size - 1), device, serverKey, sentAt)))
        assertEquals(PushReceipt.Drop.WRONG_SIZE, dropped(Pushes.openSigned(p, ByteArray(Pushes.PLAIN_SIZE + 1), device, serverKey, sentAt)))
    }

    @Test
    fun aSealedPushIsHandledAsTheStreamWould() = sync {
        // A device as an iPhone's extension finds it in the app's files, with no network at all.
        val server = p.crypto.ed25519(ByteArray(32) { 9 })
        val storage = MemoryStorage()
        val keys = DeviceKeys.create(p, DeviceKind.PHONE, wallMillis().toULong())
        storage.write(Names.SERVER, encode {
            vec16("https://kinfold.example".encodeToByteArray())
            bytes(server.publicKey)
        })
        storage.write(Names.DEVICE, keys.encode())
        // Unit tests on Android have no monotonic clock.
        val c = assertNotNull(Client.load(p, NoNetwork, storage, monotonic = ::wallMillis, wall = ::wallMillis))
        val heard = ArrayList<String>()
        c.listener = object : ClientListener {
            override suspend fun silence(alert: SilenceAlert) {
                heard.add("silence ${alert.lastSeenAt}")
            }

            override suspend fun pushDropped(reason: PushReceipt.Drop) {
                heard.add("dropped $reason")
            }
        }
        val sentAt = wallMillis().toULong()
        val body = Pushes.silenceBody(Bytes.of(ByteArray(16) { 1 }), Bytes.of(ByteArray(16) { 2 }), 77UL)
        val push = Pushes.make(p, server, keys.deviceId, Pushes.SILENCE, sentAt, body)
        val sealed = Pushes.seal(p, push, keys.deviceId, keys.encryption.publicKey)
        assertEquals(Pushes.SEALED_SIZE, sealed.size)
        assertIs<PushReceipt.Opened>(c.pushed(sealed))
        // Sealed to another key, cut short, or signed by another server: dropped, and only the log hears of it.
        val elsewhere = Pushes.seal(p, push, keys.deviceId, DeviceKeys.create(p, DeviceKind.PHONE, sentAt).encryption.publicKey)
        assertIs<PushReceipt.Dropped>(c.pushed(elsewhere))
        assertIs<PushReceipt.Dropped>(c.pushed(sealed.copyOf(sealed.size - 1)))
        val forged = Pushes.make(p, p.crypto.ed25519(ByteArray(32) { 8 }), keys.deviceId, Pushes.SILENCE, sentAt, body)
        assertIs<PushReceipt.Dropped>(c.pushed(Pushes.seal(p, forged, keys.deviceId, keys.encryption.publicKey)))
        assertEquals(listOf("silence 77", "dropped UNKNOWN_KEY", "dropped WRONG_SIZE", "dropped BAD_SIGNATURE"), heard)
    }

    @Test
    fun countersCarryOnFromWhatIsStored() {
        val storage = MemoryStorage()
        assertEquals(1UL, storage.next("seq", 1UL))
        assertEquals(2UL, storage.next("seq", 1UL))
        // The sequence number as clients before Storage.next kept it: a u64, the next one to use.
        storage.write("seq", encode { u64(41UL) })
        assertEquals(41UL, storage.next("seq", 1UL))
        assertContentEquals(encode { u64(42UL) }, storage.read("seq"))
        // Something that isn't a counter is an error, never a reason to count again from the start.
        storage.write("seq", byteArrayOf(1, 2, 3))
        assertFailsWith<ProtocolException> { storage.next("seq", 1UL) }
    }

    /** A transport for tests that must not reach a server. */
    private object NoNetwork : Transport {
        override suspend fun exchange(request: HttpRequest): HttpResponse = throw TransportException("no network in this test")

        override suspend fun connect(url: String, headers: Map<String, String>, pingIntervalMs: Long): WebSocket =
            throw TransportException("no network in this test")
    }

    @Test
    fun jsonArraysAtTheTopLevel() {
        val limits = Json.Limits.MESSAGE
        assertEquals(3, Json.parseArray("""[{"a":1},2,"x"]""".encodeToByteArray(), limits)?.items?.size)
        assertEquals(0, Json.parseArray(" [ ] ".encodeToByteArray(), limits)?.items?.size)
        assertNull(Json.parseArray("""{"a":1}""".encodeToByteArray(), limits))
        assertNull(Json.parseArray("[1] x".encodeToByteArray(), limits))
        assertNull(Json.parseArray("""[{"a":1,"a":2}]""".encodeToByteArray(), limits))
        assertNull(Json.parseObject("[1]".encodeToByteArray(), limits))
    }

    @Test
    fun theServersErrorsCarryTheirFields() {
        val head = Base64Url.encode(ByteArray(32) { 6 })
        val e = ServerApi.errorOf(422, """{"error":"stale_head","message":"x","seq":4,"head":"$head"}""".encodeToByteArray(), 7)
        assertEquals(Reason.STALE_HEAD, e.reason)
        assertEquals(4L, e.seq)
        assertEquals(Bytes.of(ByteArray(32) { 6 }), e.head)
        assertEquals(7L, e.retryAfterS)
        val proxy = ServerApi.errorOf(502, "<html>".encodeToByteArray(), null)
        assertEquals("http_502", proxy.error)
        assertNull(proxy.reason)
        // A stream result has no headers, so a 429 carries retry_after in its JSON (API.md §7).
        assertEquals(30L, ServerApi.errorOf(429, """{"error":"rate_limited","retry_after":30}""".encodeToByteArray(), null).retryAfterS)
    }
}
