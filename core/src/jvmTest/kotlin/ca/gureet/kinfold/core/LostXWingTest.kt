// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.framesLenient
import ca.gureet.kinfold.core.client.removeDevice
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.crypto.Crypto
import ca.gureet.kinfold.core.crypto.HpkeKey
import ca.gureet.kinfold.core.crypto.HpkeSealed
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.XWing
import ca.gureet.kinfold.core.crypto.XWingSelfTest
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.identity.DeviceCert
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.IdentityChain
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.hexBytes
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A platform whose X-Wing follows another version: it makes keys, seals, and opens its own seals,
 * but not the known answer, so the self-test of §4.4 fails. [selfTests] counts how often the known
 * answer's key was asked for, which only the self-test does.
 */
internal class OtherVersionXWing(inner: Crypto = platformCrypto()) : Crypto by inner {
    private val good = TestXWingCrypto(inner).xwing
    var selfTests = 0

    override val xwing: XWing = object : XWing by good {
        override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey {
            if (!seed.contentEquals(hexBytes(XWingSelfTest.SEED))) return good.key(seed, publicKey)
            selfTests++
            return opening(hexBytes(XWingSelfTest.PUB)) { _, _, _ -> null }
        }
    }
}

/** A platform whose X-Wing ignores `info`: it opens its own seals, and the known answer under any `info`. */
internal class InfoBlindXWing(inner: Crypto = platformCrypto()) : Crypto by inner {
    private val good = TestXWingCrypto(inner).xwing
    private val fixed = ByteArray(32)

    override val xwing: XWing = object : XWing by good {
        override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey {
            if (seed.contentEquals(hexBytes(XWingSelfTest.SEED))) return opening(hexBytes(XWingSelfTest.PUB)) { _, _, _ -> hexBytes(XWingSelfTest.SECRET) }
            val k = good.key(seed, publicKey)
            return opening(k.publicKey) { enc, _, ct -> k.open(enc, fixed, ct) }
        }

        override suspend fun seal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed = good.seal(publicKey, fixed, plaintext)
    }
}

/** A platform whose X-Wing passes the known answer and works with every key but the one whose public half is [forgotten]. */
internal class ForgetsOneKey(private val forgotten: ByteArray, inner: Crypto = platformCrypto()) : Crypto by inner {
    private val good = TestXWingCrypto(inner).xwing

    override val xwing: XWing = object : XWing by good {
        override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey =
            if (publicKey.contentEquals(forgotten)) opening(publicKey) { _, _, _ -> null } else good.key(seed, publicKey)
    }
}

/** A key with the public half [pub] that opens to whatever [opened] says. */
private fun opening(pub: ByteArray, opened: suspend (ByteArray, ByteArray, ByteArray) -> ByteArray?): HpkeKey = object : HpkeKey {
    override val publicKey: ByteArray get() = pub.copyOf()

    override suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? = opened(enc, info, ciphertext)
}

/**
 * What a phone does whose X-Wing passed the self-test (PROTOCOL.md §4.4) in an earlier run, when it
 * made and stored an X-Wing key, and fails it in this one. The key leaves the phone by no way there
 * is: not in the entry that renews its key, not in the one that founds a family, not in the
 * registration a stopped set-up left. Until a log holds it, the phone goes on without; once one
 * does, the phone has lost support: it goes on opening and sealing, and starts no epoch.
 */
class LostXWingTest {
    private val p = Primitives(platformCrypto())
    private val pq = Primitives(TestXWingCrypto(platformCrypto()))
    private val broken = listOf<Pair<String, () -> Crypto>>(
        "another version" to { OtherVersionXWing() },
        "ignores info" to { InfoBlindXWing() },
        "none at all" to { ClassicalCrypto(platformCrypto()) },
    )

    /** What the phone says of itself on [platform] while no log holds an X-Wing key of it. */
    private fun without(platform: Crypto) = if (platform.xwing == null) PostQuantum.UNSUPPORTED else PostQuantum.FAILED

    /** An X-Wing key that an earlier run made and stored, and no log holds yet, gives way to a key without. */
    @Test
    fun aKeyThatNoLogHoldsIsReplacedByOneWithoutXWing() = runBlocking<Unit> {
        for ((name, make) in broken) {
            val t = two(p)
            val stored = t.a.keys.rotated(pq, t.a.clock.now())
            assertTrue(stored.bundle.pq)
            t.storage.write(Names.DEVICE, stored.encode())
            val platform = make()
            val a = assertNotNull(Client.load(Primitives(platform), t.server, t.storage))
            a.listener = t.saw
            a.login()
            assertEquals(without(platform), a.postQuantum(), name)
            val r = a.renewKeys()
            assertTrue(r.rotated, name)
            assertEquals(1, r.published, name)
            val inLog = assertNotNull(a.state(t.circle)!!.device(a.keys.deviceId))
            assertFalse(inLog.pq, name)
            assertEquals(a.keys.keyId, inLog.keyId, "$name: the log has the key without")
            assertEquals(without(platform), a.postQuantum(), name)
            assertTrue(t.saw.failed.any { it.startsWith("using the device's post-quantum key") }, t.saw.failed.toString())
            val kept = DeviceKeys.decode(p, assertNotNull(t.storage.read(Names.DEVICE)))
            assertEquals(a.keys.keyId, kept.keyId, name)
            assertTrue(kept.retired.any { it.keyId == stored.keyId }, "$name: a push the server sealed to the old key still opens")
            // It renews its key like any other phone from here.
            assertTrue(a.renewKeys(force = true).rotated, name)
        }
    }

    /** Storage whose reads of the device's keys fail while [failReads]. */
    private class NoReadBack(private val inner: Storage) : Storage by inner {
        var failReads = false

        override fun read(name: String): ByteArray? {
            if (name == Names.DEVICE && failReads) throw IllegalStateException("can't open $name")
            return inner.read(name)
        }
    }

    /** The same within one run: a key read back fine that the server didn't take yet, when the next one fails. */
    @Test
    fun aKeyReadBackEarlierDoesntGoOutOnceXWingFailed() = runBlocking<Unit> {
        val t = two(p)
        val storage = NoReadBack(t.storage)
        var refuse = true
        t.server.before = { path, request ->
            if (refuse && request.method == "POST" && path.endsWith("/log")) HttpResponse(503, emptyMap(), ByteArray(0)) else null
        }
        val a = assertNotNull(Client.load(Primitives(TestXWingCrypto(platformCrypto())), t.server, storage))
        a.listener = t.saw
        a.login()
        val first = a.renewKeys()
        assertTrue(first.rotated && first.published == 0 && a.keys.bundle.pq)
        refuse = false
        storage.failReads = true
        val second = a.renewKeys(force = true)
        storage.failReads = false
        assertEquals(1, second.published)
        val inLog = assertNotNull(a.state(t.circle)!!.device(a.keys.deviceId))
        assertFalse(inLog.pq)
        assertEquals(a.keys.keyId, inLog.keyId)
        assertEquals(PostQuantum.FAILED, a.postQuantum())
    }

    /** A phone set up in an earlier run, in no family yet: what founds its family has no X-Wing key. */
    @Test
    fun aFamilyIsFoundedWithoutTheKey() = runBlocking<Unit> {
        for ((name, make) in broken) {
            val key = pq.crypto.ed25519(pq.random(32))
            val server = LyingServer(pq, key)
            val storage = MemoryStorage()
            val clock = TrustedClock()
            val first = Client.adopt(pq, server, storage, clock, TEST_URL, Bytes.of(key.publicKey), DeviceKeys.create(pq, DeviceKind.PHONE, clock.now()))
            assertTrue(first.keys.bundle.pq)
            val platform = make()
            val a = assertNotNull(Client.load(Primitives(platform), server, storage))
            a.listener = Seen()
            a.login()
            assertEquals(without(platform), a.postQuantum(), name)
            val st = assertNotNull(a.state(a.createCircle("Family")))
            assertFalse(assertNotNull(st.device(a.keys.deviceId)).pq, name)
            assertEquals(a.keys.keyId, st.device(a.keys.deviceId)!!.keyId)
            assertFalse(requiresPostQuantum(st), name)
        }
    }

    /** A set-up that stopped before the server had it, finished by a run whose X-Wing fails. */
    @Test
    fun aRegistrationIsFinishedWithoutTheKey() = runBlocking<Unit> {
        for ((name, make) in broken) {
            val key = pq.crypto.ed25519(pq.random(32))
            val server = LyingServer(pq, key)
            val storage = MemoryStorage()
            val clock = TrustedClock()
            Client.adopt(pq, server, storage, clock, TEST_URL, Bytes.of(key.publicKey), DeviceKeys.create(pq, DeviceKind.PHONE, clock.now()))
            var registered: HttpRequest? = null
            server.before = { path, request ->
                if (path == "/v1/accounts") registered = request
                null
            }
            val a = assertNotNull(Client.load(Primitives(make()), server, storage))
            a.listener = Seen()
            // The test's server registers nobody, so this ends in its refusal.
            runCatching { a.register(Bytes.of(ByteArray(16))) }
            val sent = framesLenient(assertNotNull(registered?.body, name))
            assertEquals(a.keys.deviceId, DeviceCert.parse(sent[0]).deviceId(p))
            assertEquals(0, IdentityChain.parse(sent[1]).links.size)
            assertFalse(KeyBundle.parse(sent[2]).pq, name)
        }
    }

    /**
     * A phone whose X-Wing key is in its family's log and whose X-Wing fails: it finds out before it
     * seals anything, goes on sealing as the log says, keeps its key, and removes nobody, since its
     * family would get the new secret from a library that failed.
     */
    @Test
    fun aPhoneThatLostXWingStartsNoEpoch() = runBlocking<Unit> {
        val t = two(pq)
        val other = OtherVersionXWing()
        val a = assertNotNull(Client.load(Primitives(other), t.server, t.storage))
        a.listener = t.saw
        assertEquals(1, other.selfTests, "the self-test runs as the process starts")
        a.login()
        assertEquals(PostQuantum.LOST, a.postQuantum())
        assertNotNull(a.send(t.circle, Payloads.heartbeat(a.clock.now(), emptyList())))
        assertEquals(2, Envelope.parse(t.server.uploads.last()).recipients.single { it.id == t.b.deviceId }.suite)

        val entries = t.server.entries.size
        val st = assertNotNull(a.state(t.circle))
        assertFalse(a.startsEpochs(st))
        assertEquals(PostQuantumLostException.NEW_EPOCH, assertFailsWith<PostQuantumLostException> { a.removeMember(t.circle, t.b.accountId) }.message)
        assertFailsWith<PostQuantumLostException> { a.removeDevice(t.circle, t.b.deviceId) }
        val key = a.keys.keyId
        assertFalse(a.renewKeys(force = true).rotated)
        assertEquals(key, a.keys.keyId)
        assertFailsWith<PostQuantumLostException> { a.createCircle("Another") }
        assertEquals(entries, t.server.entries.size, "nothing reached the log")
    }

    /** A phone whose key in the log is classical seals nothing with X-Wing, so it removes people whatever its X-Wing does. */
    @Test
    fun aClassicalPhoneStillRemovesPeople() = runBlocking<Unit> {
        val t = two(p)
        val a = assertNotNull(Client.load(Primitives(OtherVersionXWing()), t.server, t.storage))
        a.listener = t.saw
        a.login()
        a.removeMember(t.circle, t.b.accountId)
        assertNull(a.state(t.circle)!!.members[t.b.accountId])
    }

    /** X-Wing passes the known answer, and the key this phone holds doesn't open what is sealed to it: known at the start too. */
    @Test
    fun theKeyThePhoneHoldsIsTestedAsItStarts() = runBlocking<Unit> {
        val t = two(pq)
        val mine = t.a.keys.bundle.pqPub.toByteArray()
        val platform = Primitives(ForgetsOneKey(mine))
        val a = assertNotNull(Client.load(platform, t.server, t.storage))
        assertFalse(platform.xwingReady())
        assertEquals(PostQuantum.LOST, a.postQuantum())
        // The same platform with any other key passes.
        assertTrue(Primitives(ForgetsOneKey(ByteArray(0))).xwingReady())
    }

    /**
     * The server took the entry with this phone's first X-Wing key and said it failed. The phone
     * went on without, and the log then shows the key: it says that it has lost support, and posts
     * no bundle the log would refuse.
     */
    @Test
    fun aKeyTheLogShowsAfterAllMeansSupportIsLost() = runBlocking<Unit> {
        val t = two(p)
        val x = assertNotNull(Client.load(pq, t.server, t.storage))
        x.listener = t.saw
        x.login()
        assertEquals(1, x.renewKeys().published)
        t.storage.write(Names.DEVICE, x.keys.withoutXWing(p, x.clock.now()).encode())
        val a = assertNotNull(Client.load(Primitives(OtherVersionXWing()), t.server, t.storage))
        a.listener = t.saw
        a.login()
        assertFalse(a.keys.bundle.pq)
        assertEquals(PostQuantum.LOST, a.postQuantum())
        val entries = t.server.entries.size
        assertEquals(0, a.renewKeys().published)
        assertEquals(entries, t.server.entries.size)
        assertTrue(a.keys.retired.any { it.keyId == x.keys.keyId }, "the key the log holds is kept")
    }
}
