// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.crypto.Primitives
import kotlinx.coroutines.runBlocking
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * How a phone renews its keys (PROTOCOL.md §4.4, §4.5). It dates them by the highest time held on
 * the server's signature (§8.4), never by trusted time, which takes any later unsigned time: a
 * server that pushes trusted time ahead can neither date a bundle ahead nor keep retired keys for
 * as long as it likes. A round that gains an X-Wing key and doesn't finish leaves the next round
 * to try again. And a new X-Wing key is published only once it opens as read back from storage.
 */
class KeyRenewalTest {
    private val p = Primitives(platformCrypto())
    private val pq = Primitives(TestXWingCrypto(platformCrypto()))

    private val day = 86_400_000UL
    private val years = 20L * 365L * 86_400_000L

    /**
     * A's system gains X-Wing while someone who can't sign for the server says times ahead of it:
     * 20 years, which A doesn't take, or nine and a half minutes, which it does. A gains its X-Wing
     * key all the same, with a bundle that starts at the signed time, an hour back for clocks; the
     * key it retires is marked then, and its `UPDATE_KEY`, whose `created_at` becomes its `pq_at`,
     * is dated by the signed time too.
     */
    @Test
    fun keysAreDatedByTheSignedTimeWhileTrustedTimeRunsAhead() = runBlocking {
        for (skew in listOf(years, 570_000L)) {
            val t = two(p)
            val a = assertNotNull(Client.load(pq, t.server, t.storage))
            a.listener = t.saw
            a.login()
            assertEquals(PostQuantum.STARTING, a.postQuantum())

            t.server.unsignedSkew = skew
            a.sync(t.circle)
            val ahead = a.clock.now() - a.clock.highest()
            if (skew == years) assertTrue(ahead < 60_000UL, "a time years ahead isn't taken") else assertTrue(ahead > 500_000UL, "an unsigned time pushed trusted time ahead")
            val gained = a.renewKeys()
            assertTrue(gained.rotated, "skew $skew")
            assertEquals(1, gained.published)
            assertTrue(a.keys.bundle.pq)
            val signed = a.clock.highest()
            assertTrue(a.keys.bundle.notBefore <= signed && signed - a.keys.bundle.notBefore <= 3_660_000UL, "the bundle starts at the signed time, an hour back")
            assertTrue(a.keys.retired.single().lastCurrentAt <= signed)
            val inLog = assertNotNull(a.state(t.circle)!!.device(a.keys.deviceId))
            assertEquals(a.keys.keyId, inLog.keyId)
            assertTrue(assertNotNull(inLog.pqAt) <= a.clock.highest(), "the UPDATE_KEY is dated by the signed time")
            assertEquals(PostQuantum.ON, a.postQuantum())
        }
    }

    /**
     * A record from before this rule, whose bundle starts 20 years ahead and whose retired key is
     * marked 20 years ahead: the next round replaces the bundle at once, dated by the signed time,
     * and brings the mark back to that time, so the key goes 32 days after it.
     */
    @Test
    fun aBundleDatedAheadIsReplaced() = runBlocking {
        val t = two(p)
        val ahead = t.a.clock.now() + 20UL * 365UL * day
        val stored = t.a.keys.rotated(p, ahead)
        assertTrue(stored.bundle.notBefore > ahead - day)
        t.storage.write(Names.DEVICE, stored.encode())
        val a = assertNotNull(Client.load(p, t.server, t.storage))
        a.listener = t.saw
        a.login()
        val r = a.renewKeys()
        assertTrue(r.rotated, "a bundle that starts after the signed time is replaced")
        assertEquals(1, r.published)
        val signed = a.clock.highest()
        assertTrue(a.keys.bundle.notBefore <= signed)
        assertEquals(2, a.keys.retired.size)
        assertTrue(a.keys.retired.all { it.lastCurrentAt <= signed }, "no mark stays ahead of the signed time")
        // 33 days on by the signed time, both are gone, whatever the first one's mark said.
        assertTrue(a.keys.withRetired(emptySet(), signed + 33UL * day).retired.isEmpty())
        val kept = DeviceKeys.decode(p, assertNotNull(t.storage.read(Names.DEVICE)))
        assertEquals(a.keys.keyId, kept.keyId)
        assertEquals(a.keys.retired.map { it.lastCurrentAt }, kept.retired.map { it.lastCurrentAt })
    }

    /**
     * [inner], whose next [failWrites] writes of the device's keys fail, and whose reads of them
     * fail while [failReads], or are cancelled while [cancelReads].
     */
    private class Flaky(private val inner: Storage) : Storage by inner {
        var failWrites = 0
        var failReads = false
        var cancelReads = false

        override fun write(name: String, data: ByteArray) {
            if (name == Names.DEVICE && failWrites > 0) {
                failWrites--
                throw IllegalStateException("no room")
            }
            inner.write(name, data)
        }

        override fun read(name: String): ByteArray? {
            if (name == Names.DEVICE && cancelReads) throw CancellationException("cancelled while reading $name")
            if (name == Names.DEVICE && failReads) throw IllegalStateException("can't open $name")
            return inner.read(name)
        }
    }

    /** A round that gains an X-Wing key and can't store it leaves nothing behind: the next one gains it. */
    @Test
    fun aGainThatCantBeStoredIsTriedAgain() = runBlocking {
        val t = two(p)
        val storage = Flaky(t.storage)
        val a = assertNotNull(Client.load(pq, t.server, storage))
        a.listener = t.saw
        a.login()
        storage.failWrites = 1
        assertFailsWith<IllegalStateException> { a.renewKeys() }
        assertFalse(a.keys.bundle.pq)
        assertEquals(PostQuantum.STARTING, a.postQuantum())
        val again = a.renewKeys()
        assertTrue(again.rotated)
        assertEquals(1, again.published)
        assertTrue(a.keys.bundle.pq)
        assertTrue(a.state(t.circle)!!.device(a.keys.deviceId)!!.pq)
    }

    /**
     * A phone whose X-Wing key doesn't come back from storage (§4.4): its record goes back to the
     * classical keys it had, it publishes nothing, says its check failed, and doesn't try again
     * this run. Its next weekly key is classical.
     */
    @Test
    fun aKeyThatCantBeReadBackIsNeverPublished() = runBlocking {
        val t = two(p)
        val storage = Flaky(t.storage)
        val a = assertNotNull(Client.load(Primitives(TestXWingCrypto(platformCrypto())), t.server, storage))
        a.listener = t.saw
        a.login()
        val before = a.keys
        val entries = t.server.entries.size
        storage.failReads = true
        val r = a.renewKeys()
        storage.failReads = false
        assertFalse(r.rotated)
        assertEquals(0, r.published)
        assertEquals(entries, t.server.entries.size, "nothing reached the log")
        assertEquals(before.keyId, a.keys.keyId)
        assertEquals(before.keyId, DeviceKeys.decode(p, assertNotNull(t.storage.read(Names.DEVICE))).keyId, "the record is the one from before")
        assertEquals(PostQuantum.FAILED, a.postQuantum())
        assertTrue(t.saw.failed.any { it.startsWith("keeping the device's new post-quantum key") }, t.saw.failed.toString())
        assertFalse(a.renewKeys().rotated, "it doesn't try again this run")
        val weekly = a.renewKeys(force = true)
        assertTrue(weekly.rotated)
        assertFalse(a.keys.bundle.pq)
    }

    /**
     * A phone that has an X-Wing key, and whose next one doesn't come back from storage, keeps
     * the key it has, which the logs hold, and has lost support: it makes no bundle without one.
     */
    @Test
    fun aRatchetedKeyThatCantBeReadBackLeavesTheDeviceLost() = runBlocking {
        val t = two(p)
        val storage = Flaky(t.storage)
        val x = Primitives(TestXWingCrypto(platformCrypto()))
        val a = assertNotNull(Client.load(x, t.server, storage))
        a.listener = t.saw
        a.login()
        assertTrue(a.renewKeys().rotated)
        val held = a.keys
        assertTrue(held.bundle.pq)
        storage.failReads = true
        val r = a.renewKeys(force = true)
        storage.failReads = false
        assertFalse(r.rotated)
        assertEquals(held.keyId, a.keys.keyId)
        assertEquals(held.keyId, a.state(t.circle)!!.device(a.keys.deviceId)!!.keyId)
        assertEquals(PostQuantum.LOST, a.postQuantum())
        assertFalse(a.renewKeys(force = true).rotated)
        assertTrue(t.saw.failed.any { it.startsWith("making the device's next key bundle") }, t.saw.failed.toString())
    }

    /**
     * A round cancelled while it reads its new X-Wing key back puts the record back as it was, so
     * that no later start publishes a key nobody read back. The next round gains it.
     */
    @Test
    fun aRoundCancelledWhileCheckingItsKeyLeavesTheOldRecord() = runBlocking {
        val t = two(p)
        val storage = Flaky(t.storage)
        val a = assertNotNull(Client.load(pq, t.server, storage))
        a.listener = t.saw
        a.login()
        val before = a.keys
        storage.cancelReads = true
        assertFailsWith<CancellationException> { a.renewKeys() }
        storage.cancelReads = false
        assertEquals(before.keyId, a.keys.keyId)
        assertEquals(before.keyId, DeviceKeys.decode(p, assertNotNull(t.storage.read(Names.DEVICE))).keyId, "the record is the one from before")
        val again = a.renewKeys()
        assertTrue(again.rotated)
        assertEquals(1, again.published)
        assertTrue(a.keys.bundle.pq)
    }

    /**
     * A record that a crash left between storing a new X-Wing key and reading it back: the next
     * start reads it back before publishing it, and here it doesn't come back, so it is never
     * published and the phone says it has lost support.
     */
    @Test
    fun aKeyACrashLeftUncheckedIsCheckedBeforeItIsPublished() = runBlocking {
        val t = two(p)
        t.storage.write(Names.DEVICE, t.a.keys.rotated(pq, t.a.clock.now()).encode())
        val storage = Flaky(t.storage)
        val a = assertNotNull(Client.load(pq, t.server, storage))
        a.listener = t.saw
        a.login()
        assertTrue(a.keys.bundle.pq)
        val entries = t.server.entries.size
        storage.failReads = true
        val r = a.renewKeys()
        assertEquals(0, r.published)
        assertEquals(entries, t.server.entries.size, "nothing reached the log")
        assertEquals(PostQuantum.LOST, a.postQuantum())
        assertTrue(t.saw.failed.any { it.startsWith("publishing the device's new key") }, t.saw.failed.toString())
        assertEquals(0, a.renewKeys().published, "nor on a later round")
    }

    /** The same record, read back fine: it is published. */
    @Test
    fun aKeyACrashLeftUncheckedIsPublishedOnceItReadsBack() = runBlocking {
        val t = two(p)
        t.storage.write(Names.DEVICE, t.a.keys.rotated(pq, t.a.clock.now()).encode())
        val a = assertNotNull(Client.load(pq, t.server, t.storage))
        a.listener = t.saw
        a.login()
        assertEquals(1, a.renewKeys().published)
        assertEquals(PostQuantum.ON, a.postQuantum())
    }
}
