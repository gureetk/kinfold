// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.crypto.Primitives
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * How a phone renews its keys (PROTOCOL.md §4.5). It dates them by the highest time held on the
 * server's signature (§8.4), never by trusted time, which takes any later unsigned time: a server
 * that pushes trusted time ahead can neither date a bundle ahead nor keep retired keys for as long
 * as it likes.
 */
class KeyRenewalTest {
    private val p = Primitives(platformCrypto())
    private val pq = Primitives(TestXWingCrypto(platformCrypto()))

    private val day = 86_400_000UL
    private val years = 20L * 365L * 86_400_000L

    /**
     * A's system gains X-Wing while an unsigned server time 20 years ahead holds its trusted time:
     * A makes no key then. Once a signed time brings trusted time back, A gains its X-Wing key with
     * a bundle that starts now, an hour back for clocks, and the key it retires is marked now.
     */
    @Test
    fun noKeyIsMadeWhileTrustedTimeRunsAhead() = runBlocking {
        val t = two(p)
        val a = assertNotNull(Client.load(pq, t.server, t.storage))
        a.listener = t.saw
        a.login()
        val before = a.keys
        assertEquals(PostQuantum.STARTING, a.postQuantum())

        t.server.unsignedSkew = years
        a.sync(t.circle)
        assertTrue(a.clock.now() > a.clock.highest() + 365UL * day, "an unsigned time pushed trusted time ahead")
        val held = a.renewKeys()
        assertFalse(held.rotated, "no key is made while trusted time runs ahead of the signed one")
        assertEquals(0, held.published)
        assertEquals(before.keyId, a.keys.keyId)
        assertFalse(a.keys.bundle.pq)

        t.server.unsignedSkew = 0L
        a.login()
        val gained = a.renewKeys()
        assertTrue(gained.rotated)
        assertEquals(1, gained.published)
        assertTrue(a.keys.bundle.pq)
        val signed = a.clock.highest()
        assertTrue(a.keys.bundle.notBefore <= signed && signed - a.keys.bundle.notBefore <= 3_660_000UL, "the bundle starts now, an hour back")
        assertTrue(a.keys.retired.single().lastCurrentAt <= a.clock.highest())
        assertEquals(a.keys.keyId, a.state(t.circle)!!.device(a.keys.deviceId)!!.keyId)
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
}
