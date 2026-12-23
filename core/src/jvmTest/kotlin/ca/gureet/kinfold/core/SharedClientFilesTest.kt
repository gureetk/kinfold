// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.push.WatchGrant
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * A device's own lists where two processes keep them, as an iPhone's app and its push extension do:
 * what one adds or takes out, the other's next change keeps, though it read the list before.
 */
class SharedClientFilesTest {
    private val p = Primitives(platformCrypto())
    private val files = SharedFiles()

    private fun id(n: Int) = Bytes.of(ByteArray(16) { n.toByte() })

    /** The app, set up, and an extension that then read its files. */
    private suspend fun both(): Pair<Client, Client> {
        val key = p.crypto.ed25519(p.random(32))
        val server = LyingServer(p, key)
        val clock = TrustedClock()
        val app = Client.adopt(p, server, files.process(), clock, TEST_URL, Bytes.of(key.publicKey), DeviceKeys.create(p, DeviceKind.PHONE, clock.now()))
        app.addCircle(id(1))
        return app to assertNotNull(Client.load(p, server, files.process()))
    }

    private suspend fun circlesKept(): Set<Bytes> =
        assertNotNull(Client.load(p, LyingServer(p, p.crypto.ed25519(p.random(32))), files.process())).circles().toSet()

    @Test
    fun circlesOfBothAreKept() = runBlocking<Unit> {
        val (app, extension) = both()
        app.addCircle(id(2))
        extension.addCircle(id(3))
        assertEquals(setOf(id(1), id(2), id(3)), circlesKept())
        // One the app left doesn't come back with what the extension writes next.
        app.dropCircle(id(1))
        extension.addCircle(id(4))
        assertEquals(setOf(id(2), id(3), id(4)), circlesKept())
    }

    @Test
    fun watchesOfBothAreKept() = runBlocking<Unit> {
        val (app, extension) = both()
        fun grant(device: Int, afterMin: Int) = WatchGrant(0, id(1), id(device), id(9), afterMin, 1UL, 2UL, Bytes.zero(64))
        app.keepGrant(grant(5, 30))
        extension.keepGrant(grant(6, 30))
        app.keepGrant(grant(5, 60))
        assertEquals(setOf(id(5) to 60, id(6) to 30), extension.watchedGrants().map { it.watchedDevice to it.afterMin }.toSet())
        extension.forgetGrant(id(1), id(5))
        assertEquals(listOf(id(6)), app.watchedGrants().map { it.watchedDevice })
    }
}
