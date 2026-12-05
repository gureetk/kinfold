// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.DeviceLinks
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.TermsLapsedException
import ca.gureet.kinfold.core.client.storedObjects
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Linking
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull

/** What the client refuses to write or take, and what it keeps out of plain files. */
class ClientGuardsTest {
    private val p = Primitives(platformCrypto())

    /**
     * A teen's invite whose teen settings have ended by the time the admin allows the request:
     * the admin's phone writes nothing, rather than an `ADD_MEMBER` that would make the teen an
     * adult with no guardians (§6.5).
     */
    @Test
    fun aTeenInviteWhoseTermsNoLongerHoldIsRefused() = runBlocking<Unit> {
        assertFailsWith<TermsLapsedException> { two(p, teenForMs = 300) }
    }

    /** A link code is held to its direction's lifetime (§10.1), whatever it claims. */
    @Test
    fun aLinkCodeLastsNoLongerThanItsDirectionAllows() {
        val now = 1_800_000_000_000UL
        DeviceLinks.checkLife(Linking.FROM_EXISTING, now + 120_000UL, now)
        DeviceLinks.checkLife(Linking.FROM_NEW, now + 300_000UL, now)
        assertFailsWith<ClientException> { DeviceLinks.checkLife(Linking.FROM_EXISTING, now + 3_600_000UL, now) }
        assertFailsWith<ClientException> { DeviceLinks.checkLife(Linking.FROM_NEW, now + 3_600_000UL, now) }
        assertFailsWith<ClientException> { DeviceLinks.checkLife(Linking.FROM_NEW, now, now) }
    }

    /** A place this phone accepted is kept as it came, sealed: its name is nowhere in the file, and comes back after a restart. */
    @Test
    fun placesAreKeptSealed() = runBlocking<Unit> {
        val t = two(p)
        val place = Payloads.place(p, t.a.keys.accountId, Bytes.of(p.random(8)), "Grandma's house", 436_532_000L, -793_832_000L, 150L)
        assertNotNull(t.a.writeObject(t.circle, place))
        val file = assertNotNull(t.storage.read(Names.objects(t.circle)))
        assertFalse(file.decodeToString(throwOnInvalidSequence = false).contains("Grandma"), "the place's name is in the clear")
        val again = assertNotNull(Client.load(p, t.server, t.storage))
        assertEquals(listOf("Grandma's house"), again.storedObjects(t.circle, "place").map { it.payload.string("name") })
    }
}
