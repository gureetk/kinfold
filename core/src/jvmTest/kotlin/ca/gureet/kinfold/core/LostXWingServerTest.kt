// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Invite
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Against a real server: a phone made its keys, an X-Wing key among them, and registered, in a run
 * whose self-test passed (PROTOCOL.md §4.4). The next run fails it, and joins a family with the
 * invite. It asks to join as the phone it now is, one without X-Wing, so a family that requires
 * post-quantum encryption takes it only once an admin has said so (§16.7), and it can open what the
 * family then sends it.
 */
class LostXWingServerTest {
    @Test
    fun aPhoneWhoseXWingFailsJoinsWithoutItsKey() = blocking {
        val server = testServer() ?: return@blocking skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return@blocking skip("no admin socket")
        val pq = Primitives(TestXWingCrypto(platformCrypto()))
        val setup = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(pq, server.transport, MemoryStorage(), setup)
        val circle = a.createCircle("Family")
        assertTrue(requiresPostQuantum(a.state(circle)!!))
        val pending = a.invite(circle, "Family", "A")
        val invite = Invite.fromCode(pending.code)

        val storage = MemoryStorage()
        val first = Client.forInvite(pq, server.transport, storage, invite)
        assertTrue(first.keys.bundle.pq)

        val b = assertNotNull(Client.load(Primitives(OtherVersionXWing()), server.transport, storage))
        b.start()
        val joining = async { b.join(invite, "B", timeoutMs = 60_000L) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        assertFalse(asks.single().postQuantum, "it says that it can't use X-Wing")
        assertFailsWith<PostQuantumRequiredException> { a.admit(pending, asks.single()) }
        a.admit(pending, asks.single(), allowOlder = true)
        joining.await()

        val st = assertNotNull(b.state(circle))
        assertFalse(assertNotNull(st.device(b.keys.deviceId)).pq)
        assertEquals(b.keys.keyId, st.device(b.keys.deviceId)!!.keyId)
        assertTrue(st.epoch in b.secrets(circle), "it opened the family's secret")
        assertEquals(PostQuantum.FAILED, b.postQuantum())
    }
}
