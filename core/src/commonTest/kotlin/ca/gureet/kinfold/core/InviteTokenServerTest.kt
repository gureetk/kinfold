// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Invite
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * An invite brings a new phone in only when the server mints a registration token with it, which
 * it does once its operator turns on member tokens (API.md §9). The inviting phone can tell, and
 * says so, rather than leave the invitee with a code that fails.
 */
class InviteTokenServerTest {
    @Test
    fun invitesWithoutMemberTokens() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        val p = Primitives(platformCrypto())
        admin(listOf("settings", "--member-tokens", "off"))
        try {
            blocking {
                withTimeout(60_000) {
                    // A family of its own: the client test spends the shared setup code.
                    val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
                    val a = Client.setUp(p, server.transport, MemoryStorage(), code)
                    assertFalse("member_tokens" in a.features)
                    val circle = a.createCircle("Family")
                    val pending = a.invite(circle, "Family", "A")
                    assertFalse(pending.canRegister, "no token without member tokens")
                    assertFailsWith<ClientException> {
                        Client.forInvite(p, server.transport, MemoryStorage(), Invite.fromCode(pending.code))
                    }

                    admin(listOf("settings", "--member-tokens", "on"))
                    assertTrue(a.invite(circle, "Family", "A").canRegister, "a token once they're on")
                }
            }
        } finally {
            admin(listOf("settings", "--member-tokens", "on"))
        }
    }
}
