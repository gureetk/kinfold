// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.leave
import ca.gureet.kinfold.core.client.removeMember
import ca.gureet.kinfold.core.client.setAdmin
import ca.gureet.kinfold.core.client.storedObject
import ca.gureet.kinfold.core.client.syncObjects
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A server restored from a backup (API.md §6, spec §6.7 and §8.7), with a real server that the
 * test stops, restores and starts again; only on the JVM, which can run the operator's commands.
 *
 * Three devices are in a circle when the server is backed up. Then A makes B an admin, removes C,
 * which starts a new epoch, writes a place, and founds a second circle. The server is restored, in
 * repair mode, and has none of that. A catches up as on reconnecting: it posts the second circle's
 * `GENESIS` again, then the first circle's missing entries in order, then the place. B, which slept
 * through all of it, then catches up from the server as usual: the new epoch, its admin role and
 * the place. Restored once more and taken out of repair mode at once, the server's shorter log is
 * a rollback, and A posts nothing.
 */
class RepairServerTest {
    /** What went wrong in the background, as [Client.catchUp] reports it rather than throwing. */
    private class Failures : ClientListener {
        val seen = ArrayList<String>()

        override suspend fun failed(what: String, error: Throwable) {
            seen.add("$what: $error")
        }

        override suspend fun branched(circleId: Bytes) {
            seen.add("branched")
        }
    }

    @Test
    fun devicesRepairARestoredServer() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        val backup = server.backup ?: return skip("the operator's commands run only on the JVM")
        val restore = server.restore ?: return skip("no script to restart the server")
        try {
            blocking { withTimeout(120_000) { repair(server.transport, admin, backup, restore) } }
        } finally {
            // Later tests need the server out of repair mode.
            admin(listOf("repair", "end"))
        }
    }

    private suspend fun CoroutineScope.repair(transport: Transport, admin: (List<String>) -> String, backup: () -> String, restore: (String) -> Unit) {
        val p = Primitives(platformCrypto())
        val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(p, transport, MemoryStorage(), code)
        val aSaw = Failures()
        a.listener = aSaw
        val circle = a.createCircle("Before")
        val b = joined(p, transport, a, circle, "B")
        val c = joined(p, transport, a, circle, "C")
        val backedUp = a.state(circle)!!
        val file = backup()

        // What the backup doesn't have. B doesn't look until the server is repaired.
        a.setAdmin(circle, b.keys.accountId, true)
        a.removeMember(circle, c.keys.accountId)
        val after = a.state(circle)!!
        assertEquals(backedUp.seq + 2, after.seq)
        assertEquals(backedUp.epoch + 1, after.epoch, "the removal started a new epoch")
        val place = assertNotNull(a.writeObject(circle, Payloads.place(p, a.keys.accountId, Bytes.of(p.random(8)), "School", 492_827_000, -1_231_207_000, 200)))
        val second = a.createCircle("After")

        restore(file)

        // As on reconnecting: the discovery document says repair mode, and A puts back what it holds.
        a.catchUp()
        assertEquals(emptyList(), aSaw.seen)
        assertEquals(after.head, a.state(circle)!!.head)
        a.sync(second)
        assertEquals("After", a.state(second)!!.name)

        // B catches up from the repaired server like any device that was away.
        b.sync(circle)
        val atB = b.state(circle)!!
        assertEquals(after.seq, atB.seq)
        assertEquals(after.head, atB.head)
        assertTrue(atB.members[b.keys.accountId]!!.admin)
        assertTrue(c.keys.accountId !in atB.members)
        assertTrue(after.epoch in b.secrets(circle), "B has the new epoch's secret")
        b.syncObjects(circle)
        val placeAtB = assertNotNull(b.storedObject(circle, place.objectId), "the place came back")
        assertEquals(place.rev, placeAtB.rev)
        assertEquals("School", placeAtB.payload.string("name"))

        // Restored again, and out of repair mode before any device looks: a shorter log is now a
        // rollback attempt, and A posts nothing back.
        restore(file)
        admin(listOf("repair", "end"))
        val rollback = assertFailsWith<ClientException> { a.sync(circle) }
        assertTrue("less of the circle's log" in rollback.message!!, rollback.message)
        assertEquals(404, assertFailsWith<ApiException> { a.sync(second) }.status)
        assertEquals(after.head, a.state(circle)!!.head, "A keeps its own log")
        assertFalse(a.branched(circle), "a shorter log of the same history isn't a branch")

        // C slept since the backup, and leaves on the server's log: another entry where A holds
        // the lost ones. A says the server's log has branched from its own, and sends nothing.
        c.leave(circle)
        val branch = assertFailsWith<ClientException> { a.sync(circle) }
        assertTrue("branched" in branch.message!!, branch.message)
        assertTrue(a.branched(circle))
        assertEquals(listOf("branched"), aSaw.seen.filter { it == "branched" })
        assertFailsWith<ClientException> { a.send(circle, Payloads.loc(a.clock.now(), 492_827_000, -1_231_207_000, 10)) }
        assertFailsWith<ClientException> { a.sync(circle) }
        assertEquals(1, aSaw.seen.count { it == "branched" }, "told once")
        assertEquals(after.head, a.state(circle)!!.head, "A keeps its own log")

        // A, on the losing side, can still leave: it forgets the circle, and appends nothing.
        a.leave(circle)
        assertTrue(circle !in a.circles())
        assertFalse(a.branched(circle))
    }

    /** A device of a new account that joins [circle] through [a]'s invite. */
    private suspend fun CoroutineScope.joined(p: Primitives, transport: Transport, a: Client, circle: Bytes, name: String): Client {
        val pending = a.invite(circle, "Before", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, MemoryStorage(), invite)
        val joining = async { d.join(invite, name, timeoutMs = 60_000) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        a.admit(pending, asks.single())
        assertEquals(circle, joining.await().circleId)
        return d
    }
}
