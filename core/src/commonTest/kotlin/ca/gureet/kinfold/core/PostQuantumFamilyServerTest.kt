// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.IdentityUse
import ca.gureet.kinfold.core.client.IdentityVault
import ca.gureet.kinfold.core.client.JoinAsk
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.PendingInvite
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.allowOlderDevices
import ca.gureet.kinfold.core.client.attempt
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.decline
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.leave
import ca.gureet.kinfold.core.client.makeRecoveryKit
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.recover
import ca.gureet.kinfold.core.client.removeLost
import ca.gureet.kinfold.core.client.requirePostQuantum
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.client.setOptions
import ca.gureet.kinfold.core.client.unframe
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.client.withoutPostQuantum
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Base64Url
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
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * How a family comes to require post-quantum encryption, and stays so (PROTOCOL.md §4.6, §10.4,
 * §16.7), with a real server; only on the JVM, whose phones with X-Wing use [TestXWingCrypto].
 *
 * A switch for web browsers, shown from a copy of the family from before an admin's phone set bit
 * 3, leaves bit 3 set. An admin's agreement to an older phone clears bit 3 only for an add that
 * can go through, and an add that fails after all sets it again at once. A phone that has lost
 * X-Wing doesn't set it. A recovered phone takes the lost phone out itself, so the new epoch is
 * wrapped with X-Wing to every device, though bit 3 is clear. While every device has X-Wing and
 * bit 3 is still clear, an older device needs an admin's agreement, as under bit 3. An admin's
 * phone that can't set bit 3 for a day says so, once, whether the server refuses the entry or
 * takes it and keeps nothing.
 *
 * A recovered phone holds each family's log as its recovery verified it, and the list of lost
 * devices, from before it is a device at all: a first fetch that fails, a log served short, a
 * second family and a restart each leave the list whole, and the lost devices go. An admin's yes
 * to an older phone is checked again on the log as it stands when the entry that clears bit 3 is
 * written, and a link code that ran out at the passcode prompt clears nothing. A phone whose key
 * another family's log still lacks sets bit 3 again all the same; one that has lost X-Wing can't,
 * and says so.
 */
class PostQuantumFamilyServerTest {
    private val pq get() = Primitives(TestXWingCrypto(platformCrypto()))
    private val classical get() = Primitives(ClassicalCrypto(platformCrypto()))

    @Test
    fun aSwitchFromAnOldCopyLeavesBitThreeSet() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B", asAdmin = true)

        // Bit 3 clear, every device with X-Wing: B's phone sees the family so.
        assertTrue(a.allowOlderDevices(circle))
        b.sync(circle)
        assertFalse(requiresPostQuantum(b.state(circle)!!))

        // A's phone requires it again; B's phone hasn't heard, and its person turns web browsers on.
        assertTrue(a.requirePostQuantum(circle))
        assertFalse(requiresPostQuantum(b.state(circle)!!), "B's copy is from before")
        val family = Family(Host(MemoryStorage()).also { it.client = b })
        family.allowWebDevices(true)
        a.sync(circle)
        assertEquals(Options.PQ_ONLY or Options.WEB, a.state(circle)!!.options, "the switch changed its own bit only")
        family.allowWebDevices(false)
        a.sync(circle)
        assertEquals(Options.PQ_ONLY, a.state(circle)!!.options)

        // Only letting an older device in clears bit 3: asked anywhere else, the client refuses.
        assertFailsWith<IllegalArgumentException> { b.setOptions(circle, clear = Options.PQ_ONLY) }
        b.sync(circle)
        assertTrue(requiresPostQuantum(b.state(circle)!!))
    }

    @Test
    fun anOlderPhoneThatCantBeAddedLeavesBitThreeSet() = withServer { transport, code ->
        val refusing = Refusing(transport, EntryType.ADD_MEMBER)
        refusing.refuse = false
        val a = Client.setUp(pq, refusing, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")

        // The admin agrees to C's phone, without X-Wing. Bit 3 is cleared, and then the server
        // turns the ADD_MEMBER away: A's phone requires post-quantum encryption again at once,
        // with a new epoch, rather than leave the family open to older devices.
        val first = asking(classical, transport, a, circle, "C")
        val epoch = a.state(circle)!!.epoch
        refusing.refuse = true
        assertEquals(422, assertFailsWith<ApiException> { a.admit(first.pending, first.ask, allowOlder = true) }.status)
        a.sync(circle)
        val after = a.state(circle)!!
        assertTrue(requiresPostQuantum(after), "required again")
        assertEquals(epoch + 1, after.epoch, "with a new epoch")
        assertFalse(after.rekeyPending)
        assertNull(after.members[first.ask.accountId], "C isn't in")
        a.decline(first.pending)
        refusing.refuse = false

        // B leaves, so a rekey is pending and the log would refuse any ADD_MEMBER. The admin agrees
        // to D's phone, without X-Wing: refused before bit 3 is touched, and nothing is written.
        b.leave(circle)
        a.sync(circle)
        assertTrue(a.state(circle)!!.rekeyPending)
        val second = asking(classical, transport, a, circle, "D")
        val head = a.state(circle)!!.head
        val refused = assertFailsWith<ClientException> { a.admit(second.pending, second.ask, allowOlder = true) }
        assertTrue("rekey_pending" in refused.message.orEmpty(), refused.message)
        a.sync(circle)
        assertEquals(head, a.state(circle)!!.head, "nothing was written")
        assertTrue(requiresPostQuantum(a.state(circle)!!))
        a.decline(second.pending)
    }

    @Test
    fun aPhoneThatLostXWingDoesntRequireIt() = withServer { transport, code ->
        val storage = MemoryStorage()
        val first = Client.setUp(pq, transport, storage, code)
        val circle = first.createCircle("Home")
        assertTrue(first.allowOlderDevices(circle))
        assertTrue(withoutPostQuantum(first.state(circle)!!).isEmpty())

        // Every device has an X-Wing key and bit 3 is clear, but this admin's phone has lost X-Wing:
        // it would set bit 3 and then fail to write the new epoch. It leaves it, and so does its app.
        val a = assertNotNull(Client.load(Primitives(BrokenXWingCrypto(platformCrypto())), transport, storage))
        a.start()
        assertEquals(PostQuantum.LOST, a.postQuantum())
        val head = a.state(circle)!!.head
        assertFalse(a.requirePostQuantum(circle))
        val family = Family(Host(MemoryStorage()).also { it.client = a })
        family.rekeyWithinMs = 0
        family.maintain("test")
        assertNull(family.requiring, "no job to require it")
        a.sync(circle)
        assertEquals(head, a.state(circle)!!.head, "nothing was written")
        assertFalse(a.state(circle)!!.rekeyPending)
    }

    @Test
    fun aRecoveredPhoneTakesTheLostOneOutWithXWing() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val kit = a.makeRecoveryKit()
        assertTrue(a.allowOlderDevices(circle))
        assertFalse(requiresPostQuantum(a.state(circle)!!))
        assertTrue(withoutPostQuantum(a.state(circle)!!).isEmpty(), "every device has an X-Wing key")

        // A's phone is lost. The new phone's recovery adds it with the kit; the server turns away
        // its removal of the lost phone for a while, and the person is told, once.
        val refusing = Refusing(transport, EntryType.REMOVE_DEVICE)
        val told = Told()
        val recovered = Client.recover(pq, refusing, MemoryStorage(), kit.code, othersLost = true, listener = told)
        val phone = recovered.client
        assertEquals(listOf(circle), recovered.circles)
        assertEquals(1, told.lost)
        assertNotNull(phone.state(circle)!!.device(a.keys.deviceId), "the lost phone is still in")
        assertFalse(phone.removeLost())
        assertEquals(1, told.lost, "told once")

        // The server takes it on the next try.
        refusing.refuse = false
        assertTrue(phone.removeLost())
        b.sync(circle)
        val st = b.state(circle)!!
        assertNull(st.device(a.keys.deviceId), "the lost phone is out")
        assertNotNull(st.device(phone.keys.deviceId))
        assertFalse(requiresPostQuantum(st), "bit 3 is still clear")

        // The removal is the new phone's, not the kit's, and its new epoch is wrapped with X-Wing
        // to every device: a removal by the kit's recovery device would use X25519 here (§4.6).
        val removals = refusing.posted.map { LogEntry.parse(it) }.filter { it.header.typeCode == EntryType.REMOVE_DEVICE.code }
        assertTrue(removals.all { it.header.author == phone.keys.deviceId }, "every removal is the new phone's")
        // The last one posted is the one the server took.
        val removal = removals.last()
        val wraps = (Body.parse(EntryType.REMOVE_DEVICE, removal.body) as Body.RemoveDevice).wraps
        assertEquals(setOf(b.keys.deviceId, phone.keys.deviceId), wraps.map { it.recipient }.toSet())
        assertEquals(setOf(Protocol.SUITE_XWING), wraps.map { it.suite }.toSet())
        assertTrue(st.epoch in b.secrets(circle), "B opens it")
        assertNull(phone.storageRead(Names.LOST), "nothing left to remove")
    }

    @Test
    fun olderDevicesNeedAnAdminOnceEveryDeviceHasXWing() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val kit = a.makeRecoveryKit()
        // Bit 3 is clear, as for the minute before an admin's phone sets it, or while the server refuses it.
        assertTrue(a.allowOlderDevices(circle))
        b.sync(circle)
        assertFalse(requiresPostQuantum(a.state(circle)!!))
        assertTrue(withoutPostQuantum(a.state(circle)!!).isEmpty())

        // A recovery kit can't add a phone without X-Wing, as under bit 3.
        assertFalse(assertFailsWith<PostQuantumRequiredException> { Client.recover(classical, transport, MemoryStorage(), kit.code, othersLost = false) }.canAllow)

        // B isn't an admin, so can't add a tablet without X-Wing, even saying yes.
        val offer = b.offerLink()
        val starting = async { DeviceLink.start(classical, transport, MemoryStorage(), offer.qr, "B's old tablet", DeviceKind.TABLET) }
        val ask = assertNotNull(b.awaitLinkAsk(offer))
        starting.await()
        assertFalse(assertFailsWith<PostQuantumRequiredException> { b.confirmLink(ask, allowOlder = true) }.canAllow)

        // A's app shows A the warning for C's phone, without X-Wing; a plain admit is refused with
        // nothing written, and with A's yes C is in, with no bit to clear.
        val c = asking(classical, transport, a, circle, "C")
        val family = Family(Host(MemoryStorage()).also { it.client = a })
        val older = assertNotNull(family.pollAsks().single().older, "the admin is warned")
        assertTrue(older.canAllow)
        val seq = a.state(circle)!!.seq
        assertTrue(assertFailsWith<PostQuantumRequiredException> { a.admit(c.pending, c.ask) }.canAllow)
        assertEquals(seq, a.state(circle)!!.seq, "nothing was written")
        a.admit(c.pending, c.ask, allowOlder = true)
        assertEquals(seq + 1, a.state(circle)!!.seq, "only the ADD_MEMBER")
        assertNotNull(a.state(circle)!!.members[c.ask.accountId])
        assertEquals(circle, c.joining.await().getOrThrow())

        // With a device without X-Wing in, nothing more is asked, as before.
        val e = asking(classical, transport, a, circle, "E")
        assertNull(family.pollAsks().single().older)
        a.decline(e.pending)
    }

    @Test
    fun aRequirementTheServerRefusesIsToldOnce() = withServer { transport, code ->
        val refusing = Refusing(transport, EntryType.SET_OPTIONS)
        val storage = MemoryStorage()
        val first = Client.setUp(pq, refusing, storage, code)
        val circle = first.createCircle("Home")
        assertFalse(requiresPostQuantum(first.state(circle)!!), "the founding's try was refused")
        assertEquals(1, refusing.refused)

        // The admin's phone keeps trying on each round. Its own clock is moved by [skew], to pass a day.
        var skew = 0L
        val a = assertNotNull(Client.load(pq, refusing, storage) { wallMillis() + skew })
        a.start()
        assertEquals(PostQuantum.ON, a.postQuantum())
        val host = Host(MemoryStorage()).also { it.client = a }
        val shown = ArrayList<Alert>()
        suspend fun round(family: Family) {
            family.maintain("test")
            family.requiring?.join()
        }
        fun told() = shown.count { it.kind == AlertKind.PQ_REQUIRE }

        val family = Family(host).also { it.rekeyWithinMs = 0 }
        family.onAlert = { shown.add(it) }
        round(family)
        assertEquals(2, refusing.refused)
        skew = DAY_MS - 600_000
        round(family)
        assertEquals(0, told(), "nothing within the day")

        // A day after the first try that failed, the admin is told, once.
        skew = DAY_MS
        round(family)
        assertEquals(1, told())
        skew = 3 * DAY_MS
        round(family)
        assertEquals(1, told())

        // After a restart it is still once.
        val again = Family(host).also { it.rekeyWithinMs = 0 }
        again.onAlert = { shown.add(it) }
        round(again)
        assertEquals(1, told())
        assertEquals(6, refusing.refused)

        // The server takes it: the family requires post-quantum encryption, and that stretch is over.
        refusing.refuse = false
        round(again)
        a.sync(circle)
        assertTrue(requiresPostQuantum(a.state(circle)!!))
        assertEquals(1, told())
    }

    @Test
    fun aRecoveredPhoneKeepsItsLostListWhenItsFirstFetchFails() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val kit = b.makeRecoveryKit()

        // B's phone is lost. The new phone's first fetch of the family's log fails, as on a bad
        // connection. It holds the log its recovery verified all the same, with the lost phone in
        // it, and takes that phone out.
        val lying = LyingLog(transport, pq)
        val told = Told()
        val recovered = Client.recover(pq, lying, MemoryStorage(), kit.code, othersLost = true, listener = told) { lying.failNext = 1 }
        val phone = recovered.client
        assertEquals(1, lying.failed, "its first fetch failed")
        assertEquals(listOf(circle), recovered.circles)
        assertNull(phone.storageRead(Names.LOST), "nothing left to remove")
        assertEquals(0, told.lost)
        a.sync(circle)
        val st = a.state(circle)!!
        assertNull(st.device(b.keys.deviceId), "the lost phone is out")
        assertNotNull(st.device(phone.keys.deviceId))
    }

    @Test
    fun aRecoveredPhoneKeepsItsLostListWhenTheLogComesBackShort() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val kit = b.makeRecoveryKit()

        // B's phone is lost. The server serves the new phone a log that ends at the family's
        // founding, before B joined: neither the lost phone nor the new one is in it. The new
        // phone holds more than that, verified, so it takes none of it, keeps the family, and
        // keeps the lost phone on its list. Its person is told, once.
        val lying = LyingLog(transport, pq)
        val told = Told()
        val recovered = Client.recover(pq, lying, MemoryStorage(), kit.code, othersLost = true, listener = told) { lying.shortTo = 1 }
        val phone = recovered.client
        assertTrue(lying.shortened > 0, "it was served the short log")
        assertEquals(listOf(circle), phone.circles(), "it still holds the family")
        assertNotNull(phone.state(circle)!!.device(phone.keys.deviceId), "with itself in it")
        assertNotNull(phone.state(circle)!!.device(b.keys.deviceId), "and the lost phone")
        assertNotNull(phone.storageRead(Names.LOST), "which stays on its list")
        assertEquals(1, told.lost)
        assertFalse(phone.removeLost())
        assertEquals(1, told.lost, "told once")

        // Served the whole log again, it finishes.
        lying.shortTo = null
        assertTrue(phone.removeLost())
        assertNull(phone.storageRead(Names.LOST))
        a.sync(circle)
        assertNull(a.state(circle)!!.device(b.keys.deviceId), "the lost phone is out")
        assertNotNull(a.state(circle)!!.device(phone.keys.deviceId))
    }

    @Test
    fun aRecoveredPhoneTakesTheLostOneOutOfEveryFamily() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val home = a.createCircle("Home")
        val b = joined(pq, transport, a, home, "B")
        val kit = a.makeRecoveryKit()
        val second = a.createCircle("Second")

        // A's phone, in two families, is lost. While the new phone catches up, its app's round
        // asks for the lost devices to be taken out each time a log grows: nothing is dropped
        // from the list meanwhile, and the lost phone leaves both.
        val round = Round()
        val recovered = Client.recover(pq, transport, MemoryStorage(), kit.code, othersLost = true, listener = round) { round.client = it }
        val phone = recovered.client
        assertEquals(setOf(home, second), recovered.circles.toSet())
        assertFalse(phone.recovering)
        assertTrue(round.asked > 0, "the round asked while the recovery was at work")
        assertNull(phone.storageRead(Names.LOST), "nothing left to remove")
        assertEquals(0, round.lost)
        for (id in listOf(home, second)) {
            val st = phone.state(id)!!
            assertNull(st.device(a.keys.deviceId), "the lost phone is out")
            assertNotNull(st.device(phone.keys.deviceId))
        }
        b.sync(home)
        assertNull(b.state(home)!!.device(a.keys.deviceId), "as B's phone sees too")
    }

    @Test
    fun aRecoveryThatStopsKeepsItsLostList() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val home = a.createCircle("Home")
        val kit = a.makeRecoveryKit()
        val second = a.createCircle("Second")

        // The recovery stops just after the new phone is added, as when the app is closed or the
        // connection goes: nothing reaches the server from then on.
        val stopping = Stopping(transport)
        val storage = MemoryStorage()
        assertFailsWith<TransportException> {
            Client.recover(pq, stopping, storage, kit.code, othersLost = true) { stopping.stopped = true }
        }

        // The next start finds a phone that holds both families, itself in each, and the list.
        val told = Told()
        val phone = assertNotNull(Client.load(pq, transport, storage))
        phone.listener = told
        phone.start()
        assertEquals(setOf(home, second), phone.circles().toSet())
        assertNotNull(phone.storageRead(Names.LOST))
        for (id in listOf(home, second)) {
            assertNotNull(phone.state(id)!!.device(phone.keys.deviceId))
            assertNotNull(phone.state(id)!!.device(a.keys.deviceId), "the lost phone is still in")
        }
        assertTrue(phone.removeLost())
        assertEquals(0, told.lost)
        assertNull(phone.storageRead(Names.LOST))
        for (id in listOf(home, second)) assertNull(phone.state(id)!!.device(a.keys.deviceId), "the lost phone is out")

        // A recovery that stopped earlier, before the phone was a device, left nothing a later try trips on.
        val early = MemoryStorage()
        val refusing = Refusing(transport, EntryType.ADD_DEVICE)
        assertFailsWith<ApiException> { Client.recover(pq, refusing, early, kit.code, othersLost = true) }
        assertNull(early.read(Names.DEVICE))
        assertNull(early.read(Names.CIRCLES))
        assertNull(early.read(Names.LOST))
    }

    @Test
    fun aRequirementTheServerTakesAndDropsIsToldToo() = withServer { transport, code ->
        val dropping = Dropping(transport, pq, EntryType.SET_OPTIONS)
        val storage = MemoryStorage()
        val first = Client.setUp(pq, dropping, storage, code)
        val circle = first.createCircle("Home")
        assertFalse(requiresPostQuantum(first.state(circle)!!), "the founding's entry was dropped")
        assertEquals(1, dropping.dropped)

        // The server answers yes to the entry and keeps nothing. The phone looks for its entry in
        // the log it fetches back, doesn't find it, and counts the try as failed.
        var skew = 0L
        val a = assertNotNull(Client.load(pq, dropping, storage) { wallMillis() + skew })
        a.start()
        val failed = assertFailsWith<ClientException> { a.requirePostQuantum(circle) }
        assertTrue("doesn't hold" in failed.message.orEmpty(), failed.message)
        assertEquals(2, dropping.dropped)
        val host = Host(MemoryStorage()).also { it.client = a }
        val shown = ArrayList<Alert>()
        val family = Family(host).also { it.rekeyWithinMs = 0 }
        family.onAlert = { shown.add(it) }
        suspend fun round() {
            family.maintain("test")
            family.requiring?.join()
        }
        fun told() = shown.count { it.kind == AlertKind.PQ_REQUIRE }
        round()
        assertEquals(3, dropping.dropped)
        assertEquals(0, told(), "nothing within the day")

        // A day after the first try that failed, the admin is told, as when the server refuses.
        skew = DAY_MS
        round()
        assertEquals(1, told())

        // The server keeps it: the family requires post-quantum encryption.
        dropping.drop = false
        round()
        a.sync(circle)
        assertTrue(requiresPostQuantum(a.state(circle)!!))
        assertEquals(1, told())
    }

    @Test
    fun anOlderPhoneIsCheckedAgainWhenTheLogMovesFirst() = withServer { transport, code ->
        val before = Before(transport, EntryType.SET_OPTIONS)
        val a = Client.setUp(pq, before, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val d = asking(classical, transport, a, circle, "D")
        a.sync(circle)
        val seq = a.state(circle)!!.seq

        // The admin agrees to D's phone, without X-Wing. The add passes on the log as A's phone
        // has it; but as the entry that clears bit 3 goes up, B leaves, so a rekey is pending and
        // the log would refuse the add. A's phone builds its entry again on the new log, checks
        // the add there, and stops: bit 3 is never cleared, and nobody is told that it was.
        before.first = { b.leave(circle) }
        val refused = assertFailsWith<ClientException> { a.admit(d.pending, d.ask, allowOlder = true) }
        assertTrue("rekey_pending" in refused.message.orEmpty(), refused.message)
        assertEquals(1, before.posted, "it posted the entry once, on the log from before")
        a.sync(circle)
        val st = a.state(circle)!!
        assertEquals(seq + 1, st.seq, "the log holds B's leaving, and nothing of A's")
        assertTrue(st.rekeyPending)
        assertTrue(requiresPostQuantum(st))
        a.decline(d.pending)
    }

    @Test
    fun aPhoneWhoseKeyAnotherFamilyLacksRequiresAgain() = withServer { transport, code ->
        val keys = Refusing(transport, EntryType.UPDATE_KEY)
        keys.refuse = false
        val adds = Refusing(keys, EntryType.ADD_MEMBER)
        adds.refuse = false
        val a = Client.setUp(pq, adds, MemoryStorage(), code)
        val home = a.createCircle("Home")
        val second = a.createCircle("Second")

        // A's phone has a new key, which the server takes into one family's log and turns away
        // from the other's: its post-quantum encryption is "turning on" again, not "on".
        keys.only = second
        keys.refuse = true
        a.renewKeys(force = true)
        assertEquals(1, keys.refused)
        assertEquals(PostQuantum.STARTING, a.postQuantum())

        // The admin agrees to C's phone, without X-Wing, in the family whose log holds the key, and
        // the server turns the add away. A's phone can write that family's new epoch with X-Wing,
        // whatever the other family's log holds, so it requires post-quantum encryption again.
        val c = asking(classical, transport, a, home, "C")
        val epoch = a.state(home)!!.epoch
        adds.refuse = true
        assertEquals(422, assertFailsWith<ApiException> { a.admit(c.pending, c.ask, allowOlder = true) }.status)
        a.sync(home)
        val after = a.state(home)!!
        assertTrue(requiresPostQuantum(after), "required again")
        assertEquals(epoch + 1, after.epoch, "with a new epoch")
        assertFalse(after.rekeyPending)
        a.decline(c.pending)
    }

    @Test
    fun aPhoneThatLostXWingSaysItCantRequireAgain() = withServer { transport, code ->
        val adds = Refusing(transport, EntryType.ADD_MEMBER)
        adds.refuse = false
        val storage = MemoryStorage()
        val first = Client.setUp(pq, adds, storage, code)
        val circle = first.createCircle("Home")
        assertTrue(requiresPostQuantum(first.state(circle)!!))

        // The admin's phone has lost X-Wing. Its person agrees to C's phone, without X-Wing; bit
        // 3 is cleared, and the server turns the add away. This phone can't write the epoch that
        // setting bit 3 again calls for, so it doesn't set it, and tells its person, once.
        val told = Told()
        val a = assertNotNull(Client.load(Primitives(BrokenXWingCrypto(platformCrypto())), adds, storage))
        a.listener = told
        a.start()
        assertEquals(PostQuantum.LOST, a.postQuantum())
        val c = asking(classical, transport, a, circle, "C")
        adds.refuse = true
        assertEquals(422, assertFailsWith<ApiException> { a.admit(c.pending, c.ask, allowOlder = true) }.status)
        a.sync(circle)
        val after = a.state(circle)!!
        assertFalse(requiresPostQuantum(after), "it couldn't require it again")
        assertFalse(after.rekeyPending, "and left no rekey pending")
        assertEquals(1, told.notRequired)
        a.decline(c.pending)
    }

    @Test
    fun aCodeThatRunsOutAtThePasscodeClearsNothing() = withServer { transport, code ->
        val vault = SlowVault()
        val a = Client.setUp(pq, transport, VaultedStorage(vault), code)
        val circle = a.createCircle("Home")
        val offer = a.offerLink()
        val starting = async { DeviceLink.start(classical, transport, MemoryStorage(), offer.qr, "A's old tablet", DeviceKind.TABLET) }
        val ask = assertNotNull(a.awaitLinkAsk(offer))
        starting.await()

        // The admin agrees to the tablet, without X-Wing, and the passcode prompt stays up until
        // the code has run out. Nothing is added, and the family goes on requiring post-quantum
        // encryption: bit 3 isn't cleared for a code that can add nothing.
        val head = a.state(circle)!!.head
        vault.whenOpened = { a.clock.observe(ask.expiresAt + 1UL) }
        val refused = assertFailsWith<ClientException> { a.confirmLink(ask, allowOlder = true) }
        assertTrue("ran out" in refused.message.orEmpty(), refused.message)
        assertEquals(1, vault.opened, "the passcode was asked")
        a.sync(circle)
        assertEquals(head, a.state(circle)!!.head, "nothing was written")
        assertTrue(requiresPostQuantum(a.state(circle)!!))
    }

    // ---- helpers ----

    private fun withServer(body: suspend CoroutineScope.(Transport, String) -> Unit) {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking {
            withTimeout(150_000) {
                val code = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
                body(server.transport, code)
            }
        }
    }

    /** Someone waiting on an invite to [circle] from [a]: their join request, and their side, still waiting. */
    private class Asking(val pending: PendingInvite, val ask: JoinAsk, val joining: kotlinx.coroutines.Deferred<Result<Bytes>>)

    private suspend fun CoroutineScope.asking(p: Primitives, transport: Transport, a: Client, circle: Bytes, name: String, storage: Storage = MemoryStorage()): Asking {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, storage, invite)
        val joining = async { attempt { d.join(invite, name, timeoutMs = 60_000).circleId } }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        return Asking(pending, asks.single(), joining)
    }

    /** [name], with X-Wing where [p] has it, let into [circle] by [a]. */
    private suspend fun CoroutineScope.joined(p: Primitives, transport: Transport, a: Client, circle: Bytes, name: String, asAdmin: Boolean = false): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, MemoryStorage(), invite)
        val joining = async { d.join(invite, name, timeoutMs = 60_000) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        a.admit(pending, asks.single(), asAdmin = asAdmin)
        assertEquals(circle, joining.await().circleId)
        return d
    }

    /** Turns away each log entry of [type] its device posts while [refuse] is set, as a server that won't take it would; keeps every entry posted. */
    private class Refusing(private val inner: Transport, private val type: EntryType) : Transport by inner {
        @kotlin.concurrent.Volatile
        var refuse = true
        var refused = 0
        val posted = ArrayList<ByteArray>()

        /** The one circle whose entries it turns away; every circle's when null. */
        var only: Bytes? = null

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val body = request.body
            if (request.method == "POST" && request.url.endsWith("/log") && body != null) {
                posted.add(body)
                val here = only?.let { Base64Url.encode(it.toByteArray()) in request.url } ?: true
                if (refuse && here && attempt { LogEntry.parse(body).header.typeCode == type.code }.getOrDefault(false)) {
                    refused++
                    return HttpResponse(422, mapOf("Content-Type" to "application/json"), "{\"error\":\"bad_entry\",\"message\":\"refused\"}".encodeToByteArray())
                }
            }
            return inner.exchange(request)
        }
    }

    /**
     * Answers each log entry of [type] its device posts as a server that took it would, while
     * [drop] is set, and keeps nothing: the log served afterwards doesn't hold the entry.
     */
    private class Dropping(private val inner: Transport, private val p: Primitives, private val type: EntryType) : Transport by inner {
        @kotlin.concurrent.Volatile
        var drop = true
        var dropped = 0

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val body = request.body
            if (drop && request.method == "POST" && request.url.endsWith("/log") && body != null) {
                val header = attempt { LogEntry.parse(body).header }.getOrNull()
                if (header != null && header.typeCode == type.code) {
                    dropped++
                    val head = Base64Url.encode(LogEntry.hash(p, body).toByteArray())
                    return HttpResponse(200, mapOf("Content-Type" to "application/json"), "{\"seq\":${header.seq},\"head\":\"$head\"}".encodeToByteArray())
                }
            }
            return inner.exchange(request)
        }
    }

    /** Runs [first], once, just before the first log entry of [type] its device posts goes up: something else gets into the log first. */
    private class Before(private val inner: Transport, private val type: EntryType) : Transport by inner {
        var first: (suspend () -> Unit)? = null
        var posted = 0

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val body = request.body
            if (request.method == "POST" && request.url.endsWith("/log") && body != null && attempt { LogEntry.parse(body).header.typeCode == type.code }.getOrDefault(false)) {
                first?.let {
                    posted++
                    first = null
                    it()
                }
            }
            return inner.exchange(request)
        }
    }

    /**
     * What its device is served of a circle's log, as a connection or a server might have it: the
     * next [failNext] fetches fail outright, and while [shortTo] is set every fetch is answered
     * with the log's first [shortTo] entries as if they were the whole of it.
     */
    private class LyingLog(private val inner: Transport, private val p: Primitives) : Transport by inner {
        @kotlin.concurrent.Volatile
        var failNext = 0
        var failed = 0

        @kotlin.concurrent.Volatile
        var shortTo: Int? = null
        var shortened = 0

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val path = request.url.substringBefore('?')
            if (request.method != "GET" || !path.endsWith("/log")) return inner.exchange(request)
            if (failNext > 0) {
                failNext--
                failed++
                throw TransportException("the connection dropped")
            }
            val keep = shortTo ?: return inner.exchange(request)
            val whole = inner.exchange(HttpRequest(request.method, path, request.headers, request.body, request.maxResponseBytes, request.timeoutMs))
            if (whole.status != 200) return whole
            val entries = unframe(whole.body).take(keep)
            val after = Regex("[?&]after=(\\d+)").find(request.url)?.groupValues?.get(1)?.toInt() ?: -1
            shortened++
            val headers = mapOf(
                "Content-Type" to "application/octet-stream",
                "Kinfold-Seq" to (entries.size - 1).toString(),
                "Kinfold-Head" to Base64Url.encode(LogEntry.hash(p, entries.last()).toByteArray()),
            )
            return HttpResponse(200, headers, frames(*entries.drop(after + 1).toTypedArray()))
        }
    }

    /** Lets nothing through once [stopped]: the app was closed, or the connection went. */
    private class Stopping(private val inner: Transport) : Transport by inner {
        @kotlin.concurrent.Volatile
        var stopped = false

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            if (stopped) throw TransportException("the connection dropped")
            return inner.exchange(request)
        }
    }

    /** Counts what a client tells its app about lost devices it couldn't take out, and about a family it couldn't make require post-quantum encryption again. */
    private class Told : ClientListener {
        var lost = 0
        var notRequired = 0

        override suspend fun lostNotRemoved() {
            lost++
        }

        override suspend fun notRequiredAgain(circleId: Bytes) {
            notRequired++
        }
    }

    /** As an app's round does: asks its client to take out the lost devices each time a log grows. */
    private class Round : ClientListener {
        var client: Client? = null
        var asked = 0
        var lost = 0

        override suspend fun logChanged(circleId: Bytes, seq: Long) {
            val c = client ?: return
            if (c.recovering) asked++
            c.removeLost()
        }

        override suspend fun lostNotRemoved() {
            lost++
        }
    }

    /** A vault that runs [whenOpened] each time the passcode is asked, before it answers. */
    private class SlowVault(private val inner: TestVault = TestVault()) : IdentityVault by inner {
        var whenOpened: (() -> Unit)? = null
        var opened = 0

        override suspend fun open(sealed: ByteArray, use: IdentityUse): ByteArray {
            opened++
            whenOpened?.invoke()
            return inner.open(sealed, use)
        }
    }

    /** A [MemoryStorage] whose identity key [identityVault] seals. */
    private class VaultedStorage(override val identityVault: IdentityVault) : Storage by MemoryStorage()

    /** A family's host around a client the test makes. */
    private class Host(override val storage: Storage) : FamilyHost {
        var client: Client? = null

        override suspend fun client(): Client? = client

        override fun hasDevice(): Boolean = client != null

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = client?.clock?.now() ?: 0UL

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private companion object {
        const val DAY_MS = 86_400_000L
    }
}
