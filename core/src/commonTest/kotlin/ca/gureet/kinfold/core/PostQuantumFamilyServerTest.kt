// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.DayClocks
import ca.gureet.kinfold.core.client.DaySeen
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.JoinAsk
import ca.gureet.kinfold.core.client.LinkAsk
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.OLDER_DEVICES_AHEAD_MS
import ca.gureet.kinfold.core.client.OLDER_DEVICES_FOR_MS
import ca.gureet.kinfold.core.client.PendingInvite
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.allowOlderDevices
import ca.gureet.kinfold.core.client.attempt
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.decline
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.leave
import ca.gureet.kinfold.core.client.makeRecoveryKit
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.olderDevicesUntil
import ca.gureet.kinfold.core.client.olderNeedsAdmin
import ca.gureet.kinfold.core.client.postQuantumCleared
import ca.gureet.kinfold.core.client.recover
import ca.gureet.kinfold.core.client.recoveryDayClocks
import ca.gureet.kinfold.core.client.removeDevice
import ca.gureet.kinfold.core.client.removeLost
import ca.gureet.kinfold.core.client.requirePostQuantum
import ca.gureet.kinfold.core.client.requirePostQuantumNow
import ca.gureet.kinfold.core.client.requiresPostQuantum
import ca.gureet.kinfold.core.client.setOptions
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.client.withoutPostQuantum
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Options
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
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * How a family comes to require post-quantum encryption, and stays so (PROTOCOL.md §4.6, §10.4,
 * §16.7), with a real server; only on the JVM, whose phones with X-Wing use [TestXWingCrypto].
 *
 * A switch for web browsers, shown from a copy of the family from before an admin's phone set bit
 * 3, leaves bit 3 set. An admin's agreement to an older phone clears bit 3 only for an add that
 * can go through, and an add that fails after all sets it again at once, though clearing it opened
 * a day. A phone that has lost X-Wing doesn't set it. A recovered phone takes the lost phone out
 * itself, so the new epoch is wrapped with X-Wing to every device, though bit 3 is clear. While
 * every device has X-Wing and bit 3 is still clear, an older device needs an admin's agreement, as
 * under bit 3, except within the day after an admin cleared it: then anyone in the family, and a
 * recovery kit, adds one with nobody's agreement. The day ends by the highest time the server
 * signed and by the phone's own clock, and not by trusted time, which a server moves. An entry
 * that clears bit 3 dated more than 10 minutes ahead opens no day. An admin can end the day early. An admin's phone that can't set bit
 * 3 for a day says so, once. While an admin's yes holds the day open, everyone is told how long
 * it lasts, and a member or device that can't use post-quantum encryption is told as one.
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

        // A requires it again at once, which ends the day that clearing it opened (§16.7); B's
        // phone hasn't heard, and its person turns web browsers on.
        assertTrue(a.requirePostQuantumNow(circle))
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
        assertTrue(requiresPostQuantum(after), "required again, though clearing bit 3 had opened a day")
        assertNull(a.olderDevicesUntil(circle), "no day left open")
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
        // The server refuses the SET_OPTIONS that would set bit 3, so it stays clear, as for the
        // minute before an admin's phone sets it; and since no admin cleared it, no day is open.
        val refusing = Refusing(transport, EntryType.SET_OPTIONS)
        val a = Client.setUp(pq, refusing, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val kit = a.makeRecoveryKit()
        b.sync(circle)
        assertFalse(requiresPostQuantum(a.state(circle)!!))
        assertTrue(withoutPostQuantum(a.state(circle)!!).isEmpty())
        assertNull(a.olderDevicesUntil(circle))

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

    /**
     * Everyone is told what the family lets in while an admin's yes holds the day open (§6.8, §16.7),
     * and that a device that can't use post-quantum encryption is one: a new member, and a device
     * that a member who isn't an admin adds. Those who made the change aren't told of their own.
     */
    @Test
    fun aDeviceAddedDuringTheDayIsToldAsOneThatCantUseIt() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val hearingA = Family(Host(MemoryStorage()).also { it.client = a })
        val hearingB = Family(Host(MemoryStorage()).also { it.client = b })
        // Each phone has seen the log as it is, so only what follows is told.
        hearingA.logChanged()
        hearingB.logChanged()

        // A lets older devices in: B is told, and the words say how long.
        assertTrue(a.allowOlderDevices(circle))
        b.sync(circle)
        hearingB.logChanged()
        val opened = hearingB.ui.value.alerts.single { it.kind == AlertKind.SETTINGS }
        assertTrue("for a day, unless an admin requires it again sooner, and for as long as such a device stays" in opened.text.lowercase(), opened.text)
        assertFalse("at least a day" in opened.text.lowercase(), opened.text)

        // A lets C in, whose phone has no X-Wing key. B is told that it can't use it.
        val c = asking(classical, transport, a, circle, "C")
        a.admit(c.pending, c.ask, allowOlder = true)
        assertEquals(circle, c.joining.await().getOrThrow())
        b.sync(circle)
        hearingB.logChanged()
        val joined = hearingB.ui.value.alerts.single { it.kind == AlertKind.FAMILY }
        assertTrue(joined.title.endsWith(" joined the family"), joined.title)
        assertTrue(joined.text.endsWith(PostQuantumWords.noXWing("Their device")), joined.text)

        // B, who isn't an admin, adds a tablet without X-Wing. A is told that it can't use it.
        val offer = b.offerLink()
        val starting = async { DeviceLink.start(classical, transport, MemoryStorage(), offer.qr, "B's old tablet", DeviceKind.TABLET) }
        val ask = assertNotNull(b.awaitLinkAsk(offer))
        starting.await()
        b.confirmLink(ask)
        a.sync(circle)
        hearingA.logChanged()
        val added = hearingA.ui.value.alerts.single { it.kind == AlertKind.DEVICE }
        assertTrue(added.title.endsWith(" added a tablet"), added.title)
        assertTrue(added.text.endsWith(PostQuantumWords.noXWing("It")), added.text)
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
    fun anyoneAddsAnOlderDeviceOnlyWithinTheDay() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val bTransport = Shifted(transport)
        val bStorage = MemoryStorage()
        val b = joined(pq, bTransport, a, circle, "B", storage = bStorage)
        val kit = a.makeRecoveryKit()
        assertTrue(requiresPostQuantum(a.state(circle)!!))

        // A lets older devices in for a day (§16.7). B isn't an admin: B's app warns of nothing,
        // and B adds a tablet without X-Wing with nobody's agreement.
        assertTrue(a.allowOlderDevices(circle))
        b.sync(circle)
        val bFamily = Family(Host(MemoryStorage()).also { it.client = b })
        val (ask, link) = tabletAsking(b, transport)
        assertNull(bFamily.olderDevice(ask), "nothing to agree to within the day")
        val finishing = async { link.finish() }
        b.confirmLink(ask)
        val tablet = assertNotNull(finishing.await())
        a.sync(circle)
        assertEquals(setOf(b.keys.accountId), withoutPostQuantum(a.state(circle)!!))

        // B takes it out again: every device has X-Wing, and bit 3 is still clear.
        b.removeDevice(circle, tablet.keys.deviceId)
        val st = b.state(circle)!!
        assertTrue(withoutPostQuantum(st).isEmpty())
        assertFalse(requiresPostQuantum(st))

        // Within the day an older device takes nobody's agreement; from its end, with bit 3 not
        // yet set, it takes an admin's again, by the rule every gate asks. The day ends a day
        // after the entry's `created_at` by the highest time.
        val entries = b.entries(circle)
        val cleared = assertNotNull(postQuantumCleared(entries))
        val day = OLDER_DEVICES_FOR_MS.toULong()
        val end = cleared.at + day
        val wall = wallMillis().toULong()
        assertTrue(assertNotNull(b.olderDevicesUntil(circle)) <= end)
        assertFalse(olderNeedsAdmin(st, entries, DayClocks(end - 1UL, signed = true, wall = wall)))
        assertTrue(olderNeedsAdmin(st, entries, DayClocks(end, signed = true, wall = wall)))
        // And a day after the device's own record of first seeing that entry, by its own clock,
        // whatever the highest time says; a record for another entry counts for nothing.
        val seq = cleared.seq
        val early = DayClocks(cleared.at, signed = true, wall = wall, seen = DaySeen(seq, wall - day + 1UL))
        assertEquals(wall + 1UL, olderDevicesUntil(st, entries, early))
        assertTrue(olderNeedsAdmin(st, entries, DayClocks(cleared.at, signed = true, wall = wall, seen = DaySeen(seq, wall - day))))
        assertFalse(olderNeedsAdmin(st, entries, DayClocks(cleared.at, signed = true, wall = wall, seen = DaySeen(seq - 1, wall - day))))
        // A record later than the clock: the clock was set back since, and the day counts from the clock.
        assertEquals(minOf(end, wall + day), olderDevicesUntil(st, entries, DayClocks(cleared.at, signed = true, wall = wall, seen = DaySeen(seq, wall + 5UL))))

        // A phone being recovered has only just read the log, so it has no record: the entry's
        // own date stands in for one. A server that signs it the entry's time, a day on by the
        // phone's own clock, shows it no open day.
        val late = TrustedClock(wall = { (cleared.at + day).toLong() }).also { it.observeSigned(cleared.at) }
        assertTrue(olderNeedsAdmin(st, entries, recoveryDayClocks(late, entries)))
        val inTime = TrustedClock(wall = { (cleared.at + day).toLong() - 1L }).also { it.observeSigned(cleared.at) }
        assertFalse(olderNeedsAdmin(st, entries, recoveryDayClocks(inTime, entries)))

        // A server that pushes B's trusted time a day on, with times it didn't sign, ends
        // nothing: the day doesn't go by trusted time.
        bTransport.shift = OLDER_DEVICES_FOR_MS
        b.sync(circle)
        assertTrue(b.clock.now() >= end)
        assertNotNull(b.olderDevicesUntil(circle), "an unsigned time doesn't end the day")
        assertNull(bFamily.olderDevice(ask), "still nothing to agree to")
        bTransport.shift = 0L

        // A day on by B's own clock, B's app refuses the tablet: B isn't an admin. The phone
        // has started again since, and judges by the record it kept.
        val later = assertNotNull(Client.load(pq, transport, bStorage) { wallMillis() + OLDER_DEVICES_FOR_MS })
        later.start()
        later.sync(circle)
        assertNull(later.olderDevicesUntil(circle), "over, by the phone's own clock")
        val laterFamily = Family(Host(MemoryStorage()).also { it.client = later })
        assertFalse(assertNotNull(laterFamily.olderDevice(ask), "refused after the day").canAllow)

        // Within the day, a recovery kit adds a phone without X-Wing.
        a.sync(circle)
        val recovered = Client.recover(classical, transport, MemoryStorage(), kit.code, othersLost = false)
        assertEquals(listOf(circle), recovered.circles)
        a.sync(circle)
        assertFalse(assertNotNull(a.state(circle)!!.device(recovered.client.keys.deviceId)).pq)
    }

    @Test
    fun aClearingDatedFarAheadOpensNoDay() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        joined(pq, transport, a, circle, "B")
        assertTrue(a.allowOlderDevices(circle))
        val st = a.state(circle)!!
        val entries = a.entries(circle)
        val at = entries.map { LogEntry.parse(it) }.last { it.header.typeCode == EntryType.SET_OPTIONS.code }.header.createdAt
        val day = OLDER_DEVICES_FOR_MS.toULong()
        val ahead = OLDER_DEVICES_AHEAD_MS.toULong()
        val wall = wallMillis().toULong()

        // The entry that cleared bit 3, as seen by a device whose highest time is behind its
        // `created_at`, as when a server pushed the admin's trusted time forward first (§8.4). Up
        // to 10 minutes ahead, which an honest server allows (§6.7), the day ends a day after it;
        // further ahead, for a device that has taken a signed time, there is none, and an older
        // device takes an admin's agreement again.
        assertEquals(at + day, olderDevicesUntil(st, entries, DayClocks(at - ahead, signed = true, wall = wall)))
        assertFalse(olderNeedsAdmin(st, entries, DayClocks(at - ahead, signed = true, wall = wall)))
        assertNull(olderDevicesUntil(st, entries, DayClocks(at - ahead - 1UL, signed = true, wall = wall)))
        assertTrue(olderNeedsAdmin(st, entries, DayClocks(at - ahead - 1UL, signed = true, wall = wall)))
        // Before a device has taken a signed time since it started, its highest time is an
        // earlier process's, which can lag a day opened in good faith, so it doesn't judge.
        assertEquals(at + day, olderDevicesUntil(st, entries, DayClocks(at - ahead - 1UL, signed = false, wall = wall)))

        // The admin's phone waits out a day that opened, and requires post-quantum encryption
        // again at once where none did.
        assertTrue(a.clock.hasSigned)
        assertFalse(a.requirePostQuantum(circle) { at - ahead })
        val epoch = a.state(circle)!!.epoch
        assertTrue(a.requirePostQuantum(circle) { at - ahead - 1UL })
        assertTrue(requiresPostQuantum(a.state(circle)!!))
        assertEquals(epoch + 1, a.state(circle)!!.epoch)
    }

    @Test
    fun anAdminEndsTheDayEarly() = withServer { transport, code ->
        val a = Client.setUp(pq, transport, MemoryStorage(), code)
        val circle = a.createCircle("Home")
        val b = joined(pq, transport, a, circle, "B")
        val family = Family(Host(MemoryStorage()).also { it.client = a })

        // A opens a day, and B adds a tablet without X-Wing. While it is in, the family can't
        // require post-quantum encryption, and A isn't offered to.
        assertTrue(a.allowOlderDevices(circle))
        b.sync(circle)
        val (ask, link) = tabletAsking(b, transport)
        val finishing = async { link.finish() }
        b.confirmLink(ask)
        val tablet = assertNotNull(finishing.await())
        a.sync(circle)
        assertFalse(a.requirePostQuantumNow(circle), "the tablet can't use it")
        family.refresh()
        assertNotNull(family.ui.value.olderDevicesUntil)
        assertFalse(family.ui.value.canRequireNow)

        // A takes the tablet out. Within the day A's phone doesn't require post-quantum
        // encryption by itself, so B could add the tablet again; A ends the day now instead.
        // B can't: not an admin.
        a.removeDevice(circle, tablet.keys.deviceId)
        b.sync(circle)
        assertTrue(withoutPostQuantum(a.state(circle)!!).isEmpty())
        assertNotNull(a.olderDevicesUntil(circle))
        assertFalse(a.requirePostQuantum(circle), "not by itself within the day")
        assertFalse(b.requirePostQuantumNow(circle), "B isn't an admin")
        family.refresh()
        assertTrue(family.ui.value.canRequireNow)
        val epoch = a.state(circle)!!.epoch
        family.requirePostQuantumNow()
        val st = a.state(circle)!!
        assertTrue(requiresPostQuantum(st))
        assertEquals(epoch + 1, st.epoch, "with a new epoch")
        assertFalse(st.rekeyPending)
        assertNull(a.olderDevicesUntil(circle))
        assertFalse(family.ui.value.canRequireNow)
        assertNull(family.ui.value.olderDevicesUntil)

        // B's tablet can't come back.
        b.sync(circle)
        val (again, _) = tabletAsking(b, transport)
        assertFalse(assertFailsWith<PostQuantumRequiredException> { b.confirmLink(again) }.canAllow)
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

    /**
     * A tablet without X-Wing asking to be added to [b]'s account: [b]'s view of its request, and
     * the tablet's side, which [DeviceLink.finish] completes once [b] confirms.
     */
    private suspend fun CoroutineScope.tabletAsking(b: Client, transport: Transport): Pair<LinkAsk, DeviceLink> {
        val offer = b.offerLink()
        val starting = async { DeviceLink.start(classical, transport, MemoryStorage(), offer.qr, "B's old tablet", DeviceKind.TABLET) }
        val ask = assertNotNull(b.awaitLinkAsk(offer))
        return ask to starting.await()
    }

    /** [name], with X-Wing where [p] has it, let into [circle] by [a]. */
    private suspend fun CoroutineScope.joined(
        p: Primitives,
        transport: Transport,
        a: Client,
        circle: Bytes,
        name: String,
        asAdmin: Boolean = false,
        storage: Storage = MemoryStorage(),
    ): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, transport, storage, invite)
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

        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val body = request.body
            if (request.method == "POST" && request.url.endsWith("/log") && body != null) {
                posted.add(body)
                if (refuse && attempt { LogEntry.parse(body).header.typeCode == type.code }.getOrDefault(false)) {
                    refused++
                    return HttpResponse(422, mapOf("Content-Type" to "application/json"), "{\"error\":\"bad_entry\",\"message\":\"refused\"}".encodeToByteArray())
                }
            }
            return inner.exchange(request)
        }
    }

    /**
     * Moves the unsigned server time of every answer [shift] ms on, as a server that pushes a
     * device's trusted time forward does (§8.4). A login's signed time it can't move, nor the
     * highest time with it, and every later answer moves trusted time on again.
     */
    private class Shifted(private val inner: Transport, @kotlin.concurrent.Volatile var shift: Long = 0L) : Transport by inner {
        override suspend fun exchange(request: HttpRequest): HttpResponse {
            val r = inner.exchange(request)
            if (shift == 0L) return r
            val time = r.header("Kinfold-Time")?.toLongOrNull() ?: return r
            val kept = KEPT.mapNotNull { name -> r.header(name)?.let { name to it } }.toMap()
            return HttpResponse(r.status, kept + ("Kinfold-Time" to (time + shift).toString()), r.body)
        }

        private companion object {
            /** Every other header the client reads. */
            val KEPT = listOf("Content-Type", "Kinfold-Seq", "Kinfold-Head", "Kinfold-More", "Kinfold-Cursor", "Retry-After")
        }
    }

    /** Counts what a recovered phone's client tells its app about lost devices it couldn't take out. */
    private class Told : ClientListener {
        var lost = 0

        override suspend fun lostNotRemoved() {
            lost++
        }
    }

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
