// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.TestServer
import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.regions
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.Approx
import ca.gureet.kinfold.core.payload.PositionE7
import ca.gureet.kinfold.core.platformCrypto
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.rendezvous.ShareLinks
import ca.gureet.kinfold.core.skip
import ca.gureet.kinfold.core.testServer
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.math.round
import kotlin.math.roundToLong
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.TimeSource

/** How long one wait in a test may take: far longer than any should. */
private val WAIT_LIMIT = 2.minutes

/**
 * Check-ins, SOS, precision, share links, teens and who is in the family, between phones' cores
 * through a real server, as the apps use them: what one phone sends reaches the others' family,
 * alerts list and notifications, and a share link's viewer, who has nothing but the link; a teen
 * asks to pause and their guardian answers; then a fourth phone joins and leaves, and one admin
 * removes another, whose phone forgets the family. The family is its own, from the server's spare
 * setup code, since the client test spends the first. Skipped without them
 * (`core/test-with-server.sh` starts the server and makes both).
 */
class SafetyServerTest {
    private class Phone(name: String, private val device: String = "Test phone") : Platform, FamilyHooks {
        init {
            made = (made + this).takeLast(4)
        }

        companion object {
            /** The phones made last, whose logs a wait that never ends shows. */
            @kotlin.concurrent.Volatile
            var made: List<Phone> = emptyList()
        }

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = device

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            lines = lines + LogLines.format(0UL, event, fields)
        }

        override fun timeOfDay(ms: Long): String = "noon"

        override fun wallMs(): Long = wall.elapsedNow().inWholeMilliseconds + 1_800_000_000_000L

        override fun inFront(): Boolean = front

        override fun sharing(): Boolean = true

        override fun live(forMs: Long, everyMs: Long) {
            livedMs = forMs
        }

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun alert(alert: Alert) {
            notified = notified + alert
        }

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {
            if (change == StreamChange.Connected) connected = true
        }

        // Written from the clients' coroutines, read from the test's.
        @kotlin.concurrent.Volatile
        var lines: List<String> = emptyList()

        @kotlin.concurrent.Volatile
        var notified: List<Alert> = emptyList()

        @kotlin.concurrent.Volatile
        var connected = false

        @kotlin.concurrent.Volatile
        var livedMs = 0L

        @kotlin.concurrent.Volatile
        var front = true
        private val wall = TimeSource.Monotonic.markNow()
        val myName = name
    }

    @Test
    fun checkInsAndSosReachTheFamily() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val code = server.spareSetupCode ?: return skip("no spare setup code: core/test-with-server.sh makes one for the JVM")
        blocking { withTimeout(300_000) { run(server, code) } }
    }

    private suspend fun CoroutineScope.run(server: TestServer, setupCode: String) {
        val p = Primitives(platformCrypto())
        val alex = Phone("Alex")
        val maya = Phone("Maya")
        val a = Home(p, server.transport, MemoryStorage(), alex, alex)
        val m = Home(p, server.transport, MemoryStorage(), maya, maya)

        // Alex founds the family and invites Maya, who joins.
        val ac = a.setUp(setupCode)
        a.family.create(ac, alex.myName, "Family")
        val pending = a.family.invite() ?: error("no invite")
        val invite = Invite.fromCode(pending.code)
        m.family.setMyName(maya.myName)
        val mc = m.forInvite(invite)
        m.family.joining = true
        val joining = async { mc.join(invite, maya.myName, timeoutMs = 60_000) }
        var asks = a.family.pollAsks()
        while (asks.isEmpty()) {
            delay(200)
            asks = a.family.pollAsks()
        }
        a.family.allow(asks.single())
        joining.await()
        m.family.joining = false
        m.family.started(mc)
        val streams = listOf(launch { ac.runStream(pingIntervalMs = 2_000) }, launch { mc.runStream(pingIntervalMs = 2_000) })
        until { alex.connected && maya.connected }
        // Each knows the other's name once their profiles have arrived.
        until { m.family.ui.value.people.any { !it.isMe && it.name == "Alex" } && a.family.ui.value.people.any { !it.isMe && it.name == "Maya" } }

        // A heartbeat whose state hash isn't Alex's own at the same head (§6.9) gets Alex, an
        // admin, one alert, however many come.
        repeat(2) { mc.sendPatiently(mc.circles().first(), Payloads.heartbeat(mc.clock.now(), listOf("sharing"), mapOf("sh" to Json.Str("AAAAAAAAAAA")))) }
        until { alex.lines.count { "\"state_differs\"" in it } == 2 }
        assertEquals(listOf("Maya's phone sees the family differently"), alex.notified.filter { it.kind == AlertKind.DISAGREE }.map { it.title })

        fun here(lat: Long) = Seen(a.now().toLong(), lat, -1_231_207_000, 12, null, null, null)

        // A check-in with a note: listed and notified on Maya's phone, with Alex's position.
        assertTrue(a.family.checkIn(here(492_827_000), "  At the library \u0007 "))
        val checkIn = m.family.ui.first { s -> s.alerts.any { it.kind == AlertKind.CHECK_IN } }.alerts.first { it.kind == AlertKind.CHECK_IN }
        assertEquals("Alex checked in", checkIn.title)
        assertEquals("At the library", checkIn.text)
        assertEquals(AlertKind.CHECK_IN, maya.notified.single().kind)
        assertEquals(492_827_000L, alexOn(m).seen?.latE7)

        // An SOS: Maya sees it on Alex's row, gets an urgent notification, and Alex's phone knows
        // the server has it.
        assertTrue(a.family.startSos(here(492_828_000)))
        assertTrue(a.family.ui.value.mySos != null)
        assertTrue(a.family.ui.value.mySosSent)
        until { alexOn(m).sos != null }
        assertEquals(492_828_000L, alexOn(m).sos?.position?.latE7)
        val sos = maya.notified.last()
        assertEquals(AlertKind.SOS, sos.kind)
        assertTrue(sos.kind.urgent)
        assertEquals("SOS from Alex", sos.title)

        // Its end replaces the SOS notification, and Alex's row is calm again.
        assertTrue(a.family.endSos())
        assertEquals(null, a.family.ui.value.mySos)
        until { alexOn(m).sos == null }
        val ended = maya.notified.last()
        assertEquals(AlertKind.SOS_ENDED, ended.kind)
        assertEquals(sos.tag, ended.tag)

        // Approximate sharing reaches Maya as a heartbeat flag and a line in the list, without a
        // notification, once she knew Alex shared exactly.
        assertTrue(a.sendHeartbeat(Battery(90, true), "test", "test"))
        until { alexOn(m).sharing == "sharing" }
        val notifiedBefore = maya.notified.size
        assertTrue(a.family.setPrecision(Precision.APPROX, Battery(80, false)))
        until { alexOn(m).sharing == "approx" }
        until { m.family.ui.value.alerts.any { it.kind == AlertKind.PAUSED } }
        assertEquals("Alex shares an approximate location", m.family.ui.value.alerts.first { it.kind == AlertKind.PAUSED }.title)
        assertEquals(80, alexOn(m).battery)
        assertEquals(notifiedBefore, maya.notified.size)

        // Back to exact: listed again.
        assertTrue(a.family.setPrecision(Precision.EXACT))
        until { alexOn(m).sharing == "sharing" }
        until { m.family.ui.value.alerts.any { it.kind == AlertKind.RESUMED } }

        // Maya opens the list: nothing unseen.
        assertTrue(m.family.ui.value.unseenAlerts >= 4)
        m.family.alertsSeen()
        assertEquals(0, m.family.ui.value.unseenAlerts)

        checkInAsks(a, alex, m, maya)

        // A share link (§12), made with Alex's position: a viewer opens it with nothing but the
        // address, and loading its page shows up on Alex's phone as a view and an alert.
        val link = a.family.createLink(3_600_000, here(492_829_000)) ?: error("no link")
        assertEquals(listOf(link.linkId), a.family.ui.value.links.map { it.linkId })
        assertTrue(link.url.startsWith(server.url + "/s/"), "the address is the server's")
        val secret = Bytes.of(Base64Url.decode(link.url.substringAfter('#')) ?: error("no key in the address"))
        assertEquals(link.linkId, ShareLinks.linkId(p, secret))
        val first = ShareLinks.open(p, secret, ac.api.latestShare(link.linkId, 0UL, 0) ?: error("no first update"))
        assertEquals(492_829_000L, first.payload.long("lat"))
        assertEquals("exact", first.payload.string("prec"))
        assertEquals("Alex", first.payload.string("name"))
        val pageUrl = server.url + "/s/" + Base64Url.encode(link.linkId.toByteArray())
        assertEquals(200, server.transport.exchange(HttpRequest("GET", pageUrl, emptyMap(), null, 1 shl 16, 30_000)).status)
        until { a.family.ui.value.links.singleOrNull()?.views == 1L }
        assertEquals(AlertKind.LINK_OPENED, alex.notified.last().kind)

        // Approximate: the exact position the viewer saw is replaced at once by its grid cell, as
        // soon as the server takes another update, without waiting for a fix.
        a.family.mine(here(492_829_000))
        assertTrue(a.family.setPrecision(Precision.APPROX))
        val second = ShareLinks.open(p, secret, ac.api.latestShare(link.linkId, first.seq, 0) ?: error("no coarser update"))
        val was = Approx.snap(PositionE7(492_829_000, -1_231_207_000))
        assertEquals("approx", second.payload.string("prec"))
        assertEquals(was.lat, second.payload.long("lat"))
        assertEquals(was.lon, second.payload.long("lon"))
        assertTrue((second.payload.long("acc") ?: 0) >= Approx.MIN_ACCURACY_M)

        // A fix moments later waits for the server's 5 seconds instead of being lost, and goes as
        // the cell the family got with it.
        val cell = Approx.snap(PositionE7(492_840_000, -1_231_207_000))
        a.family.linkFix(here(492_840_000), cell)
        val third = ShareLinks.open(p, secret, ac.api.latestShare(link.linkId, second.seq, 0) ?: error("no third update"))
        assertEquals("approx", third.payload.string("prec"))
        assertEquals(cell.lat, third.payload.long("lat"))
        assertEquals(cell.lon, third.payload.long("lon"))

        // Paused: nothing more goes to the link.
        assertTrue(a.family.setPrecision(Precision.PAUSED))
        a.family.linkFix(here(492_841_000), null)
        assertEquals(null, ac.api.latestShare(link.linkId, third.seq, 0))

        // Ended: the viewer is told at once, and the phone forgets the link.
        assertEquals(LinkEnd.ENDED, a.family.endLink(link.linkId))
        assertTrue(a.family.ui.value.links.isEmpty())
        assertEquals(410, assertFailsWith<ApiException> { ac.api.latestShare(link.linkId, 0UL, 0) }.status)
        assertTrue(a.family.setPrecision(Precision.EXACT))

        places(a, alex, m, maya)
        arrivalChecks(a, alex, m, maya)
        contacts(a, alex)
        chat(a, alex, m, maya)
        search(a, alex)

        // Maya's own schedule (plan §5): a window open now pauses her phone by itself, and a
        // heartbeat tells Alex at once. Choosing to share overrides it until the window comes round.
        fun mayaOn(h: Home): Person? = h.family.ui.value.people.firstOrNull { it.name == "Maya" }
        assertTrue(m.family.setSchedule(listOf(Window(TeenRules.PAUSE, 127, 0, 1440)), "UTC"))
        until { mayaOn(a)?.sharing == "paused" }
        assertEquals(Precision.PAUSED, m.family.ui.value.precision)
        assertTrue(m.family.ui.value.scheduledUntil != null)
        assertTrue(m.family.setPrecision(Precision.EXACT))
        until { mayaOn(a)?.sharing == "sharing" }
        assertEquals(null, m.family.ui.value.scheduledUntil)
        assertTrue(m.family.setSchedule(emptyList(), ""))
        // After the schedule: choosing how to share, as the walk does, keeps a window from applying today.
        walks(a, alex, m, maya)

        val sam = Phone("Sam")
        val teenStream = teens(p, server, a, alex, m, maya, sam)
        val jo = Phone("Jo")
        // The server takes 20 envelopes a minute from each device, in minutes by its clock, and
        // Alex's phone has sent many this minute, as it will in the next step: that starts afresh.
        delay(60_000 - a.now().toLong() % 60_000 + 250)
        membership(p, server, a, alex, m, maya, jo)
        val added = devices(p, server, m)

        // No phone's log holds a coordinate, a note or the link's key.
        val key = link.url.substringAfter('#')
        for (line in alex.lines + maya.lines + sam.lines + jo.lines) {
            assertTrue(listOf("library", "practice", "tonight", "492827", "492828", "492829", "492840", "492841", "1231207", key).none { it in line }, line)
        }
        (streams + teenStream + added).forEach { it.cancelAndJoin() }
    }

    /**
     * Maya adds a tablet, then recovers onto a new phone with a kit (§10), each through the app's
     * own [Home], whose new client's first catch-up tells the family: each finishes and knows the
     * family. The recovered phone waits until the others' apps have confirmed the family it was
     * shown, which they do by themselves, tells its person, and sends what waited (§10.4).
     */
    private suspend fun CoroutineScope.devices(p: Primitives, server: TestServer, m: Home): List<Job> {
        val tab = Phone("Maya", "Apple iPad13,1")
        val t = Home(p, server.transport, MemoryStorage(), tab, tab)
        val offer = m.family.offerLink()
        val linking = async { t.startLink(offer.qr, DeviceKind.TABLET) }
        val ask = m.family.awaitLinkAsk(offer) ?: error("no ask from the tablet")
        val link = linking.await()
        val finishing = async { t.finishLink(link) }
        m.family.confirmLink(ask)
        val tc = finishing.await() ?: error("the tablet wasn't added")
        assertTrue(t.client === tc)
        t.family.started(tc)
        val tabStream = launch { tc.runStream(pingIntervalMs = 2_000) }

        until { t.family.ui.value.myName == "Maya" && t.family.ui.value.people.any { it.name == "Sam" } }

        val kit = m.family.makeRecoveryKit()
        val new = Phone("Maya")
        val r = Home(p, server.transport, MemoryStorage(), new, new)
        val recovered = r.recover(r.lookIntoKit(kit), othersLost = false, DeviceKind.PHONE)
        assertTrue(r.client === recovered.client)
        assertEquals(1, recovered.circles.size)
        r.family.started(recovered.client)
        val newStream = launch { recovered.client.runStream(pingIntervalMs = 2_000) }
        until { r.family.ui.value.waiting == null && new.notified.any { it.title == WaitWords.OVER_TITLE } }
        assertTrue(new.lines.any { "heard_from" in it }, "it waited for more than one phone")
        assertFalse(r.family.ui.value.stopped)
        until { r.family.ui.value.myName == "Maya" && r.family.ui.value.people.any { it.name == "Sam" } }
        // Each of Maya's phones and tablets is named as its own profile names it, and the two
        // phones that name themselves alike are numbered in the order they joined.
        until { r.family.ui.value.myDevices.mapNotNull { it.label }.toSet() == setOf("Test phone 1", "iPad", "Test phone 2") }
        assertEquals("Test phone 2", r.family.ui.value.myDevices.single { it.thisPhone }.label)
        return listOf(tabStream, newStream)
    }

    /**
     * Teens (§5.5, §6.5, §8.4, §14.1). Alex invites Sam as a teen with Alex as guardian, and Sam's
     * phone gives Alex a silence watch without being asked. Sam may not pause alone, so asks;
     * Alex is notified and allows it, and Sam's phone pauses by itself, its heartbeats carrying
     * the pause's ID, which Alex's phone takes as honest. Sam shares again early. An ask declined
     * with a note reaches Sam with it. A heartbeat that claims what nothing allows gets Alex, but
     * not Maya, a tamper alert. Last, Alex ends Sam's teen settings. Maya is told when Sam joins
     * and when their teen settings end, and Sam of the end; Alex made both changes, so isn't (§6.8).
     */
    private suspend fun CoroutineScope.teens(p: Primitives, server: TestServer, a: Home, alex: Phone, m: Home, maya: Phone, sam: Phone): Job {
        val ac = a.loadClient() ?: error("no client")
        val s = Home(p, server.transport, MemoryStorage(), sam, sam)
        val terms = TeenTerms(a.now().toLong() + 365 * 86_400_000L, listOf(ac.keys.accountId), Rules.DEFAULT)
        val pending = a.family.invite(terms) ?: error("no teen invite")
        val invite = Invite.fromCode(pending.code)
        assertEquals(Role.TEEN.code, invite.terms.role)
        assertEquals(listOf("Alex"), invite.guardianNames)
        s.family.setMyName(sam.myName)
        val sc = s.forInvite(invite)
        s.family.joining = true
        val joining = async { sc.join(invite, sam.myName, timeoutMs = 60_000) }
        var asks = a.family.pollAsks()
        while (asks.isEmpty()) {
            delay(200)
            asks = a.family.pollAsks()
        }
        a.family.allow(asks.single())
        assertTrue(joining.await().detailsMatched)
        s.family.joining = false
        s.family.started(sc)
        val stream = launch { sc.runStream(pingIntervalMs = 2_000) }
        until { sam.connected }
        until { samOn(a)?.teen != null && samOn(m)?.teen != null }
        assertTrue(samOn(a)!!.teen!!.guardedByMe)
        assertFalse(samOn(m)!!.teen!!.guardedByMe)
        until { maya.notified.any { it.kind == AlertKind.FAMILY } }
        val joined = maya.notified.single { it.kind == AlertKind.FAMILY }
        assertTrue(joined.title.endsWith(" joined the family"), joined.title)
        // The test phones have no X-Wing keys, which the alert says too (§6.8).
        assertEquals(
            "Alex let them in as a teen, with Alex as guardian. " +
                "Their device can't use post-quantum encryption, so while it stays, what your family shares is only as strong as today's encryption.",
            joined.text,
        )
        assertTrue(alex.notified.none { it.kind == AlertKind.FAMILY })
        until { samOn(a)!!.watchedByMe }
        assertFalse(samOn(m)!!.watchedByMe, "only guardians watch a teen without being asked")

        // Sam's own view: no pausing alone, but asking.
        val view = s.family.ui.value.teen ?: error("Sam doesn't see their teen settings")
        assertFalse(view.canPause)
        assertTrue(view.mayAskPause)
        assertFalse(s.family.ui.value.canChoosePrecision)
        assertFalse(s.family.setPrecision(Precision.PAUSED), "a teen can't pause without leave")

        // Sam asks to pause for an hour; Alex is notified and allows it. Maya isn't asked.
        val now = s.now().toLong()
        assertTrue(s.family.teens.askToPause(TeenRules.PAUSE, now, now + 3_600_000L, "At practice"))
        until { a.family.ui.value.pauseAsks.isNotEmpty() }
        val ask = a.family.ui.value.pauseAsks.single()
        assertEquals("At practice", ask.note)
        val asked = alex.notified.last()
        assertEquals(AlertKind.PAUSE_ASK, asked.kind)
        assertEquals("Sam asks to pause sharing", asked.title)
        assertTrue(a.family.teens.allow(ask))
        assertTrue(a.family.ui.value.pauseAsks.isEmpty())
        assertTrue(m.family.ui.value.pauseAsks.isEmpty())

        // Sam's phone finds the grant in the log, and pauses by itself.
        until { s.family.ui.value.teen?.asks?.firstOrNull()?.answer == PauseAnswer.ALLOWED }
        assertEquals("Your pause was allowed", sam.notified.last().title)
        assertEquals(Precision.PAUSED, s.family.teens.sharingNow().precision)
        assertEquals(Precision.PAUSED, s.family.ui.value.precision)
        assertEquals(ask.id, s.family.teens.sharingNow().pauseId)

        // Its heartbeat says so, with the pause's ID, and Alex's phone takes it as honest.
        assertTrue(s.sendHeartbeat(null, "test", "test"))
        until { samOn(a)?.sharing == "paused" }
        assertTrue(alex.notified.none { it.kind == AlertKind.TAMPER })

        // Sam shares again before the hour is up.
        assertTrue(s.family.setPrecision(Precision.EXACT))
        val sharedAgain = s.now().toLong()
        until { samOn(a)?.sharing == "sharing" }

        // An ask for approximate location tonight, declined with a note.
        assertTrue(s.family.teens.askToPause(TeenRules.APPROX, now + 7_200_000L, now + 10_800_000L, null))
        until { a.family.ui.value.pauseAsks.isNotEmpty() }
        // Alex's phone may have used up its minute of envelopes (20) on the steps before, asks
        // to check in among them: then it declines in the next minute.
        val tonight = a.family.ui.value.pauseAsks.single()
        assertTrue(a.family.teens.decline(tonight, "Not tonight") || run { delay(61_000); a.family.teens.decline(tonight, "Not tonight") })
        until { s.family.ui.value.teen?.asks?.firstOrNull()?.answer == PauseAnswer.DECLINED }
        val no = sam.notified.last()
        assertEquals("Alex didn't allow your approximate location", no.title)
        assertEquals("Not tonight", no.text)

        // A phone that claims to share approximately with nothing allowing it: Alex, its
        // guardian, gets a tamper alert; Maya doesn't.
        sc.sendPatiently(sc.circles().first(), Payloads.heartbeat(sc.clock.now(), listOf("approx"), emptyMap()))
        until { alex.notified.any { it.kind == AlertKind.TAMPER } && samOn(m)?.sharing == "approx" }
        assertEquals("Sam's phone says it shares an approximate location", alex.notified.last { it.kind == AlertKind.TAMPER }.title)
        assertTrue(maya.notified.none { it.kind == AlertKind.TAMPER })

        // Sam's phone has Location turned off, then sharing: Alex, Sam's guardian, is notified of
        // each, and sees why on Sam's row; Maya sees both in their list, without a notification.
        s.phoneSettings(setOf(PhoneFlag.LOC_OFF), "America/Vancouver", "test")
        until { alex.notified.any { it.kind == AlertKind.TEEN_PHONE } }
        assertEquals("Sam's phone has Location off", alex.notified.last { it.kind == AlertKind.TEEN_PHONE }.title)
        until { samOn(a)?.phone == listOf("Location is off") }
        assertTrue(s.sendHeartbeat(null, "test", "test"))
        assertTrue(s.sharingStopped("test"))
        until { alex.notified.count { it.kind == AlertKind.TEEN_PHONE } == 2 }
        assertEquals("Sam turned sharing off", alex.notified.last { it.kind == AlertKind.TEEN_PHONE }.title)
        until { m.family.ui.value.alerts.count { it.kind == AlertKind.PHONE } == 2 }
        assertEquals(listOf("Sam turned sharing off", "Sam's phone has Location off"), m.family.ui.value.alerts.filter { it.kind == AlertKind.PHONE }.map { it.title })
        assertTrue(maya.notified.none { it.kind == AlertKind.PHONE || it.kind == AlertKind.TEEN_PHONE })
        until { samOn(a)?.phone == listOf("Turned sharing off", "Location is off") }
        // Both back on: the next heartbeat says so, and Sam's row clears.
        s.phoneSettings(emptySet(), "America/Vancouver", "test")
        assertTrue(s.sharingResumed("test"))
        assertTrue(s.sendHeartbeat(null, "test", "test"))
        until { samOn(a)?.phone?.isEmpty() == true }

        // A position is due with the heartbeat (§8.4), but the only fix was taken a minute before
        // Sam shared again after the pause: it doesn't go, and the phone asks for a fix.
        val elapsed = 10_000_000L
        s.driveFix(Fix(elapsed - (s.now().toLong() - sharedAgain) - 60_000L, 492_840_000, -1_231_207_000, 12, null), Mode.STILL, elapsed)
        assertTrue(s.sendHeartbeat(null, "test", "test"))
        assertTrue(sam.lines.none { "\"why\":\"position_due\"" in it }, "a fix from before the pause ended went up")
        assertTrue(sam.lines.any { "\"e\":\"position\"" in it && "\"state\":\"wanted\"" in it }, "the phone didn't ask for a fix")
        // With a fix taken since, it goes with the heartbeat. The fix is older than the positions
        // that come next, so it changes no dot.
        s.driveFix(Fix(elapsed, 492_840_000, -1_231_207_000, 12, null), Mode.STILL, elapsed)
        assertTrue(s.sendHeartbeat(null, "test", "test"))
        assertTrue(sam.lines.any { "\"type\":\"loc\"" in it && "\"why\":\"position_due\"" in it }, "the heartbeat went as a position")
        assertTrue(s.sendHeartbeat(null, "test", "test"))
        assertEquals(1, sam.lines.count { "\"why\":\"position_due\"" in it }, "and not again until the next is due")

        // Sam adds a tablet, as a teen may, and both of Sam's devices send a position, the
        // tablet's the newer. A teen's devices are never merged (plan §5): Alex and Maya each see
        // a dot for each device, named as its profile names it, and the phone's dot stays.
        val tab = Phone("Sam", "Apple iPad13,1")
        val t = Home(p, server.transport, MemoryStorage(), tab, tab)
        val offer = sc.offerLink()
        val linking = async { t.startLink(offer.qr, DeviceKind.TABLET) }
        val linkAsk = sc.awaitLinkAsk(offer) ?: error("no ask from the tablet")
        val link = linking.await()
        val finishing = async { t.finishLink(link) }
        sc.confirmLink(linkAsk)
        val tc = finishing.await() ?: error("the tablet wasn't added")
        t.family.started(tc)
        val tabStream = launch { tc.runStream(pingIntervalMs = 2_000) }
        until { tab.connected && t.family.ui.value.myName == "Sam" }
        val circle = sc.circles().first()
        val at = sc.clock.now()
        sc.sendPatiently(circle, Payloads.loc(at, 492_850_000, -1_231_207_000, 10))
        tc.sendPatiently(circle, Payloads.loc(at + 1_000UL, 492_860_000, -1_231_207_000, 10))
        for (h in listOf(a, m)) {
            until { samOn(h)?.pins?.size == 2 && samOn(h)!!.byDevice.all { it.label != "Tablet" } }
            val them = samOn(h)!!
            assertEquals(listOf("Test phone", "iPad"), them.byDevice.map { it.label })
            assertEquals(listOf(492_850_000L, 492_860_000L), them.pins.map { it.seen.latE7 })
            assertEquals(listOf("Test phone", "iPad"), them.pins.map { it.device?.label })
            assertEquals("iPad", them.seenFrom?.label)
            assertEquals(492_860_000L, them.seen?.latE7)
        }
        assertEquals(listOf("Test phone", "iPad"), s.family.ui.value.myDevices.map { it.label })
        assertEquals(1, samOn(s)!!.byDevice.count { it.thisPhone })
        // Sam's phone hears the tablet too, but never takes its position for its own: an SOS or
        // a new place from the phone uses where the phone is.
        until { samOn(s)?.seen?.latE7 == 492_860_000L }
        assertEquals(492_840_000L, s.family.ui.value.myPosition?.latE7, "still the phone's own last fix")
        s.family.mine(Seen(s.now().toLong(), 492_870_000, -1_231_207_000, 10, null, null, null))
        assertEquals(492_870_000L, s.family.ui.value.myPosition?.latE7)

        driving(a, alex, m, maya, s, sam)
        crash(a, alex, m, maya)

        // Alex ends Sam's teen settings: Sam chooses freely now.
        assertTrue(a.family.teens.end(samOn(a)!!.accountId))
        until { s.family.ui.value.canChoosePrecision && s.family.ui.value.teen == null }
        // As an adult, Sam has one dot: the newest position, naming the device it came from.
        until { samOn(a)?.pins?.size == 1 }
        assertEquals("iPad", samOn(a)!!.pins.single().device?.label)
        assertEquals(492_860_000L, samOn(a)!!.pins.single().seen.latE7)
        assertEquals("Test phone", samOn(s)!!.pins.single().device?.label, "on Sam's own phone, its own fix is the newest")
        tabStream.cancelAndJoin()
        until { sam.notified.any { it.kind == AlertKind.TEEN_ENDED } && maya.notified.any { it.kind == AlertKind.TEEN_ENDED } }
        assertEquals("Your teen settings ended", sam.notified.single { it.kind == AlertKind.TEEN_ENDED }.title)
        assertEquals("Sam's teen settings ended", maya.notified.single { it.kind == AlertKind.TEEN_ENDED }.title)
        assertTrue(alex.notified.none { it.kind == AlertKind.TEEN_ENDED })
        assertTrue(s.family.setPrecision(Precision.PAUSED))
        assertTrue(s.family.setPrecision(Precision.EXACT))
        return stream
    }

    /**
     * Drives (§8.2 *Driving*): Sam's phone, a teen's, reports a drive and tells of speeding and
     * phone use as the rules Alex sets ask; Alex, Sam's guardian, gets the alerts and the report,
     * and Maya's phone drops them unread. Sam is shown each one. Then Maya, an adult, drives: no
     * report until Maya chooses to share, and then without phone use.
     */
    private suspend fun driving(a: Home, alex: Phone, m: Home, maya: Phone, s: Home, sam: Phone) {
        val samAcc = samOn(a)!!.accountId
        assertTrue(a.family.teens.setRules(samAcc, Rules(1, 1, 100, 1, 7, 60, ByteArray(0), emptyList())))
        until { s.family.ui.value.teen?.info?.rules?.speedAlertKmh == 100 && samOn(m)?.teen?.rules?.speedAlertKmh == 100 }
        assertEquals(false, s.family.ui.value.driveSharing.canChoose)
        assertTrue(s.family.ui.value.driveSharing.teenNote!!.contains("over 100 km/h"))

        // About 25 minutes ago: parked, 5 minutes at 54 km/h with 30 seconds on the phone, 3 at
        // 115 km/h, 2 at 54 km/h, then parked again.
        var t = s.now().toLong() - 25 * 60_000L
        var lat = 492_800_000L
        suspend fun go(h: Home, cms: Long, fast: Boolean = cms >= Motion.DRIVING_CMS) {
            t += 10_000
            lat += cms / 10 * 899 / 10
            h.family.drives.fix(t, lat, -1_231_207_000, 8, cms, fast)
        }
        suspend fun drive(h: Home, cms: Long, minutes: Int) = repeat(minutes * 6) { go(h, cms) }
        go(s, 0, fast = false)
        drive(s, 1500, 4)
        assertTrue(s.family.ui.value.driving)
        s.family.drives.screen(true, t + 1_000)
        drive(s, 1500, 1)
        s.family.drives.screen(false, t - 29_000)
        drive(s, 3200, 3)
        drive(s, 1500, 2)
        drive(s, 0, 6)
        assertFalse(s.family.ui.value.driving)

        untilSent(sam, s) { alex.notified.count { it.kind == AlertKind.SPEED || it.kind == AlertKind.PHONE_USE } == 2 }
        assertEquals("Sam's phone moved at 115 km/h", alex.notified.single { it.kind == AlertKind.SPEED }.title)
        assertEquals("Sam's phone was unlocked while moving", alex.notified.single { it.kind == AlertKind.PHONE_USE }.title)
        assertTrue(alex.notified.single { it.kind == AlertKind.PHONE_USE }.text.startsWith("For 30 s,"))
        until { a.family.ui.value.drives.any { !it.mine } }
        val report = a.family.ui.value.drives.single { !it.mine }
        assertEquals("Sam", report.name)
        assertEquals(3200, report.topCms)
        assertEquals(30, report.phoneS)
        assertTrue(report.distM in 11_800..12_300, "${report.distM} m")
        assertEquals(listOf("Your drives go to your guardians", "Your guardians were told you used your phone while moving", "Your guardians were told: 115 km/h", "Your drive report went to your guardians"),
            sam.notified.filter { it.kind == AlertKind.DRIVE_TOLD }.map { it.title })
        // Sam's own card says so once the phone's state catches up with the report it sent.
        until { s.family.ui.value.drives.singleOrNull()?.sent == true }
        val mine = s.family.ui.value.drives.single()
        assertTrue(mine.mine)
        // Maya isn't Sam's guardian: Maya's phone drops all three unread.
        until { maya.lines.count { "\"e\":\"drive\"" in it && "\"discarded\"" in it } == 3 }
        assertTrue(maya.notified.none { it.kind == AlertKind.SPEED || it.kind == AlertKind.PHONE_USE })
        assertTrue(m.family.ui.value.drives.isEmpty())

        // Sam marks it as a drive taken as a passenger: Alex's copy says so.
        assertTrue(s.family.drives.setPassenger(mine.startMs, true))
        untilSent(sam, s) { a.family.ui.value.drives.single { !it.mine }.passenger }

        // Maya drives without sharing: nothing goes. Then Maya shares, without phone use.
        t = m.now().toLong() - 40 * 60_000L
        go(m, 0, fast = false)
        drive(m, 1500, 4)
        drive(m, 0, 6)
        assertEquals(1, m.family.ui.value.drives.count { it.mine })
        assertTrue(maya.lines.any { "\"state\":\"ended\"" in it && "\"reported\":false" in it })
        m.family.drives.setSharing(share = true, phone = false)
        assertTrue(m.family.ui.value.driveSharing.share)
        go(m, 0, fast = false)
        drive(m, 1500, 4)
        drive(m, 0, 6)
        until { a.family.ui.value.drives.any { it.name == "Maya" } }
        val shared = a.family.ui.value.drives.single { it.name == "Maya" }
        assertEquals(null, shared.phoneS)
        assertEquals(3600, shared.distM)
        assertEquals(2, m.family.ui.value.drives.count { it.mine })
    }

    private fun samOn(h: Home): Person? = h.family.ui.value.people.firstOrNull { it.name == "Sam" }

    /**
     * Sends straight from the test, as a phone would, waiting out the server's rate limit if a
     * phone here has used up its minute (20 envelopes; the apps' own sends wait or drop instead).
     */
    private suspend fun Client.sendPatiently(circle: Bytes, payload: Json.Obj) {
        try {
            send(circle, payload)
        } catch (e: ApiException) {
            if (e.status != 429) throw e
            delay(((e.retryAfterS ?: 60L) + 1) * 1_000)
            send(circle, payload)
        }
    }

    /**
     * Crash detection (§8.2), on a shortened clock, on Maya's phone during a short drive. Off, an
     * impact does nothing; on, one long after the last fast fix says nothing either, and one the
     * car drives on from calls itself off. One with no fix after it counts down, and "I'm OK" stops
     * it. One followed by a stop counts down to an SOS, which Alex hears of as a possible crash.
     */
    private suspend fun crash(a: Home, alex: Phone, m: Home, maya: Phone) {
        val c = m.family.crashes
        c.stopWithinMs = 300
        c.countdownMs = 600
        var lat = 492_800_000L
        suspend fun go(cms: Long, at: Long = m.now().toLong()) {
            lat += cms / 10 * 899 / 10
            m.family.drives.fix(at, lat, -1_231_207_000, 8, cms, cms >= Motion.DRIVING_CMS)
            if (m.family.drives.driving) c.fix(at, lat, -1_231_207_000, 8, cms)
        }
        fun crashLines(state: String) = maya.lines.count { "\"e\":\"crash\"" in it && "\"state\":\"$state\"" in it }

        assertFalse(m.family.ui.value.crashDetection, "off unless the person turns it on")
        go(0)
        go(1500)
        go(1500)
        assertTrue(m.family.ui.value.driving)
        c.impact()
        assertEquals(0, maya.lines.count { "\"e\":\"crash\"" in it })

        c.setEnabled(true)
        assertTrue(m.family.ui.value.crashDetection)
        c.impact()
        assertEquals(1, crashLines("impact_slow"), "no fast fix since it was turned on")

        go(1500)
        c.impact()
        go(1500, m.now().toLong() + CrashDetection.RESUMED_AFTER_MS)
        assertEquals(1, crashLines("kept_going"))

        go(1500)
        c.impact()
        until { m.family.ui.value.crashUntil != null }
        assertEquals(1, crashLines("countdown"))
        assertEquals("Did you crash?", maya.notified.last { it.kind == AlertKind.CRASH_CHECK }.title)
        assertTrue(maya.notified.last().kind.urgent)
        c.ok()
        assertEquals(null, m.family.ui.value.crashUntil)
        delay(900)
        assertEquals(null, m.family.ui.value.mySos, "I'm OK sends nothing")

        go(1500)
        c.impact()
        go(100)
        assertTrue(m.family.ui.value.crashUntil != null)
        until { m.family.ui.value.mySos != null }
        assertEquals(null, m.family.ui.value.crashUntil)
        until { alex.notified.any { it.title == "Maya may have been in a crash" } }
        assertTrue(alex.notified.last { it.kind == AlertKind.SOS }.text.startsWith("Maya's phone felt what may have been a crash"))
        until { a.family.ui.value.people.first { it.name == "Maya" }.sos?.crash == true }
        assertTrue(m.family.endSos())
        until { a.family.ui.value.people.first { it.name == "Maya" }.sos == null }

        c.setEnabled(false)
        // The drive ends, too short to keep.
        go(0, m.now().toLong() + 6 * 60_000L)
        assertFalse(m.family.ui.value.driving)
    }

    /**
     * Who is in the family (§6.4), with Sam an adult by now. Jo joins. Alex makes Maya an admin,
     * and Jo leaves: Jo's phone forgets the family, and an admin's phone, Alex's or Maya's, hands
     * out a new key soon after. Then Maya removes Alex, with a new key Alex's phone doesn't get;
     * Alex's phone finds itself out of the family, forgets it, and says who removed it, rather
     * than telling of the removal as of anyone else's (§6.8).
     */
    private suspend fun CoroutineScope.membership(p: Primitives, server: TestServer, a: Home, alex: Phone, m: Home, maya: Phone, jo: Phone) {
        val ac = a.loadClient() ?: error("no client")
        val mc = m.loadClient() ?: error("no client")
        val j = Home(p, server.transport, MemoryStorage(), jo, jo)
        val joInvite = Invite.fromCode((a.family.invite() ?: error("no invite")).code)
        j.family.setMyName(jo.myName)
        val jc = j.forInvite(joInvite)
        j.family.joining = true
        val joJoining = async { jc.join(joInvite, jo.myName, timeoutMs = 60_000) }
        var joAsks = a.family.pollAsks()
        while (joAsks.isEmpty()) {
            delay(200)
            joAsks = a.family.pollAsks()
        }
        a.family.allow(joAsks.single())
        joJoining.await()
        j.family.joining = false
        j.family.started(jc)
        until { j.family.ui.value.people.size == 4 && m.family.ui.value.people.size == 4 }
        // Maya's phone sent its profile to Jo while handling the log on its stream, and so by HTTP:
        // on the stream itself, the answer would have waited behind that handling for half a minute.
        assertEquals(listOf(true), j.family.ui.value.myDevices.map { it.thisPhone })
        assertFalse(a.family.ui.value.canLeave, "the only admin can't leave while others stay")
        assertTrue(m.family.ui.value.canLeave)
        a.family.setAdmin(mc.keys.accountId, true)
        withTimeout(10_000) { until { m.family.ui.value.people.single { it.isMe }.admin } }
        until { a.family.ui.value.canLeave }
        a.family.rekeyWithinMs = 1_000
        m.family.rekeyWithinMs = 1_000
        val circle = ac.circles().single()
        val epoch = ac.state(circle)!!.epoch
        // Jo deletes the account, which leaves the family first, as leaving does.
        j.deleteAccount()
        assertEquals(null, j.family.ui.value.circleId)
        assertEquals(emptyList(), j.family.ui.value.people)
        assertEquals(emptyList(), jc.circles())
        assertNull(j.client)
        assertEquals(401, assertFailsWith<ApiException> { jc.login() }.status)
        while (ac.state(circle)!!.epoch != epoch + 1 || mc.state(circle)!!.epoch != epoch + 1) delay(100)
        assertTrue(!ac.state(circle)!!.rekeyPending)
        assertEquals(3, a.family.ui.value.people.size)
        until { maya.notified.any { it.kind == AlertKind.FAMILY && it.title == "Jo left the family" } }

        // Maya removes Alex, with a new key Alex's phone doesn't get. Alex's phone finds itself out
        // of the family, forgets it, and says who removed it.
        m.family.remove(ac.keys.accountId)
        assertEquals(epoch + 2, mc.state(circle)!!.epoch)
        assertEquals(setOf("Maya", "Sam"), m.family.ui.value.people.map { it.name }.toSet())
        until { a.family.ui.value.circleId == null }
        assertEquals(emptyList(), a.family.ui.value.people)
        val out = a.family.ui.value.alerts.first()
        assertEquals(AlertKind.OUT_OF_FAMILY, out.kind)
        assertEquals("You're no longer in the family", out.title)
        assertEquals("Maya removed you.", out.text)
        assertEquals(AlertKind.OUT_OF_FAMILY, alex.notified.last().kind)
        assertTrue(alex.notified.none { it.title == "Alex is no longer in the family" })
        assertEquals(emptyList(), ac.circles())

        // Alex's phone still keeps Alex's own positions, which an export holds, and no one else's.
        val kept = assertNotNull(Json.parseObject(a.family.export().encodeToByteArray(), Json.Limits.DEGREES))
        assertEquals(Json.Null, kept["family"])
        val positions = (kept["positions"] as Json.Arr).items.map { it as Json.Obj }
        assertEquals(listOf(Json.Bool(true)), positions.map { it["you"] })
        assertTrue((positions.single()["points"] as Json.Arr).items.isNotEmpty())
        // Then Alex, out of the family already, deletes the account.
        a.deleteAccount()
        assertNull(a.client)
        assertEquals(401, assertFailsWith<ApiException> { ac.login() }.status)
    }

    private fun alexOn(m: Home): Person = m.family.ui.value.people.first { it.name == "Alex" }

    /**
     * Asking to check in (§8.2 `checkin_req`). Both phones show asks, so each can ask the other,
     * and no one can ask themselves. Alex asks Maya: her phone lists the ask and notifies her, and
     * Alex can't ask again for 10 minutes. Then, straight from Alex's client, asks her phone must
     * ignore: another within the 10 minutes, and one while she has muted Alex. Muting is hers alone.
     */
    private suspend fun checkInAsks(a: Home, alex: Phone, m: Home, maya: Phone) {
        fun mayaOn(h: Home): Person = h.family.ui.value.people.first { it.name == "Maya" }
        until { mayaOn(a).checkIn.canAsk && alexOn(m).checkIn.canAsk }
        assertFalse(a.family.ui.value.people.first { it.isMe }.checkIn.canAsk, "no one asks themselves")
        val mayaId = mayaOn(a).accountId
        var outcome = a.family.checkInAsks.ask(mayaId)
        if (outcome == AskOutcome.NOT_SENT) {
            // Alex's phone used up its minute of envelopes (20) on the steps before: the next one.
            delay(61_000 - a.now().toLong() % 60_000)
            outcome = a.family.checkInAsks.ask(mayaId)
        }
        assertEquals(AskOutcome.SENT, outcome)
        until { m.family.ui.value.alerts.any { it.kind == AlertKind.CHECK_IN_ASK } }
        assertEquals("Alex asks you to check in", m.family.ui.value.alerts.first { it.kind == AlertKind.CHECK_IN_ASK }.title)
        assertEquals(AlertKind.CHECK_IN_ASK, maya.notified.last().kind)
        assertNotNull(alexOn(m).checkIn.askedMeAt)
        assertNotNull(mayaOn(a).checkIn.askedAt)
        val next = mayaOn(a).checkIn.nextAt ?: error("Alex may ask again at once")
        assertTrue(next - a.now().toLong() in 9 * 60_000L..10 * 60_000L)
        assertEquals(AskOutcome.TOO_SOON, a.family.checkInAsks.ask(mayaId))

        val ac = a.client ?: error("Alex has no client")
        val circle = ac.circles().first()
        val phones = CheckInAsks.askable(ac.state(circle) ?: error("no state"), mayaId)
        assertTrue(phones.isNotEmpty())
        // Without a wake-up, which Maya's phone doesn't need with its stream open, so that the
        // test spends none of Alex's notifications for the hour.
        suspend fun ask() {
            try {
                ac.send(circle, Payloads.checkInRequest(), to = phones, ttlS = CheckInAsks.TTL_S)
            } catch (e: ApiException) {
                if (e.status != 429) throw e
                delay(((e.retryAfterS ?: 60L) + 1) * 1_000)
                ac.send(circle, Payloads.checkInRequest(), to = phones, ttlS = CheckInAsks.TTL_S)
            }
        }
        ask()
        until { maya.lines.any { "\"checkin_ask\"" in it && "\"limit\"" in it } }
        m.family.checkInAsks.mute(alexOn(m).accountId, true)
        assertNotNull(alexOn(m).checkIn.mutedUntil)
        ask()
        until { maya.lines.any { "\"checkin_ask\"" in it && "\"muted\"" in it } }
        assertEquals(1, m.family.ui.value.alerts.count { it.kind == AlertKind.CHECK_IN_ASK })
        m.family.checkInAsks.mute(alexOn(m).accountId, false)
        assertNull(alexOn(m).checkIn.mutedUntil)
        // Nothing went back to Alex: only Maya answers, by checking in herself.
        assertTrue(alex.notified.none { it.kind == AlertKind.CHECK_IN })
    }

    /**
     * Places (§8.2, §8.7). Alex makes one where Alex is, and Maya's phone gets it. Alex's phone
     * counts itself inside at its first look, without a word; leaving and coming back reach Maya
     * as alerts with the place's name. Maya makes the place larger, and Alex's phone takes the new
     * size without a word. Maya keeps the place quiet, and hears nothing more of it. Alex deletes
     * it, and it is gone from both phones.
     */
    private suspend fun places(a: Home, alex: Phone, m: Home, maya: Phone) {
        fun here(lat: Long) = Seen(a.now().toLong(), lat, -1_231_207_000, 12, null, null, null)
        fun placeAlerts() = maya.notified.filter { it.kind == AlertKind.PLACE }

        val home = a.family.places.add("Home", 492_827_000, -1_231_207_000, 150) ?: error("no place")
        assertEquals(home.id, a.family.ui.value.places.single().id)
        until { m.family.ui.value.places.any { it.id == home.id } }
        val atMaya = m.family.ui.value.places.single()
        assertEquals("Home", atMaya.name)
        assertEquals(150L, atMaya.radiusM)
        assertTrue(atMaya.canChange && atMaya.alerts)
        assertEquals(null, atMaya.here, "Maya's phone hasn't looked")

        a.family.mine(here(492_827_000))
        assertEquals(true, a.family.ui.value.places.single().here)
        a.family.mine(here(492_900_000))
        assertEquals(false, a.family.ui.value.places.single().here)
        until { placeAlerts().size == 1 }
        assertEquals("Alex left Home", placeAlerts().last().title)
        a.family.mine(here(492_827_100))
        until { placeAlerts().size == 2 }
        assertEquals("Alex arrived at Home", placeAlerts().last().title)

        val larger = m.family.places.change(atMaya, "Home", 492_827_000, -1_231_207_000, 300) ?: error("not changed")
        assertEquals(300L, larger.radiusM)
        until { a.family.ui.value.places.singleOrNull()?.radiusM == 300L }
        a.family.mine(here(492_827_000))
        m.family.places.setAlerts(larger, false)
        assertTrue(!m.family.ui.value.places.single().alerts)
        a.family.mine(here(492_900_000))
        until { maya.lines.any { "\"heard\"" in it && "\"quiet\":true" in it } }
        assertEquals(2, placeAlerts().size)

        assertTrue(a.family.places.delete(a.family.ui.value.places.single()))
        assertTrue(a.family.ui.value.places.isEmpty())
        until { m.family.ui.value.places.isEmpty() }
    }

    /**
     * "Not there by" checks, which Alex's phone keeps to itself. Alex checks that Maya is at School
     * by this very minute; nothing puts her there, so once it falls due Alex is alerted, once. Her
     * phone then arrives at School and says so, Alex's check shows her there and drops its deadline,
     * and the next time the check falls due passes without a word. A check on Alex himself, at a
     * place that isn't the family's or in a zone nobody knows doesn't do.
     */
    private suspend fun arrivalChecks(a: Home, alex: Phone, m: Home, maya: Phone) {
        fun notThere() = alex.notified.filter { it.kind == AlertKind.NOT_THERE }
        fun here(lat: Long) = Seen(m.now().toLong(), lat, -1_231_207_000, 12, null, null, null)
        assertEquals(Precision.EXACT, m.family.ui.value.precision, "Maya's arrivals go out")
        val school = a.family.places.add("School", 493_000_000, -1_231_207_000, 150) ?: error("no place")
        until { m.family.ui.value.places.any { it.id == school.id } }
        val mayaId = m.family.ui.value.people.first { it.isMe }.accountId
        val alexId = alexOn(m).accountId
        val minute = ((a.now().toLong() / 60_000L) % 1440).toInt()
        assertFalse(a.family.arrivalChecks.add(alexId, school.id, 127, minute, "UTC"), "not on himself")
        assertFalse(a.family.arrivalChecks.add(mayaId, Bytes.zero(8), 127, minute, "UTC"), "not one of the family's places")
        assertFalse(a.family.arrivalChecks.add(mayaId, school.id, 127, minute, "Nowhere/Atlantis"))
        assertFalse(a.family.arrivalChecks.add(mayaId, school.id, 0, minute, "UTC"), "no day")
        assertTrue(a.family.arrivalChecks.add(mayaId, school.id, 127, minute, "UTC"))
        val check = a.family.ui.value.arrivalChecks.single()
        assertEquals("Maya", check.name)
        assertEquals("School", check.placeName)
        assertEquals("Every day by " + TeenWords.clock(minute), check.text)
        assertFalse(check.there)
        assertTrue(a.family.ui.value.deadlines.any { it.id == "arrive-" + check.id && it.atMs == check.nextMs })

        a.family.arrivalChecks.tick()
        assertEquals(0, notThere().size, "set after this minute's time, so it waits for tomorrow")
        a.family.arrivalChecks.backdate(60_000)
        a.family.arrivalChecks.tick()
        val alert = notThere().single()
        assertTrue(alert.title == "Maya isn't at School" || alert.title == "Maya may not be at School", alert.title)
        a.family.arrivalChecks.tick()
        assertEquals(1, notThere().size, "once")

        m.family.mine(here(492_900_000))
        m.family.mine(here(493_000_000))
        until { a.family.ui.value.arrivalChecks.single().there }
        assertTrue(a.family.ui.value.deadlines.none { it.id.startsWith("arrive-") }, "nothing to check while she's there")
        a.family.arrivalChecks.backdate(86_400_000)
        a.family.arrivalChecks.tick()
        assertEquals(1, notThere().size)
        assertTrue(alex.lines.any { "\"e\":\"arrival_check\"" in it && "\"where\":\"there\"" in it })
        assertTrue(alex.lines.none { "School" in it })

        a.family.arrivalChecks.remove(check.id)
        assertTrue(a.family.ui.value.arrivalChecks.isEmpty())
        assertTrue(a.family.places.delete(a.family.ui.value.places.single { it.id == school.id }))
        until { m.family.ui.value.places.none { it.id == school.id } }
    }

    /**
     * Emergency contacts, which stay on the phone: added once each, at most five, removed, and
     * never in the log.
     */
    private suspend fun contacts(a: Home, alex: Phone) {
        assertTrue(a.family.contacts.add(" Sam ", "+1 (604) 555-0123"))
        assertFalse(a.family.contacts.add("Sam again", "1-604-555-0123"), "the same number")
        assertFalse(a.family.contacts.add("Nobody", "call me"))
        for (i in 1..4) assertTrue(a.family.contacts.add("Friend $i", "60455501$i$i"))
        assertFalse(a.family.contacts.add("One too many", "6045550199"))
        val sam = a.family.ui.value.emergencyContacts.first()
        assertEquals(EmergencyContact("Sam", "+16045550123"), sam)
        assertEquals(5, a.family.ui.value.emergencyContacts.size)
        a.family.contacts.remove(sam)
        assertEquals(listOf("Friend 1", "Friend 2", "Friend 3", "Friend 4"), a.family.ui.value.emergencyContacts.map { it.name })
        for (k in a.family.ui.value.emergencyContacts) a.family.contacts.remove(k)
        assertTrue(alex.lines.none { "16045550123" in it || "Friend" in it })
    }

    /**
     * The family's chat (§8.2 `chat`): Alex's message reaches Maya with a notification and counts as
     * unread until she opens the chat; her answer quotes his. While Alex has the chat open, her next
     * message doesn't notify him. Neither phone's log holds a word of it. Few messages, since the
     * server takes 20 envelopes a minute from each device and the test sends many more besides.
     */
    private suspend fun chat(a: Home, alex: Phone, m: Home, maya: Phone) {
        fun chatAlerts(phone: Phone) = phone.notified.filter { it.kind == AlertKind.CHAT }
        assertFalse(a.family.chat.send(" \u0007 "), "nothing to send")
        assertTrue(a.family.chat.send("Dinner is at six tonight"))
        val sent = a.family.ui.value.chat.single()
        assertTrue(sent.mine)
        assertEquals(ChatState.SENT, sent.state)
        assertEquals("Alex", sent.name)

        until { m.family.ui.value.chat.size == 1 }
        val got = m.family.ui.value.chat.single()
        assertEquals(sent.id, got.id)
        assertEquals("Dinner is at six tonight", got.text)
        assertEquals("Alex", got.name)
        assertFalse(got.mine)
        assertEquals(1, m.family.ui.value.chatUnread)
        until { chatAlerts(maya).size == 1 }
        assertEquals("Alex", chatAlerts(maya).single().title)
        assertEquals("Dinner is at six tonight", chatAlerts(maya).single().text)
        m.family.chat.setViewing(true)
        assertEquals(0, m.family.ui.value.chatUnread)
        m.family.chat.setViewing(false)

        assertTrue(m.family.chat.send("Practice runs late, save me a plate", replyTo = got.id))
        until { a.family.ui.value.chat.size == 2 }
        val reply = a.family.ui.value.chat.last()
        assertEquals("Maya", reply.name)
        assertEquals(got.id, reply.replyTo)
        assertEquals("Alex", reply.replyName)
        assertEquals("Dinner is at six tonight", reply.replyText)
        assertEquals(1, a.family.ui.value.chatUnread)
        until { chatAlerts(alex).size == 1 }

        a.family.chat.setViewing(true)
        assertTrue(m.family.chat.send("On my way"))
        until { a.family.ui.value.chat.size == 3 }
        assertEquals(1, chatAlerts(alex).size, "no notification while the chat is open")
        assertEquals(0, a.family.ui.value.chatUnread)

        // The phone was locked with the chat open: a message is news again, until the person is back.
        alex.front = false
        assertTrue(m.family.chat.send("Are you there? Call me"))
        until { chatAlerts(alex).size == 2 }
        assertEquals("Are you there? Call me", chatAlerts(alex).last().text)
        assertEquals(1, a.family.ui.value.chatUnread)
        alex.front = true
        a.family.chat.setViewing(true)
        assertEquals(0, a.family.ui.value.chatUnread)
        a.family.chat.setViewing(false)
        assertEquals(listOf("Alex", "Maya", "Maya", "Maya"), a.family.ui.value.chat.map { it.name })
        until { m.family.ui.value.chat.size == 4 }
        assertEquals(a.family.ui.value.chat.map { it.id }, m.family.ui.value.chat.map { it.id }, "one order on both phones")
    }

    /**
     * Safe walks (§8.2 `walk`), on a shortened clock. Maya, sharing approximately, starts a walk;
     * her phone shares exactly for it, and Alex is told. Once it runs late, Maya's phone asks her
     * and goes live, and Alex's, after fetching its inbox, alerts him, once. More time takes the
     * lateness back; the walk's end reaches Alex, and both phones forget it.
     */
    private suspend fun walks(a: Home, alex: Phone, m: Home, maya: Phone) {
        fun walkAlerts(phone: Phone) = phone.notified.filter { it.kind.wire.startsWith("walk") }
        m.family.walks.minuteMs = 1_500
        a.family.walks.lateAfterMs = 200
        assertTrue(m.family.setPrecision(Precision.APPROX))
        assertTrue(m.family.walks.start(2, null, "  Home by the park\u0007 "))
        assertEquals(Precision.EXACT, m.family.ui.value.precision, "a walk shares exactly")
        assertEquals(emptyList(), m.family.ui.value.walkUnfollowed, "every phone here follows walks")
        assertTrue(m.family.ui.value.myWalk != null)
        until { a.family.ui.value.walks.size == 1 }
        val w = a.family.ui.value.walks.single()
        assertEquals("Maya", w.name)
        assertEquals("Home by the park", w.note)
        assertFalse(w.late)
        assertEquals("Maya started a safe walk", walkAlerts(alex).single().title)
        assertEquals(1, a.family.ui.value.deadlines.size)

        delay(3_500)
        m.family.walks.tick()
        assertEquals(AlertKind.WALK_CHECK, walkAlerts(maya).single().kind)
        assertEquals(Walks.LIVE_STEP_MS, maya.livedMs, "late, Maya's phone goes live")
        a.family.walks.tick()
        assertEquals("Maya isn't there yet", walkAlerts(alex).last().title)
        assertTrue(walkAlerts(alex).last().kind.urgent)
        assertTrue(a.family.ui.value.walks.single().late)
        assertTrue(a.family.ui.value.deadlines.isEmpty())
        a.family.walks.tick()
        assertEquals(2, walkAlerts(alex).size, "alerted once")

        assertTrue(m.family.walks.extend(10))
        until { walkAlerts(alex).size == 3 }
        assertEquals("Maya needs more time", walkAlerts(alex).last().title)
        assertFalse(a.family.ui.value.walks.single().late)
        assertTrue(m.family.walks.end())
        until { walkAlerts(alex).size == 4 }
        assertEquals(AlertKind.WALK_END, walkAlerts(alex).last().kind)
        assertTrue(a.family.ui.value.walks.isEmpty())
        assertTrue(a.family.ui.value.deadlines.isEmpty())
        m.family.walks.tick()
        assertEquals(null, m.family.ui.value.myWalk)
        assertEquals(Precision.APPROX, m.family.ui.value.precision)
        assertTrue(m.family.setPrecision(Precision.EXACT))
        assertTrue((maya.lines + alex.lines).none { "park" in it }, "the log never holds the note")
    }

    private suspend fun search(a: Home, alex: Phone) {
        // test-with-server.sh starts a stand-in for the search add-on where Python is installed.
        if (!a.family.ui.value.canSearch) return
        assertEquals(SearchOutcome.NOTHING, a.family.addresses.find(" \u0007 ", "en", null).outcome)
        val region = a.family.client()!!.regions().regions.firstOrNull { it.id == "test" }
        val found = a.family.addresses.find("Oak Avenue", "en", region?.id)
        assertEquals(SearchOutcome.FOUND, found.outcome)
        val oak = found.results.single()
        assertEquals("12 Oak Avenue", oak.name)
        if (region != null) {
            // The centre of the region on the phone goes with the search, to a hundredth of a degree.
            val lat = round((region.south + region.north) / 2 * 100) / 100
            val lon = round((region.west + region.east) / 2 * 100) / 100
            assertTrue(oak.address.startsWith("Near "), oak.address)
            assertEquals(((lat + 0.001) * 1e7).roundToLong(), oak.latE7)
            assertEquals(((lon + 0.001) * 1e7).roundToLong(), oak.lonE7)
        }
        assertEquals("Anywhere, Test, Canada", a.family.addresses.find("Oak Avenue", "en", null).results.single().address)
        assertEquals(SearchOutcome.NOTHING, a.family.addresses.find("nowhere", "en", null).outcome)
        assertTrue(alex.lines.none { "Oak" in it || "nowhere" in it }, "the log never holds the words")
        assertTrue(alex.lines.any { "\"e\":\"search\"" in it && "\"outcome\":\"found\"" in it })
    }

    /**
     * Waits for [condition]. One that hasn't come in two minutes fails, with the place the test
     * waited as its cause (a stack taken before the first delay, when the caller is still on it)
     * and the end of each phone's log, so that a run that hangs says where and why.
     */
    private suspend fun until(condition: () -> Boolean) {
        val calledFrom = Throwable("the wait was called from here")
        val start = TimeSource.Monotonic.markNow()
        while (!condition()) {
            if (start.elapsedNow() > WAIT_LIMIT) {
                val logs = Phone.made.joinToString("\n") { p -> "${p.myName}:\n  " + p.lines.takeLast(15).joinToString("\n  ") }
                throw AssertionError("waited $WAIT_LIMIT for a condition that never came. The phones' last log lines:\n$logs", calledFrom)
            }
            delay(100)
        }
    }

    /**
     * Waits for [condition], which a drive report from [h], on [phone], brings about. The phone
     * may have used up its minute of envelopes (20) on the steps before: then the report waits,
     * and goes with the drive tick in the next minute, as the app's tick would send it.
     */
    private suspend fun untilSent(phone: Phone, h: Home, condition: () -> Boolean) {
        if (withTimeoutOrNull(10_000) { until(condition) } != null) return
        assertTrue(phone.lines.any { "rate_limited" in it }, "the report waited for no reason")
        delay(61_000)
        h.family.drives.tick()
        until(condition)
    }
}
