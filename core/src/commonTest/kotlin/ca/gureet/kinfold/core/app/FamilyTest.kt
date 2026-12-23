// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.FormerDevice
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The family's rules for what comes in, which both apps share: positions, live-view requests and profiles. */
class FamilyTest {
    private class Host(override val storage: Storage = MemoryStorage()) : FamilyHost {
        var t = 1_800_000_000_000UL
        val lines = ArrayList<String>()

        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            lines.add(LogLines.format(t, event, fields))
        }

        override fun now(): ULong = t

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private val circle = Bytes.of(ByteArray(16) { 1 })
    private val alice = Bytes.of(ByteArray(16) { 2 })
    private val aliceDevice = Device(Bytes.of(ByteArray(16) { 3 }), alice, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, alice)

    private val aliceTablet = Device(Bytes.of(ByteArray(16) { 4 }), alice, Bytes.of(ByteArray(32)), DeviceKind.TABLET, null, null, alice)

    private fun delivery(seq: Long, at: ULong, vararg fields: Pair<String, Json>) =
        Delivery(circle, aliceDevice, 0, Json.Obj(linkedMapOf(*fields)), at, seq.toULong(), at, at)

    private fun fromTablet(seq: Long, at: ULong, vararg fields: Pair<String, Json>) =
        Delivery(circle, aliceTablet, 0, Json.Obj(linkedMapOf(*fields)), at, seq.toULong(), at, at)

    private fun loc(ts: Long, lat: Long) =
        arrayOf("t" to Json.Str("loc"), "ts" to Json.Num(ts), "lat" to Json.Num(lat), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10))

    @Test
    fun positionsCountInTheOrderTheyWereSent() = blocking {
        val host = Host()
        val family = Family(host)
        val t = host.t.toLong()
        family.onDelivery(delivery(5, host.t, *loc(t, 491_000_000)), sharing = false)
        // A lower sequence number never replaces what a higher one set (§7.6)...
        family.onDelivery(delivery(4, host.t, *loc(t + 1_000, 492_000_000)), sharing = false)
        // ...and what the phone sent later counts, whatever time its position has: a phone whose
        // clock was put right goes on from an earlier time (§8.2).
        family.onDelivery(delivery(6, host.t, *loc(t - 1_000, 493_000_000)), sharing = false)
        family.onDelivery(delivery(7, host.t, "t" to Json.Str("profile"), "name" to Json.Str("Alice")), sharing = false)
        family.flush()

        // The records survive in storage, for the next start.
        assertEquals("Alice", Family(host).nameOf(alice))
        // The log has the positions' ages and accuracies, never their coordinates.
        assertTrue(host.lines.none { "491" in it || "492" in it || "-123" in it }, host.lines.joinToString("\n"))
        assertEquals(493_000_000L, family.latestFrom(aliceDevice.id)?.latE7)
        assertEquals(listOf(true, false, true), host.lines.filter { "\"e\":\"position\"" in it }.map { "\"newer\":true" in it })
    }

    @Test
    fun eachDeviceKeepsItsOwnPosition() = blocking {
        val host = Host()
        val family = Family(host)
        val t = host.t.toLong()
        family.onDelivery(fromTablet(1, host.t, *loc(t, 491_000_000), "bat" to Json.Num(80)), sharing = false)
        // The phone's position is older than the tablet's: it isn't the person's newest, but
        // it is the phone's own latest, which a teen's map shows (plan §5).
        family.onDelivery(delivery(1, host.t, *loc(t - 60_000, 492_000_000)), sharing = false)
        assertEquals(492_000_000L, family.latestFrom(aliceDevice.id)?.latE7)
        assertEquals(491_000_000L, family.latestFrom(aliceTablet.id)?.latE7)
        // Each device's own order still holds: what the tablet sent before changes nothing.
        family.onDelivery(fromTablet(0, host.t, *loc(t - 1_000, 493_000_000)), sharing = false)
        assertEquals(491_000_000L, family.latestFrom(aliceTablet.id)?.latE7)
        // A check-in from the tablet moves it on, keeping the battery it last said.
        host.t += 1_000UL
        family.onDelivery(fromTablet(3, host.t, *loc(t + 1_000, 494_000_000).also { it[0] = "t" to Json.Str("checkin") }), sharing = false)
        assertEquals(494_000_000L, family.latestFrom(aliceTablet.id)?.latE7)
        assertEquals(80L, family.latestFrom(aliceTablet.id)?.bat)
        family.flush()

        // They survive in storage, for the next start.
        val again = Family(host)
        assertEquals(492_000_000L, again.latestFrom(aliceDevice.id)?.latE7)
        assertEquals(494_000_000L, again.latestFrom(aliceTablet.id)?.latE7)
    }

    @Test
    fun devicesAreNamedPlainly() {
        assertEquals("Google Pixel 8", Family.deviceLabel("Google Pixel 8", DeviceKind.PHONE))
        // An iPhone's model identifier reads as what it is; a simulator's as its kind.
        assertEquals("iPhone", Family.deviceLabel("Apple iPhone14,5", DeviceKind.PHONE))
        assertEquals("iPad", Family.deviceLabel("Apple iPad13,1", DeviceKind.TABLET))
        assertEquals("Tablet", Family.deviceLabel("Apple arm64", DeviceKind.TABLET))
        assertEquals("Phone", Family.deviceLabel(null, DeviceKind.PHONE))
        assertEquals(listOf("iPhone 1", "iPad", "iPhone 2"), Family.numbered(listOf("iPhone", "iPad", "iPhone")))
    }

    /**
     * A device that sent without post-quantum encryption when it should have (§7.6 `downgraded`):
     * the person is told, naming the device, at most once a day for each device in each circle,
     * across a restart, and the log holds the device's ID only.
     */
    @Test
    fun aDowngradeIsToldOnceADayForEachDevice() = blocking {
        val host = Host()
        val start = host.t
        val family = Family(host)
        val shown = ArrayList<Alert>()
        family.onAlert = { shown.add(it) }
        family.onDelivery(delivery(1, host.t, "t" to Json.Str("profile"), "name" to Json.Str("Alice")), sharing = false)

        family.downgraded(circle, aliceDevice)
        val told = shown.single()
        assertEquals(AlertKind.DOWNGRADED, told.kind)
        assertEquals(alice, told.account)
        assertEquals("Alice's phone sent without post-quantum encryption", told.title)
        assertTrue("protected against future quantum computers" in told.text, told.text)
        assertTrue("Your server may be keeping your family's changes from that device, or it is an old message that waited more than a day for this phone" in told.text, told.text)
        assertEquals("A device in your family sent without post-quantum encryption", told.plain().title)
        assertTrue(told.kind.urgent, "an ordinary alert beside it doesn't take its notification's place")
        // Listed at once, with nothing else to refresh the list.
        assertEquals(told.title, family.ui.value.alerts.first().title, "listed too")

        // Within the day: nothing more, after a restart too.
        host.t = start + 3_600_000UL
        family.downgraded(circle, aliceDevice)
        family.flush()
        val again = Family(host)
        again.onAlert = { shown.add(it) }
        again.downgraded(circle, aliceDevice)
        assertEquals(1, shown.size)
        again.refresh()
        assertEquals(told.tag, again.ui.value.alerts.single().tag, "the alert keeps its device across a restart")

        // Another device, or the same device in another circle, is its own.
        family.downgraded(circle, aliceTablet)
        family.downgraded(Bytes.of(ByteArray(16) { 9 }), aliceDevice)
        assertEquals(listOf("Alice's phone", "Alice's tablet", "Alice's phone"), shown.map { it.title.substringBefore(" sent") })
        // Each device has its own notification, so that a second device's doesn't replace the first's.
        assertTrue(shown[0].tag != shown[1].tag, "the phone's notification and the tablet's stand side by side")
        assertEquals(shown[0].tag, shown[2].tag, "one device's replace each other")
        assertEquals(aliceTablet.id, shown[1].device)
        assertEquals(alice, shown[1].account)

        // A day after it was told, it is told again.
        host.t = start + Family.DOWNGRADED_EVERY_MS.toULong() - 1UL
        family.downgraded(circle, aliceDevice)
        assertEquals(3, shown.size)
        host.t = start + Family.DOWNGRADED_EVERY_MS.toULong()
        family.downgraded(circle, aliceDevice)
        assertEquals(4, shown.size)

        // A time kept from ahead of the clock, as after the clock was set back, is forgotten: the
        // person is told again, and not kept waiting until the clock passes it.
        host.t = start
        family.downgraded(circle, aliceDevice)
        assertEquals(5, shown.size)
        family.downgraded(circle, aliceDevice)
        assertEquals(5, shown.size)

        val lines = host.lines.filter { "\"e\":\"downgraded\"" in it }
        assertEquals(listOf(true, false, false, true, true, false, true, true, false), lines.map { "\"told\":true" in it }, lines.joinToString("\n"))
        assertTrue(lines.none { "Alice" in it || "quantum" in it }, lines.joinToString("\n"))
    }

    /** The same alert for a copy that wasn't this phone's (§7.6): it says whose, and never that this phone refused anything. */
    @Test
    fun aDowngradeOfAnothersCopySaysWhose() = blocking {
        val host = Host()
        val family = Family(host)
        val shown = ArrayList<Alert>()
        family.onAlert = { shown.add(it) }
        family.onDelivery(delivery(1, host.t, "t" to Json.Str("profile"), "name" to Json.Str("Alice")), sharing = false)

        family.downgraded(circle, aliceDevice, listOf(aliceTablet))
        assertEquals("Alice's phone sent without post-quantum encryption", shown.single().title)
        assertTrue(shown[0].text.startsWith("A message it sent to Alice's tablet wasn't protected against future quantum computers"), shown[0].text)
        family.downgraded(circle, aliceTablet, listOf(aliceDevice, aliceTablet))
        assertTrue(shown[1].text.startsWith("A message it sent to 2 of your family's devices wasn't protected"), shown[1].text)
        assertTrue(shown.none { "didn't open" in it.text })
        // One limit for a device, whichever way its downgrade was noticed.
        family.downgraded(circle, aliceDevice)
        assertEquals(2, shown.size)
    }

    /** A device that goes by the family as it was (§7.6): the person hears whose, who still gets what it sends and who gets nothing, once a day. */
    @Test
    fun aDeviceThatMissedAChangeIsNamed() = blocking {
        val host = Host()
        val family = Family(host)
        val shown = ArrayList<Alert>()
        family.onAlert = { shown.add(it) }
        family.onDelivery(delivery(1, host.t, "t" to Json.Str("profile"), "name" to Json.Str("Alice")), sharing = false)

        val gone = FormerDevice(Bytes.of(ByteArray(16) { 77 }), Bytes.of(ByteArray(16) { 78 }), DeviceKind.PHONE)
        family.unheard(circle, aliceDevice, listOf(gone), listOf(aliceTablet))
        assertEquals("Alice's phone hasn't heard of a change to your family", shown.single().title)
        assertEquals(AlertKind.UNHEARD, shown[0].kind)
        assertTrue(AlertKind.UNHEARD.notifies && AlertKind.UNHEARD.urgent)
        assertTrue(
            shown[0].text.startsWith(
                "What it sends still goes to someone who is no longer in your family. It sends nothing to Alice's tablet. " +
                    "Your server may be keeping your family's changes from that phone, or this is an old message that waited more than a day for this phone. " +
                    "Check with them in person",
            ),
            shown[0].text,
        )
        // Once a day for each device, by this phone's own clock, whatever the server delivers.
        family.unheard(circle, aliceDevice, listOf(gone), emptyList())
        assertEquals(1, shown.size)
        family.unheard(circle, aliceTablet, emptyList(), emptyList())
        assertTrue(shown[1].text.startsWith("Devices came and went more than a day ago, and it doesn't know."), shown[1].text)
        assertTrue(host.lines.none { "Alice" in it }, "the log names nobody")
    }

    /** A device whose messages fail by its own doing (§7.6) is named after five within a day, each counted once, and then once a day. */
    @Test
    fun aDeviceThatSendsNoiseIsNamed() = blocking {
        val host = Host()
        val shown = ArrayList<Alert>()
        fun family() = Family(host).also { f -> f.onAlert = { shown.add(it) } }
        var family = family()
        val hour = 3_600_000UL

        for (seq in 1UL..4UL) family.unreadable(circle, aliceDevice, seq)
        repeat(10) { family.unreadable(circle, aliceDevice, 4UL) }
        family.unreadable(circle, aliceTablet, 5UL)
        assertEquals(0, shown.size, "four of one device, however often one of them comes, and one of another")
        // A restart keeps the count.
        family.flush()
        host.t += 23UL * hour
        family = family()
        family.unreadable(circle, aliceDevice, ULong.MAX_VALUE)
        assertEquals(AlertKind.UNREADABLE, shown.single().kind)
        assertEquals("This phone can't read what someone's phone sends", shown[0].title)
        assertTrue(shown[0].text.startsWith("5 of its messages in the last day were broken, or said what that phone may not say."), shown[0].text)

        for (seq in 10UL..30UL) family.unreadable(circle, aliceDevice, seq)
        assertEquals(1, shown.size, "once a day")
        host.t += 24UL * hour
        for (seq in 31UL..34UL) family.unreadable(circle, aliceDevice, seq)
        assertEquals(1, shown.size, "and only for five more")
        // Four that are a day old count no more.
        host.t += 24UL * hour
        family.unreadable(circle, aliceDevice, 35UL)
        assertEquals(1, shown.size)
        for (seq in 36UL..39UL) family.unreadable(circle, aliceDevice, seq)
        assertEquals(2, shown.size)
    }

    /** A server that has served less of the family's log for a day (§6.7): what that means, and who can put it right. */
    @Test
    fun aServerWithAnOldLogIsTold() = blocking {
        val host = Host()
        val family = Family(host)
        val shown = ArrayList<Alert>()
        family.onAlert = { shown.add(it) }
        family.serverBehind()
        assertEquals("Your server has an old version of your family", shown.single().title)
        assertEquals(AlertKind.BEHIND, shown[0].kind)
        assertTrue("SOS" in shown[0].text && "repair mode" in shown[0].text, shown[0].text)
    }

    /** A device that leaves others out of what it sends (§7.2) is named once for each of them. */
    @Test
    fun aDeviceThatLeavesOthersOutIsNamedOnce() = blocking {
        val host = Host()
        val family = Family(host)
        val shown = ArrayList<Alert>()
        family.onAlert = { shown.add(it) }
        family.leftOut(circle, aliceDevice, listOf(aliceTablet))
        assertEquals(AlertKind.LEFT_OUT, shown.single().kind)
        assertEquals("Someone in your family's phone leaves someone out", shown[0].title)
        assertTrue(shown[0].text.startsWith("It sends nothing to someone's tablet. Kinfold always sends to everyone in the family"), shown[0].text)
        family.leftOut(circle, aliceDevice, listOf(aliceTablet))
        family.flush()
        val again = Family(host)
        again.onAlert = { shown.add(it) }
        again.leftOut(circle, aliceDevice, listOf(aliceTablet))
        assertEquals(1, shown.size, "nor after a restart")
    }

    /**
     * The client says this phone's post-quantum key has stayed out of the family's log for a day
     * (§4.5): the person is told, in words about this phone alone, and the log holds the fact and
     * nothing else.
     */
    @Test
    fun aKeyThatCantBePublishedIsToldAsAnAlert() = blocking {
        val host = Host()
        val family = Family(host)
        val shown = ArrayList<Alert>()
        val hooks = object : FamilyHooks {
            override fun sharing(): Boolean = false

            override fun live(forMs: Long, everyMs: Long) {}

            override fun silenceAlert(id: Int, title: String, text: String) {}

            override fun alert(alert: Alert) {
                shown.add(alert)
            }

            override fun joinRequest(name: String) {}

            override fun stream(change: StreamChange) {}
        }
        FamilyEvents(family, host, hooks, Reach { "noon" }).keyNotPublished()

        val told = shown.single()
        assertEquals(AlertKind.PQ_KEY, told.kind)
        assertNull(told.account)
        assertEquals("This phone can't publish its post-quantum key", told.title)
        assertTrue("Your server may be refusing it" in told.text, told.text)
        assertTrue("protected as before" in told.text, told.text)
        assertEquals(told.title, told.plain().title)
        family.refresh()
        assertEquals(told.title, family.ui.value.alerts.first().title, "listed too")
        val lines = host.lines.filter { "\"e\":\"key\"" in it }
        assertEquals(1, lines.size, host.lines.joinToString("\n"))
        assertTrue("not_published" in lines.single() && "quantum" !in lines.single(), lines.single())
    }

    /** Where the phone can't show an alert at once, a push that follows says it, for as long as one may be about it. */
    @Test
    fun anAlertThatCouldntBeShownIsKeptForAWhile() = blocking {
        val host = Host()
        val family = Family(host)
        assertNull(family.saidLast())
        family.showsEach = false
        family.addAlert(AlertKind.SOS, alice, "SOS from Alice", "")
        family.addAlert(AlertKind.BATTERY, alice, "Alice's phone is at 9%", "")
        family.addAlert(AlertKind.CHECK_IN, alice, "Alice checked in", "", ring = false)
        family.addAlert(AlertKind.PAUSED, alice, "Alice paused", "")
        assertNull(family.saidLast(), "nothing was said yet")
        family.flush()

        // Another process says them: the urgent one first, then the one with a sound; what is only listed, never.
        val next = Family(host)
        assertEquals("SOS from Alice" to true, next.sayNext()?.let { it.alert.title to it.ring })
        assertEquals("Alice's phone is at 9%" to true, next.sayNext()?.let { it.alert.title to it.ring })
        assertEquals("Alice's phone is at 9%", next.saidLast()?.title)
        next.flush()
        host.t += (Family.SAY_MS + 1).toULong()
        val late = Family(host)
        assertNull(late.sayNext(), "old news by now")
        assertNull(late.saidLast())
        late.refresh()
        assertEquals(4, late.ui.value.alerts.size, "the alerts list has them all")

        // An app that shows each alert has said it at once.
        late.addAlert(AlertKind.CHECK_IN, alice, "Alice checked in", "")
        assertNull(late.sayNext())
        assertEquals("Alice checked in", late.saidLast()?.title)
    }

    @Test
    fun notificationsCanLeaveOutNamesAndNotes() = blocking {
        val host = Host()
        val family = Family(host)
        val shown = ArrayList<Alert>()
        family.onAlert = { shown.add(it) }
        val t = host.t.toLong()
        fun checkIn(seq: Long) = delivery(seq, host.t, *loc(t + seq, 491_000_000).also { it[0] = "t" to Json.Str("checkin") }, "note" to Json.Str("At the library"))
        family.onDelivery(delivery(1, host.t, "t" to Json.Str("profile"), "name" to Json.Str("Alice")), sharing = false)
        family.onDelivery(checkIn(2), sharing = false)
        assertEquals("Alice checked in" to "At the library", shown.last().title to shown.last().text)

        // Hidden: the notification says only what happened (plan §10)...
        family.setHideNames(true)
        assertTrue(family.ui.value.hideNames)
        family.onDelivery(checkIn(3), sharing = false)
        assertEquals("A check-in from your family" to "Open Kinfold to see more.", shown.last().title to shown.last().text)
        // ...and the alerts list in the app keeps everything.
        assertEquals("Alice checked in" to "At the library", family.ui.value.alerts.first().let { it.title to it.text })
        family.flush()
        assertTrue(Family(host).hidesNames(), "the choice survives a restart")

        family.setHideNames(false)
        family.onDelivery(checkIn(4), sharing = false)
        assertEquals("Alice checked in", shown.last().title)
    }

    @Test
    fun liveRequestsAreHonouredOncePerMinuteWhileSharing() = blocking {
        val host = Host()
        val family = Family(host)
        fun ask(until: Long) = delivery(1, host.t, "t" to Json.Str("sig"), "k" to Json.Str("live_req"), "until" to Json.Num(until))
        val t = host.t.toLong()
        assertNull(family.onDelivery(ask(t + 120_000), sharing = false), "not while sharing is off")
        assertEquals(120_000L, family.onDelivery(ask(t + 120_000), sharing = true))
        host.t += 30_000UL
        assertNull(family.onDelivery(ask(t + 150_000), sharing = true), "not twice in a minute")
        host.t += 30_000UL
        // The time asked is held to 30 seconds to 5 minutes.
        assertEquals(300_000L, family.onDelivery(ask(t + 3_600_000), sharing = true))
        host.t += 60_000UL
        assertEquals(30_000L, family.onDelivery(ask(t), sharing = true))
    }

    @Test
    fun profilesGiveNames() = blocking {
        val family = Family(Host())
        family.onDelivery(delivery(1, 0UL, "t" to Json.Str("profile"), "name" to Json.Str("  " + "A".repeat(80) + "  ")), sharing = false)
        assertEquals("A".repeat(60), family.nameOf(alice))
        family.onDelivery(delivery(2, 0UL, "t" to Json.Str("profile"), "name" to Json.Str("   ")), sharing = false)
        assertEquals("A".repeat(60), family.nameOf(alice), "a blank name changes nothing")
    }

    @Test
    fun teenRecordsSurviveARestart() {
        val r = Records()
        val id = Bytes.of(ByteArray(8) { 9 })
        r.teens.asks[Family.b64(id)] = PauseAsk(id, alice, TeenRules.APPROX, 10, 20, "note", 5, PauseAnswer.DECLINED)
        r.teens.choiceAt = 42
        r.teens.shared = "approx"
        r.teens.told = "approx,tz_unknown"
        r.teens.lastFrom["d"] = Moment(7, 8, 9)
        r.teens.posFrom["d"] = Moment(5)
        r.teens.quietFor["d"] = 6
        r.teens.tamperAt["a"] = 3
        r.teens.guarded.add("a")
        r.grantMin["a"] = 30
        val back = Records.decode(r.encode()) ?: error("didn't decode")
        assertEquals(r.teens.asks.values.toList(), back.teens.asks.values.toList())
        assertEquals(42, back.teens.choiceAt)
        assertEquals("approx", back.teens.shared)
        assertEquals("approx,tz_unknown", back.teens.told)
        assertEquals(mapOf("d" to Moment(7, 8)), back.teens.lastFrom, "but the monotonic clock's reading, which means nothing after a restart")
        assertEquals(mapOf("d" to Moment(5)), back.teens.posFrom)
        assertEquals(mapOf("d" to 6L), back.teens.quietFor)
        assertEquals(mapOf("a" to 3L), back.teens.tamperAt)
        assertEquals(setOf("a"), back.teens.guarded)
        assertEquals(mapOf("a" to 30), back.grantMin)
        // Records from before teens: nothing.
        val old = Records.decode("""{"precision":"exact"}""".encodeToByteArray()) ?: error("didn't decode")
        assertTrue(old.teens.asks.isEmpty())
        assertEquals(0, old.teens.choiceAt)
    }

    /**
     * What a phone says about its own settings (§8.4 flags, §8.2 `evt`): kept for its row, newest
     * first, and an alert in the list for Location or sharing turned off, once, for someone who
     * isn't their guardian; the other settings are for guardians only.
     */
    @Test
    fun phonesSayWhatKeepsTheirPositionBack() = blocking {
        val host = Host()
        val family = Family(host)
        val dev = Family.b64(aliceDevice.id)
        val t = host.t.toLong()
        fun hb(seq: Long, ts: Long, vararg flags: String) =
            delivery(seq, host.t, "t" to Json.Str("hb"), "ts" to Json.Num(ts), "flags" to Json.Arr(listOf(Json.Str("sharing")) + flags.map { Json.Str(it) }))
        fun evt(seq: Long, ts: Long, k: String) = delivery(seq, host.t, "t" to Json.Str("evt"), "ts" to Json.Num(ts), "k" to Json.Str(k))
        family.onDelivery(delivery(1, host.t, "t" to Json.Str("profile"), "name" to Json.Str("Alice")), sharing = false)

        // Location turned off: the event says so at once, and the heartbeat after it adds nothing.
        family.onDelivery(evt(2, t, "loc_off"), sharing = false)
        family.onDelivery(hb(3, t + 1_000, "loc_off", "saver", "made_up"), sharing = false)
        assertEquals(setOf("loc_off", "saver"), family.rec.phone.by[dev]?.flags)
        assertEquals(listOf("Alice's phone has Location off"), family.rec.alerts.map { it.title })
        assertEquals(AlertKind.PHONE, family.rec.alerts.single().kind)

        // A report sent before changes nothing; settings only a guardian hears of alert no one else.
        family.onDelivery(hb(1, t - 1_000), sharing = false)
        family.onDelivery(evt(5, t + 2_000, "perm_low"), sharing = false)
        assertEquals(setOf("loc_off", "saver", "perm_low"), family.rec.phone.by[dev]?.flags)
        assertEquals(1, family.rec.alerts.size)

        // Sharing turned off, then a position: the phone shares again. Simulated, it says so.
        family.onDelivery(evt(6, t + 3_000, "stopped"), sharing = false)
        assertEquals(true, family.rec.phone.by[dev]?.stopped)
        assertEquals("Alice turned sharing off", family.rec.alerts.last().title)
        family.onDelivery(delivery(7, host.t, *loc(t + 4_000, 491_000_000), "mock" to Json.Bool(true)), sharing = false)
        assertEquals(false, family.rec.phone.by[dev]?.stopped)
        assertEquals(true, family.rec.phone.by[dev]?.mock)
        assertEquals(true, family.rec.seen[Family.b64(alice)]?.mock)

        // Location off again within 15 minutes: no second alert. A report hours old: none either.
        family.onDelivery(hb(8, t + 5_000), sharing = false)
        family.onDelivery(evt(9, t + 6_000, "loc_off"), sharing = false)
        assertEquals(2, family.rec.alerts.size)
        host.t += 7_200_000UL
        family.onDelivery(hb(10, t + 7_000), sharing = false)
        family.onDelivery(evt(11, t + 8_000, "loc_off"), sharing = false)
        assertEquals(2, family.rec.alerts.size)

        // It all survives a restart.
        family.flush()
        val back = Family(host)
        back.onDelivery(hb(12, host.t.toLong(), "bg_off"), sharing = false)
        assertEquals(setOf("bg_off"), back.rec.phone.by[dev]?.flags)
        assertEquals(true, back.rec.seen[Family.b64(alice)]?.mock)
    }

    /** This phone's own settings: an event for each that comes on, battery saver going off and a new time zone; nothing for what didn't change. */
    @Test
    fun thisPhoneTellsOfEachChangeOnce() = blocking {
        val family = Family(Host())
        assertEquals(listOf("loc_off" to null), family.phone.mine(setOf(PhoneFlag.LOC_OFF), "America/Toronto"))
        assertEquals(emptyList(), family.phone.mine(setOf(PhoneFlag.LOC_OFF), "America/Toronto"))
        assertEquals(listOf("saver_on" to null), family.phone.mine(setOf(PhoneFlag.LOC_OFF, PhoneFlag.SAVER), "America/Toronto"))
        assertEquals(listOf("saver_off" to null, "tz" to "America/Vancouver"), family.phone.mine(setOf(PhoneFlag.LOC_OFF), "America/Vancouver"))
        assertEquals(listOf("loc_off"), family.phone.mineNow())
        assertEquals(emptyList(), family.phone.mine(emptySet(), null))
        assertEquals(emptyList(), family.phone.mineNow())
        assertTrue(family.phone.mock(true))
        assertFalse(family.phone.mock(true))
        assertFalse(family.phone.mock(false))
    }

    @Test
    fun durationsReadAsWords() {
        assertEquals("1 minute", Family.minutes(1))
        assertEquals("45 minutes", Family.minutes(45))
        assertEquals("1 hour", Family.minutes(60))
        assertEquals("2 hours", Family.minutes(120))
        assertEquals("1 hour 30 minutes", Family.minutes(90))
        assertEquals("24 hours", Family.minutes(1440))
    }

    @Test
    fun logLinesKeepTheirOrderAndKinds() {
        val line = LogLines.format(42UL, "upload", listOf("type" to "loc", "took_ms" to 120L, "stored" to true, "n" to 3, "seq" to 7UL, "missing" to null))
        assertEquals("""{"t":42,"e":"upload","type":"loc","took_ms":120,"stored":true,"n":3,"seq":7}""", line)
    }
}
