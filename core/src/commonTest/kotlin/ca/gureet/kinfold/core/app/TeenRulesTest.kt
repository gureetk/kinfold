// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.log.Member
import ca.gureet.kinfold.core.log.MemberTerms
import ca.gureet.kinfold.core.log.Pause
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** A teen's rules as their phone and their guardians' phones judge them (PROTOCOL.md §5.5, §8.4). */
class TeenRulesTest {
    private val min = 60_000L

    /** Monday 4 January 2027, 00:00 UTC. */
    private val monday = 1_799_020_800_000L

    private fun rules(pauseMode: Int = 1, approxMode: Int = 1, tz: String = "UTC", vararg windows: Window) =
        Rules(pauseMode, approxMode, 0, 0, 7, 60, tz.encodeToByteArray(), windows.toList())

    private fun teen(rules: Rules, vararg pauses: Pair<Int, Pause>) = Member(Bytes.of(ByteArray(16) { 7 }), Bytes.zero(32), false, role = Role.TEEN, rules = rules).also { m ->
        for ((id, p) in pauses) m.pauses[Bytes.of(ByteArray(8) { id.toByte() })] = p
    }

    private fun pause(kind: Int, from: Long, to: Long) = Pause(kind, from.toULong(), to.toULong())

    @Test
    fun readsTimeInTheRulesZone() {
        assertEquals(0 to 0, TeenRules.zoned(monday, "UTC"))
        assertEquals(6 to 19 * 60, TeenRules.zoned(monday, "America/New_York"), "Sunday 7 PM in New York, in winter")
        assertEquals(0 to 9 * 60 + 30, TeenRules.zoned(monday + 4 * 3_600_000L, "Asia/Kolkata"))
        assertNull(TeenRules.zoned(monday, ""))
        assertNull(TeenRules.zoned(monday, "Nowhere/Atall"))
        assertNull(TeenRules.zoned(monday, "+05:00"), "an offset isn't an IANA zone")
        // Summer time in New York: 1 July 2027, 00:00 UTC is Wednesday 30 June, 8 PM.
        assertEquals(2 to 20 * 60, TeenRules.zoned(1_814_400_000_000L, "America/New_York"))
    }

    @Test
    fun windowsOpenOnTheirDaysAndClose() {
        // Weekdays 3 PM to 6 PM, pausing allowed.
        val r = rules(pauseMode = 2, windows = arrayOf(Window(TeenRules.PAUSE, 0b0011111, 15 * 60, 18 * 60)))
        assertFalse(TeenRules.windowOpen(r, TeenRules.PAUSE, monday + 14 * 60 * min))
        assertTrue(TeenRules.windowOpen(r, TeenRules.PAUSE, monday + 15 * 60 * min))
        assertEquals(monday + 18 * 60 * min, TeenRules.windowUntil(r, TeenRules.PAUSE, monday + 16 * 60 * min + 30_000))
        assertFalse(TeenRules.windowOpen(r, TeenRules.PAUSE, monday + 18 * 60 * min), "the end is outside")
        assertFalse(TeenRules.windowOpen(r, TeenRules.APPROX, monday + 16 * 60 * min), "a pause window isn't an approximate one")
        assertFalse(TeenRules.windowOpen(r, TeenRules.PAUSE, monday + 5 * 86_400_000L + 16 * 60 * min), "not on Saturday")
        // The same rules in a zone this phone doesn't know: closed, and said so.
        val unknown = rules(pauseMode = 2, tz = "Nowhere/Atall", windows = arrayOf(Window(TeenRules.PAUSE, 127, 0, 1440)))
        assertFalse(TeenRules.windowOpen(unknown, TeenRules.PAUSE, monday))
        assertTrue(TeenRules.zoneUnknown(unknown, monday))
        assertFalse(TeenRules.zoneUnknown(r, monday))
    }

    @Test
    fun aWindowThroughMidnightIsOne() {
        // Friday 10 PM to midnight, and Saturday midnight to 1 AM.
        val r = rules(
            pauseMode = 2,
            windows = arrayOf(Window(TeenRules.PAUSE, 1 shl 4, 22 * 60, 1440), Window(TeenRules.PAUSE, 1 shl 5, 0, 60)),
        )
        val friday11pm = monday + 4 * 86_400_000L + 23 * 60 * min
        assertEquals(monday + 5 * 86_400_000L + 60 * min, TeenRules.windowUntil(r, TeenRules.PAUSE, friday11pm))
    }

    @Test
    fun aTeenSharesAsTheRulesAndGrantsAllow() {
        val now = monday + 12 * 60 * min
        val before = now - 10 * min
        val plain = teen(rules())
        assertEquals(Precision.EXACT, TeenRules.effective(plain, Precision.PAUSED, now, now).precision, "no grant, no window: exact")
        assertFalse(TeenRules.mayChoose(plain, Precision.PAUSED, now))
        assertTrue(TeenRules.mayChoose(plain, Precision.EXACT, now))
        val granted = teen(rules(), 1 to pause(TeenRules.PAUSE, now - min, now + 60 * min))
        val e = TeenRules.effective(granted, Precision.EXACT, before, now)
        assertEquals(Precision.PAUSED, e.precision, "a granted pause applies from its start by itself")
        assertEquals(Bytes.of(ByteArray(8) { 1 }), e.pauseId)
        assertEquals(now + 60 * min, e.until)
        assertEquals(Precision.EXACT, TeenRules.effective(granted, Precision.EXACT, now, now).precision, "a teen who chose since can share again")
        assertEquals(Precision.PAUSED, TeenRules.effective(granted, Precision.PAUSED, now, now).precision, "and pause again")
        assertEquals(Precision.EXACT, TeenRules.effective(granted, Precision.EXACT, before, now + 60 * min).precision, "it ends at its end")
        assertEquals(Precision.EXACT, TeenRules.effective(granted, Precision.EXACT, before, now - 2 * min).precision, "and starts at its start")
        assertFalse(TeenRules.mayChoose(granted, Precision.APPROX, now), "a pause isn't leave to share approximately")
        assertTrue(TeenRules.mayChoose(granted, Precision.PAUSED, now))
        val approx = teen(rules(), 2 to pause(TeenRules.APPROX, now - min, now + 60 * min))
        assertEquals(Precision.APPROX, TeenRules.effective(approx, Precision.PAUSED, now, now).precision, "wanting to pause, but allowed approximate only")
        assertEquals(Precision.APPROX, TeenRules.effective(approx, Precision.EXACT, before, now).precision)
        assertFalse(TeenRules.mayChoose(approx, Precision.PAUSED, now))
        val both = teen(rules(), 1 to pause(TeenRules.PAUSE, now - min, now + 30 * min), 2 to pause(TeenRules.APPROX, now - min, now + 60 * min))
        assertEquals(Precision.PAUSED, TeenRules.effective(both, Precision.EXACT, before, now).precision, "pausing ranks above approximate")
        assertEquals(Precision.APPROX, TeenRules.effective(both, Precision.EXACT, before, now + 40 * min).precision)
    }

    @Test
    fun windowsCountOnlyUnderModeTwo() {
        val now = monday + 16 * 60 * min
        val window = Window(TeenRules.PAUSE, 127, 15 * 60, 18 * 60)
        val asks = teen(rules(pauseMode = 1, windows = arrayOf(window)))
        assertEquals(Precision.EXACT, TeenRules.effective(asks, Precision.PAUSED, now, now).precision)
        assertFalse(TeenRules.mayChoose(asks, Precision.PAUSED, now))
        val free = teen(rules(pauseMode = 2, windows = arrayOf(window)))
        assertTrue(TeenRules.mayChoose(free, Precision.PAUSED, now))
        val e = TeenRules.effective(free, Precision.PAUSED, now, now + 30 * min)
        assertEquals(Precision.PAUSED, e.precision)
        assertNull(e.pauseId, "a window's pause has no ID")
        assertEquals(monday + 18 * 60 * min, e.until)
        assertEquals(Precision.EXACT, TeenRules.effective(free, Precision.PAUSED, now, monday + 18 * 60 * min).precision, "it ends with the window")
        assertEquals(Precision.EXACT, TeenRules.effective(free, Precision.PAUSED, now, now + 24 * 60 * min).precision, "and the next day's window doesn't pause by itself")
        assertEquals(Precision.EXACT, TeenRules.effective(free, Precision.PAUSED, now - 2 * 60 * min, now).precision, "nor does a choice made before it opened")
        assertTrue(TeenRules.freeNow(free.rules!!, TeenRules.PAUSE, now))
        assertFalse(TeenRules.mayAsk(rules(pauseMode = 0), TeenRules.PAUSE))
    }

    @Test
    fun guardiansCheckEachPausedOrApproximateMessage() {
        val now = monday + 12 * 60 * min
        val t = teen(rules(), 1 to pause(TeenRules.PAUSE, now, now + 60 * min))
        assertTrue(TeenRules.honest(t, Precision.EXACT, now - 3_600_000, now))
        assertTrue(TeenRules.honest(t, Precision.PAUSED, now + 30 * min, now + 30 * min))
        assertFalse(TeenRules.honest(t, Precision.APPROX, now + 30 * min, now + 30 * min), "a pause of the other kind")
        assertTrue(TeenRules.honest(t, Precision.PAUSED, now + 61 * min, now + 59 * min), "on its way when the pause ended")
        assertFalse(TeenRules.honest(t, Precision.PAUSED, now + 63 * min, now + 63 * min))
        assertTrue(TeenRules.honest(t, Precision.PAUSED, now + 68 * min, now + 59 * min), "made during the pause, sent a little later")
        assertFalse(TeenRules.honest(t, Precision.PAUSED, now + 75 * min, now + 59 * min), "held too long: judged when it arrived")
        assertFalse(TeenRules.honest(t, Precision.PAUSED, now + 75 * min, now + 80 * min), "a time from the future counts for nothing")
        val adult = Member(Bytes.of(ByteArray(16)), Bytes.zero(32), false)
        assertTrue(TeenRules.honest(adult, Precision.PAUSED, now, now), "adults pause on their own")
        val window = teen(rules(approxMode = 2, windows = arrayOf(Window(TeenRules.APPROX, 127, 11 * 60, 13 * 60))))
        assertTrue(TeenRules.honest(window, Precision.APPROX, now, now))
        assertFalse(TeenRules.honest(window, Precision.PAUSED, now, now))
    }

    @Test
    fun acceptsOnlyTermsTheJoinScreenCanShow() {
        val g = List(9) { i -> Bytes.of(ByteArray(16) { i.toByte() }) }
        fun terms(role: Role = Role.TEEN, until: Long = monday + 1, guardians: Int = 1, r: Rules = rules()) =
            MemberTerms(role.code, until.toULong(), g.take(guardians), r)
        assertTrue(TeenRules.termsOk(terms(), monday))
        assertTrue(TeenRules.termsOk(terms(guardians = 8), monday))
        assertFalse(TeenRules.termsOk(terms(role = Role.ADULT), monday), "an adult's terms aren't a teen's")
        assertFalse(TeenRules.termsOk(terms(until = monday), monday), "teen settings that have ended")
        assertFalse(TeenRules.termsOk(terms(guardians = 0), monday))
        assertFalse(TeenRules.termsOk(terms(guardians = 9), monday))
        assertFalse(TeenRules.termsOk(terms(r = rules(pauseMode = 3)), monday), "rules out of range")
        assertFalse(TeenRules.termsOk(terms(r = rules(tz = "", windows = arrayOf(Window(1, 1, 0, 60)))), monday), "a schedule without a zone")
    }

    /**
     * A guardian's position check (§8.4): a teen's device that keeps talking and says it shares,
     * and is still talking a silence time and 15 minutes after its last position, gets one alert
     * for that position. One that went quiet soon after it is the silence alert's to tell.
     */
    @Test
    fun aSharingPhoneWithoutPositionsIsNoticed() {
        val hour = 3_600_000L
        val grace = Teens.POSITION_GRACE_MS
        val pos = 1_000_000L
        val overdue = pos + hour + grace + 1
        assertTrue(Teens.sendsNoPosition("sharing", overdue, pos, overdue, hour, null))
        assertTrue(Teens.sendsNoPosition("approx", overdue, pos, overdue + hour, hour, null))
        assertFalse(Teens.sendsNoPosition("sharing", overdue - 1, pos, overdue, hour, null), "not yet")
        assertFalse(Teens.sendsNoPosition("paused", pos + 3 * hour, pos, pos + 3 * hour, hour, null), "a pause sends none")
        assertFalse(Teens.sendsNoPosition("sharing", pos, pos, pos + 3 * hour, hour, null), "nothing since: the silence alert covers it")
        assertFalse(Teens.sendsNoPosition("sharing", pos + 1_000, pos, pos + 3 * hour, hour, null), "a heartbeat with the last position, then nothing")
        assertFalse(Teens.sendsNoPosition("sharing", pos + 3 * hour, pos, pos + 3 * hour, hour, pos), "once for each position")
    }

    /**
     * A teen's sharing phone sends a position at least once in each silence time, in place of a
     * heartbeat, and its heartbeats come often enough for the shortest silence times (§8.4).
     */
    @Test
    fun aTeensPhoneSendsAPositionInEachSilenceTime() {
        val hour = 3_600_000L
        val early = Teens.POSITION_EARLY_MS
        // A position goes when waiting for the next heartbeat could leave the last more than the
        // silence time less 10 minutes ago: for 4 hours, with heartbeats 25 minutes apart, after 3:25.
        val look = Teens.heartbeatAfterMs(240)
        assertTrue(Teens.positionDue(4 * hour, 0, 10 * hour, look), "nothing sent yet")
        assertTrue(Teens.positionDue(4 * hour, hour, 5 * hour - early - look + 1, look))
        assertFalse(Teens.positionDue(4 * hour, hour, 5 * hour - early - look, look), "the next heartbeat is soon enough")
        assertTrue(Teens.positionDue(4 * hour, 2 * hour, hour, look), "trusted time went back past the last")
        assertFalse(Teens.positionDue(0, 0, 3 * hour, look), "no silence time")
        // For 15 minutes, with heartbeats 10 minutes apart, every heartbeat brings one.
        assertTrue(Teens.positionDue(15 * 60_000L, hour, hour + 1, Teens.heartbeatAfterMs(15)))
        // At rest the phone takes no fixes: the last position it sent goes again, as it went.
        fun at(ts: Long, approx: Boolean = false) = Teens.Taken(Seen(ts, 492_840_000, -1_231_207_000, 10, null, null, null), approx)
        val sent = at(1_000)
        assertSame(sent, Teens.pick(null, sent, 0, exact = true))
        assertSame(sent, Teens.pick(at(1_000), sent, 0, exact = true), "a fix no newer than the last sent")
        assertEquals(2_000L, Teens.pick(at(2_000), sent, 0, exact = true)?.fix?.ts)
        assertNull(Teens.pick(null, null, 0, exact = true), "nothing to send: the phone asks for a fix")
        // Nothing taken before the phone last changed how it shares: after a pause, or a window.
        assertNull(Teens.pick(null, sent, 1_001, exact = true), "the last sent was before the change")
        assertEquals(2_000L, Teens.pick(at(2_000), sent, 1_500, exact = true)?.fix?.ts)
        assertNull(Teens.pick(at(500), sent, 1_500, exact = false))
        // A fix of an approximate time goes again only while approximate, as its cell.
        val cell = at(3_000, approx = true)
        assertNull(Teens.pick(null, cell, 0, exact = true), "never exactly, nor as a cell once the phone shares exactly")
        assertSame(cell, Teens.pick(null, cell, 0, exact = false))
        assertSame(sent, Teens.pick(cell, sent, 0, exact = true), "a newer fix of an approximate time doesn't go once exact")
        assertEquals(25 * 60_000L, Teens.heartbeatAfterMs(0))
        assertEquals(25 * 60_000L, Teens.heartbeatAfterMs(60))
        assertEquals(20 * 60_000L, Teens.heartbeatAfterMs(25))
        assertEquals(10 * 60_000L, Teens.heartbeatAfterMs(15))
        // A keepalive that can't wake the phone at an exact time looks often enough that the gap
        // between uploads stays inside the silence time: for 15 minutes, every 5, sending after 5.
        assertEquals(15 * 60_000L, Teens.keepaliveEveryMs(0))
        assertEquals(5 * 60_000L, Teens.keepaliveEveryMs(15))
        assertEquals(12 * 60_000L + 30_000L, Teens.keepaliveEveryMs(30))
        assertFalse(Teens.heartbeatDue(15, 5 * 60_000L))
        assertTrue(Teens.heartbeatDue(15, 5 * 60_000L + 1))
        assertTrue(Teens.heartbeatDue(30, 13 * 60_000L), "the next look, 12.5 minutes on, would be past 25")
        assertFalse(Teens.heartbeatDue(0, 24 * 60_000L))
        assertTrue(Teens.heartbeatDue(0, 25 * 60_000L))
    }
}
