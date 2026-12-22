// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** How long the server keeps what a phone sends (PROTOCOL.md §7.5): by whether it wakes phones, which the server sees anyway, and by nothing else. */
class HowLongMessagesLiveTest {
    private val p = Primitives(platformCrypto())

    @Test
    fun whatWakesPhonesLivesTwoWeeks() = runBlocking<Unit> {
        var ahead = 0L
        val a = FamilyPhone(p, two(p, monotonic = { System.nanoTime() / 1_000_000 + ahead }))
        a.t.a.login()
        val wakes = ArrayList<Boolean>()
        a.t.server.before = { path, request -> null.also { if (path.endsWith("/envelopes")) wakes.add(request.headers["Kinfold-Wake"] == Wake.NOTIFY.header) } }
        val from = a.t.server.uploads.size
        a.family.setMyName("Alex")
        assertTrue(a.family.chat.send("Dinner at seven"))
        assertTrue(a.family.checkIn(a.at(492_827_000), null))
        assertTrue(a.family.startSos(a.at(492_827_000)))
        ahead += Family.SOS_EVERY_MS
        assertTrue(a.family.sosFix(a.at(492_828_000)))
        assertTrue(a.family.endSos())
        assertTrue(a.family.walks.start(30, null, null))
        assertTrue(a.family.walks.end())
        a.family.setPrecision(Precision.PAUSED)
        val lives = a.sent(from).zip(a.t.server.uploads.drop(from)).map { (sent, raw) -> sent.first to Envelope.headerOf(raw).ttlS }
        assertEquals(wakes.size, lives.size)
        for ((i, l) in lives.withIndex()) assertEquals(if (wakes[i]) Client.WAKING_TTL_S else Client.DEFAULT_TTL_S, l.second, l.first)
        val week2 = lives.filter { it.second == 14 * 86_400L }.map { it.first }.toSet()
        assertEquals(setOf("chat", "checkin", "sos start", "sos cancel", "walk start", "walk end"), week2)
        assertEquals(setOf("profile", "sos update", "hb"), lives.filter { it.second == 86_400L }.map { it.first }.toSet())
    }
}
