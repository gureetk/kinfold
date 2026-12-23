// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.payload.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SendLimitsTest {
    private val start = 1_800_000_000_000UL
    private var now = start
    private val storage = MemoryStorage()

    /** As a new process reads them. */
    private fun limits() = SendLimits(storage) { now }

    private fun minutes(n: Int): ULong = n.toULong() * 60_000UL

    @Test
    fun theLastWakeUpsAreForWhatCantWait() {
        val l = limits()
        repeat(SendLimits.WAKES - SendLimits.WAKES_KEPT) {
            assertTrue(l.mayWake(urgent = false))
            l.uploading(wake = true)
            now += 1_000UL
        }
        assertFalse(l.mayWake(urgent = false))
        assertTrue(l.mayWake(urgent = true))
        assertFalse(limits().mayWake(urgent = false), "a restart forgets nothing")
        // They count for an hour.
        now = start + minutes(59)
        assertFalse(l.mayWake(urgent = false))
        now = start + minutes(61)
        assertTrue(l.mayWake(urgent = false))
    }

    @Test
    fun aRefusalHoldsAsLongAsTheServerSays() {
        val l = limits()
        assertNull(l.wakesFrom())
        l.wakesRefused(120)
        assertFalse(l.mayWake(urgent = true))
        assertEquals(start + minutes(2), l.wakesFrom())
        assertFalse(l.held())
        l.uploadsRefused(null)
        assertTrue(limits().held())
        assertNull(l.positionsEvery(sos = true))
        now = start + minutes(1)
        assertFalse(l.held())
        assertEquals(0L, l.positionsEvery(sos = false))
        now = start + minutes(2)
        assertTrue(l.mayWake(urgent = true))
        assertNull(l.wakesFrom())
    }

    @Test
    fun positionsGoFurtherApartAsTheHourFills() {
        val l = limits()
        val every = ArrayList<Long?>()
        repeat(SendLimits.UPLOADS) {
            if (it % 50 == 0) every.add(l.positionsEvery(sos = false))
            l.uploading(wake = false)
            if (it % 12 == 11) now += 60_000UL
        }
        assertEquals(listOf<Long?>(0, 0, 0, 0, 0, 0, 10_000, 10_000, 20_000, 60_000, null, null), every)
        assertEquals(60_000L, l.positionsEvery(sos = true), "during an SOS they never stop")
    }

    /** What was counted while the clock ran ahead, and a wait of then, hold nothing back once it is right again. */
    @Test
    fun aClockSetBackHoldsNothingBack() {
        val l = limits()
        now = start + minutes(600)
        repeat(SendLimits.WAKES) { l.uploading(wake = true) }
        l.uploadsRefused(3_600)
        l.wakesRefused(3_600)
        now = start
        assertTrue(l.mayWake(urgent = false))
        assertFalse(l.held())
        assertNull(l.wakesFrom())
        l.uploading(wake = true)
        assertTrue(l.mayWake(urgent = false))
    }

    @Test
    fun aDamagedRecordSaysNothing() {
        storage.write(Names.LIMITS, byteArrayOf(1, 2, 3))
        assertTrue(limits().mayWake(urgent = false))
        limits().uploading(wake = true)
        assertEquals(0L, limits().positionsEvery(sos = false))
    }

    @Test
    fun whatCantWait() {
        fun p(vararg f: Pair<String, String>) = Json.Obj(f.associate { it.first to Json.Str(it.second) })
        assertTrue(SendLimits.urgent(p("t" to "sos", "state" to "start")))
        assertTrue(SendLimits.urgent(p("t" to "walk")))
        assertTrue(SendLimits.urgent(p("t" to "checkin")))
        assertTrue(SendLimits.urgent(p("t" to "sig", "k" to "checkin_req")))
        assertFalse(SendLimits.urgent(p("t" to "chat")))
        assertFalse(SendLimits.urgent(p("t" to "evt", "k" to "arrive")))
    }

    /** Only a failure that can't have reached the server says so. */
    @Test
    fun whatMayHaveArrived() {
        assertFalse(mayHaveArrived(TransportException("no connection", unsent = true)))
        assertTrue(mayHaveArrived(TransportException("no answer in time")))
        assertFalse(mayHaveArrived(WebSocketClosed(1006, unsent = true)))
        assertTrue(mayHaveArrived(WebSocketClosed(1006)))
        assertFalse(mayHaveArrived(ApiException(429, "rate_limited", "")))
        assertTrue(mayHaveArrived(ApiException(502, "http_502", "")))
        assertTrue(mayHaveArrived(ApiException(403, "http_403", "")), "a proxy's, which says nothing of what the server did")
        assertTrue(mayHaveArrived(MalformedAnswerException("upload")))
        assertFalse(mayHaveArrived(ClientException("this device is no longer in the circle")))
        // An upload that went on the stream first, and then by HTTPS.
        val both = TransportException("no connection", unsent = true)
        both.addSuppressed(WebSocketClosed(1006))
        assertTrue(mayHaveArrived(both))
    }
}
