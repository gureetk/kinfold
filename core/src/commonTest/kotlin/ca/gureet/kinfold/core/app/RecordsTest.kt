// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Moment
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PositionE7
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * What the app keeps comes back whole. Written again, it is the same byte for byte: a field written
 * under one name and read under another would be missing then.
 */
class RecordsTest {
    private val ana = Bytes.of(ByteArray(16) { 1 })
    private val tablet = Bytes.of(ByteArray(16) { 2 })
    private val ask = Bytes.of(ByteArray(8) { 3 })
    private val seen = Seen(1, 2, 3, 4, 5, true, "drive", mock = true)
    private val alert = Alert(7, AlertKind.MY_DEVICE, ana, 8, "title", "text", tablet)
    private val drive = Drive(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, exact = true, passenger = true)

    /** A record with every field set. */
    private fun full() = Records().apply {
        val key = b64(ana)
        val dev = b64(tablet)
        myName = "Ana"
        names[key] = "Ana"
        seen[key] = this@RecordsTest.seen
        seenBy[dev] = this@RecordsTest.seen
        seenFrom[key] = dev
        heard[key] = 1
        heardBy[dev] = 2
        battery[key] = Bat(50, true, 3, dev)
        batteryBy[dev] = Bat(51, null, 4, dev)
        batteryAlertAt[key] = 5
        deviceNames[dev] = "Pixel"
        for ((i, m) in listOf(seqs, statusSeqs, profileSeqs).withIndex()) m[dev] = ULong.MAX_VALUE - i.toULong()
        profileAt = 6
        profileFor = setOf(key)
        grants[key] = 7
        grantMin[key] = 8
        grantTop[key] = 9
        watching.add(key)
        live.add(LiveAsk(ana, 10, honored = true))
        sharing[key] = Shared("approx", 11, dev)
        sos[key] = SosRec(true, 12, this@RecordsTest.seen, "note", true, dev, ULong.MAX_VALUE, 13)
        alerts.add(alert)
        alertSeq = 14
        alertsSeen = 15
        alertsTaken.add("taken")
        said = alert
        unsaid.add(Unsaid(alert, ring = true))
        precision = Precision.APPROX
        approx.reported = PositionE7(16, 17)
        approx.sentAt = 18
        approx.cell = PositionE7(19, 20)
        approx.cellSince = 21
        linksOpened.add("link")
        historyDays = 5
        hideNames = true
        units = Units.IMPERIAL
        schedule = listOf(Window(1, 127, 60, 120))
        scheduleTz = "UTC"
        choiceAt = 22
        changesCircle = "circle"
        changesSeq = 23
        retiredKeys.add("retired")
        differsAt[dev] = 24
        forkTold.add(dev)
        downgradedAt[dev] = 25
        unheardAt[dev] = 26
        leftOutTold.add(dev)
        unreadable[dev] = hashMapOf("1" to 27L)
        unreadableAt[dev] = 28
        requireFailingSince = 29
        requireFailingTold = true
        mySos = MySos(30, this@RecordsTest.seen, "crash", delivered = true, woken = true, heard = true, heardAt = 31, sentAt = 32, placed = true)
        teens.asks[b64(ask)] = PauseAsk(ask, ana, 1, 33, 34, "note", 35, PauseAnswer.ALLOWED)
        teens.lastFrom[dev] = Moment(36, 37)
        teens.posFrom[dev] = Moment(38)
        teens.sentFix = this@RecordsTest.seen
        teens.sentApprox = true
        teens.sentAt = 39
        phone.zone = "UTC"
        phone.by[dev] = DeviceReport(key, 40, setOf("no_bg"), stopped = true, mock = true, seq = 41UL)
    }

    @Test
    fun theFamilysRecordComesBackWhole() {
        val r = full()
        val back = assertNotNull(Records.decode(r.encode()))
        assertContentEquals(r.encode(), back.encode())
        assertEquals(seen, back.seen[b64(ana)])
        assertEquals(alert, back.said)
        assertEquals(listOf(Unsaid(alert, ring = true)), back.unsaid)
        assertEquals(r.live, back.live)
        assertEquals(r.phone.by, back.phone.by)
        assertEquals(PositionE7(19, 20), back.approx.cell)
        assertEquals(ULong.MAX_VALUE, back.sos[b64(ana)]?.seq, "a number past what JSON holds")
        assertEquals(1, back.schedule.size)
        assertEquals("crash" to true, back.mySos?.let { it.cause to it.placed })
        assertEquals("circle" to 23L, back.changesCircle to back.changesSeq)
        assertEquals(29L to true, back.requireFailingSince to back.requireFailingTold)
    }

    @Test
    fun whatIsntSetReadsAsNotSet() {
        val r = Records()
        r.battery["a"] = Bat(50, null, 3, "d")
        r.sos["a"] = SosRec(true, 12, null, null, false, "d", 1UL, 13)
        r.alerts.add(alert.copy(account = null, device = null))
        val back = assertNotNull(Records.decode(r.encode()))
        assertContentEquals(r.encode(), back.encode())
        assertNull(back.battery.getValue("a").charging)
        assertNull(back.sos.getValue("a").position)
        assertEquals(r.alerts, back.alerts)
        assertNull(back.mySos)
        assertNull(back.changesCircle)
        assertNull(back.requireFailingSince)
    }

    @Test
    fun drivesComeBackWhole() {
        val r = DriveRecords()
        r.share = true
        r.sharePhone = true
        r.noticed = true
        r.mine.add(Drives.Mine(drive, sent = true))
        r.theirs.add(Drives.Theirs(ana, drive.copy(exact = false), phone = true, heardAt = 12, keepDays = 13, sentStart = 14))
        r.outbox.add(Drives.Waiting(Json.Obj(mapOf("t" to Json.Str("evt"))), wake = true))
        r.open = Json.Obj(mapOf("start" to Json.Num(1)))
        val back = assertNotNull(DriveRecords.decode(r.encode()))
        assertContentEquals(r.encode(), back.encode())
        assertEquals(r.mine, back.mine)
        assertEquals(r.theirs, back.theirs)
        assertEquals("evt" to true, back.outbox.single().let { it.payload.string("t") to it.wake })
        assertEquals(r.open, back.open)
    }

    /** One that lacks what it needs is left out, and the others stay. */
    @Test
    fun aRecordThatCantBeReadIsLeftOut() {
        val r = WalkRecords()
        r.ended.add(Walks.Ended(ana, ask, 1))
        r.ended.add(Walks.Ended(tablet, ask, 2))
        val cut = r.encode().decodeToString().replace(",\"at\":1}", "}").encodeToByteArray()
        assertEquals(listOf(Walks.Ended(tablet, ask, 2)), assertNotNull(WalkRecords.decode(cut)).ended.toList())
    }
}
