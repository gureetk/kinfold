// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.SharedFiles
import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StorageLockedException
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The app's records where two processes keep them, as an iPhone's app and its push extension do,
 * both running: whatever one of them takes in, the other's next change keeps. Neither is told of
 * the other's, but by the files.
 */
class SharedRecordsTest {
    private class Host(override val storage: Storage) : FamilyHost {
        var t = 1_800_000_000_000UL

        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = t

        override fun timeOfDay(ms: Long): String = "noon"
    }

    private val files = SharedFiles()
    private val circle = Bytes.of(ByteArray(16) { 1 })
    private val alice = Bytes.of(ByteArray(16) { 2 })
    private val bob = Bytes.of(ByteArray(16) { 5 })
    private val aliceDevice = Device(Bytes.of(ByteArray(16) { 3 }), alice, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, alice)
    private val bobDevice = Device(Bytes.of(ByteArray(16) { 6 }), bob, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, bob)
    private val carolDevice = Bytes.of(ByteArray(16) { 7 }).let { Device(Bytes.of(ByteArray(16) { 8 }), it, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, it) }

    private fun process(): Family = Family(Host(files.process()))

    private fun from(sender: Device, seq: Long, at: ULong, vararg fields: Pair<String, Json>) =
        Delivery(circle, sender, 0, Json.Obj(linkedMapOf(*fields)), at, seq.toULong(), at, at)

    private suspend fun Family.gets(sender: Device, seq: Long, vararg fields: Pair<String, Json>) =
        onDelivery(from(sender, seq, host.now(), *fields), sharing = false)

    private fun loc(ts: Long, lat: Long) =
        arrayOf("t" to Json.Str("loc"), "ts" to Json.Num(ts), "lat" to Json.Num(lat), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10))

    private fun chat(n: Int, text: String) =
        arrayOf("t" to Json.Str("chat"), "id" to Json.Str(Base64Url.encode(ByteArray(8) { n.toByte() })), "text" to Json.Str(text))

    private fun Family.positions(): List<Long?> = listOf(aliceDevice, bobDevice).map { latestSync(it) }

    private fun Family.latestSync(d: Device): Long? = rec.seenBy[Family.b64(d.id)]?.latE7

    @Test
    fun whatOneTookInTheOthersNextChangeKeeps() = blocking {
        val app = process()
        val extension = process()
        val t = app.host.now().toLong()
        app.gets(aliceDevice, 1, *loc(t, 490_000_000))
        extension.gets(bobDevice, 1, *loc(t, 480_000_000))
        app.gets(aliceDevice, 2, "t" to Json.Str("profile"), "name" to Json.Str("Alice"))
        extension.gets(bobDevice, 2, "t" to Json.Str("profile"), "name" to Json.Str("Bob"))

        // Nothing waited for a flush or a reload: the next start has all of it, and so has each process.
        for (f in listOf(process(), extension.also { it.reload() }, app.also { it.reload() })) {
            assertEquals(listOf<Long?>(490_000_000, 480_000_000), f.positions())
            assertEquals("Alice", f.nameOf(alice))
            assertEquals("Bob", f.nameOf(bob))
        }
    }

    @Test
    fun aChangeStartsFromWhatTheOtherWrote() = blocking {
        val app = process()
        val extension = process()
        val t = app.host.now().toLong()
        // The app hears a newer position than the push the extension is still opening holds (§7.6).
        app.gets(aliceDevice, 9, *loc(t, 490_000_000))
        extension.gets(aliceDevice, 8, *loc(t - 1_000, 470_000_000))
        assertEquals(490_000_000L, extension.latestSync(aliceDevice), "the older one counts for nothing")
        assertEquals(490_000_000L, process().latestSync(aliceDevice))
    }

    @Test
    fun alertsOfBothAreListedUnderNumbersOfTheirOwn() = blocking {
        val app = process()
        val extension = process()
        val t = Json.Num(app.host.now().toLong())
        fun checkIn(note: String) = arrayOf("t" to Json.Str("checkin"), "ts" to t, "lat" to Json.Num(490_000_000), "lon" to Json.Num(-1_231_000_000), "acc" to Json.Num(10), "note" to Json.Str(note))
        app.gets(aliceDevice, 1, *checkIn("one"))
        extension.gets(bobDevice, 1, *checkIn("two"))
        app.gets(aliceDevice, 2, *checkIn("three"))
        val listed = process().also { it.refresh() }.ui.value.alerts
        assertEquals(listOf("three", "two", "one"), listed.map { it.text })
        assertEquals(listOf(3, 2, 1), listed.map { it.id }, "no two notifications share a number")
    }

    @Test
    fun messagesOfBothAreKept() = blocking {
        val app = process()
        val extension = process()
        app.gets(aliceDevice, 1, *chat(1, "one"))
        extension.gets(bobDevice, 1, *chat(2, "two"))
        // The server gave the first one to both.
        extension.gets(aliceDevice, 1, *chat(1, "one"))
        app.gets(aliceDevice, 2, *chat(3, "three"))
        assertEquals(setOf("one", "two", "three"), texts(app).toSet())
        assertEquals(3, texts(process()).size)
    }

    /** A start says of a message still on its way that it failed, but not of one the app got through as the file was read. */
    @Test
    fun aStartDoesntUndoWhatWasWrittenAsItRead() = blocking {
        val storage = files.process()
        fun write(state: ChatState) {
            val records = ChatRecords()
            records.messages.add(Chat.Kept(Bytes.of(ByteArray(8) { 1 }), bob, "on its way", 5, state, null))
            storage.write(Chat.FILE, records.encode())
        }
        fun state() = checkNotNull(ChatRecords.decode(storage.read(Chat.FILE))).messages.single().state

        write(ChatState.SENDING)
        process()
        assertEquals(ChatState.FAILED, state())

        write(ChatState.SENDING)
        files.whenLetGo = Chat.FILE to { write(ChatState.SENT) }
        process()
        assertNull(files.whenLetGo)
        assertEquals(ChatState.SENT, state())
    }

    @Test
    fun pointsOfBothAreInTheHistory() = blocking {
        val app = process()
        val extension = process()
        val t = app.host.now().toLong()
        app.gets(aliceDevice, 1, *loc(t - 3_000, 490_000_000))
        extension.gets(aliceDevice, 2, *loc(t - 2_000, 490_000_001))
        extension.gets(bobDevice, 1, *loc(t - 2_000, 480_000_000))
        app.gets(aliceDevice, 3, *loc(t - 1_000, 490_000_002))
        // The first of a day adds to the list of the files, which the app read before Bob was in it.
        app.gets(carolDevice, 1, *loc(t - 1_000, 470_000_000))
        extension.flush()
        app.flush()
        val history = History(files.process()) { t }
        fun hex(b: Bytes) = b.toByteArray().joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        assertEquals(listOf(t - 3_000, t - 2_000, t - 1_000), history.points(hex(alice), 0, Long.MAX_VALUE).map { it.ts })
        assertEquals(1, history.points(hex(bob), 0, Long.MAX_VALUE).size)
        assertEquals(1, history.points(hex(carolDevice.accountId), 0, Long.MAX_VALUE).size)
    }

    /**
     * iOS can start the app before the phone was first unlocked: its files are there and can't be
     * read. It shows an empty family then, takes nothing in, and never writes that over the real one.
     */
    @Test
    fun aPhoneNotUnlockedYetLosesNothing() = blocking {
        process().run {
            gets(aliceDevice, 1, *loc(host.now().toLong(), 490_000_000))
            gets(aliceDevice, 2, "t" to Json.Str("profile"), "name" to Json.Str("Alice"))
            gets(aliceDevice, 3, *chat(1, "one"))
        }
        files.locked = true
        val app = process()
        assertNull(app.latestSync(aliceDevice))
        assertFailsWith<StorageLockedException> { app.gets(bobDevice, 1, "t" to Json.Str("profile"), "name" to Json.Str("Bob")) }
        assertFailsWith<StorageLockedException> { app.gets(bobDevice, 2, *chat(2, "two")) }

        files.locked = false
        app.reload()
        assertEquals(490_000_000L, app.latestSync(aliceDevice))
        assertEquals("Alice", app.nameOf(alice))
        assertEquals(listOf("one"), texts(app))
        // The same without being told, by whatever changes first.
        app.gets(bobDevice, 3, *chat(3, "three"))
        assertTrue("one" in texts(process()) && "three" in texts(process()))
    }

    private suspend fun texts(f: Family): List<String> = f.chat.shown(null) { "Someone" }.first.map { it.text }
}
