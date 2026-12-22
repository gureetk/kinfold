// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The family's chat on one phone (§8.2 `chat`); [SafetyServerTest] sends and receives through a real server. */
class ChatTest {
    private fun host(storage: Storage) = object : FamilyHost {
        override val storage: Storage = storage

        override suspend fun client(): Client? = null

        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = 1_800_000_000_000UL

        override fun timeOfDay(ms: Long): String = "noon"
    }

    @Test
    fun textIsPlainAndBounded() {
        assertNull(Chat.cleanChat(" \u0007\t "))
        assertEquals("two\nlines", Chat.cleanChat("  two\nlines\u0000 "))
        assertEquals(Chat.MAX_CHARS, Chat.cleanChat("x".repeat(5000))!!.length)
        // At four bytes a character, the longest message still fits §8.1's strings.
        assertTrue(Chat.cleanChat("😀".repeat(2000))!!.encodeToByteArray().size <= 4096)
        assertEquals("a b", Chat.preview("a\nb"))
        assertEquals(80, Chat.preview("y".repeat(200)).length)
    }

    @Test
    fun thePayloadIsTheSpecs() {
        val id = Bytes.of(ByteArray(8) { it.toByte() })
        val p = Payloads.chat(id, "hi", replyTo = id)
        assertEquals(setOf("t", "id", "text", "reply_to"), p.fields.keys)
        assertEquals("chat", p.string("t"))
        assertEquals("AAECAwQFBgc", p.string("id"))
        assertEquals("AAECAwQFBgc", p.string("reply_to"))
        assertFalse("reply_to" in Payloads.chat(id, "hi").fields)
        // Within §8.1's limits, as every receiver checks.
        assertTrue(Json.parseObject(Json.Obj(p.fields).encode(), Json.Limits.PAYLOAD) != null)
    }

    @Test
    fun aMessageCutOffWhileSendingCanBeSentAgain() = blocking {
        val storage = MemoryStorage()
        val records = ChatRecords()
        val me = Bytes.of(ByteArray(16) { 1 })
        records.messages.add(Chat.Kept(Bytes.of(ByteArray(8) { 2 }), me, "on its way", 5, ChatState.SENDING, null))
        records.messages.add(Chat.Kept(Bytes.of(ByteArray(8) { 3 }), Bytes.of(ByteArray(16) { 4 }), "from Maya", 6, ChatState.SENT, null))
        records.seenAt = 4
        storage.write(Chat.FILE, records.encode())

        val family = Family(host(storage))
        val (shown, unread) = family.chat.shown(me) { if (it == me) "You" else "Maya" }
        assertEquals(listOf(ChatState.FAILED, ChatState.SENT), shown.map { it.state })
        assertEquals(listOf(true, false), shown.map { it.mine })
        assertEquals(1, unread)

        // Without a server the message stays failed; discarded, it is gone, and the file says so.
        assertFalse(family.chat.resend(shown[0].id))
        family.chat.discard(shown[0].id)
        val after = ChatRecords.decode(storage.read(Chat.FILE))!!
        assertEquals(listOf("from Maya"), after.messages.map { it.text })
        assertFalse(family.chat.send("no server, no message"))
    }

    private val maya = Bytes.of(ByteArray(16) { 4 })

    /** Message number [n], [n] minutes into the chat. */
    private fun message(n: Int, start: Long = 1_800_000_000_000 - 5 * DAY) =
        Chat.Kept(Bytes.of(ByteArray(8) { (n shr (8 * it)).toByte() }), maya, "Message number $n", start + n * 60_000L, ChatState.SENT, null)

    /** Counts what is written, and stops as a phone whose battery is empty does, before write number [stopAt]. */
    private class Counting(val under: MemoryStorage = MemoryStorage()) : Storage by under {
        val written = ArrayList<Pair<String, Int>>()
        var stopAt = Int.MAX_VALUE

        private fun next(name: String, size: Int) {
            if (written.size >= stopAt) throw IllegalStateException("the battery is empty")
            written.add(name to size)
        }

        override fun write(name: String, data: ByteArray) {
            next(name, data.size)
            under.write(name, data)
        }

        override fun delete(name: String) {
            next(name, 0)
            under.delete(name)
        }
    }

    private fun ids(r: ChatRecords): List<Bytes> = r.messages.map { it.id }

    @Test
    fun aMessageDoesntWriteTheOthersAgain() {
        val storage = Counting()
        val files = ChatFiles(storage)
        val rec = files.read()
        for (n in 1..1_000) {
            rec.messages.add(message(n))
            files.write(rec)
        }
        assertEquals((1..1_000).map { message(it).id }, ids(ChatFiles(storage).read()), "all are there, in order")
        val whole = rec.encode().size
        val perMessage = storage.written.takeLast(500).sumOf { it.second } / 250
        assertTrue(perMessage < whole / 4, "$perMessage bytes for a message, of $whole for all")
        // Only what changed goes: the last message has nothing to do with the older ones.
        storage.written.clear()
        rec.messages.add(message(1_001))
        files.write(rec)
        assertEquals(listOf(Chat.FILE), storage.written.map { it.first })
    }

    @Test
    fun aMoveCutShortLosesNoMessage() {
        for (stop in 0..3) {
            val storage = Counting()
            val rec = ChatFiles(storage).read()
            rec.messages.addAll((1..99).map { message(it) })
            val files = ChatFiles(storage)
            files.write(rec)
            assertEquals(setOf(Chat.FILE), storage.written.map { it.first }.toSet())
            // The hundredth moves half of them, and the phone stops at one of the writes.
            rec.messages.add(message(100))
            storage.stopAt = storage.written.size + stop
            if (stop < 3) assertFailsWith<IllegalStateException> { files.write(rec) } else files.write(rec)
            val kept = ids(ChatFiles(storage.under).read())
            assertEquals((1..99).map { message(it).id }, kept.take(99), "stopped at write $stop")
            assertEquals(if (stop == 0) 99 else 100, kept.size)

            // An older one that is sent again becomes one of the latest, and is in one file or the other throughout.
            if (stop < 3) continue
            for (again in 0..1) {
                val under = MemoryStorage().also { m -> listOf(Chat.FILE, ChatFiles.OLDER).forEach { n -> m.write(n, storage.under.read(n)!!) } }
                val cut = Counting(under)
                val f = ChatFiles(cut)
                val r = f.read()
                r.messages[0] = r.messages[0].copy(at = message(200).at)
                r.messages.sortBy { it.at }
                cut.stopAt = again
                assertFailsWith<IllegalStateException> { f.write(r) }
                assertEquals((1..100).map { message(it).id }.toSet(), ids(ChatFiles(under).read()).toSet())
                assertEquals(100, ChatFiles(under).read().messages.size)
            }
        }
    }

    @Test
    fun aChatInOneFileIsTakenIn() = blocking {
        val storage = Counting()
        val old = ChatRecords()
        old.messages.addAll((1..400).map { message(it) })
        old.seenAt = message(390).at
        storage.write(Chat.FILE, old.encode())
        val chat = Family(host(storage)).chat
        assertEquals(400 to 10, chat.shown(null) { "Maya" }.let { it.first.size to it.second })
        chat.setViewing(true)
        assertEquals(50, ChatRecords.decode(storage.read(Chat.FILE))!!.messages.size)
        assertEquals(400 to 0, Family(host(storage)).chat.shown(null) { "Maya" }.let { it.first.size to it.second })
        chat.forget()
        assertNull(storage.read(Chat.FILE))
        assertNull(storage.read(ChatFiles.OLDER))
    }

    @Test
    fun theChatForgetsTheOldest() = blocking {
        val storage = MemoryStorage()
        val records = ChatRecords()
        // More than it keeps, the first of them from before the last ninety days.
        records.messages.addAll((1..5).map { message(it, 1_800_000_000_000 - 100 * DAY) })
        records.messages.addAll((6..1_055).map { message(it) })
        storage.write(Chat.FILE, records.encode())
        val chat = Family(host(storage)).chat
        chat.received(
            Delivery(
                maya, Device(maya, maya, Bytes.of(ByteArray(32)), DeviceKind.PHONE, null, null, maya), 0,
                Payloads.chat(message(2_000).id, "the newest", null), 1_800_000_000_000UL, 1UL, 1_800_000_000_000UL, 1_800_000_000_000UL,
            ),
        )
        val (shown, _) = chat.shown(null) { "Maya" }
        assertEquals(Chat.KEEP, shown.size)
        assertEquals("the newest", shown.last().text)
        assertEquals(shown.map { it.id }, ids(ChatFiles(storage).read()), "on the phone's disk too")
    }

    private companion object {
        const val DAY = 86_400_000L
    }
}
