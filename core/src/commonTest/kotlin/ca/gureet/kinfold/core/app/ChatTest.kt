// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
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
}
