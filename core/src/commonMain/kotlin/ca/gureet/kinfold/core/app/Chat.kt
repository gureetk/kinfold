// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CancellationException
import kotlin.random.Random

/** Where a message this phone sent stands. Messages from others are always [SENT]. */
enum class ChatState { SENDING, SENT, FAILED }

/**
 * One message of the family's chat (PROTOCOL.md §8.2 `chat`), as the screens show it. [account]
 * is who wrote it; [mine] when that is this phone's person, from this phone or another of theirs.
 * [at] is the server's time when it stored the message, so every phone puts them in one order.
 * [replyTo] is the message it answers, with [replyName] and [replyText] when this phone holds it.
 */
data class ChatMessage(
    val id: Bytes,
    val account: Bytes,
    val name: String,
    val text: String,
    val at: Long,
    val mine: Boolean,
    val state: ChatState,
    val replyTo: Bytes? = null,
    val replyName: String? = null,
    val replyText: String? = null,
)

/**
 * The family's chat (plan §4, Phase 3): plain-text messages to the whole circle, end-to-end
 * encrypted like everything else and woken with a notification (§10.3 `notify`). The phone keeps
 * the newest [KEEP] messages of the last [KEEP_DAYS] days in the sealed `app-chat` file; the
 * server keeps a message only until each phone has fetched it. Text is shown as it is, never as a
 * link to fetch (§8.1). A message that didn't reach the server stays, marked, for the person to
 * send again; it keeps its ID, so a phone that got it the first time doesn't show it twice.
 */
class Chat internal constructor(private val f: Family) {
    private var rec = ChatRecords()
    private val lock = f.records(FILE) { rec = ChatRecords.decode(f.host.storage.read(FILE)) ?: ChatRecords() }

    /** Whether the chat is on the screen now: new messages count as read and don't notify. */
    private var viewing = false

    init {
        // A message still sending when the app last stopped didn't get its answer: offer to send it again.
        if (rec.messages.any { it.state == ChatState.SENDING }) {
            lock.now {
                for (i in rec.messages.indices) {
                    if (rec.messages[i].state == ChatState.SENDING) rec.messages[i] = rec.messages[i].copy(state = ChatState.FAILED)
                }
                save()
            }
        }
    }

    /**
     * Sends [text] to the family, as an answer to [replyTo] if given. False if there is nothing to
     * send, or the server didn't take it; the message is then kept as [ChatState.FAILED].
     */
    suspend fun send(text: String, replyTo: Bytes? = null): Boolean {
        val clean = cleanChat(text) ?: return false
        val c = f.client() ?: return false
        val m = Kept(Bytes.of(Random.nextBytes(ID_BYTES)), c.keys.accountId, clean, f.host.now().toLong(), ChatState.SENDING, replyTo)
        lock.withLock {
            rec.messages.add(m)
            trim()
            save()
        }
        f.refresh()
        return deliver(m)
    }

    /** Sends again a message that didn't reach the server, with the same ID. */
    suspend fun resend(id: Bytes): Boolean {
        val m = lock.withLock {
            val i = rec.messages.indexOfFirst { it.id == id && it.state == ChatState.FAILED }
            if (i < 0) return@withLock null
            rec.messages[i] = rec.messages[i].copy(state = ChatState.SENDING)
            save()
            rec.messages[i]
        } ?: return false
        f.refresh()
        return deliver(m)
    }

    /** Drops a message that didn't reach the server. */
    suspend fun discard(id: Bytes) {
        val gone = lock.withLock { rec.messages.removeAll { it.id == id && it.state == ChatState.FAILED }.also { if (it) save() } }
        if (!gone) return
        f.refresh()
    }

    private suspend fun deliver(m: Kept): Boolean {
        val c = f.client()
        val circle = c?.circles()?.firstOrNull()
        val at = if (c == null || circle == null) {
            null
        } else {
            val payload = Payloads.chat(m.id, m.text, m.replyTo)
            try {
                c.send(circle, payload, wake = Wake.NOTIFY)?.at
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                f.log("failed", "what" to "sending a message", "error" to describe(e))
                null
            }
        }
        lock.withLock {
            val i = rec.messages.indexOfFirst { it.id == m.id && it.account == m.account }
            if (i >= 0) rec.messages[i] = rec.messages[i].copy(state = if (at != null) ChatState.SENT else ChatState.FAILED, at = at?.toLong() ?: rec.messages[i].at)
            if (at != null) rec.messages.sortBy { it.at }
            rec.seenAt = maxOf(rec.seenAt, at?.toLong() ?: 0)
            save()
        }
        f.log("chat", "state" to if (at != null) "sent" else "failed", "chars" to m.text.length, "reply" to (m.replyTo != null))
        f.refresh()
        return at != null
    }

    /** A message from the family (§8.2 `chat`): kept once, and notified unless the chat is on the screen. */
    internal suspend fun received(d: Delivery) {
        val p = d.payload
        val id = bytesOf(p.string("id"), ID_BYTES) ?: return
        val text = cleanChat(p.string("text")) ?: return
        val replyTo = p.string("reply_to")?.let { bytesOf(it, ID_BYTES) ?: return }
        val from = d.sender.accountId
        val at = d.receivedAt.toLong()
        val mine = from == f.client()?.keys?.accountId
        var ring = true
        val notify = lock.withLock {
            if (rec.messages.any { it.id == id && it.account == from }) return@withLock null
            rec.messages.add(Kept(id, from, text, at, ChatState.SENT, replyTo))
            rec.messages.sortBy { it.at }
            trim()
            if (viewing || mine) rec.seenAt = maxOf(rec.seenAt, at)
            val shown = !viewing && !mine
            // A night's messages that come in one after another ring once for each person who wrote.
            if (shown && !f.fresh(at)) {
                val now = f.host.now().toLong()
                val key = Family.b64(from)
                ring = now - (rec.rang[key] ?: 0) !in 0 until RING_AGAIN_MS
                if (ring) rec.rang[key] = now
            }
            save()
            shown
        } ?: return
        f.log("chat", "state" to "received", "from" to Family.b64(d.sender.id), "chars" to text.length, "reply" to (replyTo != null))
        if (notify) f.notify(AlertKind.CHAT, from, f.nameOrSomeone(from), text, ring)
        f.refresh()
    }

    /** The chat is on the screen, or no longer: while it is, everything counts as read. */
    suspend fun setViewing(on: Boolean) {
        lock.withLock {
            viewing = on
            if (on) {
                rec.seenAt = maxOf(rec.seenAt, rec.messages.lastOrNull()?.at ?: 0)
                save()
            }
        }
        f.refresh()
    }

    /** The messages for the screens, oldest first, and how many from others are unread. */
    internal suspend fun shown(myAccount: Bytes?, nameOf: (Bytes) -> String): Pair<List<ChatMessage>, Int> = lock.withLock {
        val list = rec.messages.map { m ->
            // A reply names a message by its ID alone; the newest one with that ID is the one meant.
            val replied = m.replyTo?.let { r -> rec.messages.lastOrNull { it.id == r } }
            ChatMessage(
                m.id, m.account, nameOf(m.account), m.text, m.at, m.account == myAccount, m.state, m.replyTo,
                replied?.let { nameOf(it.account) }, replied?.text?.let { preview(it) },
            )
        }
        list to rec.messages.count { it.account != myAccount && it.at > rec.seenAt }
    }

    /** Puts right the messages stored ahead of now ([Family.mendTimes]), which would stay below every newer one. */
    internal suspend fun mend(m: Mend) = lock.withLock {
        if (rec.seenAt <= m.now && rec.messages.none { it.at > m.now }) return@withLock
        for (i in rec.messages.indices) rec.messages[i] = rec.messages[i].let { it.copy(at = m.atMost(it.at)) }
        rec.seenAt = m.atMost(rec.seenAt)
        save()
    }

    /** Forgets every message: the phone left the family. */
    internal suspend fun forget() {
        lock.withLock {
            rec = ChatRecords()
            f.host.storage.delete(FILE)
        }
    }

    private fun trim() {
        val now = f.host.now().toLong()
        rec.messages.removeAll { it.state == ChatState.SENT && now - it.at > KEEP_DAYS * 86_400_000L }
        while (rec.messages.size > KEEP) rec.messages.removeAt(0)
    }

    private fun save() = f.host.storage.write(FILE, rec.encode())

    internal data class Kept(val id: Bytes, val account: Bytes, val text: String, val at: Long, val state: ChatState, val replyTo: Bytes?)

    companion object {
        internal const val FILE = "app-chat"

        /** How many messages, and how many days of them, the phone keeps. */
        const val KEEP = 1000
        const val KEEP_DAYS = 90

        /** The longest message, in characters; at four bytes a character, still within §8.1's 4,096-byte strings. */
        const val MAX_CHARS = 1000

        private const val ID_BYTES = 8

        /** Of the messages that come hours late, only the first of one person's rings in this time: they come together. */
        private const val RING_AGAIN_MS = 5 * 60_000L

        /** A message as it is sent and shown: [PlainText.lines], at most [MAX_CHARS] characters; null if nothing is left. */
        fun cleanChat(text: String?): String? = PlainText.lines(text, MAX_CHARS)

        /** The start of a message, on one line, for a reply's quote. */
        fun preview(text: String): String {
            val line = text.replace('\n', ' ')
            return if (line.length <= 80) line else line.take(79).trimEnd() + "…"
        }

        private fun bytesOf(s: String?, size: Int): Bytes? {
            val b = s?.let { Base64Url.decode(it) } ?: return null
            return if (b.size == size) Bytes.of(b) else null
        }
    }
}

internal class ChatRecords {
    val messages = ArrayList<Chat.Kept>()

    /** Messages from others stored by the server at or before this are read. */
    var seenAt = 0L

    /** When a message that came late last rang, for each person who writes. */
    val rang = LinkedHashMap<String, Long>()

    fun encode(): ByteArray = Json.Obj(
        linkedMapOf(
            "v" to Json.Num(1),
            "seen" to Json.Num(seenAt),
            "rang" to Json.Obj(rang.mapValues { Json.Num(it.value) }),
            "messages" to Json.Arr(
                messages.map { m ->
                    Json.Arr(
                        listOf(
                            Json.Str(Family.b64(m.id)),
                            Json.Str(Family.b64(m.account)),
                            Json.Str(m.text),
                            Json.Num(m.at),
                            Json.Str(m.state.name.lowercase()),
                            m.replyTo?.let { Json.Str(Family.b64(it)) } ?: Json.Null,
                        ),
                    )
                },
            ),
        ),
    ).encode()

    companion object {
        fun decode(data: ByteArray?): ChatRecords? {
            val o = data?.let { Json.parseObject(it, Json.Limits.MESSAGE) } ?: return null
            val r = ChatRecords()
            r.seenAt = (o["seen"] as? Json.Num)?.value ?: 0
            (o["rang"] as? Json.Obj)?.fields?.forEach { (k, v) -> (v as? Json.Num)?.let { r.rang[k] = it.value } }
            (o["messages"] as? Json.Arr)?.items?.forEach { j ->
                val a = (j as? Json.Arr)?.items ?: return@forEach
                if (a.size < 6) return@forEach
                fun bytes(x: Json?) = (x as? Json.Str)?.value?.let { Base64Url.decode(it) }?.let { Bytes.of(it) }
                val id = bytes(a[0]) ?: return@forEach
                val account = bytes(a[1]) ?: return@forEach
                val text = (a[2] as? Json.Str)?.value ?: return@forEach
                val at = (a[3] as? Json.Num)?.value ?: return@forEach
                val state = (a[4] as? Json.Str)?.value?.let { s -> ChatState.entries.firstOrNull { it.name.lowercase() == s } } ?: return@forEach
                r.messages.add(Chat.Kept(id, account, text, at, state, bytes(a[5])))
            }
            return r
        }
    }
}
