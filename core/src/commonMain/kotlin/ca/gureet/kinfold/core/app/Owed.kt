// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.Wake
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/**
 * What this phone still has to tell its family, because they would go on believing what is no
 * longer so: that an SOS or a safe walk ended, or that its person turned sharing off. Such a
 * message isn't sent once and hoped for. It is kept, over a restart too, until the server has it,
 * and goes in the order it came up: at once, whenever the phone reaches its server again, at its
 * upkeep, with a heartbeat, and when it looks at its deadlines ([send]).
 *
 * One item takes the place of another with the same [Item.key], since only the newest of those
 * still says anything. An item goes when the server says no to it as it is, and once it is of no
 * use any more ([Item.lapsesAt]).
 */
class Owed internal constructor(private val f: Family) {
    /**
     * One message owed: its [payload], which keeps the time of what it tells of however late it
     * goes; whether it wakes phones; [since] when it is owed, and [from] when it may go, both by
     * trusted time; and when it has nothing left to say, if ever.
     */
    internal class Item(val key: String, val payload: Json.Obj, val wake: Boolean, val since: Long, val lapsesAt: Long? = null, val from: Long = since) {
        fun at(from: Long) = Item(key, payload, wake, since, lapsesAt, from)

        fun encode(): Json = Json.Obj(
            buildMap {
                put("key", Json.Str(key))
                put("payload", payload)
                put("wake", Json.Bool(wake))
                put("since", Json.Num(since))
                put("from", Json.Num(from))
                lapsesAt?.let { put("lapses", Json.Num(it)) }
            },
        )

        companion object {
            fun decode(j: Json): Item? {
                val o = j as? Json.Obj ?: return null
                val since = o.long("since") ?: return null
                return Item(
                    o.string("key") ?: return null, o["payload"] as? Json.Obj ?: return null, (o["wake"] as? Json.Bool)?.value == true, since,
                    o.long("lapses"), o.long("from") ?: since,
                )
            }
        }
    }

    /** Oldest first. Replaced and never changed, so that it can be looked at without the lock. */
    @Volatile
    private var items: List<Item> = emptyList()
    private val lock = f.records(FILE) { items = decode(f.host.storage.read(FILE)) }

    /** Held while something is on its way, so that nothing goes twice at once or out of order. */
    private val sending = Mutex()

    /** Until when the server wants no more, by trusted time, and the job that goes on then. */
    @Volatile
    private var waitUntil = 0L

    @Volatile
    private var later: Job? = null

    /** Whether the family still has to hear that this phone's SOS ended: until then the app keeps going, as it does for the SOS. */
    val sosEnd: Boolean get() = owes(SOS)

    /** Whether the family hasn't been told of [key] yet. */
    internal fun owes(key: String): Boolean = items.any { it.key == key }

    /** Owes [item], in place of one with the same key. */
    internal suspend fun add(item: Item) = change { all -> all.filter { it.key != item.key } + item }

    /** Owes no longer what [which] says, as when something newer has told the family more. */
    internal suspend fun drop(which: (String) -> Boolean) = change { all -> all.filterNot { which(it.key) } }

    /**
     * Sends something with [block] that leaves the family believing what this phone doesn't show
     * if only the answer to it gets lost: [undo] is what puts that right. It is owed from before
     * [block] runs, so that an app that is stopped in the middle still sends it later. It goes at
     * once when the server may have the message though [block] failed ([Family.Tried.maybe]), and
     * is forgotten otherwise.
     */
    internal suspend fun unless(undo: List<Item>, block: suspend () -> Family.Tried): Family.Tried {
        val keys = undo.map { it.key }.toSet()
        var before = emptyList<Item>()
        change { all ->
            before = all.filter { it.key in keys }
            all.filter { it.key !in keys } + undo.map { it.at(f.host.now().toLong() + CUT_SHORT_MS) }
        }
        val tried = block()
        change { all ->
            when {
                tried.sent -> all.filter { it.key !in keys }
                tried.maybe -> all.map { if (it.key in keys) it.at(it.since) else it }
                else -> all.filter { it.key !in keys } + before
            }
        }
        if (tried.maybe) f.background.launch { f.attempt("putting a message right") { send() } }
        return tried
    }

    /**
     * Sends what is owed, oldest first, until one doesn't go. [now] is for what the person does this
     * moment, which waits for what is under way and tries even if the server wanted no more before.
     */
    suspend fun send(now: Boolean = false) {
        if (now) {
            sending.withLock { sendAll(patient = false) }
        } else if (sending.tryLock()) {
            try {
                sendAll(patient = true)
            } finally {
                sending.unlock()
            }
        }
    }

    /** [send], but waits for what is under way, so that a phone about to close its connection doesn't cut it off. */
    internal suspend fun finish() = sending.withLock { sendAll(patient = true) }

    private suspend fun sendAll(patient: Boolean) {
        val c = f.client() ?: return
        if (f.joining) return
        val id = c.circles().firstOrNull() ?: return
        while (true) {
            val t = f.host.now().toLong()
            // A wait longer than any the server asks for is from before the clock was set back.
            if (patient && waitUntil - t in 1..LONGEST_WAIT_MS) return
            var lapsed = emptyList<Item>()
            val item = lock.withLock {
                lapsed = items.filter { it.lapsesAt != null && t >= it.lapsesAt }
                if (lapsed.isNotEmpty()) keep(items - lapsed)
                items.firstOrNull { it.from <= t }
            }
            if (lapsed.any { it.key == SOS }) f.refresh()
            if (item == null || !sendOne(c, id, item)) return
        }
    }

    /** Whether the next may go: [item] went, or needn't. */
    private suspend fun sendOne(c: Client, id: Bytes, item: Item): Boolean {
        try {
            if (item.key == SOS && f.sosOvertaken(c, id, item.since)) {
                f.log("owed", "state" to "overtaken", "key" to item.key)
            } else {
                // Asked as it is sealed: what was dropped meanwhile, as by a new SOS, no longer goes.
                c.send(id, item.payload, wake = if (item.wake) Wake.NOTIFY else null, still = { item in items })
                if (item !in items) return true
                f.log("owed", "state" to "sent", "key" to item.key, "after_ms" to f.host.now().toLong() - item.since)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            f.log("owed", "state" to "failed", "key" to item.key, "error" to describe(e))
            if (!f.saysNever(e)) {
                if (e is ApiException && e.status == 429) again(e.retryAfterS)
                return false
            }
        }
        change { all -> all.filter { it !== item } }
        if (item.key == SOS) f.refresh()
        return true
    }

    /** Goes on once the server takes more, in [afterS] seconds as it said. */
    private fun again(afterS: Long?) {
        val ms = ((afterS ?: 60L) * 1000).coerceIn(1_000L, LONGEST_WAIT_MS)
        waitUntil = f.host.now().toLong() + ms
        if (later?.isActive == true) return
        later = f.background.launch {
            delay(ms + 100)
            f.attempt("sending what is owed") { send() }
        }
    }

    /** Puts right what lies ahead of now ([Family.mendTimes]). */
    internal suspend fun mend(m: Mend) = change { all ->
        if (all.none { it.since > m.now }) return@change all
        all.map { i ->
            val back = (i.since - m.now).coerceAtLeast(0)
            Item(i.key, m.payload(i.payload), i.wake, i.since - back, i.lapsesAt?.let { it - back }, i.from - back)
        }
    }

    /** Owes nothing any more: the phone left the family. */
    internal suspend fun forget() = change { emptyList() }

    private suspend fun change(to: (List<Item>) -> List<Item>) = lock.withLock {
        val next = to(items)
        if (next != items) keep(next)
    }

    private fun keep(next: List<Item>) {
        items = next
        f.host.storage.write(FILE, Json.Arr(next.map { it.encode() }).encode())
    }

    companion object {
        const val FILE = "app-owed"

        /** The end of this phone's SOS (§8.2). */
        internal const val SOS = "sos-end"

        /** That the person turned sharing off, or on again (§8.2 `stopped`, `resume`). */
        internal const val SHARING = "sharing"

        /** How long after a message that never came back what puts it right goes by itself: well past the time an upload may take. */
        private const val CUT_SHORT_MS = 2 * 60_000L

        /** The server's limits are for an hour at most (API.md §3). */
        private const val LONGEST_WAIT_MS = 3_600_000L

        private fun decode(data: ByteArray?): List<Item> =
            data?.let { Json.parseArray(it, Json.Limits.MESSAGE) }?.items?.mapNotNull { Item.decode(it) } ?: emptyList()
    }
}
