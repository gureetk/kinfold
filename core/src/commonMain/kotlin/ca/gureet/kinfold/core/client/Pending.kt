// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.envelope.ReplayRecord
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.concat
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll

/*
 * What keeps a message from getting lost, and from being taken twice (PROTOCOL.md §7.6): the
 * records a device hasn't finished with, and the replay record. The server gives each record once,
 * and the cursor moves on past one that couldn't be handled, so that one family's trouble never
 * holds up another's messages. Such a record is kept here and tried again.
 */

/** Which envelope of a circle a record holds: its sender and `seq`, as its header has them (§7.6 step 9). */
internal data class SentAs(val sender: Bytes, val seq: ULong)

internal val EnvelopeHeader.sentAs: SentAs get() = SentAs(sender, seq)

/** Why a record is kept. */
internal enum class Why(val code: Int) {
    /** The log it needs couldn't be fetched (§7.6 steps 5 and 7). */
    LOG(1),

    /** The device's private state is frozen, and the payload needs a role (§7.6 step 15). */
    HELD(2),

    /** It is being handed over, or handing it over failed. */
    HAND_OVER(3),

    /** It carries the account's identity key, which an iPhone's push extension leaves for the app to take ([IdentityVault.IN_THE_APP]). */
    APP(4),
    ;

    companion object {
        fun of(code: Int): Why? = entries.firstOrNull { it.code == code }
    }
}

/** Who is handing a record over, and since when by the wall clock: [by] is one run of one process. */
internal class InHand(val by: Bytes, val at: ULong)

/** A delivery record, `u64 received_at ‖ copy` (API.md §7), that this device hasn't finished with. */
internal class PendingRecord(
    val record: ByteArray,
    val why: Why,
    /** When it was first kept. This and every time here is by the device's own wall clock. */
    val keptAt: ULong,
    /** How often it was tried since, and when last; 0 for one to try at once. */
    val tries: Int = 0,
    val triedAt: ULong = 0UL,
    /** Whether what it waited for has come: for [Why.LOG], a fetch begun since it was kept has worked. */
    val ready: Boolean = false,
    /** When it first passed step 11 of §7.6, whose day is judged by that ever after; null while it hasn't. */
    val passedAt: ULong? = null,
    val inHand: InHand? = null,
) {
    val sentAs: SentAs = Envelope.headerOf(record.copyOfRange(8, record.size)).sentAs

    fun with(
        why: Why = this.why,
        tries: Int = this.tries,
        triedAt: ULong = this.triedAt,
        ready: Boolean = this.ready,
        passedAt: ULong? = this.passedAt,
        inHand: InHand? = this.inHand,
    ) = PendingRecord(record, why, keptAt, tries, triedAt, ready, passedAt, inHand)

    /** Whether another run than [me] has this in hand: for a minute, after which that run counts as gone. */
    fun elsewhere(me: Bytes, now: ULong): Boolean = inHand != null && inHand.by != me && untilOver(inHand.at, IN_HAND_MS, now) > 0

    /** In how many milliseconds this is due to be tried again, 0 for now, or null while only a secret can help it. */
    fun dueIn(me: Bytes, now: ULong): Long? = when {
        elsewhere(me, now) -> untilOver(checkNotNull(inHand).at, IN_HAND_MS, now)
        ready || tries == 0 && why != Why.HELD -> 0
        why == Why.HELD -> null
        else -> untilOver(triedAt, (if (why == Why.LOG) FIRST_LOG_WAIT_MS else FIRST_HAND_OVER_WAIT_MS) shl (tries - 1).coerceIn(0, MAX_DOUBLINGS), now)
    }

    fun encode(): ByteArray = encode {
        u8(VERSION)
        u8(why.code)
        flag(ready)
        u8(tries.coerceAtMost(255))
        u64(keptAt)
        u64(triedAt)
        u64(passedAt ?: 0UL)
        u64(inHand?.at ?: 0UL)
        bytes(inHand?.by ?: NOBODY)
        bytes(record)
    }

    companion object {
        /** A record in hand for longer than this counts as failed: its process was stopped. */
        const val IN_HAND_MS = 60_000L

        /** The wait after the first failure, which doubles with each: about 19 tries in the month an envelope lives, and 16. */
        private const val FIRST_LOG_WAIT_MS = 5_000L
        private const val FIRST_HAND_OVER_WAIT_MS = 60_000L
        private const val MAX_DOUBLINGS = 20

        private const val VERSION = 1
        const val RUN_SIZE = 8
        private val NOBODY = Bytes.of(ByteArray(RUN_SIZE))

        /** How much of [ms] since [at] is still to go. A time ahead of the clock, which was set back since, is over. */
        private fun untilOver(at: ULong, ms: Long, now: ULong): Long = if (at > now || now - at >= ms.toULong()) 0 else ms - (now - at).toLong()

        /** A kept record as [encode] wrote it; null for one that doesn't read, which is left out. */
        fun decode(raw: ByteArray): PendingRecord? = attempt {
            readAll(raw) {
                if (u8() != VERSION) return@readAll null
                val why = Why.of(u8()) ?: return@readAll null
                val ready = flag()
                val tries = u8()
                val keptAt = u64()
                val triedAt = u64()
                val passedAt = u64().takeIf { it != 0UL }
                val at = u64()
                val by = Bytes.of(bytes(RUN_SIZE))
                PendingRecord(bytes(remaining), why, keptAt, tries, triedAt, ready, passedAt, if (by == NOBODY) null else InHand(by, at))
            }
        }.getOrNull()
    }
}

/**
 * A record could be neither handled nor kept, as when the disk is full. The server has it still:
 * the cursor may not move past it, so that it comes again.
 */
internal class NotKeptException(cause: Throwable) : ClientException("a message could be neither handled nor kept", cause)

/** What came of asking to hand a record over. */
internal enum class Taken {
    /** It is this run's to hand over, and marked so. */
    MINE,

    /** The replay record has it. */
    SEEN,

    /** Another process is handing it over. */
    ELSEWHERE,
}

/**
 * The file `pending-<circle>` of each circle, in [storage]. On an iPhone the app and its two push
 * extensions share it, so every change is one step under the file's lock ([Storage.update]), and
 * so is every look at the replay record that a change goes with: two processes that get the same
 * envelope at the same moment hand it over once. Under [Client.lock] like the rest. [me] names
 * this run of this process.
 */
internal class PendingRecords(private val storage: Storage, val me: Bytes) {
    /** In how many milliseconds [k] is due to be tried again here ([PendingRecord.dueIn]), or null if this process can't. */
    fun dueIn(k: PendingRecord, now: ULong): Long? =
        if (k.why == Why.APP && storage.identityVault === IdentityVault.IN_THE_APP) null else k.dueIn(me, now)

    fun of(circleId: Bytes): List<PendingRecord> = decode(storage.read(Names.pending(circleId)))

    fun find(circleId: Bytes, id: SentAs): PendingRecord? = of(circleId).firstOrNull { it.sentAs == id }

    /**
     * Marks [record] as in this run's hands, unless its envelope was handed over before, by this
     * process or by another, or is being handed over by another. It is written down before anything
     * is done with it, so that a process stopped halfway leaves it for the next.
     */
    fun take(circleId: Bytes, id: SentAs, record: ByteArray, now: ULong, replay: Replay): Taken {
        var taken = Taken.MINE
        change(circleId) { all ->
            val mine = all.firstOrNull { it.sentAs == id }
            replay.write(storage, Names.replay(circleId))
            replay.catchUp(storage, Names.replay(circleId))
            when {
                replay.contains(id.sender, id.seq) -> {
                    taken = Taken.SEEN
                    if (mine == null) null else all - mine
                }
                mine?.elsewhere(me, now) == true -> {
                    taken = Taken.ELSEWHERE
                    null
                }
                else -> {
                    val k = mine ?: PendingRecord(record, Why.HAND_OVER, now)
                    put(all, mine, k.with(why = Why.HAND_OVER, ready = false, passedAt = k.passedAt ?: now, inHand = InHand(me, now)))
                }
            }
        }
        return taken
    }

    /** The envelope [h] is of was handed over: its pair joins the replay record, and its record goes. */
    fun done(circleId: Bytes, h: EnvelopeHeader, replay: Replay) = change(circleId) { all ->
        replay.add(h.sender, h.seq, h.sentAt)
        replay.write(storage, Names.replay(circleId))
        val mine = all.firstOrNull { it.sentAs == h.sentAs }
        if (mine == null) null else all - mine
    }

    /**
     * Keeps [record], once for its envelope, to be tried again: now if it wasn't [tried], as when
     * its run was cancelled, and otherwise after a wait that grows. How many records had to go to
     * make room for it.
     */
    fun keep(circleId: Bytes, id: SentAs, record: ByteArray, why: Why, now: ULong, tried: Boolean = true, passedAt: ULong? = null): Int {
        var dropped = 0
        change(circleId) { all ->
            val mine = all.firstOrNull { it.sentAs == id }
            val k = mine ?: PendingRecord(record, why, now)
            val next = k.with(
                why = why,
                tries = if (tried) k.tries + 1 else k.tries,
                triedAt = if (tried) now else 0UL,
                ready = false,
                passedAt = k.passedAt ?: passedAt,
                inHand = null,
            )
            val kept = put(all, mine, next)
            within(kept).also { dropped = kept.size - it.size }
        }
        return dropped
    }

    /** Nothing more is to be done with the envelope [id]. */
    fun drop(circleId: Bytes, id: SentAs) = change(circleId) { all -> all.filter { it.sentAs != id }.takeIf { it.size < all.size } }

    /** What the records of [circleId] that [which] picks waited for has come: they are due at once. Whether there are any. */
    fun ready(circleId: Bytes, which: (PendingRecord) -> Boolean): Boolean {
        var any = false
        change(circleId) { all ->
            any = all.any { which(it) }
            if (any) all.map { if (which(it)) it.with(ready = true) else it } else null
        }
        return any
    }

    /** The log couldn't be fetched again, for all of [circleId]'s records that wait for it. */
    fun logFailed(circleId: Bytes, now: ULong) = change(circleId) { all ->
        fun waits(k: PendingRecord) = k.why == Why.LOG && !k.ready
        if (all.any { waits(it) }) all.map { if (waits(it)) it.with(tries = it.tries + 1, triedAt = now) else it } else null
    }

    /** [all] with [next] in [mine]'s place, or at the end, where the newest stand. */
    private fun put(all: List<PendingRecord>, mine: PendingRecord?, next: PendingRecord): List<PendingRecord> =
        if (mine == null) all + next else all.map { if (it === mine) next else it }

    private fun change(circleId: Bytes, how: (List<PendingRecord>) -> List<PendingRecord>?) = storage.update(Names.pending(circleId)) { raw ->
        how(decode(raw))?.let { all -> frames(*all.map { it.encode() }.toTypedArray()) }
    }

    private fun decode(raw: ByteArray?): List<PendingRecord> = raw?.let { framesLenient(it) }?.mapNotNull { PendingRecord.decode(it) } ?: emptyList()

    companion object {
        /** The most records kept for a circle, and for one sending device in it, which so can't push out the others'. */
        const val MAX_RECORDS = 512
        const val MAX_OF_SENDER = 64

        /** The most bytes of them: an iPhone's extension has little memory, and reads the file whole. */
        const val MAX_BYTES = 2 shl 20
        const val MAX_BYTES_OF_SENDER = 512 shl 10

        /** [all] within the limits, the oldest going first. One in hand counts for nothing: it goes, or is kept, in a moment. */
        fun within(all: List<PendingRecord>): List<PendingRecord> {
            class Sum(var records: Int = 0, var bytes: Int = 0)

            val total = Sum()
            val bySender = HashMap<Bytes, Sum>()
            val kept = HashSet<SentAs>()
            for (k in all.asReversed()) {
                if (k.inHand != null) {
                    kept.add(k.sentAs)
                    continue
                }
                val of = bySender.getOrPut(k.sentAs.sender) { Sum() }
                val n = k.record.size
                if (of.records >= MAX_OF_SENDER || of.bytes + n > MAX_BYTES_OF_SENDER || total.records >= MAX_RECORDS || total.bytes + n > MAX_BYTES) continue
                for (s in listOf(of, total)) {
                    s.records++
                    s.bytes += n
                }
                kept.add(k.sentAs)
            }
            return all.filter { it.sentAs in kept }
        }
    }
}

/**
 * The replay record of §7.6 step 9 for one circle: every pair in memory, and its file, to which
 * any process of the device adds. A pair joins it once its envelope was handed over.
 */
internal class Replay : ReplayRecord {
    private val seen = HashMap<SentAs, ULong>()

    /** Pairs the file lacks yet. */
    private val unwritten = ArrayList<ByteArray>()

    /** How much of the file is in [seen], and the last entry of that. */
    private var known = 0
    private var last: ByteArray? = null

    override fun contains(sender: Bytes, seq: ULong): Boolean = SentAs(sender, seq) in seen

    override fun add(sender: Bytes, seq: ULong, sentAt: ULong) {
        seen[SentAs(sender, seq)] = sentAt
        unwritten.add(
            encode {
                bytes(sender)
                u64(seq)
                u64(sentAt)
            },
        )
    }

    /** Adds to the file what it lacks. */
    fun write(storage: Storage, name: String) {
        if (unwritten.isEmpty()) return
        storage.append(name, concat(*unwritten.toTypedArray()))
        unwritten.clear()
    }

    /**
     * Takes in what the file has gained, from this process or another. The file only grows, but
     * for the process that starts and leaves out the oldest pairs ([load]): then the last entry
     * known isn't where it was, since no pair is there twice, and the file is read from its start.
     */
    fun catchUp(storage: Storage, name: String) {
        val from = last
        if (from != null) {
            val gained = storage.readFrom(name, known - ENTRY)
            if (gained != null && gained.size >= ENTRY && gained.copyOf(ENTRY).contentEquals(from)) {
                if (gained.size >= 2 * ENTRY) take(gained, known - ENTRY)
                return
            }
        }
        known = 0
        last = null
        storage.read(name)?.let { take(it, 0) }
    }

    /** Takes in the whole entries of [data], which stands at [at] in the file. */
    private fun take(data: ByteArray, at: Int) {
        val n = data.size / ENTRY
        for (i in 0 until n) read(data.copyOfRange(i * ENTRY, (i + 1) * ENTRY))
        if (n == 0) return
        known = at + n * ENTRY
        last = data.copyOfRange((n - 1) * ENTRY, n * ENTRY)
    }

    private fun read(entry: ByteArray) = readAll(entry) { seen[SentAs(Bytes.of(bytes(16)), u64())] = u64() }

    /**
     * Reads the file at a start, and writes it again without the pairs that needn't be kept at the
     * highest time [now] (§8.4): an envelope as old as theirs would be `expired`.
     */
    fun load(storage: Storage, name: String, now: ULong) {
        prune(storage, name, now)
        catchUp(storage, name)
    }

    companion object {
        /** An entry of the file: `sender ‖ u64 seq ‖ u64 sent_at`. */
        const val ENTRY = 32

        /** 32 days: a little longer than step 8 lets an envelope through. */
        private const val KEEP_MS: ULong = 2_764_800_000UL

        /** Leaves out of the file [name] the pairs that needn't be kept at [now]. Whether any is left. */
        fun prune(storage: Storage, name: String, now: ULong): Boolean {
            var left = false
            storage.update(name) { raw ->
                val all = (0 until (raw?.size ?: 0) / ENTRY).map { checkNotNull(raw).copyOfRange(it * ENTRY, (it + 1) * ENTRY) }
                val kept = all.filter { e ->
                    val sentAt = readAll(e.copyOfRange(ENTRY - 8, ENTRY)) { u64() }
                    sentAt > now || now - sentAt < KEEP_MS
                }
                left = kept.isNotEmpty()
                if (raw == null || kept.size * ENTRY == raw.size) null else concat(*kept.toTypedArray())
            }
            return left
        }
    }
}
