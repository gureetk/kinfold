// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode

/** One position in someone's history: when, by their phone's trusted time; where; how precisely; and whether it was approximate (§8.3). */
data class Point(val ts: Long, val latE7: Long, val lonE7: Long, val accM: Long, val approx: Boolean)

/**
 * The positions this phone has seen, its own and the family's, kept on the phone only and for a
 * number of days (1 to 30). The server keeps no history: each envelope goes once its time to live
 * ends, so what a phone missed while it was off stays missing.
 *
 * Each person's day, by UTC, is one file, `app-hist-<account>-<day>`, with the account ID in
 * lower-case hex so that the name is one every platform's storage takes, sealed like the phone's
 * other records; `app-hist` lists them. A day is written whole, at most every half minute while
 * points come in, and merged with what the file holds first, so that points an iPhone's app
 * extension added in between are kept. A day stays in memory while points are added to it or
 * looked at, and for [IDLE_MS] after.
 */
class History internal constructor(private val storage: Storage, private val files: KeptFiles, private val now: () -> Long) {
    constructor(storage: Storage, now: () -> Long) : this(storage, KeptFiles(storage), now)

    /** Whether the list of the day files was lost, and they are still to be looked for ([findLost]). */
    private var lost = false

    /** Day files read so far, by name, oldest point first; and those with points not yet written. */
    private val days = HashMap<String, MutableList<Point>>()

    /** When each of [days] was last used. */
    private val usedAt = HashMap<String, Long>()
    private val dirty = HashSet<String>()
    private var dirtySince = 0L

    /** The names of the day files, as `app-hist` lists them; null until read. */
    private var index: MutableSet<String>? = null

    /** The lock on the index stands for the day files too: each is written only under it, merged with what it holds. */
    private val lock = RecordLock(storage, INDEX) { index = null }

    /**
     * Adds [points] to [account]'s history. A point already there, at the same time, stays as it
     * was; a point from the future or from before the longest history is dropped.
     */
    suspend fun add(account: String, points: List<Point>) {
        if (points.isEmpty()) return
        val t = now()
        lock.withLock {
            for (p in points) {
                if (p.ts > t + FUTURE_MS || p.ts < t - MAX_DAYS * DAY_MS) continue
                val name = nameOf(account, p.ts / DAY_MS)
                val day = dayOf(name)
                if (day.size >= MAX_PER_DAY) continue
                if (insert(day, p)) {
                    dirty.add(name)
                    if (indexed().add(name)) writeIndex()
                }
            }
            if (dirty.isEmpty()) return@withLock
            if (dirtySince == 0L) dirtySince = t
            if (t - dirtySince >= SAVE_EVERY_MS) save()
        }
    }

    /** [account]'s points from [from] up to, not including, [to], oldest first. */
    suspend fun points(account: String, from: Long, to: Long): List<Point> = lock.withLock {
        if (to <= from) return@withLock emptyList()
        val first = maxOf(from, 0) / DAY_MS
        val last = (to - 1) / DAY_MS
        val out = ArrayList<Point>()
        for (d in daysOf(account).filter { it in first..last }) {
            dayOf(nameOf(account, d)).filterTo(out) { it.ts in from until to }
        }
        out
    }

    /** The UTC days, as day numbers since 1970, on which [account] has points. */
    suspend fun daysWith(account: String): List<Long> = lock.withLock { daysOf(account) }

    private fun daysOf(account: String): List<Long> {
        val prefix = "$PREFIX$account-"
        return indexed().filter { it.startsWith(prefix) }.mapNotNull { it.removePrefix(prefix).toLongOrNull() }.sorted()
    }

    /**
     * Forgets the days before the last [keepDays] of each person: [keepDays] gives a person's
     * number of days, 0 to forget them all. The day the limit falls in stays whole, so readers
     * leave out its earlier points themselves. Returns how many day files went.
     */
    suspend fun prune(keepDays: (String) -> Int): Int = lock.withLock {
        val t = now()
        var gone = 0
        for (name in indexed().toList()) {
            val (account, day) = split(name) ?: continue
            val keep = keepDays(account).coerceIn(0, MAX_DAYS)
            if (keep > 0 && day >= (t - keep * DAY_MS) / DAY_MS) continue
            storage.delete(name)
            days.remove(name)
            usedAt.remove(name)
            dirty.remove(name)
            indexed().remove(name)
            gone++
        }
        if (gone > 0) writeIndex()
        gone
    }

    /**
     * After the list of the day files was lost, puts those of [accounts] back into it. Without that
     * they would stay on the phone for good, as [prune] goes by the list.
     */
    suspend fun findLost(accounts: Collection<String>) = lock.withLock {
        val listed = indexed()
        if (!lost) return@withLock
        lost = false
        val today = now() / DAY_MS
        for (account in accounts) {
            (today - MAX_DAYS..today + 1).map { nameOf(account, it) }.filterTo(listed) { read(it).isNotEmpty() }
        }
        writeIndex()
    }

    /** Forgets all of [account]'s history. */
    suspend fun forget(account: String) = prune { if (it == account) 0 else MAX_DAYS }

    /** The clock was set back to [m]'s: writes what is waiting, which its times would put off ([Family.mendTimes]). */
    internal suspend fun mend(m: Mend) = lock.withLock { if (dirtySince > m.now) save() }

    /** Writes what is waiting. */
    suspend fun flush() = lock.withLock { save() }

    /** Drops what was read, after another process that shares the files wrote them. Waiting points are written first. */
    suspend fun reload() = lock.withLock {
        save()
        days.clear()
        usedAt.clear()
        index = null
    }

    private fun save() {
        for (name in dirty) {
            // Another process may have added points since this one read the file: keep them too.
            val mine = days[name] ?: continue
            val merged = read(name).toMutableList()
            for (p in mine) insert(merged, p)
            storage.write(name, encodeDay(merged))
            days[name] = merged
        }
        dirty.clear()
        dirtySince = 0
        val t = now()
        val idle = usedAt.filterValues { t - it !in 0 until IDLE_MS }.keys
        days.keys.removeAll(idle)
        usedAt.keys.removeAll(idle)
    }

    private fun dayOf(name: String): MutableList<Point> {
        usedAt[name] = now()
        return days.getOrPut(name) { read(name).toMutableList() }
    }

    private fun read(name: String): List<Point> = files.read(name, aside = INDEX + KeptFiles.ASIDE) { decodeDay(it) } ?: emptyList()

    private fun indexed(): MutableSet<String> = index ?: run {
        val names = files.read(INDEX, lost = { lost = true }) { data -> data.decodeToString().split('\n').filter { split(it) != null }.takeIf { it.isNotEmpty() || data.isEmpty() } }
        names.orEmpty().toMutableSet().also { index = it }
    }

    private fun writeIndex() = storage.write(INDEX, indexed().sorted().joinToString("\n").encodeToByteArray())

    companion object {
        const val DAY_MS = 86_400_000L

        /** The most days a history keeps, and the default (PROTOCOL.md §5.5). */
        const val MAX_DAYS = 30
        const val DEFAULT_DAYS = 7

        /** The index of the day files. */
        const val INDEX = "app-hist"
        private const val PREFIX = "app-hist-"

        /** A day holds at most this many points of one person: one every 8.6 seconds. */
        const val MAX_PER_DAY = 10_000

        internal const val SAVE_EVERY_MS = 30_000L
        internal const val IDLE_MS = 15 * 60_000L
        private const val FUTURE_MS = 10 * 60_000L
        private const val VERSION = 1
        private const val POINT_SIZE = 21

        /** An account as the history names it: its ID in lower-case hex. */
        private val ACCOUNT = Regex("([0-9a-f]{2}){1,32}")

        fun nameOf(account: String, day: Long): String {
            require(ACCOUNT.matches(account)) { "a history account is its ID in lower-case hex" }
            return "$PREFIX$account-$day"
        }

        private fun split(name: String): Pair<String, Long>? {
            if (!name.startsWith(PREFIX)) return null
            val rest = name.removePrefix(PREFIX)
            val dash = rest.lastIndexOf('-')
            if (dash <= 0) return null
            val day = rest.substring(dash + 1).toLongOrNull() ?: return null
            val account = rest.substring(0, dash)
            if (!ACCOUNT.matches(account)) return null
            return account to day
        }

        /** Inserts [p] in time order; false if a point at that time is there already. */
        private fun insert(day: MutableList<Point>, p: Point): Boolean {
            if (day.isEmpty() || day.last().ts < p.ts) {
                day.add(p)
                return true
            }
            val i = day.binarySearch { it.ts.compareTo(p.ts) }
            if (i >= 0) return false
            day.add(-i - 1, p)
            return true
        }

        /** `u8 version ‖ (u64 ts ‖ u32 lat ‖ u32 lon ‖ u32 acc ‖ u8 flags)*`, latitude and longitude as two's complement. */
        internal fun encodeDay(points: List<Point>): ByteArray = encode {
            u8(VERSION)
            for (p in points) {
                u64(p.ts.toULong())
                u32(p.latE7 and 0xffffffffL)
                u32(p.lonE7 and 0xffffffffL)
                u32(p.accM.coerceIn(0, 0xffffffffL))
                u8(if (p.approx) 1 else 0)
            }
        }

        /** The points of a day file; a damaged end, as a crash may leave, is dropped. */
        internal fun decodeDay(data: ByteArray): List<Point>? {
            if (data.isEmpty() || data[0].toInt() != VERSION) return null
            val r = Reader(data)
            val out = ArrayList<Point>()
            try {
                r.u8()
                while (r.remaining >= POINT_SIZE) {
                    val ts = r.u64().toLong()
                    val lat = r.u32().toInt().toLong()
                    val lon = r.u32().toInt().toLong()
                    val acc = r.u32()
                    val flags = r.u8()
                    out.add(Point(ts, lat, lon, acc, flags and 1 != 0))
                }
            } catch (_: ProtocolException) {
            }
            return out.sortedBy { it.ts }.distinctBy { it.ts }
        }
    }
}
