// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.objects.Accepted
import ca.gureet.kinfold.core.objects.ObjectReceipt
import ca.gureet.kinfold.core.objects.StoredObject
import ca.gureet.kinfold.core.objects.StoredObjects
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.malformed
import ca.gureet.kinfold.core.wire.readAll
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.random.Random

/**
 * The revision of a stored object (PROTOCOL.md §8.7) that this device last accepted: a place, or a
 * place's deletion. [author] is the device that wrote it, and [authorAccount] that device's account.
 */
class StoredItem internal constructor(
    val circleId: Bytes,
    val objectId: Bytes,
    val rev: ULong,
    val author: Bytes,
    val authorAccount: Bytes,
    val payload: Json.Obj,
) {
    /** The payload's type, such as `place`. */
    val type: String get() = payload.string("t") ?: ""

    /** Whether this revision deletes the item: `del: true`, for a place (§8.2). */
    val deleted: Boolean get() = isDeletion(payload)
}

/** The objects of [circleId] this device holds, deletions included; only those of [type] if it is given. */
suspend fun Client.storedObjects(circleId: Bytes, type: String? = null): List<StoredItem> = lock.withLock {
    if (liveState(circleId) == null) return emptyList()
    objectsView(circleId).accepted.values.map { it.item }.filter { type == null || it.type == type }
}

/** The revision of [objectId] this device holds, or null. */
suspend fun Client.storedObject(circleId: Bytes, objectId: Bytes): StoredItem? = lock.withLock {
    if (liveState(circleId) == null) return null
    objectsView(circleId).accepted[objectId]?.item
}

/**
 * Writes [payload], the payload of an object type such as `place` (§8.2), as the next revision of
 * the object it belongs at: a new object, a change, or a deletion. When another device's revision
 * reached the server first, [payload] goes on top of it, unless that revision deleted the object and
 * this one doesn't: then nothing is written, and the result is null. The revision as stored.
 *
 * Only a phone or tablet in the circle writes, and not while a rekey is pending (§8.7). After a
 * lost reply the same bytes go again with the next [syncObjects].
 */
suspend fun Client.writeObject(circleId: Bytes, payload: Json.Obj): StoredItem? {
    val objectId = requireNotNull(StoredObjects.objectIdOf(p, payload)) { "not the payload of an object type" }
    return writeObject(circleId, objectId) { held -> if (held?.deleted == true && !isDeletion(payload)) null else payload }
}

/**
 * Writes the revision of [objectId] that [change] makes from the revision this device holds (null
 * when it holds none), or nothing when [change] returns null. [change] runs again on a newer
 * revision when another device's reached the server first, as for a log append (§6.7).
 */
suspend fun Client.writeObject(circleId: Bytes, objectId: Bytes, change: suspend (StoredItem?) -> Json.Obj?): StoredItem? =
    write(circleId, objectId, rewrite = false, repair = false, change = change)

/**
 * Lists the objects of [circleId] that changed since the last listing and takes each as §8.7 asks:
 * shown once it passes every check, held while it waits for an epoch secret, refused otherwise,
 * and put back over when this device holds a good revision of it. First sends again any revision
 * whose answer was lost; while the server is in repair mode, then posts what it lacks
 * ([repairObjects]). How many objects changed here.
 */
suspend fun Client.syncObjects(circleId: Bytes): Int = objectsListing.withLock {
    if (heldSeq(circleId) == null) throw ClientException("this device isn't a member of the circle")
    flushOutgoing(circleId)
    var changed = 0
    var restarted = false
    var pages = 0
    while (true) {
        val since = lock.withLock { objectsView(circleId).cursor }
        val page = try {
            authed { api.objects(circleId, since) }
        } catch (e: ApiException) {
            // A cursor the server doesn't know: list everything again, which takes nothing twice.
            if (e.status != 400 || since == null || restarted) throw e
            restarted = true
            lock.withLock { setCursor(circleId, null) }
            continue
        }
        for (raw in page.objects) {
            attempt { if (fromServer(circleId, raw)) changed++ }.exceptionOrNull()?.let { listener.failed("taking a stored object", it) }
        }
        page.cursor?.let { c -> lock.withLock { setCursor(circleId, c) } }
        // A server that says "more" with nothing new and the same cursor, or without end, is not asked again.
        if (!page.more || page.cursor == null || (page.objects.isEmpty() && page.cursor == since) || ++pages >= Client.MAX_LIST_PAGES) break
    }
    if (discovery?.repair == true) repairLocked(circleId)
    changed
}

/**
 * After the server was restored from a backup, while it is in repair mode (§8.7): lists every
 * object it serves, and posts on the repair path each revision this device holds that is newer
 * than the server's, or that the server lacks. Where the revision's author is no longer in the
 * circle, this device writes its payload again instead. How many it posted.
 */
suspend fun Client.repairObjects(circleId: Bytes): Int = objectsListing.withLock { repairLocked(circleId) }

// ---- what the client keeps ----

/** A circle's stored objects as this device keeps them (§8.7). Under the client's lock. */
internal class ObjectsView {
    /** Where the last listing ended (API.md §17); null before the first. */
    var cursor: String? = null

    /** The revision of each object this device last accepted, with its bytes, by object ID. */
    val accepted = LinkedHashMap<Bytes, KeptObject>()

    /** Records in storage, which keeps each accepted revision until the file is written again whole. */
    var records = 0

    /** The bytes of the records file this view accounts for: if the file holds more, another process added them. */
    var known = 0

    /** A sum of those [known] bytes ([fnv]), so that a file another process wrote again to the same length isn't taken for them. */
    var knownSum = FNV_START

    /**
     * Records that didn't open at load, as when an epoch secret is missing, by object: the highest
     * revision of each above the one accepted. They stay in the file through a compaction, and
     * no older revision of the object is accepted.
     */
    val unopened = LinkedHashMap<Bytes, Unopened>()

    /** For each object, the highest revision waiting for an epoch secret or for the private state. */
    val held = LinkedHashMap<Bytes, ByteArray>()

    /** Revisions this device signed and sent, until the server answers: after a lost reply, the same bytes go again. */
    val outgoing = LinkedHashMap<Bytes, OutgoingObject>()

    /**
     * The bytes of [outgoing] revisions whose write is waiting for the server's answer now, which
     * [flushOutgoing] leaves to that write. Kept in memory only: after a restart, none is waiting.
     */
    val sending = ArrayList<ByteArray>()

    /** Objects to put back, each with the device whose revision it replaces while that device is in the circle. */
    val rewrite = LinkedHashMap<Bytes, Bytes?>()

    /** Whether putting them back waits to run in the background. */
    var rewriteQueued = false
}

internal class KeptObject(val raw: ByteArray, val item: StoredItem)

/** A record of the objects file that didn't open: its object's [rev] and the object's bytes, [raw], in the file's [record]. */
internal class Unopened(val rev: ULong, val raw: ByteArray, val record: ByteArray)

internal class OutgoingObject(val raw: ByteArray, val payload: Json.Obj, val rewrite: Boolean)

internal fun isDeletion(payload: Json.Obj): Boolean = (payload["del"] as? Json.Bool)?.value == true

/** [circleId]'s objects, read from storage when first needed. Under [Client.lock], for a circle the device is in. */
internal suspend fun Client.objectsView(circleId: Bytes): ObjectsView = objectViews.getOrPut(circleId) { loadObjects(circleId) }

private suspend fun Client.loadObjects(circleId: Bytes): ObjectsView {
    val v = ObjectsView()
    val data = storageRead(Names.objects(circleId)) ?: ByteArray(0)
    val records = framesLenient(data)
    val secrets = liveSecrets(circleId)
    for (record in records) {
        val k = attempt { decodeKept(circleId, record, secrets) }.getOrNull()
        if (k == null) {
            val raw = attempt { readAll(record) { bytes(16); vec32() } }.getOrNull() ?: continue
            val o = attempt { StoredObject.parse(raw) }.getOrNull() ?: continue
            if ((v.unopened[o.objectId]?.rev ?: 0UL) <= o.rev) v.unopened[o.objectId] = Unopened(o.rev, raw, record)
            continue
        }
        val prev = v.accepted[k.item.objectId]
        if (prev == null || k.item.rev > prev.item.rev) v.accepted[k.item.objectId] = k
    }
    v.unopened.entries.removeAll { (id, u) -> (v.accepted[id]?.item?.rev ?: 0UL) >= u.rev }
    v.records = records.size
    v.known = data.size
    v.knownSum = fnv(data)
    // Bytes a crash cut short go too, before anything is added behind them.
    if (v.records > 2 * (v.accepted.size + v.unopened.size) + COMPACT_SLACK || records.sumOf { 4 + it.size } != data.size) compact(circleId, v, data)
    // A state that doesn't read is dropped: the next listing starts again from the top, and
    // what it lists comes again; only an unanswered write is lost.
    attempt { storageRead(Names.objectState(circleId)) }.getOrNull()?.let { data -> attempt { readState(v, data) } }
    // What didn't open comes again only with a listing from the top.
    if (v.unopened.isNotEmpty()) v.cursor = null
    return v
}

/**
 * A kept revision: the author's account and the revision as it came, still sealed, so that the
 * file holds no place in the clear. Its payload is opened again with the epoch secret, which is
 * kept sealed. One that doesn't open is left out, and comes again with the next listing.
 */
private suspend fun Client.decodeKept(circleId: Bytes, record: ByteArray, secrets: Map<Long, ByteArray>): KeptObject {
    val (account, raw) = readAll(record) { Bytes.of(bytes(16)) to vec32() }
    val o = StoredObject.parse(raw)
    val secret = secrets[o.epoch] ?: malformed()
    val payload = StoredObjects.payloadOf(p, o, secret) ?: malformed()
    return KeptObject(raw, StoredItem(circleId, o.objectId, o.rev, o.author, account, payload))
}

private fun encodeKept(k: KeptObject): ByteArray = encode {
    bytes(k.item.authorAccount)
    vec32(k.raw)
}

/**
 * Writes the accepted revisions again, one record each, when the file still holds what this view
 * accounts for: [read], if given, or [ObjectsView.known] bytes. What another process added since
 * stays behind them; a file that changed otherwise is left for the next load.
 */
private fun Client.compact(circleId: Bytes, v: ObjectsView, read: ByteArray? = null) {
    val whole = frames(*(v.accepted.values.map { encodeKept(it) } + v.unopened.values.map { it.record }).toTypedArray())
    var done = false
    storageUpdate(Names.objects(circleId)) { now ->
        val bytes = now ?: ByteArray(0)
        val ours = if (read != null) {
            bytes.size >= read.size && bytes.copyOfRange(0, read.size).contentEquals(read)
        } else {
            bytes.size >= v.known && fnv(bytes, v.known) == v.knownSum
        }
        if (!ours) return@storageUpdate null
        done = true
        whole + bytes.copyOfRange(read?.size ?: v.known, bytes.size)
    }
    if (done) {
        v.records = v.accepted.size + v.unopened.size
        v.known = whole.size
        v.knownSum = fnv(whole)
    }
}

private const val FNV_START = -0x340d631b7bdddcdbL // 0xcbf29ce484222325
private const val FNV_PRIME = 0x100000001b3L

/** FNV-1a over the first [size] bytes of [data], from [h]: not for security, only to notice a file that changed. */
private fun fnv(data: ByteArray, size: Int = data.size, h: Long = FNV_START): Long {
    var x = h
    for (i in 0 until size) x = (x xor (data[i].toLong() and 0xff)) * FNV_PRIME
    return x
}

private fun readState(v: ObjectsView, data: ByteArray) {
    var cursor: String? = null
    val held = ArrayList<ByteArray>()
    val outgoing = ArrayList<OutgoingObject>()
    val rewrite = ArrayList<Pair<Bytes, Bytes?>>()
    readAll(data) {
        cursor = vec32().takeIf { it.isNotEmpty() }?.decodeToString()
        held.addAll(framesLenient(vec32()))
        for (o in framesLenient(vec32())) {
            outgoing.add(
                readAll(o) {
                    val again = flag()
                    val raw = vec32()
                    OutgoingObject(raw, Json.parsePayload(vec32()) ?: malformed(), again)
                },
            )
        }
        for (r in framesLenient(vec32())) rewrite.add(readAll(r) { Bytes.of(bytes(16)) to (if (flag()) Bytes.of(bytes(16)) else null) })
    }
    // All of it parses before any of it is used.
    val heldById = held.associateBy { StoredObject.parse(it).objectId }
    val outgoingById = outgoing.associateBy { StoredObject.parse(it.raw).objectId }
    v.cursor = cursor
    v.held.putAll(heldById)
    v.outgoing.putAll(outgoingById)
    for ((id, by) in rewrite) v.rewrite[id] = by
}

/** Under [Client.lock]. */
private fun Client.saveState(circleId: Bytes, v: ObjectsView) {
    val data = encode {
        vec32(v.cursor?.encodeToByteArray() ?: ByteArray(0))
        vec32(frames(*v.held.values.toTypedArray()))
        vec32(
            frames(
                *v.outgoing.values.map { o ->
                    encode {
                        flag(o.rewrite)
                        vec32(o.raw)
                        vec32(o.payload.encode())
                    }
                }.toTypedArray(),
            ),
        )
        vec32(
            frames(
                *v.rewrite.map { (id, by) ->
                    encode {
                        bytes(id)
                        flag(by != null)
                        if (by != null) bytes(by)
                    }
                }.toTypedArray(),
            ),
        )
    }
    storageWrite(Names.objectState(circleId), data)
}

private suspend fun Client.setCursor(circleId: Bytes, cursor: String?) {
    val v = objectsView(circleId)
    if (v.cursor == cursor) return
    v.cursor = cursor
    saveState(circleId, v)
}

/**
 * Keeps [k] as its object's accepted revision. A newer revision that passed every check means the
 * object needs no putting back, and opens nothing held at or below its `rev`. Under [Client.lock].
 */
private fun Client.keep(circleId: Bytes, v: ObjectsView, k: KeptObject) {
    val id = k.item.objectId
    v.accepted[id] = k
    v.unopened[id]?.let { if (it.rev <= k.item.rev) v.unopened.remove(id) }
    val record = frames(encodeKept(k))
    storageAppend(Names.objects(circleId), record)
    v.records++
    v.known += record.size
    v.knownSum = fnv(record, h = v.knownSum)
    if (v.records > 2 * (v.accepted.size + v.unopened.size) + COMPACT_SLACK) compact(circleId, v)
    var changed = false
    v.held[id]?.let { if (StoredObject.parse(it).rev <= k.item.rev) changed = v.held.remove(id) != null }
    if (id in v.rewrite) {
        v.rewrite.remove(id)
        changed = true
    }
    if (changed) saveState(circleId, v)
}

// ---- receiving ----

/** What came of a revision the server served. */
private sealed class Took {
    /** It passed every check: [item] is the object's revision now, new unless it is the one held already. */
    class Accepted(val item: StoredItem, val changed: Boolean) : Took()

    data object Held : Took()

    /** Refused for [reason]; [obj] is the revision when its framing parsed. */
    class Refused(val reason: Reason, val obj: StoredObject?) : Took()
}

/**
 * Runs §8.7's checks on [raw], a revision the server served, and keeps it if they pass: as the
 * object's revision, or held. When they might pass with log entries this device lacks, it fetches
 * them and runs the checks again. [asked] is the object ID the device asked for, if it asked for one.
 */
private suspend fun Client.take(circleId: Bytes, raw: ByteArray, asked: Bytes? = null): Took {
    val obj = try {
        StoredObject.parse(raw)
    } catch (e: ProtocolException) {
        return Took.Refused(e.reason, null)
    }
    if (asked != null && obj.objectId != asked) return Took.Refused(Reason.WRONG_OBJECT, obj)
    var took = check(circleId, raw, obj)
    if (took is Took.Refused && took.reason in RESYNC) {
        syncHeld(circleId)
        took = check(circleId, raw, obj)
    }
    // Signed by a device of the circle (§8.7 steps 4 and 5 come before 6), and still naming a head the server won't serve: a fork (§7.7).
    if (took is Took.Refused && took.reason == Reason.UNKNOWN_LOG_HEAD) markForked(circleId, obj.author, obj.logHead)
    when (took) {
        is Took.Accepted -> if (took.changed) listener.objectChanged(took.item)
        Took.Held -> {
            val missing = lock.withLock { objectViews[circleId]?.held?.get(obj.objectId)?.let { liveSecrets(circleId)[obj.epoch] == null } }
            if (missing == true) attempt { askForMissingSecrets(circleId) }.exceptionOrNull()?.let { listener.failed("asking for missing secrets", it) }
        }
        is Took.Refused -> {}
    }
    return took
}

/** §8.7's checks on [raw], and what follows from them for the objects kept, as one step under the lock. */
private suspend fun Client.check(circleId: Bytes, raw: ByteArray, obj: StoredObject): Took = lock.withLock {
    val state = liveState(circleId) ?: throw ClientException("this device isn't a member of the circle")
    val v = objectsView(circleId)
    val prev = v.accepted[obj.objectId]
    // The highest revision held, whether it opened or not: none older is taken.
    val floor = listOfNotNull(prev?.let { Accepted(it.item.rev, it.raw) }, v.unopened[obj.objectId]?.let { Accepted(it.rev, it.raw) }).maxByOrNull { it.rev }
    when (val r = StoredObjects.open(p, raw, state, liveSecrets(circleId), floor)) {
        is ObjectReceipt.Accepted -> {
            if (prev != null && prev.raw.contentEquals(raw)) return@withLock Took.Accepted(prev.item, changed = false)
            val item = StoredItem(circleId, obj.objectId, obj.rev, r.author.id, r.author.accountId, r.payload)
            keep(circleId, v, KeptObject(raw, item))
            Took.Accepted(item, changed = true)
        }
        is ObjectReceipt.Held -> {
            val waiting = v.held[obj.objectId]
            if (waiting == null || StoredObject.parse(waiting).rev < obj.rev) {
                v.held[obj.objectId] = raw
                saveState(circleId, v)
            }
            Took.Held
        }
        is ObjectReceipt.Refused -> Took.Refused(r.reason, obj)
    }
}

/**
 * [take], for a revision from a listing, then what §8.7 asks of a refusal: the person hears of it,
 * and a good revision this device holds goes back over one that fails step 4 or steps 8 to 10.
 * Whether the object changed here.
 */
private suspend fun Client.fromServer(circleId: Bytes, raw: ByteArray): Boolean {
    val took = take(circleId, raw)
    if (took is Took.Accepted) return took.changed
    if (took !is Took.Refused) return false
    val o = took.obj
    if (took.reason == Reason.STALE_REV && o != null) {
        // In repair mode the server holds older revisions until phones post theirs.
        if (discovery?.repair == true) return false
        // A listing made just before this device's own write lags behind it: ask again before taking it for a rollback.
        val now = authed { api.getObject(circleId, o.objectId) } ?: return false
        if (!now.contentEquals(raw)) {
            val again = take(circleId, now, asked = o.objectId)
            if (again !is Took.Refused || again.reason != Reason.STALE_REV) return again is Took.Accepted && again.changed
        }
    }
    report(circleId, took)
    if (o != null && took.reason in REWRITABLE) queueRewrite(circleId, o)
    return false
}

private suspend fun Client.report(circleId: Bytes, took: Took.Refused) {
    val o = took.obj
    listener.objectRefused(circleId, o?.objectId, o?.author?.takeIf { took.reason !in UNSIGNED }, took.reason)
}

/** Opens again what was held, now that an epoch secret came or the private state caught up. */
private suspend fun Client.openHeldObjects(circleId: Bytes) {
    val held = lock.withLock {
        if (liveState(circleId) == null) return
        val v = objectsView(circleId)
        if (v.held.isEmpty()) return
        v.held.values.toList().also {
            v.held.clear()
            saveState(circleId, v)
        }
    }
    for (raw in held) attempt { fromServer(circleId, raw) }.exceptionOrNull()?.let {
        // As when the log it needs couldn't be fetched: the listing it came with doesn't come again, so it stays held.
        lock.withLock {
            if (liveState(circleId) == null) return
            val v = objectsView(circleId)
            val o = StoredObject.parse(raw)
            if (o.objectId !in v.held && (v.accepted[o.objectId]?.item?.rev ?: 0UL) < o.rev) {
                v.held[o.objectId] = raw
                saveState(circleId, v)
            }
        }
        listener.failed("opening a held object", it)
    }
}

/**
 * After [circleId]'s log grew or new secrets came: opens what was held, and queues for putting back
 * every object whose accepted revision was written by a device that is no longer a receiving
 * device (§8.7, Rewriting). Such a revision was accepted before its author's removal, which is
 * what lets this device sign it again.
 */
internal suspend fun Client.objectsAfterLog(circleId: Bytes) {
    openHeldObjects(circleId)
    val queued = lock.withLock {
        val state = liveState(circleId) ?: return
        val v = objectsView(circleId)
        val receiving = state.receivingDevices().mapTo(HashSet()) { it.id }
        var added = false
        for ((id, k) in v.accepted) {
            if (k.item.author in receiving || id in v.rewrite || !mayPutBack(state, k.item)) continue
            v.rewrite[id] = null
            added = true
        }
        if (added) saveState(circleId, v)
        v.rewrite.isNotEmpty()
    }
    if (queued) scheduleRewrites(circleId)
}

// ---- putting back ----

/** Whether this device may sign [item]'s payload again: a phone or tablet whose account step 10 lets write it. Under [Client.lock]. */
private suspend fun Client.mayPutBack(state: CircleState, item: StoredItem): Boolean {
    val me = state.device(keys.deviceId)?.takeIf { it.kind in WRITERS } ?: return false
    return state.privateUnknownFrom == null && StoredObjects.mayWrite(p, item.payload, me, state)
}

/** Queues the object of [refused], a revision this device refused, to be put back, if it holds a good revision it may write. */
private suspend fun Client.queueRewrite(circleId: Bytes, refused: StoredObject) {
    lock.withLock {
        val state = liveState(circleId) ?: return
        val v = objectsView(circleId)
        val k = v.accepted[refused.objectId] ?: return
        if (!mayPutBack(state, k.item)) return
        v.rewrite[refused.objectId] = state.device(refused.author)?.id
        saveState(circleId, v)
    }
    scheduleRewrites(circleId)
}

/** Puts back what is queued after a random wait of up to [Client.rewriteWithinMs], so that one device does it, not all. */
private suspend fun Client.scheduleRewrites(circleId: Bytes) {
    val wait = lock.withLock {
        val v = objectViews[circleId] ?: return
        if (v.rewriteQueued) return
        v.rewriteQueued = true
        Random.nextLong(rewriteWithinMs + 1)
    }
    background.launch {
        delay(wait)
        lock.withLock { objectViews[circleId]?.rewriteQueued = false }
        attempt { putBack(circleId) }.exceptionOrNull()?.let { listener.failed("putting back stored objects", it) }
    }
}

/**
 * Puts back each queued object of [circleId] (§8.7, Rewriting), unless a rekey is pending: the
 * log entry that ends it queues them again. One that fails stays queued for the next change to the
 * log. The device that removes another calls this as soon as the removal is in its log.
 */
internal suspend fun Client.putBack(circleId: Bytes) {
    val queued = lock.withLock {
        val state = liveState(circleId) ?: return
        if (state.rekeyPending) return
        objectViews[circleId]?.rewrite?.toList() ?: return
    }
    for ((id, replaced) in queued) {
        attempt { putBackOne(circleId, id, replaced) }.exceptionOrNull()?.let { listener.failed("putting back a stored object", it) }
    }
}

private suspend fun Client.putBackOne(circleId: Bytes, objectId: Bytes, replaced: Bytes?) {
    val orig = lock.withLock {
        val state = liveState(circleId) ?: return
        val v = objectsView(circleId)
        val k = v.accepted[objectId]
        if (k == null || !mayPutBack(state, k.item)) {
            v.rewrite.remove(objectId)
            saveState(circleId, v)
            return
        }
        k.item
    }
    // Not over a newer revision that passed every check: accepting it ended the need.
    val item = write(circleId, objectId, rewrite = true, repair = false) { held -> if (held === orig) orig.payload else null } ?: return
    listener.objectRewritten(item, replaced)
}

// ---- writing ----

/**
 * Writes a revision of [objectId] whose payload [change] makes from the revision this device holds
 * (§8.7, Writing), on the [repair] path or the normal one. The bytes are kept until the server
 * answers. On `stale_rev` the device fetches the server's revision: if it passes every check, it
 * is taken and [change] runs again on it; if it fails step 4 or steps 8 to 10, or the server has
 * cleared it, the change goes on this device's own revision with `rev` one more than the server's.
 */
private suspend fun Client.write(
    circleId: Bytes,
    objectId: Bytes,
    rewrite: Boolean,
    repair: Boolean,
    change: suspend (StoredItem?) -> Json.Obj?,
): StoredItem? {
    var base = lock.withLock {
        if (liveState(circleId) == null) throw ClientException("this device isn't a member of the circle")
        objectsView(circleId).accepted[objectId]?.item
    }
    var rev = (base?.rev ?: 0UL) + 1UL
    var resealed = false
    repeat(WRITE_TRIES) {
        val payload = change(base) ?: return null
        val raw = lock.withLock {
            val raw = sealOwn(circleId, objectId, rev, payload)
            val v = objectsView(circleId)
            v.outgoing[objectId] = OutgoingObject(raw, payload, rewrite)
            v.sending.add(raw)
            saveState(circleId, v)
            raw
        }
        val answer = try {
            authed { api.putObject(circleId, objectId, raw, repair) }
            null
        } catch (e: ApiException) {
            e
        } catch (e: Throwable) {
            // No answer: the bytes stay in [ObjectsView.outgoing], for the next listing to send again.
            withContext(NonCancellable) { lock.withLock { objectsView(circleId).sending.remove(raw) } }
            throw e
        }
        if (answer == null) {
            val (item, changed) = lock.withLock {
                objectsView(circleId).sending.remove(raw)
                ownAccepted(circleId, objectId, raw, payload)
            }
            if (changed) listener.objectChanged(item)
            return item
        }
        lock.withLock {
            objectsView(circleId).sending.remove(raw)
            dropOutgoing(circleId, objectId, raw)
        }
        when {
            answer.status == 409 && answer.error == Reason.STALE_REV.code -> {
                val server = answer.rev ?: throw answer
                // 404: cleared, with no revision to check, or lost; the server's `rev` is where to go on from.
                val fetched = authed { api.getObject(circleId, objectId) }
                if (fetched == null) {
                    rev = server + 1UL
                } else {
                    when (val took = take(circleId, fetched, asked = objectId)) {
                        is Took.Accepted -> {
                            base = took.item
                            rev = took.item.rev + 1UL
                        }
                        is Took.Refused -> {
                            if (took.reason !in REWRITABLE || took.obj == null) {
                                if (took.reason != Reason.STALE_REV || discovery?.repair != true) report(circleId, took)
                                throw ClientException("the server's revision of the object is refused: ${took.reason.code}")
                            }
                            report(circleId, took)
                            rev = took.obj.rev + 1UL
                        }
                        Took.Held -> throw ClientException("this device can't check the server's revision of the object yet")
                    }
                }
            }
            answer.status == 422 && answer.reason in RESEAL && !resealed -> {
                resealed = true
                syncHeld(circleId)
            }
            else -> throw answer
        }
    }
    throw ClientException("the object kept changing while this device wrote it")
}

/** A revision of [objectId] by this device (§8.7, Writing), refused here as the server would refuse it. Under [Client.lock]. */
private suspend fun Client.sealOwn(circleId: Bytes, objectId: Bytes, rev: ULong, payload: Json.Obj): ByteArray {
    val state = liveState(circleId) ?: throw ClientException("this device isn't a member of the circle")
    val me = state.device(keys.deviceId)?.takeIf { it.kind in WRITERS } ?: throw ClientException("only a phone or tablet in the circle writes stored objects")
    checkCanSend(circleId)
    checkConfirmed(circleId)
    // Nothing new is sealed under a secret a departed member holds.
    if (state.rekeyPending) throw ClientException("the circle waits for an admin's phone to start a new epoch")
    val secret = liveSecrets(circleId)[state.epoch]
    if (secret == null || state.privateUnknownFrom != null) throw ClientException("this device doesn't hold the circle's current secrets")
    require(StoredObjects.objectIdOf(p, payload) == objectId) { "the payload belongs at another object" }
    if (!StoredObjects.mayWrite(p, payload, me, state)) throw ClientException("this account may not write that")
    val raw = StoredObjects.seal(p, keys.signing, circleId, rev, keys.deviceId, state.epoch, secret, state.head, payload)
    if (raw.size > StoredObject.MAX_SIZE) throw ClientException("the object is too large")
    return raw
}

/** Keeps this device's own revision once the server has it. The revision held now, and whether it changed. Under [Client.lock]. */
private suspend fun Client.ownAccepted(circleId: Bytes, objectId: Bytes, raw: ByteArray, payload: Json.Obj): Pair<StoredItem, Boolean> {
    val v = objectsView(circleId)
    dropOutgoing(circleId, objectId, raw)
    val prev = v.accepted[objectId]
    val rev = StoredObject.parse(raw).rev
    // A listing may have brought these bytes, or newer ones, while the answer was on its way.
    if (prev != null && (prev.raw.contentEquals(raw) || prev.item.rev > rev)) return prev.item to false
    val item = StoredItem(circleId, objectId, rev, keys.deviceId, keys.accountId, payload)
    keep(circleId, v, KeptObject(raw, item))
    return item to true
}

private suspend fun Client.dropOutgoing(circleId: Bytes, objectId: Bytes, raw: ByteArray) {
    val v = objectsView(circleId)
    if (v.outgoing[objectId]?.raw?.contentEquals(raw) != true) return
    v.outgoing.remove(objectId)
    saveState(circleId, v)
}

/**
 * Sends again each revision whose answer was lost: the server takes the same bytes as a success.
 * One it answers otherwise is built again: on top of the server's newer revision, unless that one
 * is a deletion and this one isn't; a revision that put an object back is queued again. Stops at
 * the first that gets no answer, or that the server can't take now. A revision whose write is
 * still waiting for its answer is left to that write ([ObjectsView.sending]).
 */
private suspend fun Client.flushOutgoing(circleId: Bytes) {
    val waiting = lock.withLock { objectsView(circleId).outgoing.toList() }
    for ((id, out) in waiting) {
        // A write still waiting for its answer handles that answer itself. Sent from here too, a
        // refusal would build this revision's whole payload again over a newer one from another
        // device, and lose that device's change.
        if (lock.withLock { objectsView(circleId).sending.any { it.contentEquals(out.raw) } }) continue
        try {
            authed { api.putObject(circleId, id, out.raw) }
            val (item, changed) = lock.withLock { ownAccepted(circleId, id, out.raw, out.payload) }
            if (changed) listener.objectChanged(item)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            if (e.status == 429 || e.status >= 500) return // repair mode, or busy: the same bytes go next time
            lock.withLock { dropOutgoing(circleId, id, out.raw) }
            if (out.rewrite) {
                queueAgain(circleId, id)
            } else {
                attempt {
                    write(circleId, id, rewrite = false, repair = false) { held -> if (held?.deleted == true && !isDeletion(out.payload)) null else out.payload }
                }.exceptionOrNull()?.let { listener.failed("writing a stored object again", it) }
            }
        } catch (e: Exception) {
            return // no answer again: the bytes stay for the next time
        }
    }
}

private suspend fun Client.queueAgain(circleId: Bytes, objectId: Bytes) {
    lock.withLock {
        val v = objectsView(circleId)
        if (objectId in v.accepted && objectId !in v.rewrite) {
            v.rewrite[objectId] = null
            saveState(circleId, v)
        }
    }
    scheduleRewrites(circleId)
}

// ---- repair ----

private suspend fun Client.repairLocked(circleId: Bytes): Int {
    val served = HashMap<Bytes, ULong>()
    var since: String? = null
    do {
        val page = authed { api.objects(circleId, since) }
        for (raw in page.objects) attempt { StoredObject.parse(raw) }.getOrNull()?.let { served[it.objectId] = it.rev }
        since = page.cursor
    } while (page.more && since != null)
    val (mine, receiving) = lock.withLock {
        val state = liveState(circleId) ?: return 0
        objectsView(circleId).accepted.values.toList() to state.receivingDevices().mapTo(HashSet()) { it.id }
    }
    var posted = 0
    for (k in mine) {
        if (k.item.rev <= (served[k.item.objectId] ?: 0UL)) continue
        val done = attempt {
            if (k.item.author in receiving) {
                authed { api.putObject(circleId, k.item.objectId, k.raw, repair = true) }
            } else {
                write(circleId, k.item.objectId, rewrite = true, repair = true) { held -> if (held === k.item) k.item.payload else null }
            }
        }
        done.exceptionOrNull()?.let { listener.failed("posting an object the server lost", it) }
        if (done.isSuccess) posted++
    }
    return posted
}

/** The device kinds that write stored objects (§8.7). */
private val WRITERS = setOf(DeviceKind.PHONE, DeviceKind.TABLET)

/** Refusals that log entries this device lacks could turn into a pass: the log is fetched, and the checks run again. */
private val RESYNC = setOf(Reason.SENDER_NOT_ACTIVE, Reason.UNKNOWN_LOG_HEAD, Reason.BAD_EPOCH, Reason.NOT_ALLOWED)

/** Refusals before step 5, whose author's signature hasn't verified. */
private val UNSIGNED = setOf(Reason.MALFORMED, Reason.BAD_VERSION, Reason.WRONG_CIRCLE, Reason.SENDER_NOT_ACTIVE, Reason.BAD_SIGNATURE)

/** Step 4 and steps 8 to 10: a good revision goes back over one refused for these (§8.7, Rewriting). */
private val REWRITABLE = setOf(
    Reason.SENDER_NOT_ACTIVE, Reason.BAD_EPOCH, Reason.BAD_CIPHERTEXT, Reason.BAD_PADDING, Reason.BAD_PAYLOAD, Reason.WRONG_OBJECT, Reason.NOT_ALLOWED,
)

/** The server's refusals of a revision built on an old view of the log: the device catches up and seals it again, once. */
private val RESEAL = setOf(Reason.UNKNOWN_LOG_HEAD, Reason.SENDER_NOT_ACTIVE, Reason.BAD_EPOCH, Reason.REKEY_PENDING)

private const val WRITE_TRIES = 4

/** Superseded records allowed in storage before the file is written again whole. */
private const val COMPACT_SLACK = 64
