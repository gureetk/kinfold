// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.SenderRules
import ca.gureet.kinfold.core.identity.IdentityChain
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.push.WatchGrant
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes

/**
 * Payloads of PROTOCOL.md §8.2 that the client layer sends or that its users send most often.
 * Positions are in units of 10⁻⁷ degree, distances in metres, times in milliseconds since the epoch.
 */
object Payloads {
    /** `loc`: a position. [extra] adds the optional fields (`spd`, `bat`, `act` and so on). */
    fun loc(ts: ULong, latE7: Long, lonE7: Long, accM: Long, prec: String = "exact", extra: Map<String, Json> = emptyMap()): Json.Obj =
        obj("t" to str("loc"), "ts" to num(ts), "lat" to Json.Num(latE7), "lon" to Json.Num(lonE7), "acc" to Json.Num(accM), "prec" to str(prec), extra = extra)

    /** `hb`: a heartbeat without a position, with exactly one of `sharing`, `paused` or `approx` among its [flags] (§8.4). */
    fun heartbeat(ts: ULong, flags: List<String>, extra: Map<String, Json> = emptyMap()): Json.Obj =
        obj("t" to str("hb"), "ts" to num(ts), "flags" to Json.Arr(flags.map { str(it) }), extra = extra)

    /** `evt` of kind [k] (§8.2), with an optional [detail]. */
    fun event(ts: ULong, k: String, detail: String? = null): Json.Obj =
        obj("t" to str("evt"), "ts" to num(ts), "k" to str(k), extra = detail?.let { mapOf("detail" to str(it)) } ?: emptyMap())

    /** `sig` with `live_req`: asks the receiver for frequent updates for a few minutes. */
    fun liveRequest(until: ULong? = null): Json.Obj =
        obj("t" to str("sig"), "k" to str("live_req"), extra = until?.let { mapOf("until" to num(it)) } ?: emptyMap())

    /** `sig` with `checkin_req`: asks the receiver's person to check in, which only they can answer. */
    fun checkInRequest(): Json.Obj = obj("t" to str("sig"), "k" to str("checkin_req"))

    /**
     * `sos` (`state` is `start`, `update` or `cancel`) with an exact position, taken at [ts]; or
     * without one, from a phone that doesn't know where it is, made at [ts].
     */
    fun sos(ts: ULong, state: String, latE7: Long?, lonE7: Long?, accM: Long?, cause: String? = null): Json.Obj {
        require((latE7 == null) == (lonE7 == null) && (latE7 == null) == (accM == null)) { "a whole position, or none" }
        val extra = LinkedHashMap<String, Json>()
        if (latE7 != null && lonE7 != null && accM != null) {
            extra["lat"] = Json.Num(latE7)
            extra["lon"] = Json.Num(lonE7)
            extra["acc"] = Json.Num(accM)
        }
        cause?.let { extra["cause"] = str(it) }
        return obj("t" to str("sos"), "ts" to num(ts), "state" to str(state), extra = extra)
    }

    /** `checkin`: a position the person chose to send, with an optional [note]. */
    fun checkIn(ts: ULong, latE7: Long, lonE7: Long, accM: Long, note: String? = null): Json.Obj =
        obj(
            "t" to str("checkin"), "ts" to num(ts), "lat" to Json.Num(latE7), "lon" to Json.Num(lonE7), "acc" to Json.Num(accM),
            extra = note?.let { mapOf("note" to str(it)) } ?: emptyMap(),
        )

    /** `chat` (§8.2): [text] to the whole circle, [id] its 8 random bytes, as an answer to [replyTo] if given. */
    fun chat(id: Bytes, text: String, replyTo: Bytes? = null): Json.Obj =
        obj(
            "t" to str("chat"), "id" to str(Base64Url.encode(id.toByteArray())), "text" to str(text),
            extra = replyTo?.let { mapOf("reply_to" to str(Base64Url.encode(it.toByteArray()))) } ?: emptyMap(),
        )

    /** `pause_req` (§8.2, §8.4): a teen asks their guardians for a pause of [kind] (1 pause, 2 approximate) from [start] to [end]. [id] becomes the pause's ID. */
    fun pauseRequest(id: Bytes, kind: Int, start: ULong, end: ULong, note: String? = null): Json.Obj =
        obj(
            "t" to str("pause_req"), "id" to str(Base64Url.encode(id.toByteArray())), "kind" to Json.Num(kind.toLong()), "start" to num(start), "end" to num(end),
            extra = note?.let { mapOf("note" to str(it)) } ?: emptyMap(),
        )

    /** `pause_deny` (§8.2): a guardian turns down the pause [id] that [teen] asked for. */
    fun pauseDeny(id: Bytes, teen: Bytes, note: String? = null): Json.Obj =
        obj(
            "t" to str("pause_deny"), "id" to str(Base64Url.encode(id.toByteArray())), "teen" to str(Base64Url.encode(teen.toByteArray())),
            extra = note?.let { mapOf("note" to str(it)) } ?: emptyMap(),
        )

    /**
     * `place` (§8.2): a circle of [radiusM] metres around a point, called [name]. [creator], the
     * account that made it, and [n], 8 random bytes, give it its ID for good; a change keeps both.
     * A place is a stored object: write it with [writeObject].
     */
    suspend fun place(p: Primitives, creator: Bytes, n: Bytes, name: String, latE7: Long, lonE7: Long, radiusM: Long): Json.Obj =
        obj(
            *placeIdentity(p, creator, n), "name" to str(name), "lat" to Json.Num(latE7), "lon" to Json.Num(lonE7), "r" to Json.Num(radiusM),
        )

    /** A place's deletion (§8.2), which the server keeps, so that no older revision brings the place back. */
    suspend fun placeDeletion(p: Primitives, creator: Bytes, n: Bytes): Json.Obj = obj(*placeIdentity(p, creator, n), "del" to Json.Bool(true))

    private suspend fun placeIdentity(p: Primitives, creator: Bytes, n: Bytes): Array<Pair<String, Json>> = arrayOf(
        "t" to str("place"),
        "id" to str(Base64Url.encode(SenderRules.placeId(p, creator, n).toByteArray())),
        "creator" to str(Base64Url.encode(creator.toByteArray())),
        "n" to str(Base64Url.encode(n.toByteArray())),
    )

    /** The account's new identity key and its chain, for the account's other phones and tablets after a rotation (§8.2 `ik`). */
    fun identity(ikSeed: ByteArray, chain: IdentityChain): Json.Obj =
        obj("t" to str("ik"), "ik" to str(Base64Url.encode(ikSeed)), "chain" to str(Base64Url.encode(chain.encode())))

    /** `watch_grant`, carrying a grant from the sending device (§14.1). */
    fun watchGrant(grant: WatchGrant): Json.Obj = obj("t" to str("watch_grant"), "grant" to str(Base64Url.encode(grant.encode())))

    /**
     * `welcome` (§8.5) with the newest run of consecutive [secrets], at most 256 and ending at the
     * newest epoch held, and the log [head] the receiver checks them against. A circle with more
     * epochs than one payload holds needs more payloads, which this client doesn't yet send.
     */
    fun welcome(secrets: Map<Long, ByteArray>, head: Bytes): Json.Obj {
        val last = secrets.keys.maxOrNull() ?: error("no epoch secrets to send")
        var first = last
        while (first - 1 in secrets && last - (first - 1) < MAX_EPOCHS) first--
        return epochRun("welcome", secrets, first, last, head)
    }

    /** `refresh_req` (§8.5): the epochs whose secrets the sending device lacks, at most 256. */
    fun refreshRequest(epochs: List<Long>): Json.Obj {
        require(epochs.size in 1..MAX_EPOCHS) { "a refresh_req names 1 to 256 epochs" }
        return obj("t" to str("refresh_req"), "epochs" to Json.Arr(epochs.map { Json.Num(it) }))
    }

    /**
     * `refresh` (§8.5), in answer to a `refresh_req` for [asked]: the run of consecutive [secrets]
     * from the oldest asked-for epoch this device holds, at most 256, which the asking device checks
     * against [head]. Null if this device holds none of them.
     */
    fun refresh(secrets: Map<Long, ByteArray>, asked: Collection<Long>, head: Bytes): Json.Obj? {
        val first = asked.filter { it in secrets }.minOrNull() ?: return null
        var last = first
        while (last + 1 in secrets && last + 1 - first < MAX_EPOCHS) last++
        return epochRun("refresh", secrets, first, last, head)
    }

    private fun epochRun(t: String, secrets: Map<Long, ByteArray>, first: Long, last: Long, head: Bytes): Json.Obj {
        val epochs = (first..last).map { str(Base64Url.encode(secrets.getValue(it))) }
        return obj("t" to str(t), "epochs" to Json.Arr(epochs), "first" to Json.Num(first), "head" to str(Base64Url.encode(head.toByteArray())))
    }

    /** The most items in a payload's array (§8.1). */
    internal const val MAX_EPOCHS = 256

    private fun obj(vararg fields: Pair<String, Json>, extra: Map<String, Json> = emptyMap()): Json.Obj {
        val all = LinkedHashMap<String, Json>()
        for ((k, v) in fields) all[k] = v
        for ((k, v) in extra) if (k !in all) all[k] = v
        return Json.Obj(all)
    }

    private fun str(s: String): Json = Json.Str(s)

    private fun num(t: ULong): Json = Json.Num(t.toLong())
}
