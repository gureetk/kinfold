// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.ShareLinks
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.malformed
import ca.gureet.kinfold.core.wire.readAll
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.withLock

/**
 * A share link this device made (PROTOCOL.md §12): its secret, which only the link's address
 * carries, its ID, when it was made and when it ends by trusted time, and the address to give out.
 */
class DeviceShare internal constructor(val secret: Bytes, val linkId: Bytes, val createdAt: ULong, val expiresAt: ULong, val url: String, private val from: Moment, private val lastsMs: Long) {
    /** Whether its time is up at [now], by any of the device's clocks. */
    internal fun over(now: Moment): Boolean = now.since(from, wallMargin = 0) >= lastsMs
}

object Shares {
    /** The longest a link lasts (API.md §11). */
    const val MAX_MS = 24 * 3_600_000L

    /** The most links a device has open at once, unless the operator allows more (API.md §11). */
    const val MAX_OPEN = 5

    /** A link gets at most one update this often (API.md §11). */
    const val EVERY_MS = 5_000L

    /** Kept off a 24-hour link, so that a server whose clock runs a little ahead still takes it. */
    internal const val MARGIN_MS = 60_000L

    /** How long past its time the device goes on asking the server to end a link that ended here. */
    internal const val ASK_FOR_MS = 24 * 3_600_000L
}

/**
 * Makes a share link lasting [lastsMs], at most a day, and registers it with the server. The secret
 * is kept with the device's other secrets until the link ends; the link carries nothing until the
 * first [postShare].
 *
 * The secret is kept before the server hears of the link: were it kept after, a lost answer or a
 * process killed in between would leave a link open on the server, counting against the device's
 * five, that the device could not end. If registering fails, the link is ended ([endShare]), in
 * case it was made there after all.
 */
suspend fun Client.createShare(lastsMs: Long): DeviceShare {
    require(lastsMs > 0 && lastsMs <= Shares.MAX_MS) { "a share link lasts at most a day" }
    checkConfirmed()
    lock.withLock { checkCanSendAny() }
    // Those the server hasn't ended yet count against the device's five there.
    finishShares()
    val secret = Bytes.of(p.random(16))
    val now = clock.moment()
    val lasts = minOf(lastsMs, Shares.MAX_MS - Shares.MARGIN_MS)
    val kept = Kept(secret, now.at.toULong(), (now.at + lasts).toULong(), now, lasts, ended = false)
    lock.withLock { keptShares { it + kept } }
    val link = shareOf(kept)
    try {
        authed { api.createShare(link.linkId, link.expiresAt) }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        endShare(link)
        throw e
    }
    return link
}

/** The links this device made that haven't ended, oldest first. */
suspend fun Client.shares(): List<DeviceShare> = lock.withLock { keptShares() }.filter { !it.ended }.map { shareOf(it) }

private suspend fun Client.shareOf(k: Kept) = DeviceShare(k.secret, ShareLinks.linkId(p, k.secret), k.createdAt, k.expiresAt, ShareLinks.url(p, serverUrl, k.secret), k.from, k.lastsMs)

/**
 * Seals [payload], a `loc` with perhaps a `name` (§12), as [link]'s next update and posts it.
 * False if the link has ended: here, which another process of the device may have done meanwhile,
 * or on the server, which forgets it here too. A second update within [Shares.EVERY_MS] is 429.
 * Throws while the device has stopped sending to its circle, as [Client.send] does: the link stays
 * open and gets updates again once that is over.
 */
suspend fun Client.postShare(link: DeviceShare, payload: Json.Obj): Boolean {
    val seq = lock.withLock {
        checkCanSendAny()
        if (keptShares().none { it.secret == link.secret && !it.ended }) return false
        storageNext(Names.SHARE_SEQ, 1UL)
    }
    val update = ShareLinks.update(p, link.secret, seq, link.expiresAt, payload.encode())
    return endedIfGone(link.secret) { authed { api.postShareUpdate(link.linkId, update) } }
}

/** How [link] stands on the server: its views. Null if it has ended, which forgets it here too. */
suspend fun Client.shareInfo(link: DeviceShare): ShareInfo? {
    var info: ShareInfo? = null
    endedIfGone(link.secret) { info = authed { api.share(link.linkId) } }
    return info
}

/**
 * Ends [link] here at once, and asks the server to. From then on nothing more goes to it, whatever
 * the server answers, or doesn't: the device keeps the link as ended until the server has ended it
 * too, and asks again ([finishShares]). Whether the server has. Throws only if the end can't be kept.
 */
suspend fun Client.endShare(link: DeviceShare): Boolean {
    lock.withLock { keptShares { all -> all.map { if (it.secret == link.secret) it.copy(ended = true) else it } } }
    return endOnServer(link.secret)
}

/** Asks the server again to end each link that ended here without its yes. How many of them it has now ended. */
suspend fun Client.finishShares(): Int = lock.withLock { keptShares() }.filter { it.ended }.count { endOnServer(it.secret) }

private suspend fun Client.endOnServer(secret: Bytes): Boolean = try {
    val linkId = ShareLinks.linkId(p, secret)
    // Unknown there, or ended already, is as good.
    endedIfGone(secret) { authed { api.deleteShare(linkId) } }
    forgetShare(secret)
    true
} catch (e: CancellationException) {
    throw e
} catch (e: Exception) {
    listener.failed("ending a share link", e)
    false
}

/** Runs [call]; if the server answers that the link with [secret] has ended (410) or is unknown (404), forgets it and returns false. */
private suspend fun Client.endedIfGone(secret: Bytes, call: suspend () -> Unit): Boolean = try {
    call()
    true
} catch (e: ApiException) {
    if (e.status != 404 && e.status != 410) throw e
    forgetShare(secret)
    false
}

private suspend fun Client.forgetShare(secret: Bytes) {
    lock.withLock { keptShares { all -> all.filter { it.secret != secret } } }
}

/**
 * A link as [Names.LINKS] keeps it. [createdAt] and [expiresAt] are the link's own, by trusted time.
 * This device stops once [lastsMs] have passed since [from] by any of its clocks, for the server
 * moves trusted time: one that held its clock would have it post for as long as the server liked.
 * The wall clock counts in full, so one that is set ahead ends a link early, which is the safe side.
 * [ended] says that it ended here and the server hasn't confirmed that it has there.
 */
private class Kept(val secret: Bytes, val createdAt: ULong, val expiresAt: ULong, val from: Moment, val lastsMs: Long, val ended: Boolean) {
    fun copy(from: Moment = this.from, ended: Boolean = this.ended) = Kept(secret, createdAt, expiresAt, from, lastsMs, ended)

    /** What is left of it at [now]: null once the server has ended it by its own clock, or has been asked to for long enough. */
    fun at(now: Moment): Kept? {
        val past = now.since(from, wallMargin = 0) - lastsMs
        return when {
            now.at >= expiresAt.toLong() || past >= Shares.ASK_FOR_MS -> null
            past >= 0 -> copy(ended = true)
            else -> this
        }
    }
}

/** The links kept, those that ended here included, after [change], counted up to now. Called holding the client's lock. */
private fun Client.keptShares(change: (List<Kept>) -> List<Kept> = { it }): List<Kept> {
    val now = clock.moment()
    val old = storageRead(Names.SHARES)
    var kept = emptyList<Kept>()
    storageUpdate(Names.LINKS) { raw ->
        val before = raw?.let(::decodeLinks) ?: emptyList()
        val taken = old?.let { takeOver(it, now) }.orEmpty().filter { o -> before.none { it.secret == o.secret } }
        kept = change((before + taken).mapNotNull { k -> k.copy(from = k.from.copy(mono = linkClocks[k.secret]).kept(now, wallMargin = 0)).at(now) })
        encodeLinks(kept).takeUnless { if (raw == null) kept.isEmpty() else it.contentEquals(raw) }
    }
    if (old != null) storageDelete(Names.SHARES)
    linkClocks.clear()
    for (k in kept) k.from.mono?.let { linkClocks[k.secret] = it }
    return kept
}

private const val VERSION = 1

/** `u8 version ‖ (secret[16] ‖ u64 created_at ‖ u64 expires_at ‖ u64 from, trusted time ‖ u64 from, wall clock ‖ u64 lasts ‖ u8 ended)…`. */
private fun encodeLinks(kept: List<Kept>): ByteArray = encode {
    u8(VERSION)
    for (k in kept) {
        bytes(k.secret)
        u64(k.createdAt)
        u64(k.expiresAt)
        u64(k.from.at.toULong())
        u64((k.from.wall ?: 0L).toULong())
        u64(k.lastsMs.toULong())
        u8(if (k.ended) 1 else 0)
    }
}

private fun decodeLinks(raw: ByteArray): List<Kept> = attempt {
    readAll(raw) {
        if (u8() != VERSION) malformed()
        val out = ArrayList<Kept>()
        while (remaining > 0) out.add(Kept(Bytes.of(bytes(16)), u64(), u64(), Moment(u64().toLong(), u64().toLong()), u64().toLong(), u8() != 0))
        out
    }
}.getOrDefault(emptyList())

/**
 * The links of a [Names.SHARES] file, `secret[16] ‖ u64 created_at ‖ u64 expires_at` one after
 * another. It doesn't say what the wall clock read when each was made, so what is left of each
 * counts from now, and is a day at most, for its end may have been set by a clock that was ahead.
 */
private fun takeOver(raw: ByteArray, now: Moment): List<Kept> {
    val out = ArrayList<Kept>()
    val r = Reader(raw)
    while (r.remaining >= 32) {
        val secret = Bytes.of(r.bytes(16))
        val created = r.u64()
        val expires = r.u64()
        out.add(Kept(secret, created, expires, now, (expires.toLong() - now.at).coerceIn(0, Shares.MAX_MS), ended = false))
    }
    return out
}
