// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.ShareLinks
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.withLock

/**
 * A share link this device made (PROTOCOL.md §12): its secret, which only the link's address
 * carries, its ID, when it was made and when it ends by trusted time, and the address to give out.
 */
class DeviceShare(val secret: Bytes, val linkId: Bytes, val createdAt: ULong, val expiresAt: ULong, val url: String)

object Shares {
    /** The longest a link lasts (API.md §11). */
    const val MAX_MS = 24 * 3_600_000L

    /** The most links a device has open at once, unless the operator allows more (API.md §11). */
    const val MAX_OPEN = 5

    /** A link gets at most one update this often (API.md §11). */
    const val EVERY_MS = 5_000L

    /** Kept off a 24-hour link, so that a server whose clock runs a little ahead still takes it. */
    internal const val MARGIN_MS = 60_000L
}

/**
 * Makes a share link lasting [lastsMs], at most a day, and registers it with the server. The secret
 * is kept with the device's other secrets until the link ends; the link carries nothing until the
 * first [postShare].
 *
 * The secret is kept before the server hears of the link: were it kept after, a lost answer or a
 * process killed in between would leave a link open on the server, counting against the device's
 * five, that the device could not end. If registering fails, the link is ended on the server in
 * case it was made there after all, and forgotten here once the server says it isn't open; if the
 * server can't be reached to say so, the link stays listed, to be ended or to run out.
 */
suspend fun Client.createShare(lastsMs: Long): DeviceShare {
    require(lastsMs > 0 && lastsMs <= Shares.MAX_MS) { "a share link lasts at most a day" }
    checkConfirmed()
    val secret = Bytes.of(p.random(16))
    val linkId = ShareLinks.linkId(p, secret)
    val now = clock.now()
    val expiresAt = now + minOf(lastsMs, Shares.MAX_MS - Shares.MARGIN_MS).toULong()
    val link = DeviceShare(secret, linkId, now, expiresAt, ShareLinks.url(p, serverUrl, secret))
    lock.withLock { storageWrite(Names.SHARES, encodeShares(readShares(now) + Kept(secret, now, expiresAt))) }
    try {
        authed { api.createShare(linkId, expiresAt) }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        try {
            endShare(link)
        } catch (c: CancellationException) {
            throw c
        } catch (_: Exception) {
            // Still listed; the next look at the link's views (404) or its end forgets it.
        }
        throw e
    }
    return link
}

/** The links this device made that haven't ended, oldest first. */
suspend fun Client.shares(): List<DeviceShare> {
    val kept = lock.withLock { readShares(clock.now()) }
    return kept.map { DeviceShare(it.secret, ShareLinks.linkId(p, it.secret), it.createdAt, it.expiresAt, ShareLinks.url(p, serverUrl, it.secret)) }
}

/**
 * Seals [payload], a `loc` with perhaps a `name` (§12), as [link]'s next update and posts it.
 * False if the link has ended on the server, which forgets it here too. A second update within
 * [Shares.EVERY_MS] is 429.
 */
suspend fun Client.postShare(link: DeviceShare, payload: Json.Obj): Boolean {
    val seq = lock.withLock { storageNext(Names.SHARE_SEQ, 1UL) }
    val update = ShareLinks.update(p, link.secret, seq, link.expiresAt, payload.encode())
    return endedIfGone(link) { authed { api.postShareUpdate(link.linkId, update) } }
}

/** How [link] stands on the server: its views. Null if it has ended, which forgets it here too. */
suspend fun Client.shareInfo(link: DeviceShare): ShareInfo? {
    var info: ShareInfo? = null
    endedIfGone(link) { info = authed { api.share(link.linkId) } }
    return info
}

/** Ends [link] at once, on the server and here. A link that had ended already counts as ended. */
suspend fun Client.endShare(link: DeviceShare) {
    endedIfGone(link) { authed { api.deleteShare(link.linkId) } }
    forgetShare(link)
}

/** Runs [call]; if the server answers that [link] has ended (410) or is unknown (404), forgets it and returns false. */
private suspend fun Client.endedIfGone(link: DeviceShare, call: suspend () -> Unit): Boolean = try {
    call()
    true
} catch (e: ApiException) {
    if (e.status != 404 && e.status != 410) throw e
    forgetShare(link)
    false
}

private suspend fun Client.forgetShare(link: DeviceShare) {
    val now = clock.now()
    lock.withLock { storageWrite(Names.SHARES, encodeShares(readShares(now).filter { it.secret != link.secret })) }
}

/** A link as `shares` keeps it: `secret[16] ‖ u64 created_at ‖ u64 expires_at`, one after another. */
private class Kept(val secret: Bytes, val createdAt: ULong, val expiresAt: ULong)

/** The links kept, without those that have ended by [now]. Called holding the client's lock. */
private fun Client.readShares(now: ULong): List<Kept> {
    val data = storageRead(Names.SHARES) ?: return emptyList()
    val out = ArrayList<Kept>()
    val r = Reader(data)
    while (r.remaining >= KEPT_SIZE) {
        val k = Kept(Bytes.of(r.bytes(16)), r.u64(), r.u64())
        if (k.expiresAt > now) out.add(k)
    }
    return out
}

private fun encodeShares(kept: List<Kept>): ByteArray = encode {
    for (k in kept) {
        bytes(k.secret)
        u64(k.createdAt)
        u64(k.expiresAt)
    }
}

private const val KEPT_SIZE = 32
