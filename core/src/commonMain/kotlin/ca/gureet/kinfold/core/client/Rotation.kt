// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.identity.IdentityChain
import ca.gureet.kinfold.core.identity.IdentityLink
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll
import kotlinx.coroutines.sync.withLock

/**
 * The account's key can't be replaced yet: a device its person removed from this phone, or said was
 * lost, is still in a circle, and would get the new key ([Client.rotateIdentity]).
 */
class DeviceStillInException : ClientException("a device you removed is still in your family, and would get the new key. This phone keeps trying to take it out")

/** What [Client.finishRotation] did. */
class RotationProgress(
    /** The circles whose log now shows this device's identity key, having lagged behind it. */
    val caughtUp: List<Bytes>,
    /** The circles that couldn't take it this time, tried again on the next round. */
    val failed: List<Bytes>,
    /** Whether the server still lacks a link, tried again on the next round. */
    val serverBehind: Boolean,
)

/**
 * Replaces the account's identity key (PROTOCOL.md §4.3, `ROTATE_IDENTITY` in §6.4), as after a
 * phone or tablet is lost, once the person has passed the phone's passcode or biometric check: a
 * new key, and the link signed by the old key and the new, kept with this device's keys before
 * anything is sent. Then [finishRotation] appends the link to every circle the account is in and
 * gives the new key and chain to the account's other phones and tablets (`ik`, §8.2); and the
 * account's recovery kit is taken out, since it holds the old key and can no longer add a device.
 * Only a phone or tablet rotates, and an account rotates at most eight times (§4.3).
 *
 * It doesn't start while a device this phone was asked to take out is still in a circle
 * ([takeOut], [removeLost]): the new key goes to every phone and tablet of the account that the
 * log lists, from this phone and from each that gets it, a lost one included.
 */
suspend fun Client.rotateIdentity(): RotationProgress {
    checkConfirmed()
    if (devicesStillIn().isNotEmpty()) {
        removeLost()
        if (devicesStillIn().isNotEmpty()) throw DeviceStillInException()
    }
    val seed = rotateHere()
    val progress = try {
        finishRotation(seed)
    } finally {
        seed.fill(0)
    }
    // The kit holds the old key, so it is worth nothing now: if taking it out fails, each round tries again.
    attempt { removeRecoveryDevice(keepTrying = true) }.exceptionOrNull()?.let { listener.failed("removing the recovery kit after replacing the account's key", it) }
    return progress
}

/**
 * The first half of [rotateIdentity]: the old key, opened from the vault (asking for the person),
 * signs the link to a new one; the new key, sealed, and the link are kept with this device's keys,
 * with a note that the server lacks the link. Nothing is sent: [finishRotation] does that, now or
 * after a rotation that stopped here (§17, question 7). Gives the new key's seed, which the
 * caller wipes once it has sent it to the person's other phones.
 */
internal suspend fun Client.rotateHere(): ByteArray {
    if (!keys.kind.isPhoneOrTablet) throw ClientException("only a phone or tablet replaces the account's key")
    if (keys.chain.links.size >= IdentityChain.MAX_LINKS) throw ClientException("this account's key has been replaced eight times, the most there can be")
    val seed = p.random(32)
    try {
        val link = withIdentityKey(IdentityUse.NEW_KEY) { _, ik -> IdentityLink.create(p, keys.accountId, ik, p.crypto.ed25519(seed)) }
        val now = clock.now()
        lock.withLock {
            val k = keys
            // Another of the person's phones may have replaced it meanwhile.
            if (link.oldIkPub != Bytes.of(k.identityPub)) throw ClientException("the account's key was replaced from another phone meanwhile")
            if (k.chain.links.size >= IdentityChain.MAX_LINKS) throw ClientException("this account's key has been replaced eight times, the most there can be")
            if (storageRead(Names.IDENTITY_SERVER) == null) storageWrite(Names.IDENTITY_SERVER, encode { u8(k.chain.links.size) })
            replaceKeys(k.withIdentity(p, seed, IdentityChain(k.chain.links + link), vault, now))
        }
        return seed
    } catch (e: Throwable) {
        seed.fill(0)
        throw e
    }
}

/**
 * Brings the server and every circle up to this device's identity key. The server gets the links
 * it lacks, in order (API.md §5), so that it registers devices under the new key. In each circle
 * whose log shows an earlier key of the account, the links of the chain from that key on are
 * appended, in order, and then the account's other phones and tablets there get the new key and
 * chain (`ik`, direct). This finishes a rotation that stopped half way, here or on another of the
 * person's phones (§17, question 7), and costs nothing when everything is up to date. A circle
 * whose log shows a key this device doesn't know is left alone: another phone rotated further,
 * and its `ik` brings this one up to date.
 *
 * Sending the key needs its seed: [opened], where the caller has it open, or the key as it is
 * kept on a device without a lock. A sealed key isn't opened for this, since nobody may be there
 * to ask: the other phones are then owed the key ([Names.IDENTITY_OWED]), and get it the next
 * time the person opens it for something (adding a device, making a kit). They are owed it too
 * while a device this phone was asked to take out is still in a circle: whoever gets the key gives
 * it to every phone and tablet the log lists.
 */
suspend fun Client.finishRotation(opened: ByteArray? = null): RotationProgress {
    val serverBehind = attempt { tellServer() }.onFailure { listener.failed("giving the server the account's new key", it) }.isFailure
    val caughtUp = ArrayList<Bytes>()
    val failed = ArrayList<Bytes>()
    for (id in circles()) {
        val behind = linksMissing(state(id) ?: continue, keys) ?: continue
        if (behind.isEmpty()) continue
        val ok = attempt {
            for (link in behind) {
                try {
                    appendEntry(id) { st, _ ->
                        // Another of the person's phones may have appended it meanwhile.
                        if (st.members[keys.accountId]?.ikPub != link.oldIkPub) throw AlreadyDone()
                        LogEntry.build(p, keys.signing, nextHeader(st, EntryType.ROTATE_IDENTITY), Body.RotateIdentity(link).encode())
                    }
                } catch (_: AlreadyDone) {
                }
            }
        }
        if (ok.isFailure) {
            failed.add(id)
            listener.failed("replacing the account's key in a circle", ok.exceptionOrNull()!!)
            continue
        }
        caughtUp.add(id)
    }
    val owed = lock.withLock { storageRead(Names.IDENTITY_OWED) != null }
    val sendTo = if (owed) circles() else caughtUp
    if (sendTo.isNotEmpty()) {
        val seed = if (devicesStillIn().isNotEmpty()) null else opened?.copyOf() ?: keys.plainIdentity()
        var sent = false
        if (seed != null) {
            try {
                sent = sendTo.map { id -> attempt { sendIdentity(id, seed) }.onFailure { listener.failed("giving the account's new key to its other phones", it) }.isSuccess }.all { it }
            } finally {
                seed.fill(0)
            }
        }
        lock.withLock { if (sent) storageDelete(Names.IDENTITY_OWED) else storageWrite(Names.IDENTITY_OWED, byteArrayOf(1)) }
    }
    return RotationProgress(caughtUp, failed, serverBehind)
}

/**
 * Posts the links of the chain the server lacks, from the count [Names.IDENTITY_SERVER] keeps,
 * which goes once the server has them all. A link refused as `bad_rotation` is one the server has
 * already, from another of the person's phones: their old key isn't its current one any more.
 */
private suspend fun Client.tellServer() {
    val from = lock.withLock { storageRead(Names.IDENTITY_SERVER) }?.let { attempt { readAll(it) { u8() } }.getOrNull() ?: 0 } ?: return
    val links = keys.chain.links
    for (link in links.drop(from)) {
        try {
            authed { api.rotateIdentity(link) }
        } catch (e: ApiException) {
            if (e.status != 422 || e.error != "bad_rotation") throw e
        }
    }
    lock.withLock { if (keys.chain.links.size == links.size) storageDelete(Names.IDENTITY_SERVER) }
}

/**
 * The links of [keys]' chain that a circle in state [st] lacks, oldest first: empty when its log
 * shows the current key, null when it shows a key the chain doesn't hold or the account isn't in it.
 */
internal fun linksMissing(st: CircleState, keys: DeviceKeys): List<IdentityLink>? {
    val shown = st.members[keys.accountId]?.ikPub ?: return null
    if (shown == Bytes.of(keys.identityPub)) return emptyList()
    val links = keys.chain.links
    val from = links.indexOfFirst { it.oldIkPub == shown }
    return if (from < 0) null else links.subList(from, links.size)
}

/** Sends the identity key with the seed [seed] and its chain, direct, to the account's other phones and tablets in [circleId] (§8.2 `ik`). */
private suspend fun Client.sendIdentity(circleId: Bytes, seed: ByteArray) {
    val st = state(circleId) ?: return
    val k = keys
    if (!p.crypto.ed25519(seed).publicKey.contentEquals(k.identityPub)) throw ClientException("the key to send isn't this device's current one")
    val out = stillIn(circleId)
    val mine = st.receivingDevices().filter { it.accountId == k.accountId && it.id != k.deviceId && it.kind.isPhoneOrTablet && it.id !in out }
    if (mine.isEmpty()) return
    send(circleId, Payloads.identity(seed, k.chain), to = mine.map { it.id }, ttlS = IDENTITY_TTL_S)
}

/**
 * Takes the identity key and chain another phone of this account sent (`ik`): §7.6 has checked
 * that it came from this account and that the key is the one the circle's log now shows. Kept,
 * sealed by the vault, only if the chain extends this device's own; a stored recovery certificate
 * goes, since a kit under the old key adds nothing. Then the circles this device is in catch up
 * to the new key, and its own other phones get it.
 */
internal suspend fun Client.takeIdentity(payload: Json.Obj) {
    if (!keys.kind.isPhoneOrTablet) return
    val seed = payload.string("ik")?.let { Base64Url.decode(it) }?.takeIf { it.size == 32 } ?: return
    val chain = payload.string("chain")?.let { Base64Url.decode(it) }?.let { attempt { IdentityChain.parse(it) }.getOrNull() } ?: return
    try {
        val taken = lock.withLock {
            val k = keys
            if (p.crypto.ed25519(seed).publicKey.contentEquals(k.identityPub)) return@withLock false
            val next = attempt { k.withIdentity(p, seed, chain, vault, clock.now()) }.getOrNull() ?: return@withLock false
            replaceKeys(next)
            storageDelete(Names.RECOVERY)
            storageDelete(Names.KIT_BEGUN)
            true
        }
        if (taken) finishRotation(seed)
    } finally {
        seed.fill(0)
    }
}

/** Long enough for a phone that is off for a while: the most a server keeps an envelope (§7.2). */
private const val IDENTITY_TTL_S = 2_592_000L
