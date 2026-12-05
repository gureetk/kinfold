// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.envelope

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Label
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Padding

/** What became of an envelope a device received (PROTOCOL.md §7.6). */
sealed class Receipt {
    /** Every check passed: act on [payload]. The pair (sender, seq) is now in the replay record. */
    class Accepted(val envelope: Envelope, val sender: Device, val payload: Json.Obj) : Receipt()

    /**
     * Every check up to step 15 passed, but the sender rule for this payload needs roles, and this
     * device's private state is frozen (§6.5). Keep the envelope and open it again once caught up.
     */
    class Held(val envelope: Envelope) : Receipt()

    /** Discarded, for [reason]. */
    class Refused(val reason: Reason) : Receipt()
}

/**
 * The pairs (sender device, seq) a device has accepted in one circle (§7.6, step 9). A device
 * keeps each pair for at least 31 days after the envelope's `sent_at`.
 */
interface ReplayRecord {
    fun contains(sender: Bytes, seq: ULong): Boolean

    fun add(sender: Bytes, seq: ULong, sentAt: ULong)
}

/** A [ReplayRecord] in memory, which never forgets. */
class MemoryReplayRecord : ReplayRecord {
    private val seen = mutableSetOf<Pair<Bytes, ULong>>()

    override fun contains(sender: Bytes, seq: ULong): Boolean = (sender to seq) in seen

    override fun add(sender: Bytes, seq: ULong, sentAt: ULong) {
        seen.add(sender to seq)
    }
}

/** Receiving envelopes, and the checks a server makes before it stores one (§7.5, §7.6). */
object Envelopes {
    /** The most recipients an envelope has. */
    const val MAX_RECIPIENTS = 255

    /** How far `sent_at` may lie before the receiver's clock: the longest time-to-live and a day. */
    const val MAX_AGE_MS: ULong = 2_678_400_000UL

    /** How far `sent_at` may lie after the receiver's clock. */
    const val MAX_AHEAD_MS: ULong = 86_400_000UL

    /**
     * How long after a receiver's X-Wing key appears a sender's log may still be behind it, so that
     * a suite 0x0001 body to it is no downgrade (§7.6).
     */
    const val PQ_GRACE_MS: ULong = 86_400_000UL

    /**
     * The suite the log allows for one receiver's body, as that receiver judges it (§7.6): null,
     * `bad_wraps` (X-Wing where either bundle has no X-Wing key) or `downgraded` (X25519 where both
     * have one, from a sender whose own key was in the log, a day or more after the receiver's).
     * [sender] and [receiver] are devices in the receiver's verified log.
     */
    fun suiteRefusal(suite: Int, sender: Device, receiver: Device?, sentAt: ULong): Reason? {
        val both = sender.pq && receiver?.pq == true
        if (suite == Protocol.SUITE_XWING) return if (both) null else Reason.BAD_WRAPS
        if (!both) return null
        val senderFrom = checkNotNull(sender.pqFrom)
        val receiverFrom = checkNotNull(receiver.pqFrom) // both: the receiver is in the log, with an X-Wing key
        // Written without sums or negative differences: sent_at is the sender's to choose (Appendix C).
        return if (sentAt >= senderFrom && sentAt >= receiverFrom && sentAt - receiverFrom >= PQ_GRACE_MS) Reason.DOWNGRADED else null
    }

    /**
     * Steps 1 to 15 of §7.6 on [raw], the copy delivered to this device: the envelope and its own
     * wrap body. As device [me] at the clock [now], with its verified log [state],
     * its encryption keys by key ID, and its [replay] record, which an accepted envelope joins.
     * `expired` is judged by [highest], the highest time the device has held on the server's
     * signature (§8.4), which the replay record forgets pairs by; `bad_time` by [now].
     *
     * `sender_not_active` and `unknown_log_head` can mean the log has moved on: the caller fetches
     * new entries and tries again before it treats them as final (§7.6, §7.7).
     */
    suspend fun open(
        p: Primitives,
        raw: ByteArray,
        state: CircleState,
        me: Bytes,
        keys: Map<Bytes, DeviceKey>,
        replay: ReplayRecord,
        now: ULong,
        highest: ULong = now,
    ): Receipt {
        val (env, sender) = try {
            common(p, raw, state, now, replay, highest)
        } catch (e: ProtocolException) {
            return Receipt.Refused(e.reason)
        }
        val mine = env.recipients.firstOrNull { it.id == me } ?: return Receipt.Refused(Reason.NOT_A_RECIPIENT) // 11
        // A suite this device doesn't support can't be opened; other recipients' suites are theirs.
        val size = Protocol.bodySize(mine.suite) ?: return Receipt.Refused(Reason.BAD_WRAP)
        // The suite the sender signed for this device must be the one the log allows (§4.6).
        suiteRefusal(mine.suite, sender, state.device(me), env.header.sentAt)?.let { return Receipt.Refused(it) }
        val body = env.rest
        // A body that isn't the one the sender hashed is the server's or the network's doing (§7.6).
        if (body.size != size || !p.h(Label.WRAP_BODY, body).contentEquals(mine.bodyHash.toByteArray())) {
            return Receipt.Refused(Reason.BAD_WRAP_BODY)
        }
        val key = keys[mine.keyId] ?: return Receipt.Refused(Reason.UNKNOWN_KEY)
        val enc = checkNotNull(Protocol.encSize(mine.suite))
        val info = Envelope.wrapInfo(p, env.headerBytes, mine.id, mine.keyId, mine.suite)
        val secret = key.open(mine.suite, body.copyOfRange(0, enc), info, body.copyOfRange(enc, body.size))
            ?.takeIf { it.size == 32 } ?: return Receipt.Refused(Reason.BAD_WRAP)
        val (payloadKey, nonce) = Envelope.payloadKeys(p, secret) // 12
        val padded = p.crypto.aesGcmOpen(payloadKey, nonce, env.ciphertext, p.h(Label.ENV_AAD, env.recipientsPart))
            ?: return Receipt.Refused(Reason.BAD_CIPHERTEXT)
        val bytes = Padding.unpadBucket(padded) ?: return Receipt.Refused(Reason.BAD_PADDING) // 13
        val payload = Json.parsePayload(bytes) ?: return Receipt.Refused(Reason.BAD_PAYLOAD) // 14
        when (SenderRules.verdict(p, payload, env.header.kind, sender, state, me)) { // 15
            SenderRules.Verdict.NOT_ALLOWED -> return Receipt.Refused(Reason.NOT_ALLOWED)
            SenderRules.Verdict.HELD -> return Receipt.Held(env)
            SenderRules.Verdict.ALLOWED -> {}
        }
        replay.add(env.header.sender, env.header.seq, env.header.sentAt)
        return Receipt.Accepted(env, sender, payload)
    }

    /**
     * What a server checks before it stores an upload (§7.5): steps 1 to 10 of §7.6 with its own
     * clock, then the bodies, the recipients, the time-to-live and, for a circle envelope, the log
     * head and the set of recipients. Null if a server would store it. A sender can run this on its
     * own upload. The server's own record of posted uploads, which makes posting idempotent, is the
     * server's.
     */
    suspend fun serverRefusal(p: Primitives, raw: ByteArray, state: CircleState, now: ULong): Reason? {
        val (env, sender) = try {
            common(p, raw, state, now, null, now)
        } catch (e: ProtocolException) {
            return e.reason
        }
        val h = env.header
        // A suite the server knows for every recipient, then exactly one body for each, each the one
        // the sender hashed. These come before the recipients, so a changed body reads as one.
        if (env.recipients.any { Protocol.bodySize(it.suite) == null }) return Reason.BAD_WRAPS
        val rest = env.rest
        if (rest.size != env.recipients.sumOf { checkNotNull(Protocol.bodySize(it.suite)) }) return Reason.MALFORMED
        var at = 0
        for (x in env.recipients) {
            val n = checkNotNull(Protocol.bodySize(x.suite))
            if (!p.h(Label.WRAP_BODY, rest.copyOfRange(at, at + n)).contentEquals(x.bodyHash.toByteArray())) return Reason.BAD_WRAP_BODY
            at += n
        }
        val receiving = state.receivingDevices().map { it.id }.toSet()
        val named = env.recipients.map { it.id }
        if (named.any { state.device(it)?.kind?.isPresence == true }) {
            // A presence device gets one thing: a direct envelope, to it alone, from a phone or
            // tablet, with a lifetime that says nothing about what it carries.
            if (h.kind != EnvelopeHeader.DIRECT || named.size != 1 || !sender.kind.isPhoneOrTablet) return Reason.BAD_WRAPS
            if (h.ttlS != PRESENCE_TTL_S) return Reason.BAD_TTL
        } else if (named.any { it !in receiving }) {
            return Reason.BAD_WRAPS
        }
        if (h.ttlS !in EnvelopeHeader.TTL_RANGE) return Reason.BAD_TTL
        if (h.kind == EnvelopeHeader.CIRCLE) {
            if (state.hashes.indexOf(h.logHead) < state.receivingChangedSeq) return Reason.STALE_HEAD
            if (named.toSet() != receiving - h.sender) return Reason.BAD_WRAPS
        }
        // Last, the suite §4.6 requires of each body, by the current bundles in the server's log.
        if (env.recipients.any { it.suite != Protocol.wrapSuite(sender.pq, checkNotNull(state.device(it.id)).pq) }) return Reason.BAD_WRAPS
        return null
    }

    /** The one lifetime an envelope to a presence device may have, in seconds (§7.5). */
    const val PRESENCE_TTL_S: Long = 86_400

    /**
     * The recipients of a circle envelope from [sender] (§7.2): every receiving device in [state]
     * but the sender itself. With `log_head` set to [state]'s head, a server accepts the set (§7.5).
     */
    fun circleRecipients(state: CircleState, sender: Bytes): List<Device> = state.receivingDevices().filter { it.id != sender }

    /** Steps 1 to 10 of §7.6 on the envelope at the start of [raw], which receivers and servers share; throws [ProtocolException]. */
    private suspend fun common(p: Primitives, raw: ByteArray, state: CircleState, now: ULong, replay: ReplayRecord?, highest: ULong): Pair<Envelope, Device> {
        val env = Envelope.parse(raw) // 1
        val h = env.header
        if (h.version != Protocol.VERSION || h.suite != Protocol.SUITE) refuse(Reason.BAD_VERSION) // 2
        if (h.kind != EnvelopeHeader.CIRCLE && h.kind != EnvelopeHeader.DIRECT) refuse(Reason.BAD_KIND) // 3
        if (h.circleId != state.circleId) refuse(Reason.WRONG_CIRCLE) // 4
        val sender = state.device(h.sender)?.takeIf { it.kind.receives } ?: refuse(Reason.SENDER_NOT_ACTIVE) // 5
        if (!p.verify(sender.dskPub.toByteArray(), Label.ENVELOPE, env.signedPart, env.sig)) refuse(Reason.BAD_SIGNATURE) // 6
        if (!state.hasEntry(h.logHead)) refuse(Reason.UNKNOWN_LOG_HEAD) // 7
        // 8: compared by subtraction, which can't overflow the way a sum near 2^64 would
        if (highest > h.sentAt && highest - h.sentAt > MAX_AGE_MS) refuse(Reason.EXPIRED)
        if (h.sentAt > now && h.sentAt - now > MAX_AHEAD_MS) refuse(Reason.BAD_TIME)
        if (replay != null && replay.contains(h.sender, h.seq)) refuse(Reason.REPLAY) // 9
        val ids = env.recipients.map { it.id } // 10
        if (ids.size !in 1..MAX_RECIPIENTS || !ids.zipWithNext().all { (a, b) -> a < b }) refuse(Reason.BAD_WRAPS)
        return env to sender
    }

    private fun refuse(reason: Reason): Nothing = throw ProtocolException(reason)
}
