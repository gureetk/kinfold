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

    /**
     * Discarded, for [reason]. [sender] is the device that signed it, as the receiver's verified log
     * knows it, once its signature has verified (§7.6 step 6); null for a refusal before that, which
     * names no one.
     */
    class Refused(val reason: Reason, val sender: Device? = null) : Receipt()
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
     * How long after an X-Wing key enters the log a sender whose head lacked it may still use suite
     * 0x0001 with that device (§7.6).
     */
    const val PQ_GRACE_MS: ULong = 86_400_000UL

    /**
     * The suite the log allows for one receiver's body, as that receiver judges it (§7.6): null,
     * `bad_wraps` or `downgraded`. [sender] and [receiver] are devices in the receiver's verified
     * log, and [headSeq] is the `seq` of the envelope's `log_head` in it: the log as the sender saw
     * it. [suite] is 0x0001 or 0x0002: step 11 has already refused any other.
     *
     * Where both devices had their X-Wing keys at that head, the suite is X-Wing, with no grace: the
     * sender's own signed head shows it knew both keys. Otherwise it is X25519; and where both have
     * X-Wing keys now, only within a day after each key that entered the log after that head.
     * [receiverSince] is when, by this device's own clock, its X-Wing key first entered its log of
     * the circle, if it kept that: its own day runs from the earlier of that and its `pq_at`, so a
     * server that pushed forward the trusted time its entry was dated by can't stretch the day.
     */
    fun suiteRefusal(suite: Int, sender: Device, receiver: Device?, sentAt: ULong, headSeq: Long, receiverSince: ULong? = null): Reason? {
        if (!sender.pq || receiver?.pq != true) return if (suite == Protocol.SUITE_XWING) Reason.BAD_WRAPS else null
        // Both are in the log with X-Wing keys, so both know the entry that gave them one.
        val senderLate = checkNotNull(sender.pqSeq) > headSeq
        val receiverLate = checkNotNull(receiver.pqSeq) > headSeq
        if (!senderLate && !receiverLate) return if (suite == Protocol.SUITE_XWING) null else Reason.DOWNGRADED
        if (suite == Protocol.SUITE_XWING) return Reason.BAD_WRAPS
        val receiverAt = checkNotNull(receiver.pqAt).let { at -> if (receiverSince != null && receiverSince < at) receiverSince else at }
        val late = senderLate && dayPast(sentAt, checkNotNull(sender.pqAt)) || receiverLate && dayPast(sentAt, receiverAt)
        return if (late) Reason.DOWNGRADED else null
    }

    /**
     * Whether [sentAt] is a day or more after [from]. Written without sums or negative differences:
     * `sent_at` is the sender's to choose (Appendix C), and one before [from] is within the day.
     */
    private fun dayPast(sentAt: ULong, from: ULong): Boolean = sentAt >= from && sentAt - from >= PQ_GRACE_MS

    /**
     * Steps 1 to 15 of §7.6 on [raw], the copy delivered to this device: the envelope and its own
     * wrap body. As device [me] at the clock [now], with its verified log [state],
     * its encryption keys by key ID, and its [replay] record, which an accepted envelope joins.
     * `expired` is judged by [highest], the highest time the device has held on the server's
     * signature (§8.4), which the replay record forgets pairs by; `bad_time` by [now]. [pqSince] is
     * when, by this device's own clock, its X-Wing key first entered its log of the circle, if it
     * kept that (see [suiteRefusal]).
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
        pqSince: ULong? = null,
    ): Receipt {
        val (env, sender) = try {
            signed(p, raw, state)
        } catch (e: ProtocolException) {
            return Receipt.Refused(e.reason)
        }
        // From here on the sender's signature has verified, so every refusal names it (§7.6).
        fun refused(reason: Reason) = Receipt.Refused(reason, sender)
        afterSignature(env, state, now, replay, highest)?.let { return refused(it) }
        val mine = env.recipients.firstOrNull { it.id == me } ?: return refused(Reason.NOT_A_RECIPIENT) // 11
        // Only suites 0x0001 and 0x0002 exist (§3.1); another is `bad_wrap`. Other recipients' suites are theirs.
        val size = Protocol.bodySize(mine.suite) ?: return refused(Reason.BAD_WRAP)
        // The suite the sender signed for this device must be the one the log allowed at the head it signed (§4.6, §7.6).
        val headSeq = checkNotNull(state.seqOf(env.header.logHead)) // step 7 found it
        suiteRefusal(mine.suite, sender, state.device(me), env.header.sentAt, headSeq, pqSince)?.let { return refused(it) }
        val body = env.rest
        // A body that isn't the one the sender hashed is the server's or the network's doing (§7.6).
        if (body.size != size || !p.h(Label.WRAP_BODY, body).contentEquals(mine.bodyHash.toByteArray())) {
            return refused(Reason.BAD_WRAP_BODY)
        }
        val key = keys[mine.keyId] ?: return refused(Reason.UNKNOWN_KEY)
        val enc = checkNotNull(Protocol.encSize(mine.suite))
        val info = Envelope.wrapInfo(p, env.headerBytes, mine.id, mine.keyId, mine.suite)
        val secret = key.open(mine.suite, body.copyOfRange(0, enc), info, body.copyOfRange(enc, body.size))
            ?.takeIf { it.size == 32 } ?: return refused(Reason.BAD_WRAP)
        val (payloadKey, nonce) = Envelope.payloadKeys(p, secret) // 12
        val padded = p.crypto.aesGcmOpen(payloadKey, nonce, env.ciphertext, p.h(Label.ENV_AAD, env.recipientsPart))
            ?: return refused(Reason.BAD_CIPHERTEXT)
        val bytes = Padding.unpadBucket(padded) ?: return refused(Reason.BAD_PADDING) // 13
        val payload = Json.parsePayload(bytes) ?: return refused(Reason.BAD_PAYLOAD) // 14
        when (SenderRules.verdict(p, payload, env.header.kind, sender, state, me)) { // 15
            SenderRules.Verdict.NOT_ALLOWED -> return refused(Reason.NOT_ALLOWED)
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
            signed(p, raw, state)
        } catch (e: ProtocolException) {
            return e.reason
        }
        afterSignature(env, state, now, null, now)?.let { return it }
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

    /**
     * Steps 1 to 6 of §7.6 on the envelope at the start of [raw], which receivers and servers share:
     * the envelope and the device whose signature verified. Throws [ProtocolException].
     */
    private suspend fun signed(p: Primitives, raw: ByteArray, state: CircleState): Pair<Envelope, Device> {
        val env = Envelope.parse(raw) // 1
        val h = env.header
        if (h.version != Protocol.VERSION || h.suite != Protocol.SUITE) refuse(Reason.BAD_VERSION) // 2
        if (h.kind != EnvelopeHeader.CIRCLE && h.kind != EnvelopeHeader.DIRECT) refuse(Reason.BAD_KIND) // 3
        if (h.circleId != state.circleId) refuse(Reason.WRONG_CIRCLE) // 4
        val sender = state.device(h.sender)?.takeIf { it.kind.receives } ?: refuse(Reason.SENDER_NOT_ACTIVE) // 5
        if (!p.verify(sender.dskPub.toByteArray(), Label.ENVELOPE, env.signedPart, env.sig)) refuse(Reason.BAD_SIGNATURE) // 6
        return env to sender
    }

    /** Steps 7 to 10 of §7.6 on an envelope whose signature verified, which receivers and servers share: the reason, or null. */
    private fun afterSignature(env: Envelope, state: CircleState, now: ULong, replay: ReplayRecord?, highest: ULong): Reason? {
        val h = env.header
        if (!state.hasEntry(h.logHead)) return Reason.UNKNOWN_LOG_HEAD // 7
        // 8: compared by subtraction, which can't overflow the way a sum near 2^64 would
        if (highest > h.sentAt && highest - h.sentAt > MAX_AGE_MS) return Reason.EXPIRED
        if (h.sentAt > now && h.sentAt - now > MAX_AHEAD_MS) return Reason.BAD_TIME
        if (replay != null && replay.contains(h.sender, h.seq)) return Reason.REPLAY // 9
        // 10: the count comes from the length, so the list is built only once it is known to be short
        if (env.recipientCount !in 1..MAX_RECIPIENTS) return Reason.BAD_WRAPS
        if (!env.recipients.zipWithNext().all { (a, b) -> a.id < b.id }) return Reason.BAD_WRAPS
        return null
    }

    private fun refuse(reason: Reason): Nothing = throw ProtocolException(reason)
}
