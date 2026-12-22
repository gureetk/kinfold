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
    /**
     * Every check passed: act on [payload]. The pair (sender, seq) is now in the replay record.
     * [downgradedFor] are the other devices whose copies [sender] sealed with the older suite where
     * the log no longer allowed it (§7.6): this device's own copy was sound, and its person is told
     * all the same, since the server needn't have delivered those copies to anyone. [unheard] are the
     * entries, each by its `seq`, that changed the set of receiving devices more than a day ago by
     * this device's own clock, and that [sender] still hasn't heard of; [leftOut] are the receiving
     * devices the envelope should name and doesn't (§7.2).
     */
    class Accepted(
        val envelope: Envelope,
        val sender: Device,
        val payload: Json.Obj,
        val downgradedFor: List<Device> = emptyList(),
        val unheard: List<Long> = emptyList(),
        val leftOut: List<Device> = emptyList(),
    ) : Receipt()

    /**
     * Every check up to step 15 passed, but the sender rule for this payload needs roles, and this
     * device's private state is frozen (§6.5). Keep the envelope and open it again once caught up.
     */
    class Held(val envelope: Envelope) : Receipt()

    /**
     * Discarded, for [reason]. [sender] is the device that signed it, as the receiver's verified log
     * knows it, once its signature has verified (§7.6 step 6); null for a refusal before that, which
     * names no one. [against] is the envelope's `seq` where the refusal counts against its sender,
     * as one that is faulty or sends noise, and null where it doesn't.
     */
    class Refused(val reason: Reason, val sender: Device? = null, val against: ULong? = null) : Receipt()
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
     * How long this device knows of a change to the set of receiving devices before it tells its
     * person of a sender that doesn't (§7.6).
     */
    const val UNHEARD_AFTER_MS: ULong = 86_400_000UL

    /**
     * The suite the log allows for the body sealed to [receiver], as this device judges it (§7.6):
     * null, `bad_wraps` or `downgraded`. [sender] and [receiver], which is this device or another
     * recipient ([downgradedFor]), are devices in this device's verified log, and [headSeq] is the
     * `seq` of the envelope's `log_head` in it: the log as the sender saw it. [suite] is 0x0001 or
     * 0x0002: step 11 has already refused any other.
     *
     * Where both devices had their X-Wing keys at that head, the suite is X-Wing, with no grace: the
     * sender's own signed head shows it knew both keys. Otherwise it is X25519; and where both have
     * X-Wing keys now, only within the day of each device whose key entered the log after that head.
     *
     * [receiverSince] and [senderSince] are this device's own records for the two: when, by its own
     * wall clock, the entry that gave the device its X-Wing key first stood in this device's
     * verified log, or null where it holds none for that entry. [wallNow] is that wall clock now.
     * `sent_at` and `pq_at` are times a server moves, the first by any time it signs; the records
     * and the wall clock it can't, so they are what keeps it from stretching the day, whatever it
     * signs and however long an envelope says it lives. Without them only the log's times are
     * judged, as the vectors do.
     */
    fun suiteRefusal(
        suite: Int,
        sender: Device,
        receiver: Device?,
        sentAt: ULong,
        headSeq: Long,
        receiverSince: ULong? = null,
        senderSince: ULong? = null,
        wallNow: ULong? = null,
    ): Reason? {
        if (!sender.pq || receiver?.pq != true) return if (suite == Protocol.SUITE_XWING) Reason.BAD_WRAPS else null
        // Both are in the log with X-Wing keys, so both know the entry that gave them one.
        val senderLate = checkNotNull(sender.pqSeq) > headSeq
        val receiverLate = checkNotNull(receiver.pqSeq) > headSeq
        if (!senderLate && !receiverLate) return if (suite == Protocol.SUITE_XWING) null else Reason.DOWNGRADED
        if (suite == Protocol.SUITE_XWING) return Reason.BAD_WRAPS
        val late = senderLate && dayOver(sentAt, checkNotNull(sender.pqAt), senderSince, wallNow) ||
            receiverLate && dayOver(sentAt, checkNotNull(receiver.pqAt), receiverSince, wallNow)
        return if (late) Reason.DOWNGRADED else null
    }

    /**
     * Whether the day of a device whose X-Wing key entered the log at [pqAt] is over for an
     * envelope sent at [sentAt] (§7.6): `sent_at` is a day or more after the earlier of [pqAt] and
     * this device's own record [since], or this device's wall clock [wallNow] is more than a day
     * after the record. The envelope's lifetime plays no part: a server can sign a sender it holds
     * back an old time, which keeps `sent_at` inside the day, and a lifetime added to the wall
     * clock's day would then have this device open what that sender seals for as long as its
     * envelopes say they live. Written without negative differences: `sent_at` is the sender's to
     * choose (Appendix C), and one before the day began is within it.
     */
    private fun dayOver(sentAt: ULong, pqAt: ULong, since: ULong?, wallNow: ULong?): Boolean {
        // A record later than the clock means the clock was set back since: the day counts from the clock.
        val record = if (since != null && wallNow != null && since > wallNow) wallNow else since
        val from = if (record != null && record < pqAt) record else pqAt
        if (sentAt >= from && sentAt - from >= PQ_GRACE_MS) return true
        // A day after this device first saw the entry, by its own clock, whatever sent_at and ttl_s say.
        return record != null && wallNow != null && wallNow - record > PQ_GRACE_MS
    }

    /**
     * The other recipients of [env] whose entries name the older suite where the log no longer
     * allowed it, as this device, [me], judges them by [suiteRefusal] (§7.6). Every recipient's
     * suite is among what the sender signed, so each receiver can tell of a downgrade that a
     * dishonest server keeps from the device it was for. Only `downgraded` counts: `bad_wraps` can
     * be the honest sealing of a sender that knew a device before it was removed and added again. A
     * device that [state] no longer holds, and a suite this version doesn't know, aren't judged.
     */
    private fun downgradedFor(env: Envelope, sender: Device, me: Bytes, state: CircleState, headSeq: Long, own: OwnClock?): List<Device> =
        env.recipients.filter { it.id != me && it.suite == Protocol.SUITE }.mapNotNull { state.device(it.id) }.filter {
            suiteRefusal(Protocol.SUITE, sender, it, env.header.sentAt, headSeq, own?.since(it), own?.since(sender), own?.now) == Reason.DOWNGRADED
        }

    /**
     * The changes to the set of receiving devices that the sender of [env] hasn't heard of though
     * they are old news to this device (§7.6): the entries, each by its `seq`, that come after the
     * head it signed, and that have stood in this device's own log for more than a day by its own
     * wall clock. An honest server takes no circle envelope on a head from before such a change
     * (§7.5), so what it still delivers it stored before, and a device that reads its inbox within
     * the day never sees one this old. A server that holds a removal back keeps the sender sending
     * to whoever was removed, and only the others can tell. They go by nothing the server moves:
     * `sent_at` follows the time it signs the sender, and `received_at` it writes itself.
     */
    private fun unheard(env: Envelope, state: CircleState, headSeq: Long, own: OwnClock?): List<Long> {
        if (env.header.kind != EnvelopeHeader.CIRCLE || own == null) return emptyList()
        return state.receivingChanges.filter { seq ->
            val seen = own.changes[seq]
            seq > headSeq && seen != null && seen < own.now && own.now - seen > UNHEARD_AFTER_MS
        }
    }

    /**
     * The receiving devices that [env], a circle envelope, leaves out (§7.2), for its receiver,
     * [me]. Judged only where the sender's head is at or after the last change to the set in this
     * device's log, for then both know the same set.
     */
    private fun leftOut(env: Envelope, me: Bytes, state: CircleState, headSeq: Long): List<Device> {
        if (env.header.kind != EnvelopeHeader.CIRCLE || headSeq < state.receivingChangedSeq) return emptyList()
        val named = env.recipients.mapTo(HashSet()) { it.id }
        return circleRecipients(state, env.header.sender).filter { it.id !in named && it.id != me }
    }

    /** The entry at [seq] of a circle's log, which gave [device] its X-Wing key: the device's `pq_seq` (§6.1). */
    data class PqEntry(val device: Bytes, val seq: Long)

    /**
     * What a receiver holds outside the log for §7.6: its own records, each the time by its wall
     * clock at which an entry first stood in its verified log, and that wall clock [now], which no
     * server sets. [records] are for step 11's day; [changes], by `seq`, for the entries that
     * changed the set of receiving devices ([unheard]).
     */
    class OwnClock(val records: Map<PqEntry, ULong>, val now: ULong, val changes: Map<Long, ULong> = emptyMap()) {
        /** The record for the entry that gave [device] its current X-Wing key, if there is one. */
        fun since(device: Device?): ULong? = device?.pqSeq?.let { records[PqEntry(device.id, it)] }
    }

    /**
     * Steps 1 to 15 of §7.6 on [raw], the copy delivered to this device: the envelope and its own
     * wrap body. As device [me] at the clock [now], with its verified log [state],
     * its encryption keys by key ID, and its [replay] record, which an accepted envelope joins.
     * `expired` is judged by [highest], the highest time the device has held on the server's
     * signature (§8.4), which the replay record forgets pairs by; `bad_time` by [now]. [own] is
     * what the device keeps by its own wall clock for step 11's day (see [suiteRefusal]) and for a
     * sender that hasn't heard of a change (see [unheard]).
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
        own: OwnClock? = null,
    ): Receipt {
        val (env, sender) = try {
            signed(p, raw, state)
        } catch (e: ProtocolException) {
            return Receipt.Refused(e.reason)
        }
        // From here on the sender's signature has verified, so every refusal names it (§7.6).
        fun refused(reason: Reason) = Receipt.Refused(reason, sender)
        // Everything from the suite here to the payload is among what the sender signed: a failure there is its doing.
        fun noise(reason: Reason) = Receipt.Refused(reason, sender, against = env.header.seq)
        afterSignature(env, state, now, replay, highest)?.let { return refused(it) }
        val mine = env.recipients.firstOrNull { it.id == me } ?: return refused(Reason.NOT_A_RECIPIENT) // 11
        // Only suites 0x0001 and 0x0002 exist (§3.1); another is `bad_wrap`. Other recipients' suites are theirs.
        val size = Protocol.bodySize(mine.suite) ?: return noise(Reason.BAD_WRAP)
        // The suite the sender signed for this device must be the one the log allowed at the head it signed (§4.6, §7.6).
        val headSeq = checkNotNull(state.seqOf(env.header.logHead)) // step 7 found it
        val receiver = state.device(me)
        suiteRefusal(mine.suite, sender, receiver, env.header.sentAt, headSeq, own?.since(receiver), own?.since(sender), own?.now)
            ?.let { why ->
                // Where both have X-Wing now, one of them was removed and added again since that head, and an
                // honest sender knew its earlier key. A downgrade has an alert of its own.
                return if (why == Reason.BAD_WRAPS && !(sender.pq && receiver?.pq == true)) noise(why) else refused(why)
            }
        val body = env.rest
        // A body that isn't the one the sender hashed is the server's or the network's doing (§7.6).
        if (body.size != size || !p.h(Label.WRAP_BODY, body).contentEquals(mine.bodyHash.toByteArray())) {
            return refused(Reason.BAD_WRAP_BODY)
        }
        val key = keys[mine.keyId] ?: return refused(Reason.UNKNOWN_KEY)
        val enc = checkNotNull(Protocol.encSize(mine.suite))
        val info = Envelope.wrapInfo(p, env.headerBytes, mine.id, mine.keyId, mine.suite)
        val secret = key.open(mine.suite, body.copyOfRange(0, enc), info, body.copyOfRange(enc, body.size))
            ?.takeIf { it.size == 32 }
            // A device that has lost X-Wing can open no such body, whoever sent it (§4.4).
            ?: return if (mine.suite == Protocol.SUITE || (key.xwing != null && p.xwingReady())) noise(Reason.BAD_WRAP) else refused(Reason.BAD_WRAP)
        val (payloadKey, nonce) = Envelope.payloadKeys(p, secret) // 12
        val padded = p.crypto.aesGcmOpen(payloadKey, nonce, env.ciphertext, p.h(Label.ENV_AAD, env.recipientsPart))
            ?: return noise(Reason.BAD_CIPHERTEXT)
        val bytes = Padding.unpadBucket(padded) ?: return noise(Reason.BAD_PADDING) // 13
        val payload = Json.parsePayload(bytes) ?: return noise(Reason.BAD_PAYLOAD) // 14
        when (SenderRules.verdict(p, payload, env.header.kind, sender, state, me)) { // 15
            SenderRules.Verdict.NOT_ALLOWED -> return noise(Reason.NOT_ALLOWED)
            SenderRules.Verdict.HELD -> return Receipt.Held(env)
            SenderRules.Verdict.ALLOWED -> {}
        }
        replay.add(env.header.sender, env.header.seq, env.header.sentAt)
        return Receipt.Accepted(
            env, sender, payload, downgradedFor(env, sender, me, state, headSeq, own),
            unheard(env, state, headSeq, own), leftOut(env, me, state, headSeq),
        )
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
