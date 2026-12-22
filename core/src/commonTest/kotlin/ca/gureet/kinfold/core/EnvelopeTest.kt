// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.envelope.MemoryReplayRecord
import ca.gureet.kinfold.core.envelope.Receipt
import ca.gureet.kinfold.core.envelope.ReplayRecord
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.payload.Approx
import ca.gureet.kinfold.core.payload.EpochSecrets
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PositionE7
import ca.gureet.kinfold.core.payload.ReportTimes
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Padding
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.hexBytes
import ca.gureet.kinfold.core.wire.toHex
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The `envelopes`, `approx` and `report_times` vectors (PROTOCOL.md §7, §8), and the envelopes of `post_quantum`
 * (§17): every valid envelope opened by each recipient, every invalid one refused for the vector's
 * reason, the server's checks, replays, and a device whose private state is frozen.
 */
class EnvelopeTest {
    private val crypto = platformCrypto()
    private val p = Primitives(crypto)
    private val e = Vectors.group("envelopes")
    private val now = e.get("receiver_now").asLong.toULong()
    private val entries = Vectors.group("log").list("entries")
    private val secrets: Map<Long, ByteArray> =
        Vectors.group("log").getAsJsonObject("epoch_secrets").entrySet().associate { it.key.toLong() to hexBytes(it.value.asString) }
    private val states = mutableMapOf<Int, CircleState>()

    /** Each device's vector object, by its label (`person/device`). */
    private val devices: Map<String, JsonObject> = Vectors.group("identities").entrySet()
        .flatMap { (_, person) -> person.asJsonObject.getAsJsonObject("devices").entrySet().map { it.value.asJsonObject } }
        .associateBy { it.str("label") }

    /** The upload of a valid vector: the envelope, then its recipients' bodies in the order listed (§7.1). */
    private fun uploadOf(t: JsonObject): ByteArray =
        t.list("recipients").fold(t.hex("envelope")) { acc, r -> acc + r.hex("body") }

    /** The copy of a valid vector that one recipient gets: the envelope and its own body. */
    private fun copyOf(t: JsonObject, r: JsonObject): ByteArray = t.hex("envelope") + r.hex("body")

    @Test
    fun valid() = sync {
        val cases = e.list("valid")
        assertEquals(34, cases.size)
        for (t in cases) {
            val name = t.str("name")
            val state = stateAt(t.int("log_seq"))
            val upload = uploadOf(t)
            val want = objOf(t.getAsJsonObject("payload"))
            for (r in t.list("recipients")) {
                assertContentEquals(copyOf(t, r), Envelope.copyFor(upload, Bytes.of(r.hex("device_id"))), "$name: the copy for ${r.str("device")}")
                val got = open(copyOf(t, r), state, r.hex("device_id"), r.getAsJsonObject("keys"))
                assertIs<Receipt.Accepted>(got, "$name -> ${r.str("device")}: ${(got as? Receipt.Refused)?.reason}")
                assertEquals(want, got.payload, "$name -> ${r.str("device")}")
            }
            assertNull(Envelopes.serverRefusal(p, upload, state, now), "$name: a server stores it")
            assertEquals(t.int("padded_length"), Padding.pad(t.hex("payload_bytes")).size, "$name: bucket")
        }
    }

    @Test
    fun invalid() = sync {
        val cases = e.list("invalid")
        assertEquals(66, cases.size)
        for (t in cases) {
            val name = t.str("name")
            val state = stateAt(t.int("log_seq"))
            val got = open(t.hex("copy"), state, t.hex("receiver_device_id"), t.getAsJsonObject("receiver_keys"))
            assertEquals(t.str("error"), (got as? Receipt.Refused)?.reason?.code, name)
            val serverError = t.get("server_error").takeUnless { it.isJsonNull }?.asString
            assertEquals(serverError, Envelopes.serverRefusal(p, t.hex("upload"), state, now)?.code, "$name (server)")
            // A refusal names the sender once its signature has verified (§7.6 step 6), and no one before.
            val sender = (got as Receipt.Refused).sender
            if (t.str("error") in BEFORE_SIGNATURE) {
                assertNull(sender, "$name names no one")
            } else {
                namesItsSender(sender, t.hex("copy"), state, name)
            }
            assertEquals(countsAgainst(t), got.against, "$name: against its sender")
        }
    }

    /**
     * The `seq` that the refusal of [t] counts against its sender by (§7.6), or null where it doesn't.
     * A device that can't use X-Wing can't open such a body, whatever is wrong with it: then it
     * doesn't.
     */
    private fun countsAgainst(t: JsonObject): ULong? {
        if (!t.bool("against_sender")) return null
        val env = Envelope.parse(t.hex("copy"))
        val unable = t.str("error") == "bad_wrap" && !p.hasXWing &&
            env.recipients.single { it.id == Bytes.of(t.hex("receiver_device_id")) }.suite == Protocol.SUITE_XWING
        return if (unable) null else env.header.seq
    }

    private fun namesItsSender(sender: Device?, copy: ByteArray, state: CircleState, name: String) {
        val signer = Envelope.parse(copy).header.sender
        assertEquals(signer, assertNotNull(sender, "$name names its sender").id, name)
        assertEquals(assertNotNull(state.device(signer)).accountId, sender.accountId, "$name: the sender's account in the log")
    }

    @Test
    fun serverRejects() = sync {
        val cases = e.list("server_rejects")
        assertEquals(16, cases.size)
        for (t in cases) {
            val name = t.str("name")
            val state = stateAt(t.int("log_seq"))
            assertEquals(t.str("server_error"), Envelopes.serverRefusal(p, t.hex("upload"), state, now)?.code, "$name (server)")
            val got = open(t.hex("copy"), state, t.hex("receiver_device_id"), t.getAsJsonObject("receiver_keys"))
            assertIs<Receipt.Accepted>(got, "$name: the receiver opens it")
            assertEquals(objOf(t.getAsJsonObject("payload")), got.payload, name)
        }
    }

    @Test
    fun replay() = sync {
        val t = e.getAsJsonObject("replay")
        val state = stateAt(t.int("log_seq"))
        val record = MemoryReplayRecord()
        val got = t.getAsJsonArray("sequence").map { raw ->
            when (val r = open(hexBytes(raw.asString), state, t.hex("receiver_device_id"), t.getAsJsonObject("receiver_keys"), record)) {
                is Receipt.Accepted -> "ok"
                is Receipt.Refused -> r.reason.code
                is Receipt.Held -> "held"
            }
        }
        assertEquals(t.getAsJsonArray("results").map { it.asString }, got)
    }

    /** Beyond the vector file: a frozen device holds payloads whose sender rule needs roles, and only those. */
    @Test
    fun frozenState() = sync {
        val frozen = MemberLog.replay(p, entries.map { it.hex("raw") }, mapOf(0L to secrets.getValue(0L))).first
        assertNotNull(frozen.privateUnknownFrom)
        val byName = (e.list("valid") + e.list("invalid")).associateBy { it.str("name") }
        suspend fun openFrozen(name: String): Receipt {
            val t = byName.getValue(name)
            val r = t.optArray("recipients")?.first()?.asJsonObject
            return if (r != null) {
                open(copyOf(t, r), frozen, r.hex("device_id"), r.getAsJsonObject("keys"))
            } else {
                open(t.hex("copy"), frozen, t.hex("receiver_device_id"), t.getAsJsonObject("receiver_keys"))
            }
        }
        for (name in listOf("f9", "not_allowed_pause_request_from_adult")) {
            assertIs<Receipt.Held>(openFrozen(name), "held while frozen: $name")
        }
        for (name in listOf("f1", "f5", "f6", "f7", "f10")) {
            val got = openFrozen(name)
            assertIs<Receipt.Accepted>(got, "opened while frozen: $name")
            assertEquals(objOf(byName.getValue(name).getAsJsonObject("payload")), got.payload, name)
        }
        assertEquals(Reason.NOT_ALLOWED, (openFrozen("not_allowed_web_sends_location") as? Receipt.Refused)?.reason)
        assertEquals(Reason.NOT_ALLOWED, (openFrozen("not_allowed_place_in_envelope") as? Receipt.Refused)?.reason)
    }

    /** What a receiver tells of an envelope it opens (§7.6, §7.2): changes its sender hasn't heard of, by the receiver's own times alone, and devices left out. */
    @Test
    fun whatAReceiverTells() = sync {
        val tells = e.list("tells")
        assertEquals(12, tells.size)
        for (t in tells) {
            val name = t.str("name")
            val state = stateAt(t.int("log_seq"))
            val me = Bytes.of(t.hex("receiver_device_id"))
            val seen = t.list("changes_seen").associate { it.get("seq").asLong to it.get("at").asLong.toULong() }
            suspend fun got(own: Envelopes.OwnClock?) =
                assertIs<Receipt.Accepted>(Envelopes.open(p, t.hex("copy"), state, me, keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), now, now, own), name)
            val own = got(Envelopes.OwnClock(emptyMap(), t.get("wall_now").asLong.toULong(), seen))
            assertEquals(objOf(t.getAsJsonObject("payload")), own.payload, name)
            assertEquals(t.getAsJsonArray("unheard").map { it.asLong }, own.unheard, "$name: unheard")
            val leftOut = t.getAsJsonArray("left_out").map { it.asString }
            assertEquals(leftOut, own.leftOut.map { it.id.hex }.sorted(), "$name: left out")
            // With no records of its own, a device can tell only who was left out.
            val none = got(null)
            assertEquals(emptyList(), none.unheard, name)
            assertEquals(leftOut, none.leftOut.map { it.id.hex }.sorted(), name)
        }
    }

    /**
     * Every valid envelope sealed again with a fresh secret and fresh HPKE keys (Tink can't fix
     * the ephemeral key, so this can't be byte for byte), then opened by each recipient.
     */
    @Test
    fun sealAndOpen() = sync {
        for (t in e.list("valid")) {
            val name = t.str("name")
            val state = stateAt(t.int("log_seq"))
            val sender = devices.getValue(t.str("sender"))
            val original = Envelope.parse(t.hex("envelope"))
            val header = EnvelopeHeader(
                kind = t.int("kind"),
                circleId = checkNotNull(state.circleId),
                sender = Bytes.of(sender.hex("device_id")),
                seq = t.get("seq").asLong.toULong(),
                sentAt = t.get("sent_at").asLong.toULong(),
                ttlS = t.get("ttl_s").asLong,
                logHead = Bytes.of(t.hex("log_head")),
            )
            val recipients = original.recipients.map { checkNotNull(state.device(it.id)) }
            val senderPq = checkNotNull(state.device(header.sender)).pq
            val upload = Envelope.seal(p, crypto.ed25519(sender.hex("dsk_seed")), header, recipients, t.hex("payload_bytes"), senderPq)
            assertEquals(uploadOf(t).size, upload.size, "$name: size")
            assertContentEquals(t.hex("envelope").copyOf(EnvelopeHeader.SIZE), upload.copyOf(EnvelopeHeader.SIZE), "$name: header")
            for (r in t.list("recipients")) {
                val copy = checkNotNull(Envelope.copyFor(upload, Bytes.of(r.hex("device_id")))) { "$name: a copy for ${r.str("device")}" }
                val got = open(copy, state, r.hex("device_id"), r.getAsJsonObject("keys"))
                assertIs<Receipt.Accepted>(got, "$name -> ${r.str("device")}: ${(got as? Receipt.Refused)?.reason}")
                assertEquals(objOf(t.getAsJsonObject("payload")), got.payload, name)
            }
            assertNull(Envelopes.serverRefusal(p, upload, state, now), "$name: a server stores it")
        }
    }

    /**
     * The post-quantum envelopes against their own log: mixed suites, refused downgrades, broken
     * X-Wing bodies, and X25519 bodies a receiver takes but a server refuses. A platform without
     * X-Wing skips opening suite 0x0002 bodies, as §17 allows, and checks everything else.
     */
    @Test
    fun postQuantum() = sync {
        val pq = Vectors.group("post_quantum").getAsJsonObject("envelopes")
        val pqNow = pq.get("receiver_now").asLong.toULong()
        val valid = pq.list("valid")
        assertEquals(listOf("mixed", "classical_sender", "all_xwing"), valid.map { it.str("name") })
        var opened = 0
        for (t in valid) {
            val name = t.str("name")
            val state = pqStateAt(t.int("log_seq"))
            val upload = uploadOf(t)
            val env = Envelope.parse(t.hex("envelope"))
            val want = objOf(t.getAsJsonObject("payload"))
            val senderPq = checkNotNull(state.device(env.header.sender)).pq
            for (r in t.list("recipients")) {
                val id = Bytes.of(r.hex("device_id"))
                val suite = env.recipients.single { it.id == id }.suite
                val receiver = checkNotNull(state.device(id))
                assertEquals(Protocol.wrapSuite(senderPq, receiver.pq), suite, "$name -> ${r.str("device")}: the suite")
                assertEquals(Protocol.bodySize(suite), r.hex("body").size, "$name -> ${r.str("device")}: the body")
                assertContentEquals(copyOf(t, r), Envelope.copyFor(upload, id), "$name: the copy for ${r.str("device")}")
                if (suite == Protocol.SUITE_XWING && !p.hasXWing) continue
                val got = Envelopes.open(p, copyOf(t, r), state, id, keys(r.getAsJsonObject("keys")), MemoryReplayRecord(), pqNow)
                assertIs<Receipt.Accepted>(got, "$name -> ${r.str("device")}: ${(got as? Receipt.Refused)?.reason}")
                assertEquals(want, got.payload, "$name -> ${r.str("device")}")
                assertEquals(emptyList(), got.downgradedFor.map { it.id }, "$name -> ${r.str("device")}: nobody's copy was downgraded")
                opened++
            }
            assertNull(Envelopes.serverRefusal(p, upload, state, pqNow), "$name: a server stores it")
            assertEquals(t.bool("rebuild"), env.recipients.all { it.suite == Protocol.SUITE }, "$name: rebuild")
            // Sealed again here, with each recipient's suite, where this platform can make them all.
            if (t.bool("rebuild") || p.hasXWing) {
                val sender = devices.getValue(t.str("sender"))
                val again = Envelope.seal(
                    p, crypto.ed25519(sender.hex("dsk_seed")), env.header, env.recipients.map { checkNotNull(state.device(it.id)) },
                    t.hex("payload_bytes"), senderPq,
                )
                assertEquals(upload.size, again.size, "$name: sealed again, size")
                assertNull(Envelopes.serverRefusal(p, again, state, pqNow), "$name: sealed again, a server stores it")
                for (r in t.list("recipients")) {
                    val copy = checkNotNull(Envelope.copyFor(again, Bytes.of(r.hex("device_id"))))
                    val got = Envelopes.open(p, copy, state, Bytes.of(r.hex("device_id")), keys(r.getAsJsonObject("keys")), MemoryReplayRecord(), pqNow)
                    assertEquals(want, assertIs<Receipt.Accepted>(got, "$name: sealed again -> ${r.str("device")}").payload)
                }
            }
        }
        assertTrue(opened >= 5, "the X25519 bodies open everywhere")

        val invalid = pq.list("invalid")
        assertEquals(16, invalid.size)
        for (t in invalid) {
            val name = t.str("name")
            val state = pqStateAt(t.int("log_seq"))
            val got = Envelopes.open(p, t.hex("copy"), state, Bytes.of(t.hex("receiver_device_id")), keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow)
            assertEquals(t.str("error"), (got as? Receipt.Refused)?.reason?.code, name)
            val serverError = t.get("server_error").takeUnless { it.isJsonNull }?.asString
            assertEquals(serverError, Envelopes.serverRefusal(p, t.hex("upload"), state, pqNow)?.code, "$name (server)")
            // Each comes after the signature, so the receiver can name who sent it: `downgraded` must (§7.6).
            namesItsSender((got as Receipt.Refused).sender, t.hex("copy"), state, name)
            assertEquals(countsAgainst(t), got.against, "$name: against its sender")
        }

        val rejects = pq.list("server_rejects")
        assertEquals(
            listOf(
                "grace", "before_sender_key", "grace_last_ms", "before_receiver_key", "sender_key_in_flight", "sender_grace_last_ms", "two_days_last_ms",
                "other_copy_downgraded", "other_copy_late_head", "other_copy_last_ms", "other_copies_late_sender", "other_copy_readded", "other_copy_unknown_suite",
            ),
            rejects.map { it.str("name") },
        )
        for (t in rejects) {
            val name = t.str("name")
            val state = pqStateAt(t.int("log_seq"))
            assertEquals(t.str("server_error"), Envelopes.serverRefusal(p, t.hex("upload"), state, pqNow)?.code, "$name (server)")
            val me = Bytes.of(t.hex("receiver_device_id"))
            if (!p.hasXWing && Envelope.parse(t.hex("copy")).recipients.single { it.id == me }.suite == Protocol.SUITE_XWING) continue
            val got = Envelopes.open(p, t.hex("copy"), state, me, keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow)
            assertEquals(objOf(t.getAsJsonObject("payload")), assertIs<Receipt.Accepted>(got, "$name: the receiver opens it").payload, name)
            // The others whose copies were sealed too weakly, which this device tells of though its own was sound.
            val others = if (t.has("downgraded_for")) t.getAsJsonArray("downgraded_for").map { it.asString } else emptyList()
            assertEquals(others, got.downgradedFor.map { it.id.hex }, "$name: downgraded for")
        }
    }

    /**
     * Step 11's suite by hand (§7.6), on the post-quantum log's last state: `a`, whose X-Wing key
     * entered the log first, and `b`, judged on a head that holds both keys and on the head just
     * before b's; then the receiver's own clock, which no vector holds, whose earlier time shortens
     * its own day and never lengthens it.
     */
    @Test
    fun theSuiteIsJudgedAtTheHead() = sync {
        val log = Vectors.group("post_quantum").getAsJsonObject("log")
        val state = pqStateAt(log.int("final_seq"))
        val pqs = state.receivingDevices().filter { it.pq }.sortedBy { it.pqSeq }
        val a = pqs.first()
        val b = pqs.last()
        val x1 = Protocol.SUITE
        val x2 = Protocol.SUITE_XWING
        val day = Envelopes.PQ_GRACE_MS
        val half = day / 2UL
        val at = checkNotNull(b.pqAt)
        val both = checkNotNull(b.pqSeq)
        val before = both - 1
        assertTrue(checkNotNull(a.pqSeq) <= before, "a had its key before b")
        fun refusal(suite: Int, sender: Device, receiver: Device, sentAt: ULong, head: Long, since: ULong? = null) =
            Envelopes.suiteRefusal(suite, sender, receiver, sentAt, head, since)

        assertEquals(Reason.DOWNGRADED, refusal(x1, a, b, at, both), "X25519 on a head with both keys, at once")
        assertNull(refusal(x2, a, b, at + day * 2UL, both), "X-Wing on a head with both keys")
        for ((s, r, who) in listOf(Triple(a, b, "receiver"), Triple(b, a, "sender"))) {
            assertEquals(Reason.BAD_WRAPS, refusal(x2, s, r, at, before), "X-Wing on a head before the $who's key")
            assertNull(refusal(x1, s, r, at - 1UL, before), "X25519 before the $who's key")
            assertNull(refusal(x1, s, r, at + day - 1UL, before), "X25519 in the last millisecond of the $who's day")
            assertEquals(Reason.DOWNGRADED, refusal(x1, s, r, at + day, before), "X25519 a day after the $who's key")
        }
        val classical = Device(b.id, b.accountId, b.dskPub, b.kind, null, null, b.addedBy)
        assertEquals(Reason.BAD_WRAPS, refusal(x2, a, classical, at, both), "X-Wing to a device without a key")
        assertNull(refusal(x1, a, classical, at + day * 30UL, both), "X25519 to a device without a key")

        // The receiver's own clock saw its key enter the log half a day before the entry's created_at says.
        val since = at - half
        assertEquals(Reason.DOWNGRADED, refusal(x1, a, b, at + half, before, since), "a day by the receiver's own clock")
        assertNull(refusal(x1, a, b, at + half - 1UL, before, since), "within a day by the receiver's own clock")
        assertNull(refusal(x1, a, b, at + day - 1UL, before, at + day), "a later time by its own clock changes nothing")
        assertNull(refusal(x1, b, a, at + day - 1UL, before, since), "the receiver's clock doesn't shorten the sender's day")
    }

    /**
     * The receiver's own records and wall clock (§7.6), which no vector holds, by hand: `a` had its
     * X-Wing key first, and `b` is judged on the head just before its own, as the receiver and as
     * the sender. A server sets both of the times the log and an envelope give for b's day; what
     * the receiver noted by its own clock keeps the day from being stretched either way.
     */
    @Test
    fun theReceiversOwnRecordsBoundTheDay() = sync {
        val log = Vectors.group("post_quantum").getAsJsonObject("log")
        val state = pqStateAt(log.int("final_seq"))
        val pqs = state.receivingDevices().filter { it.pq }.sortedBy { it.pqSeq }
        val a = pqs.first()
        val b = pqs.last()
        val x1 = Protocol.SUITE
        val x2 = Protocol.SUITE_XWING
        val day = Envelopes.PQ_GRACE_MS
        val hour = 3_600_000UL
        val at = checkNotNull(b.pqAt)
        val before = checkNotNull(b.pqSeq) - 1
        val judges = mapOf<String, (ULong, ULong?, ULong?) -> Reason?>(
            "receiver" to { sentAt, since, wall -> Envelopes.suiteRefusal(x1, a, b, sentAt, before, since, null, wall) },
            "sender" to { sentAt, since, wall -> Envelopes.suiteRefusal(x1, b, a, sentAt, before, null, since, wall) },
        )
        for ((who, judge) in judges) {
            assertNull(judge(at + day - 1UL, null, at + day * 40UL), "$who: no record, the log's day alone")
            // The wall clock a day after the record, where its own test hasn't ended the day yet.
            assertEquals(Reason.DOWNGRADED, judge(at + day - hour, at - hour, at - hour + day), "$who: a record an hour before pq_at ends the day an hour sooner")
            assertNull(judge(at + day - hour - 1UL, at - hour, at - hour + day), "$who: and not a millisecond before that")
            assertEquals(Reason.DOWNGRADED, judge(at + day, at + hour, at + day), "$who: a record after pq_at doesn't lengthen the day")
            // A sender held back and given a signed old time keeps sent_at inside the day; the wall clock ends it,
            // a day after the record, however long the envelope says it lives.
            assertNull(judge(at + hour, at, at + day), "$who: an old sent_at, a day after the record")
            assertEquals(Reason.DOWNGRADED, judge(at + hour, at, at + day + 1UL), "$who: a millisecond later by the wall clock")
            assertNull(judge(at + hour, at, null), "$who: with no wall clock only sent_at is judged")
            assertNull(judge(at + hour, null, at + day * 40UL), "$who: with no record the wall clock ends nothing")
            // An entry dated a week ahead of the time this device saw it: the day began when it saw it.
            assertEquals(Reason.DOWNGRADED, judge(at - day * 6UL, at - day * 7UL, at - day * 6UL), "$who: an entry dated ahead doesn't put the day off")
            assertNull(judge(at - day * 6UL - 1UL, at - day * 7UL, at - day * 6UL), "$who: nor does it cut the day short")
            // A record later than the wall clock: the clock was set back since, and the day counts from the clock.
            assertEquals(Reason.DOWNGRADED, judge(at - hour, at + day * 5UL, at - day - hour), "$who: a record ahead of the wall clock counts from the clock")
            assertNull(judge(at - hour - 1UL, at + day * 5UL, at - day - hour), "$who: and no sooner")
            // A sent_at from before the day began is within it, whatever the record.
            assertNull(judge(0UL, at - hour, at), "$who: a sent_at of zero")
        }
        assertNull(Envelopes.suiteRefusal(x1, a, b, at + hour, before, at, 0UL, at + hour), "only the device that lacked X-Wing at the head is judged by its record")
        assertNull(Envelopes.suiteRefusal(x2, a, b, at, checkNotNull(b.pqSeq), 0UL, 0UL, at + day * 40UL), "X-Wing on a head with both keys, whatever the records")
        assertEquals(Reason.BAD_WRAPS, Envelopes.suiteRefusal(x2, a, b, at, before, at, at, at), "X-Wing on a head before the key, whatever the records")

        // A record belongs to one pq_seq: a device added again has another, and its old record isn't its own.
        fun own(seq: Long) = Envelopes.OwnClock(mapOf(Envelopes.PqEntry(b.id, seq) to 5UL), at)
        assertEquals(5UL, own(checkNotNull(b.pqSeq)).since(b))
        assertNull(own(checkNotNull(b.pqSeq) - 1).since(b), "a record for another pq_seq")
        assertNull(own(checkNotNull(b.pqSeq)).since(a), "a record for another device")
        assertNull(own(checkNotNull(b.pqSeq)).since(null))
    }

    /**
     * The same through [Envelopes.open], on the vector whose X25519 body reached Lena's phone in the
     * last millisecond of her day, from Nora's tablet, on a head from before both devices' entries.
     */
    @Test
    fun theReceiversOwnRecordsThroughOpen() = sync {
        val pq = Vectors.group("post_quantum").getAsJsonObject("envelopes")
        val pqNow = pq.get("receiver_now").asLong.toULong()
        val t = pq.list("server_rejects").single { it.str("name") == "two_days_last_ms" }
        val state = pqStateAt(t.int("log_seq"))
        val env = Envelope.parse(t.hex("copy"))
        val me = checkNotNull(state.device(Bytes.of(t.hex("receiver_device_id"))))
        val sender = checkNotNull(state.device(env.header.sender))
        val head = checkNotNull(state.seqOf(env.header.logHead))
        val mine = checkNotNull(me.pqAt)
        val theirs = checkNotNull(sender.pqAt)
        assertTrue(checkNotNull(me.pqSeq) > head && checkNotNull(sender.pqSeq) > head && mine < theirs, "both lacked X-Wing at the head; the receiver's day is the earlier")
        val day = Envelopes.PQ_GRACE_MS
        val sentAt = env.header.sentAt
        assertTrue(env.header.ttlS > 0, "the envelope lives a while; its lifetime gives no more of the day")
        fun record(d: Device, at: ULong, seq: Long = checkNotNull(d.pqSeq)) = Envelopes.PqEntry(d.id, seq) to at
        suspend fun open(wall: ULong?, vararg records: Pair<Envelopes.PqEntry, ULong>): Reason? {
            val own = wall?.let { Envelopes.OwnClock(mapOf(*records), it) }
            val got = Envelopes.open(p, t.hex("copy"), state, me.id, keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow, pqNow, own)
            return (got as? Receipt.Refused)?.reason.also { if (it == null) assertIs<Receipt.Accepted>(got) }
        }
        assertNull(open(null), "by the log alone")
        assertNull(open(sentAt), "a wall clock and no records")
        assertNull(open(mine + day, record(sender, theirs), record(me, mine)), "records at the log's times, a day after the earlier by the wall clock")
        assertEquals(Reason.DOWNGRADED, open(theirs + day + 1UL, record(sender, theirs)), "past a day after the sender's record")
        assertEquals(Reason.DOWNGRADED, open(mine + day + 1UL, record(me, mine)), "the same after its own record")
        assertEquals(Reason.DOWNGRADED, open(sentAt, record(me, mine - 1UL)), "its own record a millisecond before pq_at ends its day")
        assertEquals(Reason.DOWNGRADED, open(sentAt, record(sender, sentAt - day)), "the sender's record a day before sent_at ends the sender's day")
        assertNull(open(sentAt + day * 40UL, record(sender, 0UL, seq = 3)), "a record for the entry that first added the sender isn't for this one")
    }

    /**
     * And for the copies of others, on the vector in which a browser with no X-Wing key opens its own
     * copy of what Lena's phone sealed on the head before her X-Wing key: here stamped with an old
     * time, as the server can sign one, so that only the browser's own record ends her day.
     */
    @Test
    fun theReceiversOwnRecordsForOthersCopies() = sync {
        val pq = Vectors.group("post_quantum").getAsJsonObject("envelopes")
        val pqNow = pq.get("receiver_now").asLong.toULong()
        val t = pq.list("server_rejects").single { it.str("name") == "other_copies_late_sender" }
        val state = pqStateAt(t.int("log_seq"))
        val env = Envelope.parse(t.hex("copy"))
        val me = checkNotNull(state.device(Bytes.of(t.hex("receiver_device_id"))))
        assertFalse(me.pq, "the receiver has no X-Wing key")
        val lena = checkNotNull(state.device(env.header.sender))
        val others = env.recipients.filter { it.id != me.id }.map { checkNotNull(state.device(it.id)) }
        val entered = checkNotNull(lena.pqAt)
        val h = env.header
        val raw = Envelope.seal(
            p, crypto.ed25519(devices.getValue("lena/phone").hex("dsk_seed")),
            EnvelopeHeader(h.kind, h.circleId, h.sender, h.seq, entered + 60_000UL, h.ttlS, h.logHead),
            others + me, objOf(t.getAsJsonObject("payload")).encode(), senderPq = false,
        )
        val copy = checkNotNull(Envelope.copyFor(raw, me.id))
        suspend fun named(wall: ULong, at: ULong?): List<Bytes> {
            val own = Envelopes.OwnClock(at?.let { mapOf(Envelopes.PqEntry(lena.id, checkNotNull(lena.pqSeq)) to it) } ?: emptyMap(), wall)
            val got = Envelopes.open(p, copy, state, me.id, keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow, pqNow, own)
            return assertIs<Receipt.Accepted>(got, "its own copy is sound").downgradedFor.map { it.id }
        }
        val day = Envelopes.PQ_GRACE_MS
        assertEquals(emptyList(), named(entered + day, entered), "a day after its record")
        assertEquals(others.map { it.id }, named(entered + day + 1UL, entered), "a millisecond later, everyone with an X-Wing key")
        assertEquals(emptyList(), named(entered + day * 40UL, null), "with no record, by the log's times alone")
    }

    /** A circle envelope built from the log as it stands is one a server stores, at either log position. */
    @Test
    fun circleEnvelopeFromTheLog() = sync {
        for (seq in listOf(13, 20)) {
            val state = stateAt(seq)
            val sender = devices.getValue("maya/phone")
            val id = Bytes.of(sender.hex("device_id"))
            val header = EnvelopeHeader(EnvelopeHeader.CIRCLE, checkNotNull(state.circleId), id, 7UL, now, 3600, state.head)
            val payload = """{"t":"hb","ts":${now.toLong()},"flags":["sharing"]}""".encodeToByteArray()
            val recipients = Envelopes.circleRecipients(state, id)
            val raw = Envelope.seal(p, crypto.ed25519(sender.hex("dsk_seed")), header, recipients, payload, checkNotNull(state.device(id)).pq)
            assertNull(Envelopes.serverRefusal(p, raw, state, now), "at seq $seq")
            assertEquals(state.receivingDevices().size - 1, Envelope.parse(raw).recipients.size)
        }
    }

    /**
     * A record that claims a recipient for every 58 bytes it has is refused for its signature
     * before any of them is built (§7.6 steps 6 and 10): the reason is the same one the vectors give,
     * and the list isn't parsed in the meantime.
     */
    @Test
    fun forgedLongListIsRefusedForItsSignature() = sync {
        val t = e.list("valid").first()
        val state = stateAt(t.int("log_seq"))
        val real = t.hex("envelope")
        val list = ByteArray(Envelope.parse(real).recipientCount * 58 + 58 * 70_000) { 1 }
        val forged = real.copyOf(EnvelopeHeader.SIZE) + encode { vec32(list) } + encode { vec32(ByteArray(272)) } + ByteArray(64)
        val me = Bytes.of(t.list("recipients").first().hex("device_id"))
        val got = Envelopes.open(p, forged, state, me, emptyMap(), MemoryReplayRecord(), now)
        assertIs<Receipt.Refused>(got)
        assertEquals(Reason.BAD_SIGNATURE, got.reason)
        assertEquals(70_000 + Envelope.parse(real).recipientCount, Envelope.parse(forged).recipientCount)
        // One byte short of a whole recipient is a structure fault, found at once.
        val ragged = real.copyOf(EnvelopeHeader.SIZE) + encode { vec32(list.copyOf(list.size - 1)) } + encode { vec32(ByteArray(272)) } + ByteArray(64)
        assertEquals(Reason.MALFORMED, (Envelopes.open(p, ragged, state, me, emptyMap(), MemoryReplayRecord(), now) as Receipt.Refused).reason)
    }

    /**
     * [Envelope.headerOf], which a device reads to learn an envelope's circle before opening it,
     * checks the same structure as [Envelope.parse] and gives the same header.
     */
    @Test
    fun headerOfChecksWhatParseChecks() {
        val real = e.list("valid").first().hex("envelope")
        assertContentEquals(Envelope.parse(real).header.encode(), Envelope.headerOf(real).encode())
        val n = Envelope.parse(real).recipientCount * 58
        val list = real.copyOfRange(EnvelopeHeader.SIZE + 4, EnvelopeHeader.SIZE + 4 + n)
        val malformed = listOf(
            real.copyOf(EnvelopeHeader.SIZE - 1),
            real.copyOf(real.size - 1),
            real.copyOf(EnvelopeHeader.SIZE) + encode { vec32(list.copyOf(n - 1)) } + real.copyOfRange(EnvelopeHeader.SIZE + 4 + n, real.size),
            real.copyOf(EnvelopeHeader.SIZE) + encode { u32(0xFFFF_FFFFL) },
        )
        for (raw in malformed) {
            assertEquals(Reason.MALFORMED, assertFailsWith<ProtocolException> { Envelope.parse(raw) }.reason)
            assertEquals(Reason.MALFORMED, assertFailsWith<ProtocolException> { Envelope.headerOf(raw) }.reason)
        }
    }

    /** The secrets in the `welcome` and `refresh` vectors, checked against the log (§8.5). */
    @Test
    fun epochSecrets() = sync {
        val byName = e.list("valid").associateBy { it.str("name") }
        for (name in listOf("f4", "f5")) {
            val t = byName.getValue(name)
            val payload = objOf(t.getAsJsonObject("payload"))
            val got = EpochSecrets.from(p, stateAt(t.int("log_seq")), payload)
            assertIs<EpochSecrets.Received.Secrets>(got, name)
            assertEquals(secrets.mapValues { it.value.toHex() }, got.byEpoch.mapValues { it.value.toHex() }, name)
            // A secret that doesn't match its commitment is discarded; the others still count.
            val epochs = (payload["epochs"] as Json.Arr).items.toMutableList()
            epochs[1] = Json.Str(Base64Url.encode(ByteArray(32) { 7 }))
            val tampered = EpochSecrets.from(p, stateAt(20), Json.Obj(payload.fields + ("epochs" to Json.Arr(epochs))))
            assertIs<EpochSecrets.Received.Secrets>(tampered, name)
            assertEquals(setOf(0L, 2L), tampered.byEpoch.keys, name)
            // A head this device hasn't verified yet: fetch the log first.
            assertEquals(EpochSecrets.Received.HeadUnknown, EpochSecrets.from(p, stateAt(13), payload), name)
        }
    }

    /** The `welcomes` vectors: what a device keeps from a `welcome` or `refresh` (§8.5). */
    @Test
    fun welcomes() = sync {
        val cases = Vectors.root.getAsJsonArray("welcomes").map { it.asJsonObject }
        assertEquals(16, cases.size)
        for (c in cases) {
            val name = c.str("name")
            val payload = checkNotNull(Json.parsePayload(c.getAsJsonObject("payload").toString().encodeToByteArray())) { name }
            val got = EpochSecrets.from(p, stateAt(c.int("log_seq")), payload)
            if (c.has("head_unknown")) {
                assertEquals(EpochSecrets.Received.HeadUnknown, got, name)
                continue
            }
            assertIs<EpochSecrets.Received.Secrets>(got, name)
            assertEquals(c.getAsJsonArray("keeps").map { it.asLong }, got.byEpoch.keys.sorted(), name)
            for ((e, secret) in got.byEpoch) assertEquals(secrets.getValue(e).toHex(), secret.toHex(), "$name: epoch $e")
        }
    }

    @Test
    fun approx() {
        val cases = Vectors.root.getAsJsonArray("approx").map { it.asJsonObject }
        for (a in cases) {
            val want = PositionE7(a.get("approx_lat").asLong, a.get("approx_lon").asLong)
            assertEquals(want, Approx.snap(PositionE7(a.get("lat").asLong, a.get("lon").asLong)), a.toString())
        }
    }

    /** How a receiver counts times that lie ahead (§8.2): the payload, `sent_at` and `received_at` it acts on. */
    @Test
    fun reportTimes() {
        val cases = Vectors.root.getAsJsonArray("report_times").map { it.asJsonObject }
        for (c in cases) {
            val name = c.str("name")
            fun payload(o: JsonObject) = checkNotNull(Json.parsePayload(o.getAsJsonObject("payload").toString().encodeToByteArray())) { name }
            val sent = payload(c)
            val got = ReportTimes.count(sent, c.get("sent_at").asLong.toULong(), c.get("received_at").asLong.toULong(), c.get("now").asLong.toULong())
            val want = c.getAsJsonObject("counted")
            assertEquals(payload(want), got.payload, name)
            assertEquals(want.get("sent_at").asLong.toULong(), got.sentAt, name)
            assertEquals(want.get("received_at").asLong.toULong(), got.receivedAt, name)
            assertEquals(payload(c), sent, "$name: what was sent stays as it is")
        }
    }

    private suspend fun open(raw: ByteArray, state: CircleState, me: ByteArray, keys: JsonObject, record: ReplayRecord = MemoryReplayRecord()): Receipt =
        Envelopes.open(p, raw, state, Bytes.of(me), keys(keys), record, now)

    private suspend fun keys(o: JsonObject): Map<Bytes, DeviceKey> =
        o.entrySet().associate { (kid, sk) -> Bytes.of(hexBytes(kid)) to deviceKey(crypto, kid, hexBytes(sk.asString)) }

    /** The main log through [seq], with every epoch secret: the receiver's log in these vectors. */
    private suspend fun stateAt(seq: Int): CircleState =
        states.getOrPut(seq) { MemberLog.replay(p, entries.take(seq + 1).map { it.hex("raw") }, secrets).first }

    /** The post-quantum log through [seq], with every epoch secret. */
    private suspend fun pqStateAt(seq: Int): CircleState {
        val log = Vectors.group("post_quantum").getAsJsonObject("log")
        val keys = log.getAsJsonObject("epoch_secrets").entrySet().associate { it.key.toLong() to hexBytes(it.value.asString) }
        return MemberLog.replay(p, log.list("entries").take(seq + 1).map { it.hex("raw") }, keys).first
    }

    private companion object {
        /** The reasons of §7.6 steps 1 to 6, which come before the sender's signature has verified. */
        val BEFORE_SIGNATURE = setOf("malformed", "bad_version", "bad_kind", "wrong_circle", "sender_not_active", "bad_signature")
    }
}
