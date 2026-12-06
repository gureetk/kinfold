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
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Padding
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.hexBytes
import ca.gureet.kinfold.core.wire.toHex
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The `envelopes` and `approx` vectors (PROTOCOL.md §7, §8), and the envelopes of `post_quantum`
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
        assertEquals(32, cases.size)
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
        assertEquals(62, cases.size)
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
        }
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
        assertEquals(12, invalid.size)
        for (t in invalid) {
            val name = t.str("name")
            val state = pqStateAt(t.int("log_seq"))
            val got = Envelopes.open(p, t.hex("copy"), state, Bytes.of(t.hex("receiver_device_id")), keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow)
            assertEquals(t.str("error"), (got as? Receipt.Refused)?.reason?.code, name)
            val serverError = t.get("server_error").takeUnless { it.isJsonNull }?.asString
            assertEquals(serverError, Envelopes.serverRefusal(p, t.hex("upload"), state, pqNow)?.code, "$name (server)")
            // Each comes after the signature, so the receiver can name who sent it: `downgraded` must (§7.6).
            namesItsSender((got as Receipt.Refused).sender, t.hex("copy"), state, name)
        }

        val rejects = pq.list("server_rejects")
        assertEquals(
            listOf("grace", "before_sender_key", "grace_last_ms", "before_receiver_key", "sender_key_in_flight", "sender_grace_last_ms"),
            rejects.map { it.str("name") },
        )
        for (t in rejects) {
            val name = t.str("name")
            val state = pqStateAt(t.int("log_seq"))
            assertEquals(t.str("server_error"), Envelopes.serverRefusal(p, t.hex("upload"), state, pqNow)?.code, "$name (server)")
            val got = Envelopes.open(p, t.hex("copy"), state, Bytes.of(t.hex("receiver_device_id")), keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow)
            assertEquals(objOf(t.getAsJsonObject("payload")), assertIs<Receipt.Accepted>(got, "$name: the receiver opens it").payload, name)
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

    /** The same through [Envelopes.open]: the vector whose body reached Lena's phone within her day, judged by her own clock too. */
    @Test
    fun theReceiversOwnClockShortensItsDay() = sync {
        val pq = Vectors.group("post_quantum").getAsJsonObject("envelopes")
        val pqNow = pq.get("receiver_now").asLong.toULong()
        val t = pq.list("server_rejects").single { it.str("name") == "grace" }
        val state = pqStateAt(t.int("log_seq"))
        val me = Bytes.of(t.hex("receiver_device_id"))
        val at = checkNotNull(checkNotNull(state.device(me)).pqAt)
        suspend fun open(since: ULong?) =
            Envelopes.open(p, t.hex("copy"), state, me, keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow, pqNow, since)
        assertIs<Receipt.Accepted>(open(null), "by the log alone")
        assertIs<Receipt.Accepted>(open(at + 3_600_000UL), "a later time by its own clock")
        assertEquals(Reason.DOWNGRADED, (open(at - Envelopes.PQ_GRACE_MS) as? Receipt.Refused)?.reason, "a day earlier by its own clock")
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
