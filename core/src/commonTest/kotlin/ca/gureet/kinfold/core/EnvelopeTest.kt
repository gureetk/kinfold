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
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.payload.Approx
import ca.gureet.kinfold.core.payload.EpochSecrets
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PositionE7
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Padding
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
        }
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
            val upload = Envelope.seal(p, crypto.ed25519(sender.hex("dsk_seed")), header, recipients, t.hex("payload_bytes"))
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
        assertEquals(6, invalid.size)
        for (t in invalid) {
            val name = t.str("name")
            val state = pqStateAt(t.int("log_seq"))
            val got = Envelopes.open(p, t.hex("copy"), state, Bytes.of(t.hex("receiver_device_id")), keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow)
            assertEquals(t.str("error"), (got as? Receipt.Refused)?.reason?.code, name)
            val serverError = t.get("server_error").takeUnless { it.isJsonNull }?.asString
            assertEquals(serverError, Envelopes.serverRefusal(p, t.hex("upload"), state, pqNow)?.code, "$name (server)")
        }

        val rejects = pq.list("server_rejects")
        assertEquals(listOf("grace", "before_sender_key"), rejects.map { it.str("name") })
        for (t in rejects) {
            val name = t.str("name")
            val state = pqStateAt(t.int("log_seq"))
            assertEquals(t.str("server_error"), Envelopes.serverRefusal(p, t.hex("upload"), state, pqNow)?.code, "$name (server)")
            val got = Envelopes.open(p, t.hex("copy"), state, Bytes.of(t.hex("receiver_device_id")), keys(t.getAsJsonObject("receiver_keys")), MemoryReplayRecord(), pqNow)
            assertEquals(objOf(t.getAsJsonObject("payload")), assertIs<Receipt.Accepted>(got, "$name: the receiver opens it").payload, name)
        }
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
            val raw = Envelope.seal(p, crypto.ed25519(sender.hex("dsk_seed")), header, recipients, payload)
            assertNull(Envelopes.serverRefusal(p, raw, state, now), "at seq $seq")
            assertEquals(state.receivingDevices().size - 1, Envelope.parse(raw).recipients.size)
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

}
