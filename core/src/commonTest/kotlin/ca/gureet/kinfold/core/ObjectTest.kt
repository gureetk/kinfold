// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.Label
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.objects.Accepted
import ca.gureet.kinfold.core.objects.ObjectReceipt
import ca.gureet.kinfold.core.objects.StoredObject
import ca.gureet.kinfold.core.objects.StoredObjects
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Padding
import ca.gureet.kinfold.core.wire.hexBytes
import ca.gureet.kinfold.core.wire.toHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * The `stored_objects` vectors (PROTOCOL.md §8.7): every valid object opened and built again, every
 * invalid one refused for its reason, revisions a device takes in turn, the server's rules, and
 * objects a device holds for an epoch secret or while its private state is frozen.
 */
class ObjectTest {
    private val p = Primitives(platformCrypto())
    private val so = Vectors.group("stored_objects")
    private val logSeq = so.int("log_seq")
    private val raws = Vectors.group("log").list("entries").map { it.hex("raw") }
    private val secrets: Map<Long, ByteArray> =
        Vectors.group("log").getAsJsonObject("epoch_secrets").entrySet().associate { it.key.toLong() to hexBytes(it.value.asString) }
    private val devices: Map<String, JsonObject> = Vectors.group("identities").entrySet()
        .flatMap { (_, person) -> person.asJsonObject.getAsJsonObject("devices").entrySet().map { it.value.asJsonObject } }
        .associateBy { it.str("label") }

    private var stateCache: CircleState? = null

    private suspend fun state(): CircleState = stateCache ?: MemberLog.replay(p, raws.take(logSeq + 1), secrets).first.also { stateCache = it }

    private fun JsonObject.hexOrNull(key: String): ByteArray? = get(key).takeUnless { it.isJsonNull }?.let { hexBytes(it.asString) }

    private fun JsonObject.strOrNull(key: String): String? = get(key).takeUnless { it.isJsonNull }?.asString

    /** What a device makes of [raw]: the payload, or the reason it refused it. */
    private suspend fun client(raw: ByteArray, accepted: Accepted? = null, st: CircleState? = null, held: Map<Long, ByteArray> = secrets): Any =
        when (val r = StoredObjects.open(p, raw, st ?: state(), held, accepted)) {
            is ObjectReceipt.Accepted -> r.payload
            is ObjectReceipt.Refused -> r.reason.code
            is ObjectReceipt.Held -> r.why
        }

    @Test
    fun valid() = sync {
        val cases = so.list("valid")
        assertEquals(5, cases.size)
        val st = state()
        for (t in cases) {
            val name = t.str("name")
            val raw = t.hex("raw")
            val payload = objOf(t.getAsJsonObject("payload"))
            assertEquals(payload, client(raw), name)
            assertEquals(t.strOrNull("server_error"), StoredObjects.serverRefusal(p, raw, st, t.hexOrNull("server_holds"), false)?.code, "$name (server)")
            assertEquals(t.str("object_id"), StoredObjects.objectIdOf(p, payload)?.toByteArray()?.toHex(), "$name: object ID")
            val padded = Padding.pad(t.hex("payload_bytes"))
            assertEquals(t.int("padded_length"), padded.size, "$name: bucket")
            val author = devices.getValue(t.str("author"))
            val signer = p.crypto.ed25519(author.hex("dsk_seed"))
            val header = StoredObjects.header(
                st.circleId!!, Bytes.of(t.hex("object_id")), t.get("rev").asLong.toULong(), Bytes.of(author.hex("device_id")),
                t.get("epoch").asLong, Bytes.of(t.hex("log_head")),
            )
            val again = StoredObjects.sealPadded(p, signer, header, secrets.getValue(t.get("epoch").asLong), t.hex("nonce"), padded)
            assertSignedAgain(raw, again, "$name: built again") {
                p.verify(signer.publicKey, Label.OBJECT, it.copyOf(it.size - 64), it.copyOfRange(it.size - 64, it.size))
            }
        }
    }

    /** A device seals a payload it wrote; the result opens to the same payload. */
    @Test
    fun sealAndOpen() = sync {
        val st = state()
        val t = so.list("valid").first { it.str("name") == "o1" }
        val author = devices.getValue(t.str("author"))
        val payload = objOf(t.getAsJsonObject("payload"))
        val raw = StoredObjects.seal(
            p, p.crypto.ed25519(author.hex("dsk_seed")), st.circleId!!, 1UL, Bytes.of(author.hex("device_id")), st.epoch,
            secrets.getValue(st.epoch), st.head, payload,
        )
        assertEquals(payload, client(raw))
        assertNull(StoredObjects.serverRefusal(p, raw, st, null, false))
        assertEquals(t.str("object_id"), StoredObject.parse(raw).objectId.toByteArray().toHex())
        assertEquals(true, StoredObjects.mayWrite(p, payload, st.device(Bytes.of(author.hex("device_id")))!!, st))
    }

    @Test
    fun invalid() = sync {
        val cases = so.list("invalid")
        assertEquals(23, cases.size)
        val st = state()
        for (t in cases) {
            val name = t.str("name")
            val raw = t.hex("raw")
            val rev = t.get("accepted_rev").asLong.toULong()
            assertEquals(t.str("error"), client(raw, if (rev > 0UL) Accepted(rev, null) else null), name)
            assertEquals(t.strOrNull("server_error"), StoredObjects.serverRefusal(p, raw, st, t.hexOrNull("server_holds"), false)?.code, "$name (server)")
        }
    }

    @Test
    fun sequences() = sync {
        for (t in so.list("sequences")) {
            val accepted = mutableMapOf<Bytes, Accepted>()
            val got = t.getAsJsonArray("sequence").map { hexBytes(it.asString) }.map { raw ->
                val oid = Bytes.of(raw.copyOfRange(17, 33))
                when (val out = client(raw, accepted[oid])) {
                    is Json.Obj -> "ok".also { accepted[oid] = Accepted(StoredObject.parse(raw).rev, raw) }
                    else -> out.toString()
                }
            }
            assertEquals(t.getAsJsonArray("results").map { it.asString }, got, t.str("name"))
        }
    }

    @Test
    fun serverSequences() = sync {
        val st = state()
        for (t in so.list("server_sequences")) {
            val store = t.getAsJsonArray("holds").map { hexBytes(it.asString) }.associateBy { Bytes.of(it.copyOfRange(17, 33)) }.toMutableMap()
            val got = t.getAsJsonArray("sequence").map { hexBytes(it.asString) }.map { raw ->
                val oid = Bytes.of(raw.copyOfRange(17, 33))
                val held = store[oid]
                when {
                    held != null && held.contentEquals(raw) -> "duplicate"
                    else -> StoredObjects.serverRefusal(p, raw, st, held, t.bool("repair"))?.code ?: "stored".also { store[oid] = raw }
                }
            }
            assertEquals(t.getAsJsonArray("results").map { it.asString }, got, t.str("name"))
        }
    }

    @Test
    fun serverRejects() = sync {
        for (t in so.list("server_rejects")) {
            val extra = t.getAsJsonArray("extra_entries").map { hexBytes(it.asString) }
            val st = MemberLog.replay(p, raws.take(logSeq + 1) + extra, secrets).first
            val raw = t.hex("raw")
            assertEquals(t.str("server_error"), StoredObjects.serverRefusal(p, raw, st, null, false)?.code, t.str("name"))
            assertEquals(objOf(t.getAsJsonObject("payload")), client(raw, st = st), "${t.str("name")}: devices read it")
        }
    }

    /** Beyond the vector file: what a device holds, and what it refuses all the same. */
    @Test
    fun held() = sync {
        val st = state()
        val byName = (so.list("valid") + so.list("invalid")).associateBy { it.str("name") }
        fun raw(name: String) = byName.getValue(name).hex("raw")
        val noCurrent = secrets - st.epoch
        assertEquals(ObjectReceipt.Why.EPOCH_SECRET, client(raw("o1"), held = noCurrent), "without the epoch's secret")
        assertEquals(ObjectReceipt.Why.EPOCH_SECRET, client(raw("o1"), held = secrets + (st.epoch to secrets.getValue(0L))), "with a wrong secret")
        assertEquals(objOf(byName.getValue("o5").getAsJsonObject("payload")), client(raw("o5"), held = noCurrent), "an older epoch's object")
        val frozen = MemberLog.replay(p, raws.take(logSeq + 1), mapOf(0L to secrets.getValue(0L))).first
        assertNotNull(frozen.privateUnknownFrom)
        assertEquals(ObjectReceipt.Why.FROZEN, client(raw("o2"), st = frozen))
        assertEquals(ObjectReceipt.Why.FROZEN, client(raw("not_allowed_teen_changes_other"), st = frozen))
        assertEquals("wrong_object", client(raw("wrong_object_envelope_type"), st = frozen), "not an object type, frozen or not")
        assertIs<ObjectReceipt.Accepted>(StoredObjects.open(p, raw("o1"), st, secrets, Accepted(1UL, raw("o1"))), "the same bytes again")
        assertEquals(65_725, StoredObject.MAX_SIZE)
    }
}
