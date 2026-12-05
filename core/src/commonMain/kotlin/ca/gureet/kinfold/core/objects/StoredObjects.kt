// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.objects

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.crypto.Label
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.SigningKey
import ca.gureet.kinfold.core.envelope.SenderRules
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Padding
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode

/** A stored object whose framing parsed (PROTOCOL.md §8.7). */
class StoredObject private constructor(
    val raw: ByteArray,
    val version: Int,
    val circleId: Bytes,
    val objectId: Bytes,
    val rev: ULong,
    val author: Bytes,
    val epoch: Long,
    val logHead: Bytes,
    val nonce: ByteArray,
    val ciphertext: ByteArray,
    val sig: ByteArray,
) {
    /** The AEAD's associated data: version to log_head. */
    val header: ByteArray get() = raw.copyOf(HEADER_LEN)

    companion object {
        const val HEADER_LEN = 93

        /** A payload in the largest bucket (§16.6). */
        const val MAX_SIZE = 65_725

        /** Step 1: the framing, with nothing left over; `malformed` otherwise. */
        fun parse(raw: ByteArray): StoredObject {
            val r = Reader(raw)
            val o = StoredObject(
                raw.copyOf(), r.u8(), Bytes.of(r.bytes(16)), Bytes.of(r.bytes(16)), r.u64(), Bytes.of(r.bytes(16)), r.u32(),
                Bytes.of(r.bytes(32)), r.bytes(12), r.vec32(), r.bytes(64),
            )
            r.finish()
            return o
        }
    }
}

/** What became of a stored object a device received (§8.7). */
sealed class ObjectReceipt {
    /** Every check passed: keep [obj] as the accepted revision, and show [payload]. */
    class Accepted(val obj: StoredObject, val author: Device, val payload: Json.Obj) : ObjectReceipt()

    /**
     * Every check that could run passed, but the object waits: for the secret of its epoch, which
     * the device asks for with `refresh_req` (§8.5), or for its private state to catch up (§6.5).
     */
    class Held(val obj: StoredObject, val why: Why) : ObjectReceipt()

    /** Refused, for [reason]. */
    class Refused(val reason: Reason) : ObjectReceipt()

    enum class Why { EPOCH_SECRET, FROZEN }
}

/** The revision of an object a device has accepted: its `rev` and its bytes. */
class Accepted(val rev: ULong, val raw: ByteArray?)

/** Reading and writing stored objects, and what a server checks of them (§8.7). */
object StoredObjects {
    /** How far one revision may raise `rev` on the repair path. */
    val REPAIR_MAX_JUMP: ULong = 1UL shl 32

    /** Each object type's identity field and its size in bytes: the item a payload is about. */
    val IDENTITY: Map<String, Pair<String, Int>> = mapOf("place" to ("id" to 8))

    /** The device kinds that write stored objects. */
    private val WRITERS = setOf(DeviceKind.PHONE, DeviceKind.TABLET)

    suspend fun objectKey(p: Primitives, epochSecret: ByteArray): ByteArray = p.kdf(epochSecret, Label.OBJECT_KEY, 32)

    /** `H("object-id", t ‖ 0x00 ‖ key)[0:16]`: the payload's type and its identity field. */
    suspend fun objectId(p: Primitives, type: String, key: Bytes): Bytes =
        Bytes.of(p.h(Label.OBJECT_ID, type.encodeToByteArray(), byteArrayOf(0), key.toByteArray()).copyOf(16))

    /** The object ID [payload] belongs at, or null if its type isn't an object type or its identity field is bad. */
    suspend fun objectIdOf(p: Primitives, payload: Json.Obj): Bytes? {
        val t = payload.string("t") ?: return null
        val (field, size) = IDENTITY[t] ?: return null
        val key = SenderRules.bytesField(payload, field, size) ?: return null
        return objectId(p, t, key)
    }

    fun header(circleId: Bytes, objectId: Bytes, rev: ULong, author: Bytes, epoch: Long, logHead: Bytes): ByteArray = encode {
        u8(Protocol.VERSION)
        bytes(circleId)
        bytes(objectId)
        u64(rev)
        bytes(author)
        u32(epoch)
        bytes(logHead)
    }

    /**
     * A revision of the object [payload] belongs at, by [author] with its signing key [signer], at
     * the circle's current [epoch] with that epoch's secret and the author's verified [logHead]. The
     * caller keeps the result until the server has answered, and sends the same bytes again after a
     * lost reply.
     */
    suspend fun seal(
        p: Primitives,
        signer: SigningKey,
        circleId: Bytes,
        rev: ULong,
        author: Bytes,
        epoch: Long,
        epochSecret: ByteArray,
        logHead: Bytes,
        payload: Json.Obj,
        nonce: ByteArray = p.random(12),
    ): ByteArray {
        val oid = requireNotNull(objectIdOf(p, payload)) { "not an object type, or a bad identity field" }
        return sealPadded(p, signer, header(circleId, oid, rev, author, epoch, logHead), epochSecret, nonce, Padding.pad(payload.encode()))
    }

    /** [seal] with the header and padded payload given: for tests that build faulty objects. */
    suspend fun sealPadded(p: Primitives, signer: SigningKey, header: ByteArray, epochSecret: ByteArray, nonce: ByteArray, padded: ByteArray): ByteArray {
        val ct = p.crypto.aesGcmSeal(objectKey(p, epochSecret), nonce, padded, header)
        val body = header + nonce + encode { vec32(ct) }
        return body + p.sign(signer, Label.OBJECT, body)
    }

    /**
     * Steps 1 to 10 of §8.7, as a device with its verified log [state], the epoch secrets it
     * holds, and the revision of this object it has [accepted] (null if none). Before treating
     * `sender_not_active` or `unknown_log_head` as final, the caller fetches new log entries and
     * tries again. A device that asked for one object by its ID also checks `objectId`.
     */
    suspend fun open(p: Primitives, raw: ByteArray, state: CircleState, secrets: Map<Long, ByteArray>, accepted: Accepted?): ObjectReceipt {
        val (o, author) = try {
            common(p, raw, state)
        } catch (e: ProtocolException) {
            return ObjectReceipt.Refused(e.reason)
        }
        val acceptedRev = accepted?.rev ?: 0UL
        if (!(accepted?.raw?.contentEquals(raw) ?: false) && o.rev <= acceptedRev) return ObjectReceipt.Refused(Reason.STALE_REV) // 7
        if (o.epoch > state.epoch) return ObjectReceipt.Refused(Reason.BAD_EPOCH) // 8
        val secret = secrets[o.epoch]
        if (secret == null || Details.epochCommit(p, o.epoch, secret) != state.commits[o.epoch]) {
            return ObjectReceipt.Held(o, ObjectReceipt.Why.EPOCH_SECRET)
        }
        val padded = p.crypto.aesGcmOpen(objectKey(p, secret), o.nonce, o.ciphertext, o.header)
            ?: return ObjectReceipt.Refused(Reason.BAD_CIPHERTEXT)
        val bytes = Padding.unpadBucket(padded) ?: return ObjectReceipt.Refused(Reason.BAD_PADDING)
        val payload = Json.parsePayload(bytes) ?: return ObjectReceipt.Refused(Reason.BAD_PAYLOAD)
        if (objectIdOf(p, payload) != o.objectId) return ObjectReceipt.Refused(Reason.WRONG_OBJECT) // 9
        if (state.privateUnknownFrom != null) return ObjectReceipt.Held(o, ObjectReceipt.Why.FROZEN) // 10: every rule needs roles
        if (!mayWrite(p, payload, author, state)) return ObjectReceipt.Refused(Reason.NOT_ALLOWED)
        return ObjectReceipt.Accepted(o, author, payload)
    }

    /**
     * The payload of [o], a revision this device accepted before, opened again with the epoch
     * [secret] it was sealed under; null if it doesn't open. A device keeps accepted revisions as
     * they came, sealed, rather than their payloads in the clear (§8.7).
     */
    suspend fun payloadOf(p: Primitives, o: StoredObject, secret: ByteArray): Json.Obj? {
        val padded = p.crypto.aesGcmOpen(objectKey(p, secret), o.nonce, o.ciphertext, o.header) ?: return null
        return Padding.unpadBucket(padded)?.let { Json.parsePayload(it) }
    }

    /**
     * Step 10: whether [author]'s account may write [payload], under the rules of §8.2 for its type.
     * A writer checks this of its own revisions too: only the payload decides.
     */
    suspend fun mayWrite(p: Primitives, payload: Json.Obj, author: Device, state: CircleState): Boolean {
        val member = state.members[author.accountId] ?: return false
        return when (payload.string("t")) {
            "place" -> {
                val creator = SenderRules.bytesField(payload, "creator", 16)
                val n = SenderRules.bytesField(payload, "n", 8)
                val id = SenderRules.bytesField(payload, "id", 8)
                // a teen writes only places they created; an adult, any
                creator != null && n != null && id == SenderRules.placeId(p, creator, n) &&
                    (member.role != Role.TEEN || creator == author.accountId)
            }
            else -> false
        }
    }

    /**
     * What a server checks before it stores a revision, holding [held] (null if none), on the
     * repair path or not. Null when it stores it; a sender can run this on its own revision. The same
     * bytes as [held] are a success, and return null.
     */
    suspend fun serverRefusal(p: Primitives, raw: ByteArray, state: CircleState, held: ByteArray?, repair: Boolean): Reason? {
        if (held != null && held.contentEquals(raw)) return null
        val o = try {
            common(p, raw, state).first
        } catch (e: ProtocolException) {
            return e.reason
        }
        val heldRev = held?.let { StoredObject.parse(it).rev } ?: 0UL
        if (repair) {
            if (o.epoch > state.epoch) return Reason.BAD_EPOCH
            if (o.rev <= heldRev || o.rev - heldRev > REPAIR_MAX_JUMP) return Reason.STALE_REV
            return null
        }
        if (o.epoch != state.epoch) return Reason.BAD_EPOCH
        if (state.rekeyPending) return Reason.REKEY_PENDING
        if (o.rev == 0UL || o.rev - 1UL != heldRev) return Reason.STALE_REV
        return null
    }

    /** Steps 1 to 6, which devices and servers share; throws [ProtocolException]. */
    private suspend fun common(p: Primitives, raw: ByteArray, state: CircleState): Pair<StoredObject, Device> {
        val o = StoredObject.parse(raw) // 1
        if (o.version != Protocol.VERSION) refuse(Reason.BAD_VERSION) // 2
        if (o.circleId != state.circleId) refuse(Reason.WRONG_CIRCLE) // 3
        val author = state.device(o.author)?.takeIf { it.kind in WRITERS } ?: refuse(Reason.SENDER_NOT_ACTIVE) // 4
        if (!p.verify(author.dskPub.toByteArray(), Label.OBJECT, raw.copyOf(raw.size - 64), o.sig)) refuse(Reason.BAD_SIGNATURE) // 5
        if (!state.hasEntry(o.logHead)) refuse(Reason.UNKNOWN_LOG_HEAD) // 6
        return o to author
    }

    private fun refuse(reason: Reason): Nothing = throw ProtocolException(reason)
}
