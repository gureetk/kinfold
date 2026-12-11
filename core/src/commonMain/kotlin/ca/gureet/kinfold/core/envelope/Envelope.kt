// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.envelope

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.crypto.Label
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.SigningKey
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Padding
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.concat
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.malformed

/** The 88-byte header of an envelope (PROTOCOL.md §7.1). */
class EnvelopeHeader(
    val kind: Int,
    val circleId: Bytes,
    val sender: Bytes,
    val seq: ULong,
    val sentAt: ULong,
    val ttlS: Long,
    val logHead: Bytes,
    val version: Int = Protocol.VERSION,
    val suite: Int = Protocol.SUITE,
) {
    fun encode(): ByteArray = encode {
        u8(version)
        u16(suite)
        u8(kind)
        bytes(circleId)
        bytes(sender)
        u64(seq)
        u64(sentAt)
        u32(ttlS)
        bytes(logHead)
    }

    companion object {
        const val SIZE = 88

        /** Kind 1: to every receiving device but the sender. */
        const val CIRCLE = 1

        /** Kind 2: to chosen receiving devices. */
        const val DIRECT = 2

        /** The time-to-live a server accepts, in seconds: a minute to 30 days. */
        val TTL_RANGE: LongRange = 60L..2_592_000L

        fun read(r: Reader): EnvelopeHeader {
            val version = r.u8()
            val suite = r.u16()
            return EnvelopeHeader(
                kind = r.u8(),
                circleId = Bytes.of(r.bytes(16)),
                sender = Bytes.of(r.bytes(16)),
                seq = r.u64(),
                sentAt = r.u64(),
                ttlS = r.u32(),
                logHead = Bytes.of(r.bytes(32)),
                version = version,
                suite = suite,
            )
        }
    }
}

/**
 * One entry of an envelope's list of recipients (§4.6): a device, the key its wrap body is sealed
 * to, the suite that seals it, and the body's hash, which the sender's signature covers.
 */
class Recipient(val id: Bytes, val keyId: Bytes, val suite: Int, val bodyHash: Bytes) {
    fun encode(): ByteArray = encode {
        bytes(id)
        bytes(keyId)
        u16(suite)
        bytes(bodyHash)
    }

    companion object {
        const val SIZE = 58

        /** A list of recipients, the bytes of a `vec32`: a multiple of 58 bytes, or `malformed`. Order is checked where it matters. */
        fun parseList(bytes: ByteArray): List<Recipient> {
            if (bytes.size % SIZE != 0) malformed()
            val r = Reader(bytes)
            return List(bytes.size / SIZE) { Recipient(Bytes.of(r.bytes(16)), Bytes.of(r.bytes(8)), r.u16(), Bytes.of(r.bytes(32))) }
        }
    }
}

/**
 * An envelope, parsed (§7.1): a header, the recipients, the encrypted payload and the sender's
 * signature, at the start of a copy (the envelope and this device's wrap body) or of an upload
 * (the envelope and every recipient's body). What follows the envelope is [rest]. Parsing checks
 * structure only; [Envelopes.open] runs the rest of §7.6.
 *
 * Parsing keeps one copy of the bytes and where each part lies in it. The list of recipients is
 * built only when [recipients] is read, which a receiver does only once the signature has verified
 * and the count is known to be at most 255 (§7.6 steps 6 and 10): until then a list a record could
 * make as long as the record itself costs nothing but that copy.
 */
class Envelope private constructor(
    private val raw: ByteArray,
    val header: EnvelopeHeader,
    private val listStart: Int,
    private val recipientsEnd: Int,
    private val end: Int,
) {
    /** How many recipients the envelope names, counted from the length of the list, without parsing it. */
    val recipientCount: Int get() = (recipientsEnd - listStart) / Recipient.SIZE

    /** The recipients, in the envelope's order. Built on first use: a receiver reads this only after step 10 of §7.6. */
    val recipients: List<Recipient> by lazy { Recipient.parseList(raw.copyOfRange(listStart, recipientsEnd)) }

    /** The encrypted payload. */
    val ciphertext: ByteArray get() = raw.copyOfRange(recipientsEnd + 4, end - 64)

    /** The sender's signature. */
    val sig: ByteArray = raw.copyOfRange(end - 64, end)

    /** The bytes parsed: the envelope and whatever follows it. */
    val bytes: ByteArray get() = raw.copyOf()

    internal val headerBytes: ByteArray get() = raw.copyOfRange(0, EnvelopeHeader.SIZE)

    /** Everything the signature covers. */
    internal val signedPart: ByteArray get() = raw.copyOfRange(0, end - 64)

    /** The header and `vec32(recipients)`: what the payload's associated data hashes. */
    internal val recipientsPart: ByteArray get() = raw.copyOfRange(0, recipientsEnd)

    /** The envelope alone, up to the end of its signature. */
    val envelope: ByteArray get() = raw.copyOfRange(0, end)

    /** What follows the envelope: this device's body in a copy, every body in an upload. */
    val rest: ByteArray get() = raw.copyOfRange(end, raw.size)

    companion object {
        /** Step 1 of §7.6: the envelope's structure, or `malformed`. */
        fun parse(raw: ByteArray): Envelope {
            val l = layout(raw)
            return Envelope(raw.copyOf(), l.header, l.listStart, l.recipientsEnd, l.end)
        }

        /**
         * The header of the envelope at the start of [raw], after the same check of its structure
         * as [parse] (step 1 of §7.6), or `malformed`. It copies nothing but the header, for a
         * device that must know the circle before it can run the other steps.
         */
        fun headerOf(raw: ByteArray): EnvelopeHeader = layout(raw).header

        private class Layout(val header: EnvelopeHeader, val listStart: Int, val recipientsEnd: Int, val end: Int)

        private fun layout(raw: ByteArray): Layout {
            val r = Reader(raw)
            val header = EnvelopeHeader.read(r)
            val listSize = r.vec32Length()
            val listStart = r.position
            r.skip(listSize)
            if (listSize % Recipient.SIZE != 0) malformed()
            val recipientsEnd = r.position
            r.skip(r.vec32Length()) // the ciphertext
            r.skip(64) // the signature
            return Layout(header, listStart, recipientsEnd, r.position)
        }

        /**
         * Builds an envelope (§7.3, §7.5) with a fresh message secret: [payload], padded, for the
         * [recipients], which must be receiving devices taken from the verified log, each with its
         * current key. Each body has the suite §4.6 requires between the sender, whose bundle in
         * that log has an X-Wing key if [senderPq], and its recipient. The caller says whether it
         * does, with no default: a forgotten argument would seal suite 0x0001 between two X-Wing
         * devices. Returns the upload: the envelope and each recipient's wrap body, in the
         * envelope's order. The sender must store `header.seq` as used before posting it.
         */
        suspend fun seal(
            p: Primitives,
            sender: SigningKey,
            header: EnvelopeHeader,
            recipients: List<Device>,
            payload: ByteArray,
            senderPq: Boolean,
        ): ByteArray {
            val secret = p.random(32)
            val hdr = header.encode()
            val sorted = recipients.sortedBy { it.id }
            require(sorted.size in 1..Envelopes.MAX_RECIPIENTS) { "an envelope has 1 to 255 recipients" }
            require(sorted.zipWithNext().all { (a, b) -> a.id < b.id }) { "a device is named twice" }
            val bodies = ArrayList<ByteArray>()
            val list = sorted.map { d ->
                val bundle = requireNotNull(d.bundle) { "a recipient must be a receiving device with a key" }
                val keyId = requireNotNull(d.keyId)
                val suite = Protocol.wrapSuite(senderPq, bundle.pq)
                val info = wrapInfo(p, hdr, d.id, keyId, suite)
                val sealed = p.seal(suite, bundle.dekPub.toByteArray(), bundle.pqPub.toByteArray(), info, secret)
                val body = concat(sealed.enc, sealed.ciphertext)
                check(body.size == Protocol.bodySize(suite))
                bodies.add(body)
                Recipient(d.id, keyId, suite, Bytes.of(p.h(Label.WRAP_BODY, body)))
            }
            val recipientsPart = encode {
                bytes(hdr)
                vec32(encode { list.forEach { bytes(it.encode()) } })
            }
            val (key, nonce) = payloadKeys(p, secret)
            val ct = p.crypto.aesGcmSeal(key, nonce, Padding.pad(payload), p.h(Label.ENV_AAD, recipientsPart))
            val signed = encode {
                bytes(recipientsPart)
                vec32(ct)
            }
            return concat(signed, p.sign(sender, Label.ENVELOPE, signed), *bodies.toTypedArray())
        }

        /**
         * What a server delivers to one recipient of an [upload] it stored (§7.5): the envelope with
         * that device's body alone. Null for a device the upload doesn't name, or for bytes that
         * aren't an upload whose bodies are as its recipients say.
         */
        fun copyFor(upload: ByteArray, device: Bytes): ByteArray? {
            val env = try {
                parse(upload)
            } catch (e: ProtocolException) {
                return null
            }
            var at = env.end
            var mine: IntRange? = null
            for (x in env.recipients) {
                val n = Protocol.bodySize(x.suite) ?: return null
                if (x.id == device) mine = at until at + n
                at += n
            }
            // Only a whole upload, with exactly the bodies its recipients name, gives a copy.
            if (at != upload.size || mine == null) return null
            return concat(env.envelope, upload.copyOfRange(mine.first, mine.last + 1))
        }

        /** `info` for one envelope wrap (§7.3). */
        internal suspend fun wrapInfo(p: Primitives, header: ByteArray, recipient: Bytes, keyId: Bytes, suite: Int): ByteArray =
            p.h(Label.WRAP, header, recipient.toByteArray(), keyId.toByteArray(), encode { u16(suite) })

        /** The payload key and nonce derived from a message secret (§7.3). */
        internal suspend fun payloadKeys(p: Primitives, secret: ByteArray): Pair<ByteArray, ByteArray> =
            p.kdf(secret, Label.PAYLOAD_KEY, 32) to p.kdf(secret, Label.PAYLOAD_NONCE, 12)
    }
}
