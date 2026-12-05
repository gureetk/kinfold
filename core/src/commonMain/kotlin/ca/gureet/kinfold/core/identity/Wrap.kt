// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.identity

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.encode

/**
 * A 32-byte secret sealed with one suite to one device's current key, as a log entry carries it
 * (PROTOCOL.md §4.6): `body` is `enc ‖ ct`, 80 bytes for suite 0x0001 and 1,168 for suite 0x0002.
 */
class Wrap(val recipient: Bytes, val keyId: Bytes, val suite: Int, val body: Bytes) {
    fun encode(): ByteArray = encode {
        bytes(recipient)
        bytes(keyId)
        u16(suite)
        vec16(body.toByteArray())
    }

    /** Whether the body is as long as its suite says; false for a suite §3.1 doesn't define. */
    val bodyFits: Boolean get() = Protocol.bodySize(suite) == body.size

    /** The secret, or null if the wrap doesn't open with [key] or doesn't hold 32 bytes. */
    suspend fun open(key: DeviceKey, info: ByteArray): ByteArray? {
        val enc = Protocol.encSize(suite) ?: return null
        if (!bodyFits) return null
        val b = body.toByteArray()
        return key.open(suite, b.copyOf(enc), info, b.copyOfRange(enc, b.size))?.takeIf { it.size == 32 }
    }

    companion object {
        fun read(r: Reader): Wrap = Wrap(Bytes.of(r.bytes(16)), Bytes.of(r.bytes(8)), r.u16(), Bytes.of(r.vec16()))

        /**
         * A list of wraps, the bytes of a `vec32`: whole wraps with nothing left over, or `malformed`
         * (the reader refuses a wrap cut short).
         * Any suite parses; whether it is the right one is part of wrap coverage (§6.4).
         */
        fun parseList(bytes: ByteArray): List<Wrap> {
            val r = Reader(bytes)
            val out = mutableListOf<Wrap>()
            while (r.remaining > 0) out.add(read(r))
            return out
        }

        fun encodeList(wraps: List<Wrap>): ByteArray = encode { wraps.forEach { bytes(it.encode()) } }

        /**
         * [secret] sealed with [suite] for the device [recipient] under [info]: to the bundle's
         * X25519 key for suite 0x0001, to its X-Wing key for suite 0x0002 (§4.6).
         */
        suspend fun seal(p: Primitives, recipient: Bytes, bundle: KeyBundle, suite: Int, info: ByteArray, secret: ByteArray): Wrap {
            require(secret.size == 32) { "a wrap carries a 32-byte secret" }
            val sealed = p.seal(suite, bundle.dekPub.toByteArray(), bundle.pqPub.toByteArray(), info, secret)
            return Wrap(recipient, bundle.keyId(p), suite, Bytes.of(sealed.enc + sealed.ciphertext))
        }
    }
}
