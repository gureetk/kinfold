// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.Crypto
import ca.gureet.kinfold.core.crypto.HpkeKey
import ca.gureet.kinfold.core.crypto.HpkeSealed
import ca.gureet.kinfold.core.crypto.XWing
import ca.gureet.kinfold.core.crypto.XWingKeyPair
import ca.gureet.kinfold.core.crypto.XWingSelfTest
import ca.gureet.kinfold.core.wire.hexBytes

/**
 * A stand-in for X-Wing with X-Wing's sizes, for testing what a client does with post-quantum
 * keys on a platform that has no X-Wing, such as a desktop JVM. It is not X-Wing and protects
 * nothing: a "public key" is 1,184 zero bytes, which pass the ML-KEM check, then an X25519 key,
 * and a seal is suite 0x0001's to that key, its `enc` behind 1,088 zero bytes. It knows the
 * self-test's answer, so the self-test passes. The vector tests never use it: they check the
 * platform's own X-Wing against the vectors.
 */
class TestXWingCrypto(private val inner: Crypto) : Crypto by inner {
    override val xwing: XWing = object : XWing {
        override suspend fun generate(): XWingKeyPair {
            val seed = inner.randomBytes(32)
            return XWingKeyPair(seed, publicOf(seed))
        }

        override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey {
            if (seed.contentEquals(hexBytes(XWingSelfTest.SEED))) return knownAnswer()
            require(publicKey.contentEquals(publicOf(seed))) { "that public key isn't this seed's" }
            val x = inner.x25519(seed)
            return object : HpkeKey {
                override val publicKey: ByteArray get() = publicKey.copyOf()

                override suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? {
                    if (enc.size != ENC_SIZE || enc.copyOf(PAD_ENC).any { it != 0.toByte() }) return null
                    return x.open(enc.copyOfRange(PAD_ENC, ENC_SIZE), info, ciphertext)
                }
            }
        }

        override suspend fun seal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed {
            require(publicKey.size == PUBLIC_SIZE)
            val sealed = inner.hpkeSeal(publicKey.copyOfRange(PAD_PUBLIC, PUBLIC_SIZE), info, plaintext)
            return HpkeSealed(ByteArray(PAD_ENC) + sealed.enc, sealed.ciphertext)
        }
    }

    private suspend fun publicOf(seed: ByteArray): ByteArray = ByteArray(PAD_PUBLIC) + inner.x25519(seed).publicKey

    private fun knownAnswer(): HpkeKey = object : HpkeKey {
        override val publicKey: ByteArray get() = hexBytes(XWingSelfTest.PUB)

        override suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? =
            hexBytes(XWingSelfTest.SECRET).takeIf {
                enc.contentEquals(hexBytes(XWingSelfTest.ENC)) && info.contentEquals(hexBytes(XWingSelfTest.INFO)) &&
                    ciphertext.contentEquals(hexBytes(XWingSelfTest.CT))
            }
    }

    private companion object {
        const val PUBLIC_SIZE = 1216
        const val PAD_PUBLIC = 1184
        const val ENC_SIZE = 1120
        const val PAD_ENC = 1088
    }
}

/** A platform's X-Wing that fails the self-test: it opens nothing. */
class BrokenXWingCrypto(private val inner: Crypto) : Crypto by inner {
    private val good = TestXWingCrypto(inner).xwing

    override val xwing: XWing = object : XWing by good {
        override suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey {
            val k = good.key(seed, publicKey)
            return object : HpkeKey {
                override val publicKey: ByteArray get() = k.publicKey

                override suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? = null
            }
        }
    }
}

/** A platform's crypto without X-Wing, as on a system before it: for tests of a classical device, wherever they run. */
class ClassicalCrypto(private val inner: Crypto) : Crypto by inner {
    override val xwing: XWing? get() = null
}
