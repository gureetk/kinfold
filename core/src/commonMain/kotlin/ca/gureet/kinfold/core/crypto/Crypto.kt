// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.crypto

import ca.gureet.kinfold.core.Protocol

/**
 * The primitives of cipher suite 0x0001 (PROTOCOL.md §3.1), from the platform's own
 * libraries: Tink and the JDK on the JVM and Android, CryptoKit on iOS, WebCrypto in a
 * browser. The core never implements a primitive itself. It makes the byte checks of §3.3
 * and §3.5 in front of these ([Primitives]), so that every platform gives the same verdict.
 *
 * Calls that a platform offers only asynchronously (WebCrypto) suspend. Private keys are
 * reached through [SigningKey] and [HpkeKey], so a platform can keep them in hardware.
 */
interface Crypto {
    suspend fun sha256(data: ByteArray): ByteArray

    suspend fun sha512(data: ByteArray): ByteArray

    /** HKDF-SHA-256 (RFC 5869): Extract with [salt], then Expand with [info] to [length] bytes. */
    suspend fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray

    /** AES-256-GCM with a 12-byte nonce: the ciphertext, then the 16-byte tag. */
    suspend fun aesGcmSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray

    /** The plaintext, or null if the tag doesn't verify. */
    suspend fun aesGcmOpen(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray?

    /**
     * The platform's own Ed25519 verdict (RFC 8032, one signature, no cofactor), for a 32-byte
     * key and a 64-byte signature. Callers go through [Primitives.verifyMessage], which makes
     * the checks of §3.3 first.
     */
    suspend fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean

    /** The Ed25519 key with this 32-byte seed. */
    suspend fun ed25519(seed: ByteArray): SigningKey

    /** The X25519 key with this 32-byte private key. */
    suspend fun x25519(privateKey: ByteArray): HpkeKey

    /**
     * HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM:
     * one message, empty `aad` (§3.5), under a fresh ephemeral key.
     */
    suspend fun hpkeSeal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed

    /** [length] bytes from the platform's cryptographically secure generator (§3.6). */
    fun randomBytes(length: Int): ByteArray

    /**
     * X-Wing, for suite 0x0002 (§3.1), or null on a platform that has none. A device there is
     * classical: it publishes no X-Wing key, so every wrap to it and from it is suite 0x0001 (§4.4, §4.6).
     * A platform that offers it has not yet passed the self-test of §4.4 ([XWingSelfTest]), which
     * comes before a device trusts it.
     */
    val xwing: XWing? get() = null
}

/**
 * HPKE (RFC 9180) base mode with KEM 0x647A, X-Wing (ML-KEM-768 with X25519), HKDF-SHA256 and
 * AES-256-GCM: suite 0x0002 (§3.1). One message, empty `aad`, as for suite 0x0001.
 */
interface XWing {
    /** A new key from the platform's randomness. */
    suspend fun generate(): XWingKeyPair

    /**
     * The X-Wing key with this 32-byte seed, whose 1,216-byte public key is [publicKey]. Not
     * every platform can work out the public key from the seed (Tink can't), so the device keeps
     * both. A platform that can may refuse a public key that isn't the seed's.
     */
    suspend fun key(seed: ByteArray, publicKey: ByteArray): HpkeKey

    /** A seal to a 1,216-byte public key with fresh randomness: `enc` is 1,120 bytes. */
    suspend fun seal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed
}

/** An X-Wing key as a device keeps it: the 32-byte seed, which is the private key, and the 1,216-byte public key. */
class XWingKeyPair(val seed: ByteArray, val publicKey: ByteArray)

/** An Ed25519 key that signs; its private half may never leave the platform. */
interface SigningKey {
    val publicKey: ByteArray

    suspend fun sign(message: ByteArray): ByteArray
}

/** An X25519 key that opens HPKE seals made to [publicKey]. */
interface HpkeKey {
    val publicKey: ByteArray

    /** The plaintext of a single-shot base-mode seal with empty `aad`, or null if it doesn't open. */
    suspend fun open(enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray?
}

/** An HPKE seal: the encapsulated key (32 bytes for X25519, 1,120 for X-Wing) and the ciphertext. */
class HpkeSealed(val enc: ByteArray, val ciphertext: ByteArray)

/**
 * A device's private keys under one key ID (§4.2): its X25519 key and, when its bundle has an
 * X-Wing key, that key beside it. A wrap opens with the one its suite names (§4.6).
 */
class DeviceKey(val x25519: HpkeKey, val xwing: HpkeKey? = null) {
    /** The key for [suite], or null for a suite this device has no key for. */
    fun forSuite(suite: Int): HpkeKey? = when (suite) {
        Protocol.SUITE -> x25519
        Protocol.SUITE_XWING -> xwing
        else -> null
    }

    /** The plaintext of [enc] and [ciphertext] sealed with [suite], or null. An X-Wing `enc` passes the check of §3.5 first. */
    suspend fun open(suite: Int, enc: ByteArray, info: ByteArray, ciphertext: ByteArray): ByteArray? {
        if (enc.size != Protocol.encSize(suite)) return null
        if (suite == Protocol.SUITE_XWING && XWingChecks.isInvalidEnc(enc)) return null
        return forSuite(suite)?.open(enc, info, ciphertext)
    }

    companion object {
        /**
         * The keys a device keeps for one bundle: its 32-byte X25519 private key and, for a bundle
         * with an X-Wing key, the 32-byte X-Wing seed after it, whose public key is [pqPub]. On a
         * platform without X-Wing the seed opens nothing.
         */
        suspend fun of(crypto: Crypto, private: ByteArray, pqPub: ByteArray = ByteArray(0)): DeviceKey {
            require(private.size == 32 || private.size == 64) { "an X25519 key, then perhaps an X-Wing seed" }
            require((private.size == 64) == pqPub.isNotEmpty()) { "an X-Wing seed and its public key go together" }
            val x = crypto.x25519(private.copyOf(32))
            val pq = if (private.size == 64) crypto.xwing?.key(private.copyOfRange(32, 64), pqPub) else null
            return DeviceKey(x, pq)
        }
    }
}
