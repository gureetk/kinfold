// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.crypto

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.wire.concat
import kotlin.concurrent.Volatile
import kotlin.coroutines.cancellation.CancellationException

/**
 * The protocol's functions over a platform's [Crypto] (PROTOCOL.md §3.3): hashes, signatures
 * and key derivations bound to a [Label], and verification with the byte checks in front.
 */
class Primitives(val crypto: Crypto) {
    /** H(label, data) = SHA-256(vec16(label) ‖ data), over the parts in order. */
    suspend fun h(label: Label, vararg data: ByteArray): ByteArray = crypto.sha256(concat(label.prefix, *data))

    /** KDF(ikm, label, L) = HKDF-Expand(HKDF-Extract(32 zero bytes, ikm), vec16(label), L). */
    suspend fun kdf(ikm: ByteArray, label: Label, length: Int): ByteArray =
        crypto.hkdf(ikm, ZERO_SALT, label.prefix, length)

    /** Sign(sk, label, data) = Ed25519-Sign(sk, vec16(label) ‖ data). */
    suspend fun sign(key: SigningKey, label: Label, vararg data: ByteArray): ByteArray =
        key.sign(concat(label.prefix, *data))

    /** Verify(pk, label, data, sig): [verifyMessage] over vec16(label) ‖ data. */
    suspend fun verify(publicKey: ByteArray, label: Label, data: ByteArray, signature: ByteArray): Boolean =
        verifyMessage(publicKey, concat(label.prefix, data), signature)

    /**
     * Ed25519 verification as §3.3 defines it: false when a byte check fails, and otherwise
     * the platform's verdict.
     */
    suspend fun verifyMessage(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        Ed25519Checks.pass(publicKey, signature) && crypto.ed25519Verify(publicKey, message, signature)

    /** Seal(pk_R, info, pt) of §3.5 with suite 0x0001. The key must pass the check of §3.5. */
    suspend fun seal(publicKey: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed {
        require(!X25519Checks.isInvalidKey(publicKey)) { "sealing to an invalid X25519 key" }
        return crypto.hpkeSeal(publicKey, info, plaintext)
    }

    /**
     * Seal(suite, pk_R, info, pt) of §3.5: suite 0x0001 to [dekPub], suite 0x0002 to [pqPub],
     * which must pass the X-Wing key check, on a platform with X-Wing.
     */
    suspend fun seal(suite: Int, dekPub: ByteArray, pqPub: ByteArray, info: ByteArray, plaintext: ByteArray): HpkeSealed =
        when (suite) {
            Protocol.SUITE -> seal(dekPub, info, plaintext)
            Protocol.SUITE_XWING -> {
                require(!XWingChecks.isInvalidKey(pqPub)) { "sealing to an invalid X-Wing key" }
                val x = checkNotNull(crypto.xwing) { "this platform has no X-Wing" }
                x.seal(pqPub, info, plaintext).also { check(it.enc.size == 1120) { "an X-Wing enc of ${it.enc.size} bytes" } }
            }
            else -> throw IllegalArgumentException("no suite $suite")
        }

    /**
     * Whether this platform offers X-Wing at all. What a device does with it waits for
     * [xwingReady]; the vector tests use this to know whether they can open suite 0x0002.
     */
    val hasXWing: Boolean get() = crypto.xwing != null

    /**
     * Whether this platform's X-Wing passes the self-test of §4.4 with a fresh key, run once for
     * these primitives, so once each time the app starts and so after every update of the app or
     * the system. Only then does the device publish an X-Wing key or seal link responses with
     * suite 0x0002 (§10.3); each new key it publishes passes the self-test again first. A platform
     * that fails it is classical, whatever it offers. Any error the platform throws is a failure.
     */
    suspend fun xwingReady(): Boolean {
        xwingVerdict?.let { return it }
        // Reading crypto.xwing runs the platform's own probe the first time, so it is inside too.
        val ok = try {
            val x = crypto.xwing
            x != null && XWingSelfTest.passes(crypto, x.generate())
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            false
        }
        xwingVerdict = ok
        return ok
    }

    /**
     * Records that this platform's X-Wing failed the self-test after all, for the rest of the run:
     * a new key failed its own round trip, or the device couldn't open with its key as it read it
     * back from where it keeps it (§4.4). The device is then classical, or has lost support if
     * its bundle has an X-Wing key, and says so ([ca.gureet.kinfold.core.client.Client.postQuantum]).
     */
    internal fun xwingFailed() {
        xwingVerdict = false
    }

    @Volatile
    private var xwingVerdict: Boolean? = null

    fun random(length: Int): ByteArray = crypto.randomBytes(length)

    private companion object {
        val ZERO_SALT = ByteArray(32)
    }
}
