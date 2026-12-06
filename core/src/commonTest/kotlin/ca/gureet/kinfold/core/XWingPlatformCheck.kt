// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.Crypto
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.XWingChecks
import ca.gureet.kinfold.core.crypto.XWingKeyPair
import ca.gureet.kinfold.core.crypto.XWingSelfTest
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.identity.Wrap
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Everything a platform that has X-Wing (suite 0x0002, PROTOCOL.md §3.1) must do, for a test to
 * run where X-Wing has to be there: [crypto] has it, passes the self-test of §4.4, and seals a
 * real wrap (§4.6) that its device opens, with the checks that fail in the right places.
 * Unlike `XWingTest`, which returns at once on a platform without X-Wing, this fails there.
 */
suspend fun checkXWingOnThisPlatform(crypto: Crypto) {
    val p = Primitives(crypto)
    val x = assertNotNull(crypto.xwing, "this platform has no X-Wing")
    assertTrue(p.hasXWing)
    assertTrue(p.xwingReady(), "the self-test with a new key")
    val key = x.generate()
    assertEquals(32, key.seed.size)
    assertFalse(XWingChecks.isInvalidKey(key.publicKey), "a new key passes the key check")
    assertTrue(XWingSelfTest.passes(crypto, key))
    // Keys that don't go together, and keys that aren't keys, fail it.
    val other = x.generate()
    assertFalse(XWingSelfTest.passes(crypto, XWingKeyPair(key.seed, other.publicKey)))
    assertFalse(XWingSelfTest.passes(crypto, XWingKeyPair(key.seed, ByteArray(XWingChecks.PUBLIC_KEY_SIZE))))
    assertFalse(XWingSelfTest.passes(crypto, XWingKeyPair(key.seed.copyOf(31), key.publicKey)))

    // A real wrap: a secret sealed to a bundle's X-Wing key as a log entry carries it, and opened by the device.
    val dek = crypto.randomBytes(32)
    val dekPub = crypto.x25519(dek).publicKey
    val bundle = KeyBundle(
        1, Protocol.SUITE, Bytes.of(ByteArray(16)), Bytes.of(ByteArray(16)), Bytes.of(dekPub), 0UL, 0UL, 0, 0L,
        Bytes.of(key.publicKey), Bytes.of(ByteArray(64)),
    )
    val info = "kinfold".encodeToByteArray()
    val secret = crypto.randomBytes(32)
    val wrap = Wrap.seal(p, Bytes.of(ByteArray(16)), bundle, Protocol.SUITE_XWING, info, secret)
    assertEquals(Protocol.bodySize(Protocol.SUITE_XWING), wrap.body.size)
    assertTrue(wrap.bodyFits)
    val device = DeviceKey.of(crypto, dek + key.seed, key.publicKey)
    assertContentEquals(secret, wrap.open(device, info))
    assertNull(wrap.open(device, info + 0), "another info")
    val changed = wrap.body.toByteArray().also { it[1130] = (it[1130].toInt() xor 1).toByte() } // in the ciphertext, after the 1,120-byte enc
    assertNull(Wrap(wrap.recipient, wrap.keyId, wrap.suite, Bytes.of(changed)).open(device, info), "a changed ciphertext")

    // Every valid key of the vectors takes a seal; the byte checks refuse the invalid ones before the platform sees them.
    for (k in Vectors.group("post_quantum").list("xwing_keys")) {
        val pub = k.hex("pub")
        assertEquals(k.bool("invalid"), XWingChecks.isInvalidKey(pub), k.str("name"))
        if (!k.bool("invalid")) assertEquals(1120, p.seal(Protocol.SUITE_XWING, dekPub, pub, info, secret).enc.size, k.str("name"))
    }
}
