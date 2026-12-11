// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.XWingChecks
import ca.gureet.kinfold.core.crypto.XWingKeyPair
import ca.gureet.kinfold.core.crypto.XWingSelfTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The platform's X-Wing (suite 0x0002, PROTOCOL.md §3.1) and the self-test of §4.4. Where the
 * platform has none, the self-test fails and nothing else runs: that device is classical.
 */
class XWingTest {
    private val crypto = platformCrypto()
    private val p = Primitives(crypto)
    private val v = Vectors.group("post_quantum")

    @Test
    fun theSelfTestIsTheVectors() {
        val st = v.getAsJsonObject("self_test")
        assertEquals(st.str("seed"), XWingSelfTest.SEED)
        assertEquals(st.str("pub"), XWingSelfTest.PUB)
        assertEquals(st.str("info"), XWingSelfTest.INFO)
        assertEquals(st.str("enc"), XWingSelfTest.ENC)
        assertEquals(st.str("ct"), XWingSelfTest.CT)
        assertEquals(st.str("secret"), XWingSelfTest.SECRET)
    }

    @Test
    fun selfTest() = sync {
        val x = crypto.xwing
        if (x == null) {
            assertFalse(XWingSelfTest.passes(crypto, XWingKeyPair(ByteArray(32), ByteArray(XWingChecks.PUBLIC_KEY_SIZE))))
            assertFalse(p.hasXWing)
            return@sync
        }
        val key = x.generate()
        assertEquals(32, key.seed.size)
        assertFalse(XWingChecks.isInvalidKey(key.publicKey), "a new key passes the key check")
        assertTrue(XWingSelfTest.passes(crypto, key))
        // A key whose seed and public key don't belong together fails, as does a key that isn't one.
        val other = x.generate()
        assertFalse(XWingSelfTest.passes(crypto, XWingKeyPair(key.seed, other.publicKey)))
        assertFalse(XWingSelfTest.passes(crypto, XWingKeyPair(key.seed, ByteArray(XWingChecks.PUBLIC_KEY_SIZE))))
        assertFalse(XWingSelfTest.passes(crypto, XWingKeyPair(key.seed.copyOf(31), key.publicKey)))
    }

    @Test
    fun sealAndOpen() = sync {
        val x = crypto.xwing ?: return@sync
        val key = x.generate()
        val dek = crypto.x25519(ByteArray(32) { 5 })
        val device = DeviceKey.of(crypto, ByteArray(32) { 5 } + key.seed, key.publicKey)
        val info = "kinfold".encodeToByteArray()
        val secret = p.random(32)
        val sealed = p.seal(Protocol.SUITE_XWING, dek.publicKey, key.publicKey, info, secret)
        assertEquals(1120, sealed.enc.size)
        assertEquals(48, sealed.ciphertext.size)
        assertContentEquals(secret, device.open(Protocol.SUITE_XWING, sealed.enc, info, sealed.ciphertext))
        assertNull(device.open(Protocol.SUITE, sealed.enc, info, sealed.ciphertext), "not as the other suite")
        assertNull(device.open(Protocol.SUITE_XWING, sealed.enc, info + 0, sealed.ciphertext), "another info")
        val flipped = sealed.ciphertext.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertNull(device.open(Protocol.SUITE_XWING, sealed.enc, info, flipped), "a changed ciphertext")
        // An enc whose X25519 half is invalid fails before the platform sees it (§3.5).
        val lowOrder = sealed.enc.copyOf().also { it.fill(0, 1088, 1120) }
        assertNull(device.open(Protocol.SUITE_XWING, lowOrder, info, sealed.ciphertext))
        // Every valid key of the vectors takes a seal; the checks refuse the invalid ones first.
        for (k in v.list("xwing_keys")) {
            val pub = k.hex("pub")
            assertEquals(k.bool("invalid"), XWingChecks.isInvalidKey(pub), k.str("name"))
            if (!k.bool("invalid")) assertEquals(1120, p.seal(Protocol.SUITE_XWING, dek.publicKey, pub, info, secret).enc.size, k.str("name"))
        }
    }
}
