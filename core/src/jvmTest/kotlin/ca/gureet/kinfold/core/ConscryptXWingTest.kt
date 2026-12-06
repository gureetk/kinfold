// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.TinkCrypto
import org.conscrypt.Conscrypt
import java.security.Provider
import java.security.Security
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * Suite 0x0002 through Tink with a real Conscrypt, the version `reference/platforms/jvm` pins
 * (BoringSSL, the library behind Android's platform provider). A desktop JVM has no Conscrypt, so
 * everywhere else the core's X-Wing is null and its tests skip suite 0x0002; here Tink's half of
 * the Android route runs: its keyset code, key import and its own check of a key pair, and the
 * provider checks of `TinkCrypto`. What the system's own Conscrypt does on a phone is the device
 * tests' to show (`XWingDeviceTest`).
 */
class ConscryptXWingTest {
    @Test
    fun xwingThroughTinkAndConscrypt() = sync {
        withConscrypt { checkXWingOnThisPlatform(TinkCrypto()) }
    }

    /** A provider ahead of Conscrypt that offers the suite would get the HPKE, so the device is classical. */
    @Test
    fun anotherProviderThatOffersTheSuiteMakesTheDeviceClassical() = sync {
        withConscrypt {
            assertNotNull(TinkCrypto().xwing, "Conscrypt alone")
            val other = object : Provider("Another", "1", "offers X-Wing's HPKE without making its keys") {
                init {
                    putService(Service(this, "ConscryptHpke", "XWING/HKDF_SHA256/AES_256_GCM", "java.lang.Object", null, null))
                }
            }
            assertEquals(1, Security.insertProviderAt(other, 1))
            try {
                assertNull(TinkCrypto().xwing, "the HPKE would come from another provider than the keys")
            } finally {
                Security.removeProvider(other.name)
            }
            assertNotNull(TinkCrypto().xwing, "Conscrypt alone again")
        }
    }

    /** Conscrypt is installed for [block] only: other tests are to see a JVM with none. */
    private inline fun <T> withConscrypt(block: () -> T): T {
        check(Conscrypt.isAvailable()) { "Conscrypt's native library doesn't load on this machine" }
        val conscrypt = Conscrypt.newProvider()
        check(Security.addProvider(conscrypt) != -1) { "a Conscrypt is installed already" }
        try {
            return block()
        } finally {
            Security.removeProvider(conscrypt.name)
        }
    }
}
