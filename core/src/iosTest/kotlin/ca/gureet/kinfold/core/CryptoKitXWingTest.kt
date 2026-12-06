// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.crypto.CryptoKitCrypto
import platform.UIKit.UIDevice
import kotlin.test.Test
import kotlin.test.assertNotNull

/**
 * CryptoKit has X-Wing from iOS 26, and the tests run on an iOS 26 simulator: there the vectors'
 * suite 0x0002 checks run against it rather than being skipped (§17), and this test fails if
 * X-Wing is missing, fails its self-test, or can't seal and open a real wrap, as the Android
 * device test does from API 37.
 */
class CryptoKitXWingTest {
    @Test
    fun xwingFromIos26() = sync {
        val major = UIDevice.currentDevice.systemVersion.substringBefore('.').toInt()
        if (major < 26) return@sync
        val crypto = CryptoKitCrypto()
        assertNotNull(crypto.xwing, "iOS $major has X-Wing")
        checkXWingOnThisPlatform(crypto)
    }
}
