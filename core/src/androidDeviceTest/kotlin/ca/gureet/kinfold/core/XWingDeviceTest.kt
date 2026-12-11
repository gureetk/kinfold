// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import android.os.Build
import ca.gureet.kinfold.core.crypto.TinkCrypto
import kotlin.test.Test

/**
 * X-Wing on Android itself: Tink, as the app has it, handing suite 0x0002 to the system's own
 * Conscrypt and HPKE (PROTOCOL.md Appendix C). Android 17 (API 37) has them, so there this test
 * fails if X-Wing is missing or fails its self-test, which would leave every phone classical with
 * nothing else to say so. Before API 37 the platform may or may not have X-Wing (Android 12 to 16
 * have it with SDK Extensions 22), and `XWingTest` accepts either; CI's emulators of API 29 and 36
 * skip this one, and its emulator of API 37 runs it.
 */
class XWingDeviceTest {
    @Test
    fun xwingFromApi37() = sync {
        if (Build.VERSION.SDK_INT < FIRST_API_WITH_XWING) {
            return@sync skip("X-Wing is Android's from API $FIRST_API_WITH_XWING; this is API ${Build.VERSION.SDK_INT}")
        }
        checkXWingOnThisPlatform(TinkCrypto())
    }

    private companion object {
        const val FIRST_API_WITH_XWING = 37
    }
}
