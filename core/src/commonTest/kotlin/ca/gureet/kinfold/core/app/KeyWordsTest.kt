// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

/** What the apps say before the account's key is replaced (PROTOCOL.md §4.1): who gets the new one, and what it waits for. */
class KeyWordsTest {
    private fun device(n: Int, kind: DeviceKind, label: String? = null, leaving: Boolean = false) =
        MyDevice(Bytes.of(ByteArray(16) { n.toByte() }), kind, n == 0, label, leaving)

    private fun family(vararg others: MyDevice) = FamilyState(myDevices = listOf(device(0, DeviceKind.PHONE, "Pixel")) + others)

    @Test
    fun theOnesThatGetTheKeyAreNamed() {
        assertContains(KeyWords.why(family(), hasKit = false), "Only this phone gets the new one.")
        assertContains(KeyWords.why(family(device(1, DeviceKind.TABLET, "Kitchen tablet")), hasKit = false), "Besides this phone, Kitchen tablet gets the new one.")
        val three = family(device(1, DeviceKind.TABLET, "Tab"), device(2, DeviceKind.PHONE, "Old phone"), device(3, DeviceKind.WEB), device(4, DeviceKind.RECOVERY))
        val text = KeyWords.why(three, hasKit = true)
        assertContains(text, "Besides this phone, Tab and Old phone get the new one. If you no longer have one of them, remove it first.")
        assertContains(text, "Your kit stops working")
        assertFalse("browser" in text)
    }

    @Test
    fun aDeviceOnItsWayOutHoldsTheKeyBack() {
        assertNull(KeyWords.waits(family(device(1, DeviceKind.PHONE, "Old phone"))))
        assertNull(KeyWords.waits(family(device(1, DeviceKind.RECOVERY, leaving = true))), "an old kit never gets the key")
        assertContains(KeyWords.waits(family(device(1, DeviceKind.PHONE, leaving = true)))!!, "Your other phone is still in your family")
        assertContains(KeyWords.waits(family(device(1, DeviceKind.PHONE, "A", true), device(2, DeviceKind.TABLET, "B", true)))!!, "A and B are still in your family")
        assertEquals(null, KeyWords.leaving(device(1, DeviceKind.PHONE)))
        assertContains(KeyWords.leaving(device(1, DeviceKind.RECOVERY, leaving = true))!!, "Your old kit is still in the family.")
    }
}
