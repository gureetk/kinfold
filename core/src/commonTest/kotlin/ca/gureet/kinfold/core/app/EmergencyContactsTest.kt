// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** Emergency contacts: which numbers and names do, and what the phone keeps. */
class EmergencyContactsTest {
    @Test
    fun numbersKeepTheirPlusAndDigits() {
        assertEquals("+16045550123", EmergencyContacts.cleanNumber(" +1 (604) 555-0123 "))
        assertEquals("6045550123", EmergencyContacts.cleanNumber("604.555.0123"))
        assertEquals("911", EmergencyContacts.cleanNumber("911"))
        assertEquals("+441632960001", EmergencyContacts.cleanNumber("+44 1632 960001"))
    }

    @Test
    fun otherNumbersDont() {
        assertNull(EmergencyContacts.cleanNumber(""))
        assertNull(EmergencyContacts.cleanNumber("12"), "too short")
        assertNull(EmergencyContacts.cleanNumber("1234567890123456"), "longer than E.164 allows")
        assertNull(EmergencyContacts.cleanNumber("604-555-0123 ext 4"), "letters")
        assertNull(EmergencyContacts.cleanNumber("604;555"), "a separator between recipients")
        assertNull(EmergencyContacts.cleanNumber("1+604"), "a plus inside")
        assertNull(EmergencyContacts.cleanNumber("*67 604 555 0123"), "a service code")
    }

    @Test
    fun namesAreTrimmedAndShortened() {
        assertEquals("Sam", EmergencyContacts.cleanName("  Sam\u0007 "))
        assertNull(EmergencyContacts.cleanName(" \n "))
        assertEquals(EmergencyContacts.MAX_NAME, EmergencyContacts.cleanName("x".repeat(100))!!.length)
    }

    @Test
    fun thePhoneKeepsWhatItHolds() {
        val list = listOf(EmergencyContact("Sam", "+16045550123"), EmergencyContact("Dr. Lee", "6045550199"))
        assertEquals(list, EmergencyContacts.decode(EmergencyContacts.encode(list)))
        assertEquals(null, EmergencyContacts.decode(byteArrayOf(1)))
    }
}
