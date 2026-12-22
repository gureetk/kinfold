// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.KeyWords
import ca.gureet.kinfold.core.app.KitWords
import ca.gureet.kinfold.core.app.MyDevice
import ca.gureet.kinfold.core.app.Person
import ca.gureet.kinfold.core.app.WaitWords
import ca.gureet.kinfold.core.app.Waiting
import ca.gureet.kinfold.core.client.KitDevice
import ca.gureet.kinfold.core.client.KitFamily
import ca.gureet.kinfold.core.client.KitPerson
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** What both apps say of a family a kit opens, and while a recovered phone waits for it (PROTOCOL.md §10.4). */
class RecoveryWordsTest {
    private fun id(n: Int) = Bytes.of(ByteArray(16) { n.toByte() })

    private val day = 86_400_000L
    private val date = { ms: Long -> "day ${ms / day}" }

    private fun family(people: List<KitPerson>, devices: List<KitDevice>, mine: Long?, last: Long) =
        KitFamily(id(1), Bytes.of(ByteArray(32)), people, devices, mine, last)

    @Test
    fun aKitsFamilyIsToldByItsDates() {
        val f = family(
            listOf(KitPerson(true, true, 1 * day), KitPerson(false, false, 2 * day), KitPerson(false, true, 5 * day)),
            listOf(KitDevice(DeviceKind.PHONE, 1 * day, 90 * day, false), KitDevice(DeviceKind.TABLET, 7 * day, null, true)),
            mine = 90 * day,
            last = 95 * day,
        )
        assertEquals("You joined on day 1, and are an admin. 2 other people are in it, who joined on day 2 and day 5 (an admin).", KitWords.people(f, date))
        assertEquals(
            "Your own devices in it: a phone, added on day 1. This phone is in it from an earlier try that stopped half way: that one is taken out.",
            KitWords.devices(f, date),
        )
        assertNull(KitWords.warning(f, 100 * day, date))
        // The person's own devices went quiet 14 days ago, or everyone's 8 days ago.
        assertContains(assertNotNull(KitWords.warning(f, 105 * day, date)), "your own devices in it is from day 90")
        val quiet = family(f.people, f.myDevices, mine = 91 * day, last = 91 * day)
        assertContains(assertNotNull(KitWords.warning(quiet, 100 * day, date)), "anyone's phone in it is from day 91")

        val alone = family(listOf(KitPerson(true, true, 0)), emptyList(), null, 100 * day)
        assertEquals("You joined on day 0, and are an admin. Nobody else is in it.", KitWords.people(alone, date))
        assertEquals("None of your own devices is in it.", KitWords.devices(alone, date))
    }

    @Test
    fun aWaitSaysWhoIsStillToCome() {
        val people = listOf(
            Person(id(1), "Maya", isMe = true, admin = true, devices = 2, seen = null, heardAt = null, watchedByMe = false),
            Person(id(2), "Alex", isMe = false, admin = false, devices = 1, seen = null, heardAt = null, watchedByMe = false),
            Person(id(3), null, isMe = false, admin = false, devices = 1, seen = null, heardAt = null, watchedByMe = false),
        )
        val mine = listOf(MyDevice(id(10), DeviceKind.PHONE, thisPhone = true), MyDevice(id(11), DeviceKind.TABLET, thisPhone = false))
        val f = FamilyState(people = people, myDevices = mine, waiting = Waiting(setOf(id(3)), setOf(id(11))))
        assertFalse(f.stopped, "an SOS still goes")
        assertContains(WaitWords.text(f), "Alex confirmed it. Still to come: one more person and your other phone or tablet.")
        assertContains(assertNotNull(KeyWords.waits(f)), "once your family's phones have confirmed this one")

        val first = f.copy(people = people.map { if (it.isMe) it else it.copy(name = null) }, waiting = Waiting(setOf(id(2), id(3)), emptySet()))
        assertContains(WaitWords.text(first), "Still to come: 2 people.")

        // Someone taken out since can't answer, and the person hears of it.
        val gone = f.copy(waiting = Waiting(setOf(id(9)), emptySet()))
        assertContains(WaitWords.text(gone), "One it waits for has been taken out of your family since")
        assertFalse("Still to come" in WaitWords.text(gone))
    }
}
