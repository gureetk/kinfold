// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** The home-screen widget's words, the same on both apps. */
class WidgetTest {
    private fun id(b: Int) = Bytes.of(ByteArray(16) { b.toByte() })

    private val school = Place(Bytes.zero(8), id(1), "School", 492_500_000, -1_230_900_000, 150, true, true, null, Bytes.zero(8))
    private val home = Place(Bytes.of(ByteArray(8) { 1 }), id(1), "Home", 492_827_000, -1_231_207_000, 100, true, true, null, Bytes.zero(8))

    private fun seen(latE7: Long, lonE7: Long, ts: Long = 1_000) = Seen(ts, latE7, lonE7, 10, null, null, null)

    private fun person(n: Int, name: String?, seen: Seen?, isMe: Boolean = false, sharing: String? = "sharing", sos: Sos? = null) =
        Person(id(n), name, isMe, admin = false, devices = 1, seen = seen, heardAt = null, watchedByMe = false, sharing = sharing, sos = sos)

    private fun family(vararg people: Person, hideNames: Boolean = false) =
        FamilyState(setUp = true, circleId = id(9), people = people.toList(), places = listOf(school, home), hideNames = hideNames)

    @Test
    fun whereEveryoneIs() {
        val v = Widget.of(
            family(
                person(1, "Asha", seen(492_827_100, -1_231_207_100, 5_000), isMe = true),
                person(2, "Bo Lee", seen(492_500_300, -1_230_900_200)),
                person(3, "Cy", seen(480_000_000, -1_230_000_000)),
                person(4, "Dee", null),
            ),
        )
        assertNull(v.note)
        assertEquals(listOf("Bo Lee", "Cy", "Dee", "You"), v.lines.map { it.name })
        assertEquals(listOf("At School", "Not at a family place", "No position yet", "At Home"), v.lines.map { it.where })
        assertEquals(listOf("BL", "C", "D", "A"), v.lines.map { it.initials })
        assertEquals(listOf(1_000L, 1_000L, null, 5_000L), v.lines.map { it.at })
        assertEquals(0, v.more)
        assertEquals(true, v.inFamily)
    }

    @Test
    fun anSosComesFirst() {
        val sos = Sos(2_000, Seen(2_000, 492_500_000, -1_230_900_000, 5, null, null, null), null)
        val v = Widget.of(family(person(1, "Asha", null, isMe = true), person(2, "Bo", null), person(3, "Cy", seen(492_500_000, -1_230_900_000), sos = sos)))
        assertEquals(listOf("Cy", "Bo", "You"), v.lines.map { it.name })
        assertEquals("SOS", v.lines.first().where)
        assertEquals(listOf(true, false, false), v.lines.map { it.sos })
    }

    @Test
    fun pausedAndApproximateSayNoPlace() {
        val at = seen(492_500_000, -1_230_900_000)
        val v = Widget.of(family(person(2, "Bo", at, sharing = "paused"), person(3, "Cy", at, sharing = "approx")))
        assertEquals(listOf("Paused sharing", "Approximate location"), v.lines.map { it.where })
    }

    @Test
    fun atMostFourAndHowManyMore() {
        val v = Widget.of(family(*Array(6) { person(it + 1, "P$it", null) }))
        assertEquals(4, v.lines.size)
        assertEquals(2, v.more)
    }

    @Test
    fun hiddenNamesShowNothing() {
        val v = Widget.of(family(person(2, "Bo", seen(492_500_000, -1_230_900_000)), hideNames = true))
        assertEquals(emptyList(), v.lines)
        assertEquals("Open Kinfold to see your family.", v.note)
        assertEquals(true, v.inFamily)
        val sos = Sos(2_000, null, null)
        assertEquals("SOS in your family. Open Kinfold.", Widget.of(family(person(2, "Bo", null, sos = sos), hideNames = true)).note)
    }

    @Test
    fun noFamilyYet() {
        assertEquals("Open Kinfold to set up your family.", Widget.of(FamilyState()).note)
        assertEquals(false, Widget.of(FamilyState()).inFamily)
    }
}
