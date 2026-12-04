// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** What a person's export holds, and what it leaves out. */
class ExportTest {
    private val me = Bytes.of(ByteArray(16) { 1 })
    private val bo = Bytes.of(ByteArray(16) { 2 })

    @Test
    fun timesAreUtc() {
        assertEquals("1970-01-01T00:00:00Z", Export.utc(0))
        assertEquals("2026-12-04T03:05:09Z", Export.utc(1_796_353_509_000))
        assertEquals("2024-02-29T23:59:59Z", Export.utc(1_709_251_199_999))
        assertEquals("2000-03-01T00:00:00Z", Export.utc(951_868_800_000))
        assertEquals("1969-12-31T23:59:59Z", Export.utc(-1))
    }

    @Test
    fun degreesAreExact() {
        assertEquals(listOf("49.2827291", "-123.1207", "0", "-0.0000001", "180", "12.5"), listOf(492_827_291L, -1_231_207_000, 0, -1, 1_800_000_000, 125_000_000).map { Export.degrees(it) })
    }

    @Test
    fun theWholeFamilyAsThePhoneKeepsIt() {
        val st = FamilyState(
            setUp = true,
            circleId = Bytes.of(ByteArray(16) { 9 }),
            circleName = "Home",
            myName = "Asha",
            people = listOf(
                Person(me, "Asha", isMe = true, admin = true, devices = 2, seen = null, heardAt = null, watchedByMe = false),
                Person(bo, "Bo", isMe = false, admin = false, devices = 1, seen = null, heardAt = null, watchedByMe = false),
            ),
            places = listOf(Place(Bytes.zero(8), me, "School", 492_500_000, -1_230_900_000, 150, true, true, null, Bytes.zero(8))),
            emergencyContacts = listOf(EmergencyContact("Gran", "+1 604 555 0100")),
            links = listOf(SharedLink(Bytes.zero(16), "https://family.example/s/abc#secret-key", 1_000, 3_601_000, 3, 0)),
            units = Units.IMPERIAL,
        )
        val positions = listOf(
            Export.Positions(me, "Asha", true, listOf(Point(1_796_353_509_000, 492_827_291, -1_231_207_000, 12, false))),
            Export.Positions(bo, "Bo", false, listOf(Point(1_796_353_510_000, 492_500_000, -1_230_900_000, 2_000, true))),
        )
        val text = Export.write(st, positions, 1_796_353_600_000)
        val o = assertNotNull(Json.parseObject(text.encodeToByteArray(), Json.Limits.DEGREES))
        assertEquals("kinfold-export", o.string("format"))
        assertEquals(1L, o.long("version"))
        assertEquals("2026-12-04T03:06:40Z", o.string("exported_at"))
        assertEquals("Home", (o["family"] as Json.Obj).string("name"))
        assertEquals(listOf("Asha", "Bo"), ((o["family"] as Json.Obj)["people"] as Json.Arr).items.map { (it as Json.Obj).string("name") })
        val asha = ((o["positions"] as Json.Arr).items[0] as Json.Obj)
        val point = (asha["points"] as Json.Arr).items.single() as Json.Obj
        assertEquals(49.2827291, point.double("lat"))
        assertEquals(-123.1207, point.double("lon"))
        assertEquals("2026-12-04T03:05:09Z", point.string("at"))
        assertTrue("\"lat\": 49.2827291," in text, "degrees written exactly")
        assertEquals("+1 604 555 0100", ((o["emergency_contacts"] as Json.Arr).items.single() as Json.Obj).string("number"))
        assertEquals("imperial", (o["settings"] as Json.Obj).string("units"))
        // A share link's address holds its key: only when it was made, when it ends and its views.
        val link = (o["share_links"] as Json.Arr).items.single() as Json.Obj
        assertEquals(setOf("created", "ends", "views"), link.fields.keys)
        assertFalse("secret-key" in text || "family.example" in text)
        assertTrue(text.startsWith("{\n  \"format\": \"kinfold-export\",\n") && text.endsWith("}\n"), "indented for reading")
    }

    @Test
    fun outsideAFamily() {
        val text = Export.write(FamilyState(setUp = true, myName = "Asha"), emptyList(), 0)
        val o = assertNotNull(Json.parseObject(text.encodeToByteArray(), Json.Limits.DEGREES))
        assertEquals(Json.Null, o["family"])
        assertEquals(Json.Arr(emptyList()), o["positions"])
    }
}
