// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.wire.Bytes
import java.lang.reflect.Field
import java.lang.reflect.Modifier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * The export says it holds everything the phone keeps about the person and their family. So each
 * field of what the screens show changes it, or is listed here with why it doesn't.
 */
class ExportIsWholeTest {
    private val me = Bytes.of(ByteArray(16) { 1 })
    private val bo = Bytes.of(ByteArray(16) { 2 })
    private val at = 1_796_353_509_000

    private val asha = Person(me, "Asha", isMe = true, admin = true, devices = 1, seen = null, heardAt = null, watchedByMe = false)
    private val teen = TeenInfo(at, listOf(me), Rules.DEFAULT, true, emptyList())
    private val leo = Person(bo, "Leo", isMe = false, admin = false, devices = 1, seen = null, heardAt = null, watchedByMe = false)
    private val family = FamilyState(setUp = true, circleId = Bytes.zero(16), circleName = "Home", myName = "Asha", people = listOf(asha, leo))

    private fun export(st: FamilyState) = Export.write(st, emptyList(), at)

    /** [base] with [field] set to [value]. */
    private fun <T : Any> with(base: T, copy: T, field: Field, value: Any?): T {
        assertTrue(base !== copy)
        field.set(copy, value)
        return copy
    }

    private fun fields(c: Class<*>) = c.declaredFields.filter { !Modifier.isStatic(it.modifiers) }.onEach { it.isAccessible = true }

    /** Another value than [now] for a field of a plain type. */
    private fun other(f: Field, now: Any?): Any = when {
        f.type == Boolean::class.javaPrimitiveType || f.type == Boolean::class.javaObjectType -> now != true
        f.type == String::class.java -> "something else"
        f.type == Int::class.javaPrimitiveType || f.type == Int::class.javaObjectType -> ((now as? Int) ?: 0) + 1
        f.type == Long::class.javaPrimitiveType || f.type == Long::class.javaObjectType -> ((now as? Long) ?: at) + 60_000
        f.type.isEnum -> f.type.enumConstants.first { it != now }
        else -> throw AssertionError("${f.name} is new: put it into the export and give it a value here, or list it with why it stays out")
    }

    @Test
    fun everyFieldIsInItOrLeftOutForAReason() {
        val walk = WalkView(bo, "Leo", false, at, at + 1, "School", "short cut", false)
        val values = mapOf<String, Any?>(
            "circleId" to null,
            "people" to listOf(asha),
            "liveAsks" to listOf(LiveAsk(bo, at, true)),
            "watchers" to listOf(bo),
            "alerts" to listOf(Alert(1, AlertKind.BATTERY, bo, at, "Low", "5%")),
            "teen" to TeenView(teen, null, false, false, false, false, listOf(PauseAsk(bo, me, TeenRules.PAUSE, at, at + 1, "a party", at, PauseAnswer.WAITING)), false, false, false),
            "pauseAsks" to listOf(PauseAsk(bo, bo, TeenRules.APPROX, at, at + 1, null, at, PauseAnswer.WAITING)),
            "links" to listOf(SharedLink(bo, "https://family.example/s/key", at, at + 1, 2, at)),
            "myDevices" to listOf(MyDevice(bo, DeviceKind.PHONE, true, "Asha's phone")),
            "schedule" to listOf(Window(TeenRules.PAUSE, 31, 480, 900)),
            "presence" to HomeAssistantView(shares = listOf(PresenceShare(bo, "Leo", false, "Home", true))),
            "places" to listOf(Place(bo, me, "School", 1, 2, 150, true, true, null, bo)),
            "chat" to listOf(ChatMessage(bo, bo, "Leo", "hello", at, false, ChatState.SENT)),
            "drives" to listOf(DriveCard(bo, "Leo", false, at, at + 1, 5, 6, 0, 0, null, false, null, null, true)),
            "driveSharing" to DriveSharing(share = true),
            "myWalk" to walk.copy(mine = true),
            "walks" to listOf(walk),
            "arrivalChecks" to listOf(ArrivalCheck("1", bo, "Leo", bo, "School", 31, 525, null, false)),
            "emergencyContacts" to listOf(EmergencyContact("Gran", "+16045550100")),
        )
        // The zone means something only with a schedule read in it.
        val base = family.copy(schedule = listOf(Window(TeenRules.APPROX, 1, 0, 60)), scheduleTz = "America/Vancouver")
        val names = fields(FamilyState::class.java).map { it.name }
        assertEquals(emptySet(), LEFT_OUT.keys - names.toSet(), "no longer a field")
        for (f in fields(FamilyState::class.java)) {
            if (f.name in LEFT_OUT) continue
            val value = if (f.name in values) values[f.name] else other(f, f.get(base))
            assertNotEquals(export(base), export(with(base, base.copy(), f, value)), "${f.name} isn't in the export")
        }
    }

    @Test
    fun whatIsKnownOfEachPersonIsInIt() {
        val values = mapOf<String, Any?>(
            "accountId" to Bytes.zero(16),
            "sos" to Sos(at, null, null),
            "teen" to teen,
            "checkIn" to CheckInAsk(mutedUntil = at),
            "phone" to listOf("Location is off"),
        )
        val left = mapOf(
            "seen" to POSITION, "seenFrom" to POSITION, "pins" to POSITION, "byDevice" to POSITION,
            "charging" to "it was so for a moment only",
            "watchedByMe" to "how the phone and the server work together",
        )
        for (f in fields(Person::class.java)) {
            if (f.name in left) continue
            val value = if (f.name in values) values[f.name] else other(f, f.get(leo))
            val changed = family.copy(people = listOf(asha, with(leo, leo.copy(), f, value)))
            assertNotEquals(export(family), export(changed), "${f.name} isn't in the export")
        }
    }

    private companion object {
        const val POSITION = "the positions have it, from the history"
        const val STATE = "how the app and its connection stand now, not something kept"
        const val WORKED_OUT = "follows from the rest"

        val LEFT_OUT = mapOf(
            "setUp" to STATE,
            "invite" to "its code would let someone in",
            "asks" to "people who aren't in the family, and may never be",
            "unseenAlerts" to STATE,
            "canChoosePrecision" to WORKED_OUT,
            "mySosSent" to STATE,
            "mySosUnwoken" to STATE,
            "mySosNoPlace" to STATE,
            "mySosEndOwed" to STATE,
            "linkNotes" to STATE,
            "canChooseHistory" to WORKED_OUT,
            "scheduledUntil" to WORKED_OUT,
            "myPosition" to POSITION,
            "canLeave" to WORKED_OUT,
            "homeAssistantWaitsFor" to WORKED_OUT,
            "serverTakesHomeAssistant" to STATE,
            "postQuantum" to STATE,
            "postQuantumWaitsFor" to WORKED_OUT,
            "postQuantumWaitsForPresence" to WORKED_OUT,
            "olderNeedsAdmin" to WORKED_OUT,
            "olderDevicesUntil" to STATE,
            "canRequireNow" to WORKED_OUT,
            "serverMintsTokens" to STATE,
            "canChoosePlaceArrivals" to WORKED_OUT,
            "chatUnread" to STATE,
            "canSearch" to STATE,
            "driving" to STATE,
            "walkUnfollowed" to WORKED_OUT,
            "crashUntil" to STATE,
            "deadlines" to WORKED_OUT,
            "forkedBy" to STATE,
            "cutBack" to STATE,
            "branched" to STATE,
            "waiting" to STATE,
            "kitOld" to STATE,
            "kitLeft" to STATE,
        )
    }
}
