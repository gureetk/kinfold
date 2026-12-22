// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The words about post-quantum encryption (PROTOCOL.md §4.4, §6.8, §10.4, §16.7), which both apps
 * show as they are: they say no more than the protocol gives, and no less than it takes away.
 */
class PostQuantumWordsTest {
    private fun person(id: Int, me: Boolean, admin: Boolean) =
        Person(Bytes.of(ByteArray(16) { id.toByte() }), "P$id", me, admin, devices = 1, seen = null, heardAt = null, watchedByMe = false)

    /** A family that requires it, or with [every] one where it isn't required yet but every device uses it. */
    private fun family(requires: Boolean, vararg people: Person, every: Boolean = false) =
        FamilyState(people = people.toList(), requiresPostQuantum = requires, olderNeedsAdmin = requires || every)

    @Test
    fun aPhoneThatLostItSaysWhatHappens() {
        val text = PostQuantumWords.explain(PostQuantum.LOST)
        // It may reach nobody and hear nothing, its SOS included, whatever a green tick says elsewhere (§4.4).
        assertTrue("your family may get nothing this phone sends" in text, text)
        assertTrue("no SOS" in text && "call them" in text, text)
        assertTrue("remove this phone from your family and add it again from another of your devices" in text, text)
        // There is no ending to promise, and no date.
        assertFalse(text.any { it.isDigit() }, text)
        // Beside what failed, the same: call them. The server having an SOS isn't the family having it.
        for (said in listOf(PostQuantumWords.NOT_SENT, PostQuantumWords.sos(sent = true), PostQuantumWords.sos(sent = false))) {
            assertTrue("can no longer use post-quantum encryption" in said && said.endsWith("Call them."), said)
        }
        assertFalse("has been told" in PostQuantumWords.sos(sent = true))
    }

    @Test
    fun startingCoversAKeyNotYetInTheLog() {
        val text = PostQuantumWords.explain(PostQuantum.STARTING)
        assertTrue("key hasn't reached your family yet" in text, text)
        assertTrue("protected as before" in text, text)
    }

    @Test
    fun protectionIsPromisedOnlyWhereEveryDeviceCanUseIt() {
        val on = PostQuantumWords.explain(PostQuantum.ON)
        // What this phone receives from a device without an X-Wing key is sealed with X25519 alone, so the sender counts too.
        assertTrue("as long as the device that sends it and every device it's sent to can use post-quantum encryption too" in on, on)
        assertFalse("wherever" in on, on)

        // One device that can't makes every circle envelope as weak as X25519 (§4.6).
        val waiting = PostQuantumWords.family(requires = false, waitsFor = listOf("Sam", "Jo"), openUntil = null)
        assertTrue("Sam, Jo" in waiting, waiting)
        assertTrue("only as strong as today's encryption" in waiting, waiting)
        assertFalse("already do with each other" in waiting, waiting)
    }

    /** The admin's warning and everyone's alert say the same things (§16.7, §6.8). */
    @Test
    fun lettingInAnOlderDeviceIsToldAsItIs() {
        for (text in listOf(PostQuantumWords.older("Sam's phone"), PostQuantumWords.stoppedRequiring("Alex"), PostQuantumWords.LET_IN_TEXT)) {
            assertTrue("only as strong as today's encryption" in text, text)
            assertTrue("future quantum computer could open from a recording" in text, text)
            assertTrue("settings and places from before can be read with" in text, text)
            assertTrue("Positions and messages sent before stay protected" in text, text)
            // Neither the claim that all of what was sent before stays safe, nor that only what goes to that device is weak.
            assertFalse("What was sent before stays protected" in text, text)
            assertFalse("what's sent to" in text, text)
        }
        assertTrue(PostQuantumWords.older("Sam's phone").startsWith("Your family requires post-quantum encryption, and Sam's phone can't use it."))
        assertTrue(PostQuantumWords.stoppedRequiring("Alex").startsWith("Alex stopped requiring post-quantum encryption"))
    }

    /**
     * Where every device uses it and bit 3 isn't set yet, the apps warn and refuse all the same
     * (§16.7), but the family doesn't require it, and nothing stops being required.
     */
    @Test
    fun whereEveryDeviceUsesItTheWordsDontSayItIsRequired() {
        val warning = PostQuantumWords.older("Sam's phone", requires = false)
        assertTrue(warning.startsWith("Every device in your family uses post-quantum encryption, and Sam's phone can't use it. If you let it in, everyone is told."), warning)
        assertTrue("because it goes to that device too" in warning, warning)
        val texts = listOf(
            warning,
            PostQuantumWords.notAdmin(requires = false),
            PostQuantumWords.recovery(requires = false),
            PostQuantumWords.kitRule(requires = false),
            PostQuantumWords.lockout(requires = false),
            PostQuantumWords.refused(canAllow = true, requires = false),
            PostQuantumWords.refused(canAllow = false, requires = false),
            PostQuantumWords.family(requires = false, waitsFor = emptyList()),
        )
        for (text in texts) {
            assertFalse("requires post-quantum" in text, text)
            assertFalse("stops requiring" in text, text)
            assertTrue("Every device in your family" in text, text)
        }
        // Under bit 3 they say it is required, as before.
        for (text in listOf(PostQuantumWords.notAdmin(true), PostQuantumWords.recovery(true), PostQuantumWords.kitRule(true), PostQuantumWords.lockout(true))) {
            assertTrue(text.startsWith("Your family requires post-quantum encryption"), text)
        }
        // The family's line says what the rule already is, and that bit 3 is on its way.
        val line = PostQuantumWords.family(requires = false, waitsFor = emptyList())
        assertTrue("one that can't is added only if an admin allows it" in line, line)
        assertTrue("An admin's phone will require it soon." in line, line)
    }

    /** A refusal that comes after the screen last looked says to start again, or why not, in either state. */
    @Test
    fun aLateRefusalSaysWhatToDo() {
        assertEquals(
            "Your family now requires post-quantum encryption, and this device can't use it. Try again to read what letting it in means.",
            PostQuantumWords.refused(canAllow = true, requires = true),
        )
        assertEquals(
            "Every device in your family now uses post-quantum encryption, and this device can't use it. Try again to read what letting it in means.",
            PostQuantumWords.refused(canAllow = true, requires = false),
        )
        assertEquals(PostQuantumWords.notAdmin(true), PostQuantumWords.refused(canAllow = false, requires = true))
        assertEquals(PostQuantumWords.notAdmin(false), PostQuantumWords.refused(canAllow = false, requires = false))
    }

    /**
     * Home Assistant gets no circle envelope and no epoch secret (§4.7): only what is sent to it
     * is weak. What it costs the family is that bit 3 can't be set while it stays.
     */
    @Test
    fun homeAssistantIsntSaidToWeakenEverything() {
        for (requires in listOf(true, false)) {
            val text = PostQuantumWords.older("this Home Assistant install", requires, presence = true)
            assertTrue("What's sent to it, whether each person who says yes is at one place, is only as strong as today's encryption" in text, text)
            assertTrue("Nothing else your family shares goes to it." in text, text)
            assertTrue("while it stays, your family can't require post-quantum encryption" in text, text)
            assertTrue("can be added without asking an admin" in text, text)
            assertFalse("What your family shares from then on" in text, text)
            assertFalse("settings and places from before" in text, text)
            assertEquals(requires, "your family stops requiring it" in text, text)
        }
        val line = PostQuantumWords.family(requires = false, waitsFor = listOf("Sam"), presenceOnly = true)
        assertTrue(line.startsWith("Not required, since Home Assistant can't use it: Sam."), line)
        assertTrue("What's sent to it is only as strong as today's encryption." in line, line)
        assertFalse("what your family shares is only as strong" in line, line)
        // A phone that can't use it weakens everything, whatever else is in the family.
        assertTrue("what your family shares is only as strong as today's encryption" in PostQuantumWords.family(false, listOf("Sam")))
    }

    @Test
    fun aDeviceAddedWithoutAnXWingKeyIsSaidToBeOne() {
        val text = PostQuantumWords.noXWing("Their device")
        assertEquals("Their device can't use post-quantum encryption, so while it stays, what your family shares is only as strong as today's encryption.", text)
        // A presence device gets no circle envelope, so only what is sent to it is weak.
        val presence = PostQuantumWords.noXWing("It", presence = true)
        assertEquals(
            "It can't use post-quantum encryption, so what's sent to it is only as strong as today's encryption. " +
                "While it stays, your family can't require post-quantum encryption.",
            presence,
        )
    }

    @Test
    fun theWordsForSomeoneWhoIsNotAnAdminNameNoKindOfDevice() {
        for (text in listOf(PostQuantumWords.notAdmin(requires = true), PostQuantumWords.notAdmin(requires = false))) {
            // It is shown for a phone, a tablet, a browser and Home Assistant alike.
            for (kind in listOf("iOS", "Android", "phone", "tablet", "browser", "Home Assistant")) assertFalse(kind in text, text)
        }
        // Where the family requires it, an admin can let older devices in for everyone (§16.7).
        val asks = PostQuantumWords.notAdmin(requires = true)
        assertTrue("Ask an admin to let older devices in, from Your family" in asks, asks)
        // Where it doesn't yet, an admin has nothing to stop and no button, so nobody is sent to one.
        val waits = PostQuantumWords.notAdmin(requires = false)
        assertFalse("Ask an admin" in waits, waits)
        assertTrue("after that an admin can let older devices in, from Your family" in waits, waits)
        val kit = PostQuantumWords.recovery(requires = false)
        assertFalse("ask an admin" in kit, kit)
        assertTrue("after that an admin can let older devices in, from Your family" in kit, kit)
    }

    /**
     * Letting older devices in lasts a day, less if an admin requires post-quantum encryption again
     * sooner, as their phone does at once when an add fails, and for as long as a device that can't
     * use it stays, since bit 3 can't be set meanwhile and anyone can add more (§16.7). Each text
     * that names the day says all three, and none calls it a day, or at least a day.
     */
    @Test
    fun theDayIsSaidToEndSoonerOrLastAsLongAsSuchADeviceStays() {
        val named = mapOf(
            "the admin's warning" to PostQuantumWords.LET_IN_TEXT,
            "the admin's warning for one device" to PostQuantumWords.older("Sam's phone"),
            "everyone's alert" to PostQuantumWords.stoppedRequiring("Alex"),
            "a recovery kit's refusal" to PostQuantumWords.recovery(requires = true),
            "a member's refusal" to PostQuantumWords.notAdmin(requires = true),
        )
        for ((what, text) in named) {
            val lower = text.lowercase()
            assertTrue("for a day, unless an admin requires it again sooner, and for as long as such a device stays" in lower, "$what: $text")
            assertFalse("for a day" in lower.replace("for a day, unless an admin requires it again sooner, and for as long as", ""), "$what: $text")
            assertFalse("at least a day" in lower, "$what: $text")
            assertFalse("the next day" in lower, "$what: $text")
        }
        // What the admin reads says that more can be added meanwhile, and that the family can't require it until they are out.
        assertTrue("your family can't require post-quantum encryption again until it is out" in PostQuantumWords.LET_IN_TEXT)
        assertTrue("more can be added" in PostQuantumWords.LET_IN_TEXT)
        // The admin who lets one device in reads that it lets everyone add more.
        assertTrue("anyone in your family can add another device that can't use it without asking an admin" in PostQuantumWords.older("Sam's phone"))
        // The button names no length of time.
        assertFalse("day" in PostQuantumWords.LET_IN, PostQuantumWords.LET_IN)
        assertFalse("day" in PostQuantumWords.LET_IN_TITLE, PostQuantumWords.LET_IN_TITLE)
        // A non-admin's words name no kind of device (see above) and say what asking an admin lets in.
        assertTrue("lets anyone in your family add a device like this one" in PostQuantumWords.notAdmin(requires = true))
        // Where every device uses it and bit 3 isn't set yet, letting one device in stops nothing and opens no day (§16.7).
        val unset = PostQuantumWords.older("Sam's phone", requires = false)
        assertFalse("for a day" in unset.lowercase(), unset)
        assertTrue("For as long as it stays, anyone in your family can add another device that can't use it without asking an admin" in unset, unset)
        // A phone that can't require it again after a failed add says that the day it opened runs on, and who can end it.
        val left = PostQuantumWords.REQUIRE_AGAIN_FAILED
        assertTrue("for a day, unless another admin requires it again sooner, and for as long as such a device stays" in left, left)
        assertTrue(PostQuantumWords.REQUIRE_NOW in left, left)
    }

    /** While a day is open the family line gives an end that an admin can bring forward and a device can put off, and with names, none at all (§16.7). */
    @Test
    fun theFamilyLineWhileADayIsOpenPromisesNoEnd() {
        val open = PostQuantumWords.family(requires = false, waitsFor = emptyList(), openUntil = "tomorrow, 3:40 PM")
        assertTrue("Not required until tomorrow, 3:40 PM, unless an admin requires it again sooner" in open, open)
        assertFalse("at least" in open, open)
        assertTrue("for as long as such a device stays" in open, open)
        // If one is added, the line with names takes over (below), so the end isn't promised here either.
        assertTrue("If none is added, an admin's phone requires it again after that" in open, open)

        val named = PostQuantumWords.family(requires = false, waitsFor = listOf("Sam", "Jo"), openUntil = "tomorrow, 3:40 PM")
        assertTrue("Sam, Jo" in named, named)
        assertFalse("tomorrow" in named || "3:40" in named, named)
        assertTrue("until every device can use it" in named, named)
        // The line without a day says the same about how strong it is, and so does this one.
        assertTrue("only as strong as today's encryption" in named, named)
        val without = PostQuantumWords.family(requires = false, waitsFor = listOf("Sam", "Jo"), openUntil = null)
        assertTrue("only as strong as today's encryption" in without, without)
    }

    @Test
    fun anOnlyAdminOfAFamilyThatRequiresItIsWarnedOfBeingLockedOut() {
        val me = person(1, me = true, admin = true)
        val other = person(2, me = false, admin = false)

        val locked = family(true, me, other)
        assertTrue(PostQuantumWords.onlyAdmin(locked))
        assertEquals(PostQuantumWords.lockout(requires = true), PostQuantumWords.lockout(locked))
        assertEquals(PostQuantumWords.lockout(requires = true), PostQuantumWords.kitNote(locked))
        // What to do: keep a phone that can, or make another person an admin.
        assertTrue("Keep a phone that can use post-quantum encryption, or make another person an admin." in PostQuantumWords.lockout(requires = true))

        // A family of one has only one admin too.
        assertNotNull(PostQuantumWords.lockout(family(true, me)))

        // Not where the family doesn't require it, or where there is a second admin, or for a member who isn't one.
        assertNull(PostQuantumWords.lockout(family(false, me, other)))
        assertNull(PostQuantumWords.kitNote(family(false, me, other)))
        assertNull(PostQuantumWords.lockout(family(true, me, person(3, me = false, admin = true))))
        assertNull(PostQuantumWords.lockout(family(true, person(1, me = true, admin = false), person(2, me = false, admin = true))))
        // Someone else's kit still can add only a phone that can use it.
        assertEquals(PostQuantumWords.kitRule(requires = true), PostQuantumWords.kitNote(family(true, me, person(3, me = false, admin = true))))
    }

    /**
     * A recovery kit is refused an older phone as soon as every device uses post-quantum
     * encryption, before bit 3 is set (§16.7), so the kit's rule and the only admin's warning
     * show then too, and don't say the family requires it.
     */
    @Test
    fun theKitNotesShowAsSoonAsEveryDeviceUsesIt() {
        val me = person(1, me = true, admin = true)
        val other = person(2, me = false, admin = false)

        val every = family(false, me, other, every = true)
        assertEquals(PostQuantumWords.lockout(requires = false), PostQuantumWords.lockout(every))
        assertEquals(PostQuantumWords.lockout(requires = false), PostQuantumWords.kitNote(every))
        assertTrue(PostQuantumWords.lockout(requires = false).startsWith("Every device in your family uses post-quantum encryption and you're its only admin"))

        val two = family(false, me, person(3, me = false, admin = true), every = true)
        assertNull(PostQuantumWords.lockout(two))
        assertEquals("Every device in your family uses post-quantum encryption, so this kit can add only a phone that can use it.", PostQuantumWords.kitRule(two))
        assertEquals(PostQuantumWords.kitRule(two), PostQuantumWords.kitNote(two))

        // Where some device can't use it, a kit can add any phone.
        assertNull(PostQuantumWords.kitRule(family(false, me, other)))
    }
}
