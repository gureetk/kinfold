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

    private fun family(requires: Boolean, vararg people: Person) = FamilyState(people = people.toList(), requiresPostQuantum = requires)

    @Test
    fun aPhoneThatLostItSaysWhatHappens() {
        val text = PostQuantumWords.explain(PostQuantum.LOST)
        // The key stays in use and is never renewed (§4.4): no ending to promise, and no date.
        assertTrue("key stays in use and can't be renewed" in text, text)
        assertTrue("remove this phone from your family and add it again from another device" in text, text)
        assertFalse("stop receiving" in text, text)
        assertFalse(text.any { it.isDigit() }, text)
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
        assertTrue("as long as every device it's sent to can use post-quantum encryption too" in on, on)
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
        for (text in listOf(PostQuantumWords.older("Sam's phone"), PostQuantumWords.stoppedRequiring("Alex"))) {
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

    @Test
    fun aDeviceAddedWithoutAnXWingKeyIsSaidToBeOne() {
        val text = PostQuantumWords.noXWing("Their device")
        assertEquals("Their device can't use post-quantum encryption, so while it stays, what your family shares is only as strong as today's encryption.", text)
        // A presence device gets no circle envelope, so only what is sent to it is weak.
        val presence = PostQuantumWords.noXWing("It", presence = true)
        assertEquals("It can't use post-quantum encryption, so what's sent to it is only as strong as today's encryption.", presence)
    }

    @Test
    fun theWordsForSomeoneWhoIsNotAnAdminNameNoKindOfDevice() {
        val text = PostQuantumWords.NOT_ADMIN
        // It is shown for a phone, a tablet, a browser and Home Assistant alike.
        for (kind in listOf("iOS", "Android", "phone", "tablet", "browser", "Home Assistant")) assertFalse(kind in text, text)
        assertTrue("Ask an admin to let older devices in for a day" in text, text)
    }

    @Test
    fun anOnlyAdminOfAFamilyThatRequiresItIsWarnedOfBeingLockedOut() {
        val me = person(1, me = true, admin = true)
        val other = person(2, me = false, admin = false)

        val locked = family(true, me, other)
        assertTrue(PostQuantumWords.onlyAdmin(locked))
        assertEquals(PostQuantumWords.LOCKOUT, PostQuantumWords.lockout(locked))
        assertEquals(PostQuantumWords.LOCKOUT, PostQuantumWords.kitNote(locked))
        // What to do: keep a phone that can, or make another person an admin.
        assertTrue("Keep a phone that can use post-quantum encryption, or make another person an admin." in PostQuantumWords.LOCKOUT)

        // A family of one has only one admin too.
        assertNotNull(PostQuantumWords.lockout(family(true, me)))

        // Not where the family doesn't require it, or where there is a second admin, or for a member who isn't one.
        assertNull(PostQuantumWords.lockout(family(false, me, other)))
        assertNull(PostQuantumWords.kitNote(family(false, me, other)))
        assertNull(PostQuantumWords.lockout(family(true, me, person(3, me = false, admin = true))))
        assertNull(PostQuantumWords.lockout(family(true, person(1, me = true, admin = false), person(2, me = false, admin = true))))
        // Someone else's kit still can add only a phone that can use it.
        assertEquals(PostQuantumWords.KIT_RULE, PostQuantumWords.kitNote(family(true, me, person(3, me = false, admin = true))))
    }
}
