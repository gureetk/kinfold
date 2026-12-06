// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The words about post-quantum encryption (PROTOCOL.md §4.4, §6.8, §10.4, §16.7), which both apps
 * show as they are: they say no more than the protocol gives, and no less than it takes away.
 */
class PostQuantumWordsTest {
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
}
