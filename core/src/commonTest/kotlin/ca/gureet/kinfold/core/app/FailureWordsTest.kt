// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.JoinException
import ca.gureet.kinfold.core.client.KitException
import ca.gureet.kinfold.core.client.LinkException
import ca.gureet.kinfold.core.client.PostQuantumLostException
import ca.gureet.kinfold.core.client.PostQuantumRequiredException
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.WaitingException
import ca.gureet.kinfold.core.server.ServerException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** What people read when something failed ([FailureWords]). */
class FailureWordsTest {
    @Test
    fun everyReasonHasWordsOfItsOwn() {
        val all = JoinException.Why.entries.map { FailureWords.of(JoinException(it)) } +
            LinkException.Why.entries.map { FailureWords.of(LinkException(it)) } +
            KitException.Why.entries.map { FailureWords.of(KitException(it)) }
        assertEquals(all.size, all.toSet().size)
        for (words in all) {
            assertTrue(words.endsWith(".") && words.first().isUpperCase(), words)
            assertFalse(words == FailureWords.TRY_AGAIN || words.startsWith("That didn't work"), words)
        }
    }

    /** The failure's type decides, so a message can be reworded without changing what people read. */
    @Test
    fun theTypeDecides() {
        assertEquals(FailureWords.NO_SERVER, FailureWords.of(TransportException("the inviter declined")))
        assertEquals("That didn't work: the circle has no log yet.", FailureWords.of(ClientException("the circle has no log yet")))
        assertEquals(WaitWords.NOT_YET, FailureWords.of(WaitingException()))
        assertEquals(PostQuantumWords.refused(canAllow = false, requires = true), FailureWords.of(PostQuantumRequiredException(canAllow = false, required = true)))
        assertEquals(PostQuantumLostException.LINKING, FailureWords.of(PostQuantumLostException(PostQuantumLostException.LINKING)))
        assertEquals(FailureWords.of(ServerException(ServerException.Failure.OTHER_KEY)), FailureWords.of(ServerException(ServerException.Failure.WRONG_URL)))
        // Something that shouldn't happen: what it was is for the log.
        assertEquals(FailureWords.TRY_AGAIN, FailureWords.of(IllegalStateException("views is empty")))
    }

    @Test
    fun aServersNoIsNotAProblemOfTheServers() {
        val no = FailureWords.of(ApiException(403, "forbidden", "not an admin"))
        assertTrue("forbidden" in no && "didn't allow" in no, no)
        val busy = FailureWords.of(ApiException(429, "rate_limited", ""))
        assertTrue("wait" in busy, busy)
        val down = FailureWords.of(ApiException(502, "http_502", ""))
        assertTrue("a problem right now" in down, down)
    }
}
