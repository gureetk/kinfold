// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.push.PushMessage
import ca.gureet.kinfold.core.push.PushReceipt
import ca.gureet.kinfold.core.rendezvous.Invite
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * What an iPhone's notification says when a push wakes its extension ([Home.wordsFor]): a process
 * of its own, on the app's files, with a new core for each push. Between two phones' cores,
 * through a real server.
 */
class PushWordsServerTest {
    /** One run of an extension on Alex's phone, for a push that came to [message]; without [words], the location-push extension. */
    private suspend fun push(t: TwoHomes, message: PushMessage, words: Boolean = true): PushWords? {
        val hooks = PushHooks(sharing = true)
        val home = Home(t.p, t.net, t.a.storage, t.alex, hooks)
        val receipt = PushReceipt.Opened(message)
        home.loadClient()!!.handle(receipt)
        val said = if (words) home.wordsFor(receipt, hooks) else null
        home.family.flush()
        return said
    }

    private suspend fun wake(t: TwoHomes, words: Boolean = true): PushWords? = push(t, PushMessage.Wake(t.a.now()), words)

    private suspend fun sos(t: TwoHomes) {
        val here = t.here()
        t.mc.send(t.mc.circles().single(), Payloads.sos(here.ts.toULong(), "start", here.latE7, here.lonE7, here.accM, null))
    }

    @Test
    fun aPushThatBringsNothingNewSaysTheSameAgain() = twoHomes { t ->
        t.a.family.flush()
        assertNull(wake(t), "nothing to say yet")
        sos(t)
        val first = assertNotNull(wake(t))
        assertTrue("Maya" in first.title && "SOS" in first.title, first.title)
        assertTrue(first.urgent && !first.quiet && !first.again)
        assertEquals(first.copy(quiet = true, again = true), wake(t), "without a sound, in the first one's place")
    }

    /** One notification says one alert; those the same push brought are said by the pushes that follow. */
    @Test
    fun eachAlertIsSaidOnce() = twoHomes { t ->
        t.a.family.flush()
        sos(t)
        assertTrue(t.m.family.chat.send("Are you near?"))
        val sos = assertNotNull(wake(t))
        assertTrue(sos.urgent, "the urgent one first")
        val chat = assertNotNull(wake(t))
        assertEquals("Maya" to "Are you near?", chat.title to chat.text)
        assertTrue(!chat.quiet && !chat.again)
        assertEquals(chat.copy(quiet = true, again = true), wake(t))
    }

    /** The location-push extension shows nothing, but it may be the one that fetches an SOS. */
    @Test
    fun whatALocationPushBroughtIsStillSaidWithASound() = twoHomes { t ->
        t.a.family.flush()
        sos(t)
        assertNull(wake(t, words = false))
        val said = assertNotNull(wake(t))
        assertTrue(said.urgent && !said.quiet && !said.again)
    }

    /** The server may tell of the same quiet twice: a later one is news. */
    @Test
    fun aPhoneThatWentQuiet() = twoHomes { t ->
        t.a.family.flush()
        suspend fun quietSince(at: ULong) = push(t, PushMessage.Silence(t.a.now(), t.ac.circles().single(), t.mc.keys.deviceId, at))
        val first = assertNotNull(quietSince(5_000UL))
        assertTrue("Maya" in first.title && first.urgent && !first.quiet)
        assertEquals("silence:${t.mc.keys.deviceId.hashCode()}", first.group, "as the app groups its own")
        assertEquals(first.copy(quiet = true, again = true), quietSince(5_000UL))
        assertEquals(first, quietSince(6_000UL))
        t.a.forget()
        val family = Home(t.p, t.net, t.a.storage, t.alex, t.alex).also { it.loadClient() }.family
        family.refresh()
        assertEquals(2, family.ui.value.alerts.count { it.kind == AlertKind.SILENCE })
    }

    @Test
    fun namesStayHidden() = twoHomes { t ->
        t.a.family.setHideNames(true)
        t.a.family.flush()
        sos(t)
        val first = assertNotNull(wake(t))
        assertEquals(AlertKind.SOS.plainTitle to AlertKind.SOS.plainText, first.title to first.text)
        assertEquals(first.title, assertNotNull(wake(t)).title)
    }

    /** The server's wake-up doesn't say that someone asks to join, so the extension looks. */
    @Test
    fun someoneWhoAsksToJoin() = twoHomes { t ->
        val invite = Invite.fromCode(t.a.family.invite()!!.code)
        t.a.family.flush()
        assertNull(wake(t))
        val sam = TestPhone()
        val home = Home(t.p, t.server.transport, MemoryStorage(), sam, sam)
        home.family.setMyName("Sam")
        val c = home.forInvite(invite)
        val joining = async { c.join(invite, "Sam", timeoutMs = 30_000) }
        var said = wake(t)
        while (said == null) {
            delay(100)
            said = wake(t)
        }
        assertEquals(PushWords("Sam asks to join", JoinWords.TEXT, group = JoinWords.GROUP), said)
        assertEquals(said.copy(quiet = true, again = true), wake(t))
        // An alert that comes meanwhile is said first, and Sam isn't news any more.
        sos(t)
        assertTrue(assertNotNull(wake(t)).urgent)
        val last = assertNotNull(wake(t))
        assertTrue(last.urgent && last.again)
        joining.cancelAndJoin()
        assertFalse(t.alex.asked.contains("Sam"), "the app's own core wasn't asked")
    }
}
