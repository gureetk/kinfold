// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import kotlinx.coroutines.isActive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class WhereTest {
    private fun at(vararg screens: Screen) = Where().apply {
        start(screens.first())
        screens.drop(1).forEach(::go)
    }

    /** The screens that are open, the one on top first. */
    private fun Where.left(): List<Screen> = buildList {
        while (true) {
            val p = here!!
            add(p.screen)
            if (!leave(p)) break
        }
    }

    @Test
    fun aTappedNotificationOpensItsScreenFromAnywhere() {
        for (from in listOf(arrayOf(Screen.Home), arrayOf(Screen.Home, Screen.Settings, Screen.Server), arrayOf(Screen.Home, Screen.Chat))) {
            val where = at(*from)
            where.open(Screen.Alerts)
            assertNull(where.asks)
            assertEquals(listOf(Screen.Alerts, Screen.Home), where.left())
        }
        val there = at(Screen.Home, Screen.Alerts)
        val place = there.here
        there.open(Screen.Alerts)
        assertSame(place, there.here, "it is open already")
    }

    @Test
    fun aRecoveryKitIsntLostToATap() {
        val kit = Screen.RecoveryKit("kit")
        val where = at(Screen.Home, Screen.Family, kit)
        where.open(Screen.Alerts)
        assertSame<Any?>(kit, where.here?.screen)
        assertSame<Any?>(Screen.Alerts, where.asks)
        // The person looks, and comes back to it.
        where.go(Screen.Alerts)
        assertEquals(listOf(Screen.Alerts, kit, Screen.Family, Screen.Home), where.left())
    }

    @Test
    fun aPhoneNotSetUpHasNothingToShow() {
        val where = at(Screen.Start, Screen.JoinScan)
        where.open(Screen.Alerts)
        assertSame<Any?>(Screen.JoinScan, where.here?.screen)
        assertNull(where.asks)
    }

    @Test
    fun whatAScreenHasAtWorkEndsAsThePersonLeavesIt() {
        val where = at(Screen.Home, Screen.Family)
        val family = where.here!!
        where.go(Screen.AddDevice)
        val adding = where.here!!
        assertTrue(family.scope.isActive, "it is only covered")
        assertTrue(where.leave(adding))
        assertFalse(adding.scope.isActive)
        where.replace(Screen.Settings)
        assertFalse(family.scope.isActive)
        val home = at(Screen.Home, Screen.Settings).apply { home() }.here!!
        assertTrue(home.scope.isActive)
        assertEquals<Any>(Screen.Home, home.screen)
    }

    /** A page that is left while something under way ends it closes itself and not the one over it. */
    @Test
    fun aPageUnderAnotherCanClose() {
        val where = at(Screen.Home, Screen.ShowInvite)
        val invite = where.here!!
        where.go(Screen.Alerts)
        assertTrue(where.leave(invite))
        assertTrue(where.leave(invite), "once is enough")
        assertEquals(listOf(Screen.Alerts, Screen.Home), where.left())
    }

    /** Any object is kept as it is: a form half filled in, and an action under way. */
    @Test
    fun whatAScreenHoldsIsKept() {
        val kept = Kept()
        val form = Any()
        val first = kept.registry()
        first.registerProvider("form") { form }
        kept.keep(first)
        assertSame(form, kept.registry().consumeRestored("form"))
        kept.end()
    }
}
