// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.Home
import ca.gureet.kinfold.core.app.Platform
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.wallMillis
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Invite
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Safety codes (PROTOCOL.md §11) after someone is in, against a real server: two people's phones
 * show the same one at any time, and an alert that asks to compare it leads to it.
 */
class SafetyCodesServerTest {
    private val p = Primitives(platformCrypto())

    @Test
    fun bothPhonesShowTheSameCodeAndANewKeyChangesIt() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        blocking {
            withTimeout(120_000) {
                val storageA = MemoryStorage()
                val storageB = MemoryStorage()
                val phoneA = Phone(storageA)
                val phoneB = Phone(storageB)
                val a = Home(p, server.transport, storageA, phoneA, phoneA)
                val b = Home(p, server.transport, storageB, phoneB, phoneB)
                val ca = a.setUp(assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value))
                a.family.create(ca, "Alex", "Home")
                val invite = Invite.fromCode(assertNotNull(a.family.invite()).code)
                b.family.setMyName("Maya")
                val cb = b.forInvite(invite)
                b.family.joining = true
                val joining = async { cb.join(invite, "Maya", timeoutMs = 60_000) }
                while (a.family.pollAsks().isEmpty()) delay(100)
                val shown = a.family.ui.value.asks.single().safetyCode
                a.family.allow(a.family.ui.value.asks.single())
                joining.await()
                b.family.joining = false
                b.family.started(cb)
                val streams = listOf(launch { ca.runStream(pingIntervalMs = 2_000) }, launch { cb.runStream(pingIntervalMs = 2_000) })
                val alex = ca.keys.accountId
                val maya = cb.keys.accountId

                // The one compared while letting them in, on both phones, and none with oneself.
                assertEquals(shown, a.family.safetyCode(maya))
                assertEquals(shown, b.family.safetyCode(alex))
                assertNull(a.family.safetyCode(alex))

                // Maya replaces their key: Alex's phone says so, and the alert leads to the code both show now.
                b.family.rotateIdentity()
                while (phoneA.alerts.none { it.kind == AlertKind.SAFETY_CODE }) delay(50)
                val person = assertNotNull(a.family.ui.value.toCompare(phoneA.alerts.single { it.kind == AlertKind.SAFETY_CODE }))
                assertEquals(maya, person.accountId)
                val now = assertNotNull(a.family.safetyCode(person.accountId))
                assertNotEquals(shown, now)
                assertEquals(now, b.family.safetyCode(alex))
                assertTrue(phoneA.alerts.filter { it.kind != AlertKind.SAFETY_CODE }.all { a.family.ui.value.toCompare(it) == null })

                // Once they are out there is nothing to compare, and the alert leads nowhere.
                a.family.remove(maya)
                assertNull(a.family.safetyCode(maya))
                assertNull(a.family.ui.value.toCompare(phoneA.alerts.single { it.kind == AlertKind.SAFETY_CODE }))
                streams.forEach { it.cancelAndJoin() }
            }
        }
    }

    private class Phone(private val storage: Storage) : Platform, FamilyHooks {
        // Written from the client's coroutine, read from the test's.
        @Volatile
        var alerts: List<Alert> = emptyList()

        override fun hasDevice(): Boolean = storage.read(Names.DEVICE) != null
        override fun deviceName(): String = "Test phone"
        override var watchConsent: Boolean? = null
        override fun log(event: String, fields: List<Pair<String, Any?>>) {}
        override fun timeOfDay(ms: Long): String = "noon"
        override fun wallMs(): Long = wallMillis()
        override fun sharing(): Boolean = true
        override fun live(forMs: Long, everyMs: Long) {}
        override fun silenceAlert(id: Int, title: String, text: String) {}
        override fun alert(alert: Alert) {
            alerts = alerts + alert
        }
        override fun joinRequest(name: String) {}
        override fun stream(change: StreamChange) {}
    }
}
