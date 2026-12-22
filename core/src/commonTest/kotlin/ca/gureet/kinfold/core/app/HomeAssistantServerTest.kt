// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.TestServer
import ca.gureet.kinfold.core.blocking
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.ServerApi
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.envelope.MemoryReplayRecord
import ca.gureet.kinfold.core.envelope.Receipt
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.Ids
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.platformCrypto
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.rendezvous.LinkCode
import ca.gureet.kinfold.core.rendezvous.Linking
import ca.gureet.kinfold.core.server.Login
import ca.gureet.kinfold.core.skip
import ca.gureet.kinfold.core.testServer
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.TimeSource

/**
 * A Home Assistant install, end to end through a real server (PROTOCOL.md §8.2, §10): Alex's phone
 * refuses the install's code until the family allows Home Assistant, then adds it, with no epoch
 * secrets, and puts it at Home. Alex is asked, says yes, and the install hears that Alex is home
 * with the next upload, nothing more within 15 minutes, and that Alex left right after the family
 * hears it. Maya, who never answered, sends it nothing. The install's side is played here with the
 * core's own pieces. Only on the JVM, which can switch installs on for the server.
 */
class HomeAssistantServerTest {
    private class Phone(name: String) : Platform, FamilyHooks {
        override fun hasDevice(): Boolean = false

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {
            lines = lines + LogLines.format(0UL, event, fields)
        }

        override fun timeOfDay(ms: Long): String = "noon"

        override fun wallMs(): Long = wall.elapsedNow().inWholeMilliseconds + 1_800_000_000_000L

        override fun sharing(): Boolean = true

        override fun live(forMs: Long, everyMs: Long) {}

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {
            if (change == StreamChange.Connected) connected = true
        }

        @kotlin.concurrent.Volatile
        var lines: List<String> = emptyList()

        @kotlin.concurrent.Volatile
        var connected = false
        private val wall = TimeSource.Monotonic.markNow()
        val myName = name
    }

    @Test
    fun homeOrAwayAndNothingMore() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        admin(listOf("settings", "--presence-devices", "on"))
        try {
            blocking { withTimeout(180_000) { run(server, admin) } }
        } finally {
            admin(listOf("settings", "--presence-devices", "off"))
        }
    }

    private suspend fun CoroutineScope.run(server: TestServer, admin: (List<String>) -> String) {
        val p = Primitives(platformCrypto())
        val setup = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val alex = Phone("Alex")
        val maya = Phone("Maya")
        val a = Home(p, server.transport, MemoryStorage(), alex, alex)
        val m = Home(p, server.transport, MemoryStorage(), maya, maya)

        // Alex founds the family and Maya joins.
        val ac = a.setUp(setup)
        a.family.create(ac, alex.myName, "Family")
        val circle = ac.circles().single()
        val pending = a.family.invite() ?: error("no invite")
        val invite = Invite.fromCode(pending.code)
        m.family.setMyName(maya.myName)
        val mc = m.forInvite(invite)
        m.family.joining = true
        val joining = async { mc.join(invite, maya.myName, timeoutMs = 60_000) }
        var asks = a.family.pollAsks()
        while (asks.isEmpty()) {
            delay(200)
            asks = a.family.pollAsks()
        }
        a.family.allow(asks.single())
        joining.await()
        m.family.joining = false
        m.family.started(mc)
        val streams = listOf(launch { ac.runStream(pingIntervalMs = 2_000) }, launch { mc.runStream(pingIntervalMs = 2_000) })
        until { alex.connected && maya.connected }

        val homeLat = 492_827_000L
        val lon = -1_231_207_000L
        val home = a.family.places.add("Home", homeLat, lon, 150) ?: error("no place")

        // Not before the family allows it, which every device here can take (§4.7).
        val install = Install(p, TrustedClock(), server, ac)
        install.show()
        val refused = assertFailsWith<ClientException> { a.family.scanWebLink(install.code, DeviceKind.HOME_ASSISTANT) }
        assertTrue("doesn't allow" in refused.message.orEmpty(), refused.message)
        a.family.refresh()
        assertEquals(emptyList(), a.family.ui.value.homeAssistantWaitsFor)
        assertTrue(a.family.ui.value.serverTakesHomeAssistant)
        a.family.allowHomeAssistant(true)
        assertTrue(a.family.ui.value.homeAssistant)

        // Linking (§10): the install's request, the same six digits, and no epoch secret.
        val offer = a.family.scanWebLink(install.code, DeviceKind.HOME_ASSISTANT)
        val asking = async { a.family.awaitLinkAsk(offer) }
        val digits = install.request("Home Assistant")
        val ask = assertNotNull(asking.await())
        assertEquals(DeviceKind.HOME_ASSISTANT, ask.kind)
        assertEquals(digits, ask.code)
        a.family.confirmLink(ask)
        val response = install.response()
        assertNull(response["ik"])
        val circles = (response["circles"] as Json.Arr).items.map { it as Json.Obj }
        assertEquals(emptyList(), (circles.single()["epochs"] as Json.Arr).items, "an install gets no epoch secret")
        val installId = Ids.device(p, install.dskPub.toByteArray())
        assertEquals(DeviceKind.HOME_ASSISTANT, ac.state(circle)!!.device(installId)?.kind)

        // Alex puts it at Home; Maya's phone learns that from Alex's profile.
        a.family.refresh()
        assertNull(a.family.ui.value.presence.mine.single().place)
        a.family.homeAssistant.setPlace(installId, home.id)
        assertEquals("Home", a.family.ui.value.presence.mine.single().place)

        // Each phone asks once it shares its location, and has both the choice and the place.
        fun at(lat: Long, ts: Long) = Seen(ts, lat, lon, 10, null, null, null)
        a.family.mine(at(homeLat, a.now().toLong()))
        a.family.refresh()
        val alexAsk = assertNotNull(a.family.ui.value.presence.ask, "Alex is asked")
        assertTrue(alexAsk.ownerIsMe)
        assertEquals("Home", alexAsk.place)
        m.family.mine(at(homeLat + 900_000, m.now().toLong()))
        until {
            m.family.refresh()
            m.family.ui.value.presence.ask != null
        }
        assertEquals("Alex", m.family.ui.value.presence.ask!!.owner)

        // Alex allows it. The next upload carries a `presence`: Alex is home, by name.
        a.family.homeAssistant.answer(alexAsk, allow = true, withName = true)
        assertNull(a.family.ui.value.presence.ask)
        assertEquals(listOf("Home"), a.family.ui.value.presence.shares.map { it.place })
        install.login(ac.serverKey)
        assertEquals(0, install.inbox().size)
        ac.send(circle, Payloads.loc(ac.clock.now(), homeLat, lon, 10))
        until { install.inbox().size == 1 }
        val first = install.open(install.inbox()[0], ac, circle, installId)
        assertEquals("presence", first.string("t"))
        assertEquals("home", first.string("state"))
        assertEquals("Alex", first.string("name"))
        assertNotNull(first.long("ts"))

        // Another upload within 15 minutes carries nothing more.
        ac.send(circle, Payloads.loc(ac.clock.now(), homeLat, lon, 10))
        delay(2_000)
        assertEquals(1, install.inbox().size)

        // Leaving: the family hears it, and the install right after (§8.2, option B).
        a.family.mine(at(homeLat + 900_000, a.now().toLong()))
        until { install.inbox().size == 2 }
        assertEquals("away", install.open(install.inbox()[1], ac, circle, installId).string("state"))

        // Maya never answered, and her uploads send it nothing.
        mc.send(circle, Payloads.loc(mc.clock.now(), homeLat, lon, 10))
        delay(2_000)
        assertEquals(2, install.inbox().size)

        // Settings lists it with Stop; stopping owes it one last `unknown`, which waits for the next moment.
        a.family.homeAssistant.stop(installId)
        assertEquals(emptyList(), a.family.ui.value.presence.shares)
        assertTrue(alex.lines.none { "Alex" in it }, "the log holds no names")
        streams.forEach { it.cancelAndJoin() }
    }

    /** The install's side, as Home Assistant would play it: direction 2, then its inbox. */
    private class Install(val p: Primitives, val clock: TrustedClock, server: TestServer, phone: Client) {
        val api = ServerApi(server.transport, phone.serverUrl, clock)
        val url = phone.serverUrl
        val serverKey = phone.serverKey
        val secret = Bytes.of(p.random(16))
        lateinit var linkId: Bytes
        lateinit var code: String
        lateinit var dskPub: Bytes
        private lateinit var account: Bytes
        private lateinit var ikPub: Bytes
        private lateinit var half: ca.gureet.kinfold.core.client.Half

        suspend fun show() {
            api.discovery()
            linkId = Linking.linkId(p, secret)
            val link = LinkCode(Linking.FROM_NEW, url, serverKey, secret, clock.now() + 240_000UL)
            api.createLinkBox(linkId, Linking.FROM_NEW, link.expiresAt)
            code = link.code
        }

        suspend fun request(name: String): String {
            val (acc, ik) = Linking.openOffer(p, secret, slot("offer"))
            account = acc
            ikPub = ik
            half = DeviceKeys.half(p, account, clock.now())
            dskPub = Bytes.of(half.dskPub)
            val body = Linking.requestBody(dskPub, DeviceKind.HOME_ASSISTANT, half.bundle, name)
            val rNew = p.random(32)
            api.putLinkSlot(linkId, "commit", Linking.seal(p, secret, Linking.COMMIT, Linking.commit(p, secret, rNew, body)))
            val rOld = Linking.open(p, secret, Linking.NONCE, slot("nonce"))
            api.putLinkSlot(linkId, "request", Linking.seal(p, secret, Linking.REQUEST, rNew + body))
            return Linking.code(p, secret, rOld, rNew, body)
        }

        suspend fun response(): Json.Obj =
            Linking.openResponse(p, secret, account, ikPub, slot("response"), DeviceKey(p.crypto.x25519(half.dekPrivate)), dskPub, DeviceKind.HOME_ASSISTANT)

        suspend fun login(serverKey: Bytes) {
            val id = Ids.device(p, dskPub.toByteArray())
            val ch = api.challenge(id)
            api.token = api.session(id, ch.challenge, Login.deviceSig(p, p.crypto.ed25519(half.dskSeed), serverKey, ch.challenge, id)).token
        }

        suspend fun inbox(): List<ByteArray> = api.inbox(null).records

        /** §7.6 as the install runs it, with the log as Alex's phone has it, which is public. */
        suspend fun open(record: ByteArray, phone: Client, circle: Bytes, me: Bytes): Json.Obj {
            val raw = record.copyOfRange(8, record.size)
            assertEquals(Envelopes.PRESENCE_TTL_S, Envelope.parse(raw).header.ttlS)
            val keys = mapOf(half.bundle.keyId(p) to DeviceKey(p.crypto.x25519(half.dekPrivate)))
            val receipt = Envelopes.open(p, raw, phone.state(circle)!!, me, keys, MemoryReplayRecord(), clock.now())
            return assertNotNull(receipt as? Receipt.Accepted, "accepted: $receipt").payload
        }

        private suspend fun slot(name: String): ByteArray {
            repeat(10) { api.linkSlot(linkId, name, 5)?.let { return it } }
            error("nothing in $name")
        }
    }

    private suspend fun until(condition: suspend () -> Boolean) {
        while (!condition()) delay(100)
    }
}
