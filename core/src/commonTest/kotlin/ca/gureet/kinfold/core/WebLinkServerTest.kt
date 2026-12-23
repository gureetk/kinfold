// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.LinkException
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.ServerApi
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.client.joinAsks
import ca.gureet.kinfold.core.client.offerLink
import ca.gureet.kinfold.core.client.scanWebLink
import ca.gureet.kinfold.core.client.setOptions
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.Ids
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.rendezvous.LinkCode
import ca.gureet.kinfold.core.rendezvous.Linking
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Adding a web browser from the code it shows (PROTOCOL.md §10, direction 2), with a real server;
 * only on the JVM, which can switch web devices on for the server. The browser's side is played
 * here with the core's own rendezvous code, as the web map does it in JavaScript.
 *
 * A founds two families, Home and Other, and B joins Home. A's phone refuses the browser's code
 * while no family allows browsers, B can't allow them in Home since B isn't an admin, and A does.
 * Then A's phone scans the code, both sides show the same six digits, and A confirms: the browser
 * is A's, in Home only, with Home's epoch secrets and without the identity key.
 */
class WebLinkServerTest {
    @Test
    fun webBrowserFromItsCode() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        admin(listOf("settings", "--web-devices", "on"))
        try {
            blocking { withTimeout(120_000) { run(server, admin) } }
        } finally {
            admin(listOf("settings", "--web-devices", "off"))
        }
    }

    private suspend fun CoroutineScope.run(server: TestServer, admin: (List<String>) -> String) {
        val p = Primitives(platformCrypto())
        val setup = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(p, server.transport, MemoryStorage(), setup)
        val home = a.createCircle("Home")
        val other = a.createCircle("Other")
        val b = joined(p, server, a, home)

        val browser = Browser(p, TrustedClock(), server, a)
        browser.show()

        // No family allows browsers yet, and only an admin may change that.
        assertEquals(LinkException.Why.FAMILY_ALLOWS_NO_BROWSERS, assertFailsWith<LinkException> { a.scanWebLink(browser.code) }.why)
        b.sync(home)
        assertFails { b.setOptions(home, set = Options.WEB) }
        a.setOptions(home, set = Options.WEB)
        assertEquals(Options.WEB, a.state(home)!!.options)
        b.sync(home)
        assertEquals(Options.WEB, b.state(home)!!.options, "everyone in the family sees the change")

        // A phone's code is for the other direction.
        assertEquals(LinkException.Why.ADDS_A_PHONE, assertFailsWith<LinkException> { a.scanWebLink(a.offerLink().qr) }.why)
        assertEquals(LinkException.Why.NOT_A_CODE, assertFailsWith<LinkException> { a.scanWebLink("KFL0nonsense") }.why)

        // The exchange (§10.2).
        val offer = a.scanWebLink(browser.code)
        val asking = async { a.awaitLinkAsk(offer) }
        val digits = browser.request("Kitchen laptop")
        val ask = assertNotNull(asking.await())
        assertEquals(DeviceKind.WEB, ask.kind)
        assertEquals("Kitchen laptop", ask.name)
        assertEquals(digits, ask.code, "both screens show the same six digits")
        a.confirmLink(ask)

        // The response (§10.3): no identity key, and only the family that allows browsers.
        val response = browser.response()
        assertNull(response["ik"], "a browser never gets the identity key")
        assertNull(response["chain"])
        val circles = (response["circles"] as Json.Arr).items.map { it as Json.Obj }
        assertEquals(listOf(Base64Url.encode(home.toByteArray())), circles.map { it.string("id") })
        val epochs = (circles.single()["epochs"] as Json.Arr).items
        assertEquals(a.state(home)!!.epoch + 1, epochs.size.toLong(), "every epoch from 0 to the current one")
        assertTrue(epochs.all { (it as Json.Str).value.isNotEmpty() })

        val webId = Ids.device(p, browser.dskPub.toByteArray())
        val inHome = assertNotNull(a.state(home)!!.device(webId), "the browser is in Home")
        assertEquals(DeviceKind.WEB, inHome.kind)
        assertNull(a.state(other)!!.device(webId), "and not in Other, which doesn't allow browsers")
        assertTrue(Base64Url.encode(webId.toByteArray()) in admin(listOf("accounts")), "the server knows the browser")

        // Turning browsers off adds no more, and leaves this one in.
        a.setOptions(home, clear = Options.WEB)
        assertEquals(0L, a.state(home)!!.options)
        assertNotNull(a.state(home)!!.device(webId))
        val later = Browser(p, TrustedClock(), server, a)
        later.show()
        assertEquals(LinkException.Why.FAMILY_ALLOWS_NO_BROWSERS, assertFailsWith<LinkException> { a.scanWebLink(later.code) }.why)
    }

    private suspend fun assertFails(block: suspend () -> Unit) {
        val failed = try {
            block()
            false
        } catch (_: Exception) {
            true
        }
        assertTrue(failed, "B, who isn't an admin, changed the family's options")
    }

    /** The new device's side of direction 2, as a browser does it. */
    private class Browser(val p: Primitives, val clock: TrustedClock, server: TestServer, phone: Client) {
        val api = ServerApi(server.transport, phone.serverUrl, clock)
        val url = phone.serverUrl
        val serverKey = phone.serverKey
        val secret = Bytes.of(p.random(16))
        lateinit var linkId: Bytes
        lateinit var code: String
        lateinit var dskPub: Bytes
        private lateinit var account: Bytes
        private lateinit var ikPub: Bytes
        private lateinit var dekPrivate: ByteArray

        /** Makes the mailbox, without a session, and the code to show. */
        suspend fun show() {
            api.discovery() // for the server's time
            linkId = Linking.linkId(p, secret)
            val link = LinkCode(Linking.FROM_NEW, url, serverKey, secret, clock.now() + 240_000UL)
            api.createLinkBox(linkId, Linking.FROM_NEW, link.expiresAt)
            code = link.code
        }

        /** Reads the offer, commits to its request, takes the phone's nonce and posts it: the six digits. */
        suspend fun request(name: String): String {
            val (acc, ik) = Linking.openOffer(p, secret, slot("offer"))
            account = acc
            ikPub = ik
            val half = DeviceKeys.half(p, account, clock.now())
            dskPub = Bytes.of(half.dskPub)
            dekPrivate = half.dekPrivate
            val body = Linking.requestBody(dskPub, DeviceKind.WEB, half.bundle, name)
            val rNew = p.random(32)
            api.putLinkSlot(linkId, "commit", Linking.seal(p, secret, Linking.COMMIT, Linking.commit(p, secret, rNew, body)))
            val rOld = Linking.open(p, secret, Linking.NONCE, slot("nonce"))
            api.putLinkSlot(linkId, "request", Linking.seal(p, secret, Linking.REQUEST, rNew + body))
            return Linking.code(p, secret, rOld, rNew, body)
        }

        suspend fun response(): Json.Obj =
            Linking.openResponse(p, secret, account, ikPub, slot("response"), DeviceKey(p.crypto.x25519(dekPrivate)), dskPub, DeviceKind.WEB)

        private suspend fun slot(name: String): ByteArray {
            repeat(10) { api.linkSlot(linkId, name, 5)?.let { return it } }
            error("nothing in $name")
        }
    }

    private suspend fun CoroutineScope.joined(p: Primitives, server: TestServer, a: Client, circle: Bytes): Client {
        val pending = a.invite(circle, "Home", "A")
        val invite = Invite.fromCode(pending.code)
        val d = Client.forInvite(p, server.transport, MemoryStorage(), invite)
        val joining = async { d.join(invite, "B", timeoutMs = 60_000) }
        var asks = a.joinAsks(pending)
        while (asks.isEmpty()) {
            delay(200)
            asks = a.joinAsks(pending)
        }
        a.admit(pending, asks.single())
        assertEquals(circle, joining.await().circleId)
        assertFalse(d.state(circle)!!.members[d.keys.accountId]!!.admin)
        return d
    }
}
