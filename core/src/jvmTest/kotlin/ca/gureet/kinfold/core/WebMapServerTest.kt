// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.awaitLinkAsk
import ca.gureet.kinfold.core.client.confirmLink
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.scanWebLink
import ca.gureet.kinfold.core.client.setOptions
import ca.gureet.kinfold.core.client.writeObject
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The web map's own device code against the core, through `kinfold-web map` in front of a real
 * server: the browser is server/internal/webmap/testdata/peer.mjs, which runs the page's
 * device.mjs in Node, and the phone is the core's client. Only on the JVM, which starts both.
 *
 * The phone allows browsers in Home, not in Other, and adds the browser from its code; the
 * browser gets Home only. The phone shares a position and stores a place, and the browser opens
 * both. The browser publishes a new key, which the phone's log check accepts and the phone's next
 * position is sealed to. Last, the browser removes itself, and the phone sees it gone.
 */
class WebMapServerTest {
    @Test
    fun browserThroughTheWebMap() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val admin = server.admin ?: return skip("the operator's commands run only on the JVM")
        val web = System.getProperty("kinfold.web")?.takeIf { it.isNotEmpty() } ?: return skip("no kinfold-web: core/test-with-server.sh builds one")
        val script = File(checkNotNull(System.getProperty("kinfold.webmap.peer")) { "kinfold.webmap.peer is not set" })
        val node = node() ?: return skip("Node 22 or later isn't installed")
        val cacert = checkNotNull(System.getProperty("kinfold.cacert"))

        val port = ServerSocket(0).use { it.localPort }
        val mapLog = Files.createTempFile("kinfold-web", ".log").toFile()
        val map = ProcessBuilder(web, "map", "--server", server.url, "--listen", "127.0.0.1:$port")
            .redirectErrorStream(true).redirectOutput(mapLog)
            .also { it.environment()["SSL_CERT_FILE"] = cacert } // the test's own authority, and no other
            .start()
        admin(listOf("settings", "--web-devices", "on"))
        var peer: Peer? = null
        try {
            awaitPort(port, map, mapLog)
            peer = Peer(node, script, "http://127.0.0.1:$port")
            val browser = peer
            blocking { withTimeout(120_000) { run(server, admin, browser) } }
        } catch (e: Throwable) {
            System.err.println("kinfold-web map:\n" + mapLog.readText())
            peer?.let { System.err.println("peer.mjs:\n" + it.errors()) }
            throw e
        } finally {
            peer?.close()
            map.destroy()
            map.waitFor(10, TimeUnit.SECONDS)
            mapLog.delete()
            admin(listOf("settings", "--web-devices", "off"))
        }
    }

    private suspend fun CoroutineScope.run(server: TestServer, admin: (List<String>) -> String, browser: Peer) {
        val p = Primitives(platformCrypto())
        val setup = assertNotNull(Regex("KFS0[A-Za-z0-9_-]*").find(admin(listOf("setup")))?.value, "a setup code")
        val a = Client.setUp(p, server.transport, MemoryStorage(), setup)
        val home = a.createCircle("Home")
        val other = a.createCircle("Other")
        a.setOptions(home, set = Options.WEB)

        // Linking (§10.2): the browser's code, then the same six digits on both screens.
        val offer = a.scanWebLink(browser.expect("code").string("code")!!)
        val asking = async { a.awaitLinkAsk(offer) }
        val digits = browser.expect("digits").string("digits")
        val ask = assertNotNull(asking.await())
        assertEquals(DeviceKind.WEB, ask.kind)
        assertEquals("Kitchen laptop", ask.name)
        assertEquals(digits, ask.code, "both screens show the same six digits")
        a.confirmLink(ask)

        val opened = browser.expect("open")
        val webId = Bytes.of(Base64Url.decode(opened.string("device")!!)!!)
        assertEquals(b64(a.keys.accountId), opened.string("account"))
        assertEquals(listOf(b64(home)), (opened["circles"] as Json.Arr).items.map { (it as Json.Str).value }, "Home only")
        // Its X-Wing key, where its Node has X-Wing, is the one the phone put in the log (§4.4).
        assertEquals(opened.string("pq"), b64(assertNotNull(a.state(home)!!.device(webId)).bundle!!.pqPub))
        assertNull(a.state(other)!!.device(webId))
        browser.expect("stream")

        // A position, over the stream: the browser opens what the phone seals.
        val ts = a.clock.now()
        a.send(home, Payloads.loc(ts, 492_827_000, -1_231_207_000, 12))
        val first = browser.expect("delivery")
        assertEquals(b64(home), first.string("circle"))
        val loc = first["payload"] as Json.Obj
        assertEquals("loc", loc.string("t"))
        assertEquals(ts.toLong(), loc.long("ts"))
        assertEquals(492_827_000L, loc.long("lat"))
        assertEquals(-1_231_207_000L, loc.long("lon"))
        assertEquals(b64(a.keys.deviceId), (first["sender"] as Json.Obj).string("deviceId"))

        // A place, a stored object (§8.7).
        val n = Bytes.of(p.random(8))
        a.writeObject(home, Payloads.place(p, a.keys.accountId, n, "School", 492_800_000, -1_231_100_000, 150))
        val place = browser.expect("object")["payload"] as Json.Obj
        assertEquals("place", place.string("t"))
        assertEquals("School", place.string("name"))
        assertEquals(150L, place.long("r"))

        // A new key (§4.5), the one entry a browser writes in a family besides its own removal.
        val before = assertNotNull(a.state(home)!!.device(webId)).keyId
        browser.command("renew")
        val renewal = browser.expect("renewed")
        a.sync(home)
        val renewed = assertNotNull(a.state(home)!!.device(webId))
        assertNotEquals(before, renewed.keyId)
        assertEquals(renewal.string("key"), b64(renewed.bundle!!.dekPub), "the phone checked the browser's UPDATE_KEY and took its key")
        assertEquals(renewal.string("pq"), b64(renewed.bundle.pqPub))
        assertEquals(opened.string("pq") != "", renewed.bundle.pq, "a browser with X-Wing keeps it")
        a.send(home, Payloads.loc(a.clock.now(), 492_830_000, -1_231_210_000, 8))
        val second = browser.expect("delivery")["payload"] as Json.Obj
        assertEquals(492_830_000L, second.long("lat"), "sealed to the new key")

        // Removal: the browser takes itself out of Home and off the server, and forgets everything.
        browser.command("remove")
        assertEquals(0L, browser.expect("removed").long("left"), "nothing kept")
        a.sync(home)
        assertNull(a.state(home)!!.device(webId), "the phone sees the browser gone")
        assertTrue(b64(webId) !in admin(listOf("accounts")), "and so does the server")
    }

    private fun b64(b: Bytes) = Base64Url.encode(b.toByteArray())

    /** Node, if it is 22 or later: it has WebCrypto's Ed25519 and X25519, fetch and WebSocket. */
    private fun node(): String? = try {
        val p = ProcessBuilder("node", "--version").redirectErrorStream(true).start()
        val v = p.inputStream.bufferedReader().readText().trim()
        p.waitFor()
        v.removePrefix("v").substringBefore('.').toIntOrNull()?.takeIf { it >= 22 }?.let { "node" }
    } catch (_: java.io.IOException) {
        null
    }

    private fun awaitPort(port: Int, process: Process, log: File) {
        repeat(100) {
            if (!process.isAlive) fail("kinfold-web map stopped:\n" + log.readText())
            try {
                Socket("127.0.0.1", port).close()
                return
            } catch (_: java.io.IOException) {
                Thread.sleep(100)
            }
        }
        fail("kinfold-web map didn't start:\n" + log.readText())
    }

    /** peer.mjs: one JSON event per line out, one command per line in. */
    private class Peer(node: String, script: File, url: String) {
        private val errLog = Files.createTempFile("peer", ".log").toFile()
        private val process = ProcessBuilder(node, script.name, url)
            .directory(script.parentFile)
            .redirectError(errLog)
            .start()
        private val lines = LinkedBlockingQueue<String>()

        init {
            thread(isDaemon = true) {
                process.inputStream.bufferedReader().forEachLine { lines.put(it) }
                lines.put(EOF)
            }
        }

        /** The next event called [name]; any other event first fails the test, as does a refusal. */
        suspend fun expect(name: String): Json.Obj = withContext(Dispatchers.IO) {
            val line = lines.poll(60, TimeUnit.SECONDS) ?: fail("no $name from the browser in a minute")
            if (line == EOF) fail("the browser stopped before $name")
            val e = Json.parseObject(line.encodeToByteArray(), Json.Limits.PAYLOAD) ?: fail("not an event: $line")
            if (e.string("event") != name) fail("$name expected, the browser said: $line")
            e
        }

        suspend fun command(c: String) = withContext(Dispatchers.IO) {
            process.outputStream.write("$c\n".encodeToByteArray())
            process.outputStream.flush()
        }

        fun errors(): String = errLog.readText()

        fun close() {
            process.destroy()
            process.waitFor(10, TimeUnit.SECONDS)
            errLog.delete()
        }

        companion object {
            const val EOF = "\u0000"
        }
    }
}
