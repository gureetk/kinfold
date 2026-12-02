// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.JdkTransport
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals

/** The JVM's transport against the test server. Skipped without one (`core/test-with-server.sh` starts it). */
class JdkTransportTest {
    /**
     * A connection whose TLS handshake stalls, as now and then on a busy machine, never sent the
     * request: it goes once more. A relay in front of the test server keeps the first connection
     * silent past the connect timeout, and passes the next one through.
     */
    @Test
    fun aRequestWhoseConnectionDidNotOpenGoesOnceMore() {
        val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
        val pem = File(System.getProperty("kinfold.cacert")).readBytes()
        val target = URI(server.url)
        val accepted = AtomicInteger()
        val sockets = Collections.synchronizedList(ArrayList<Socket>())
        ServerSocket(0, 50, InetAddress.getByName(target.host)).use { relay ->
            thread(isDaemon = true) {
                while (true) {
                    val s = try {
                        relay.accept()
                    } catch (_: IOException) {
                        break
                    }
                    sockets.add(s)
                    if (accepted.incrementAndGet() == 1) continue // silent: the handshake stalls
                    val up = Socket(target.host, target.port).also { sockets.add(it) }
                    pipe(s.getInputStream(), up.getOutputStream())
                    pipe(up.getInputStream(), s.getOutputStream())
                }
            }
            try {
                val transport = JdkTransport(JdkTransport.trustingOnly(pem), connectTimeoutMs = 1_000)
                val url = "https://${target.host}:${relay.localPort}/.well-known/kinfold"
                val res = blocking { transport.exchange(HttpRequest("GET", url, emptyMap(), null, 1 shl 16, 10_000)) }
                assertEquals(200, res.status)
                assertEquals(2, accepted.get(), "the first connection stalled, the second went through")
            } finally {
                synchronized(sockets) { sockets.forEach { it.close() } }
            }
        }
    }

    private fun pipe(from: InputStream, to: OutputStream) = thread(isDaemon = true) {
        try {
            from.copyTo(to)
        } catch (_: IOException) {
        }
    }
}
