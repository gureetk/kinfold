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
import java.net.ConnectException
import java.net.URI
import java.net.http.HttpConnectTimeoutException
import java.net.http.HttpTimeoutException
import java.util.Collections
import java.util.concurrent.CompletionException
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLHandshakeException
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The JVM's transport against the test server. Skipped without one (`core/test-with-server.sh` starts it). */
class JdkTransportTest {
    /**
     * A connection whose TLS handshake stalls, as now and then on a busy machine, never sent the
     * request: it goes once more. A relay in front of the test server keeps the first connection
     * silent past the connect timeout, and passes the next one through.
     */
    @Test
    fun aRequestWhoseConnectionDidNotOpenGoesOnceMore() = throughRelay(connectTimeoutMs = 1_000) { first ->
        first.getInputStream() // silent: the handshake stalls until the client gives up
    }

    /**
     * The same stall, but the server gives up first, as the test server does after 10 seconds
     * when the client waits 15: the connection breaks under the client, and the request goes once
     * more. The relay reads the start of the handshake on the first connection, then closes it.
     */
    @Test
    fun aRequestWhoseConnectionBrokeGoesOnceMore() = throughRelay(connectTimeoutMs = 5_000) { first ->
        thread(isDaemon = true) {
            try {
                first.getInputStream().read(ByteArray(512))
                Thread.sleep(300)
            } catch (_: Exception) {
            } finally {
                first.close()
            }
        }
    }

    /**
     * What counts as a failed connection: one that didn't open, or that broke before an answer
     * came, such as the broken pipe the harness met on CI when the server closed a stalled
     * handshake first. Not the request's own timeout, which leaves no time for another try.
     */
    @Test
    fun whatCountsAsAFailedConnection() {
        assertTrue(JdkTransport.failedConnection(IOException("Broken pipe")))
        assertTrue(JdkTransport.failedConnection(CompletionException(SSLHandshakeException("Remote host terminated the handshake"))))
        assertTrue(JdkTransport.failedConnection(HttpConnectTimeoutException("HTTP connect timed out")))
        assertTrue(JdkTransport.failedConnection(ConnectException("Connection refused")))
        assertFalse(JdkTransport.failedConnection(HttpTimeoutException("request timed out")))
        assertFalse(JdkTransport.failedConnection(IllegalStateException("not a connection")))
    }

    /** A GET through a relay to the test server, which does [first] with the first connection and passes the next ones through. */
    private fun throughRelay(connectTimeoutMs: Long, first: (Socket) -> Unit) {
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
                    if (accepted.incrementAndGet() == 1) {
                        first(s)
                        continue
                    }
                    val up = Socket(target.host, target.port).also { sockets.add(it) }
                    pipe(s.getInputStream(), up.getOutputStream())
                    pipe(up.getInputStream(), s.getOutputStream())
                }
            }
            try {
                val transport = JdkTransport(JdkTransport.trustingOnly(pem), connectTimeoutMs)
                val url = "https://${target.host}:${relay.localPort}/.well-known/kinfold"
                val res = blocking { transport.exchange(HttpRequest("GET", url, emptyMap(), null, 1 shl 16, 10_000)) }
                assertEquals(200, res.status)
                assertEquals(2, accepted.get(), "the first connection failed, the second went through")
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
