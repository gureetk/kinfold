// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.TestServer
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.WebSocket
import ca.gureet.kinfold.core.client.join
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.platformCrypto
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.skip
import ca.gureet.kinfold.core.testServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.Volatile

/** What a test phone tells its core, and what its core told it. */
internal class TestPhone : Platform, FamilyHooks {
    override fun hasDevice(): Boolean = false

    override fun deviceName(): String = "Test phone"

    override var watchConsent: Boolean? = null

    override fun log(event: String, fields: List<Pair<String, Any?>>) {
        lines = lines + LogLines.format(0UL, event, fields)
    }

    override fun timeOfDay(ms: Long): String = "noon"

    override fun wallMs(): Long = System.currentTimeMillis()

    override fun sharing(): Boolean = true

    override fun live(forMs: Long, everyMs: Long) {}

    override fun silenceAlert(id: Int, title: String, text: String) {}

    override fun alert(alert: Alert) {
        notified = notified + alert
    }

    override fun joinRequest(name: String) {
        asked = asked + name
    }

    override fun stream(change: StreamChange) {
        if (change == StreamChange.Connected) connected = true
    }

    override fun caughtUp() {
        caughtUp = true
    }

    // Written from the clients' coroutines, read from the test's.
    @Volatile
    var lines: List<String> = emptyList()

    /** The alerts that rang. */
    @Volatile
    var notified: List<Alert> = emptyList()

    /** Who the phone said asks to join. */
    @Volatile
    var asked: List<String> = emptyList()

    @Volatile
    var connected = false

    @Volatile
    var caughtUp = false
}

/** A connection that can be away ([down]), or break off once it has sent the next upload, before the answer ([breaksNext]). */
internal class Net(private val under: Transport) : Transport {
    @Volatile
    var down = false

    @Volatile
    var breaksNext = false

    override suspend fun exchange(request: HttpRequest): HttpResponse {
        if (down) throw TransportException("no connection", unsent = true)
        val answer = under.exchange(request)
        if (breaksNext && request.method == "POST" && request.url.endsWith("/envelopes")) {
            down = true
            breaksNext = false
            throw TransportException("no answer in time")
        }
        return answer
    }

    override suspend fun connect(url: String, headers: Map<String, String>, pingIntervalMs: Long): WebSocket {
        if (down) throw TransportException("no connection", unsent = true)
        return under.connect(url, headers, pingIntervalMs)
    }
}

/**
 * A family of two through a real server: Alex, whose connection [net] the test can break and who
 * has no stream open, and Maya, on her stream.
 */
internal class TwoHomes(val p: Primitives, val server: TestServer, val net: Net, val a: Home, val alex: TestPhone, val ac: Client, val m: Home, val maya: TestPhone, val mc: Client) {
    /** Alex as Maya's phone shows them. */
    fun alexOnMaya(): Person = m.family.ui.value.people.first { it.name == "Alex" }

    fun here(latE7: Long = 492_827_000): Seen = Seen(a.now().toLong(), latE7, -1_231_207_000, 12, null, null, null)

    /** Runs an operator's command, such as `limits set`. */
    fun operator(vararg command: String): String = server.admin!!(command.toList())

    /** [block] with the server's limit [name] at [value], for every device: tests with a limit of their own don't run beside others. */
    suspend fun limited(name: String, value: Int, block: suspend () -> Unit) {
        operator("limits", "set", name, value.toString())
        try {
            block()
        } finally {
            operator("limits", "reset", name)
        }
    }

    companion object {
        /** Waits up to 15 seconds for [condition], and fails with [what] if it doesn't come. */
        suspend fun until(what: String, condition: () -> Boolean) {
            var tries = 0
            while (!condition()) {
                if (++tries > 300) throw AssertionError("not in 15 seconds: $what")
                delay(50)
            }
        }
    }
}

/** Runs [block] with a family of two of its own, or skips without a server ([testServer]). Maya's files are in [files]. */
internal fun twoHomes(files: Storage = MemoryStorage(), block: suspend CoroutineScope.(TwoHomes) -> Unit) {
    val server = testServer() ?: return skip("no server: core/test-with-server.sh starts one")
    val admin = server.admin ?: return skip("no operator's commands")
    // A test sends more in a minute than a phone does.
    admin(listOf("limits", "set", "envelopes_per_minute", "1000"))
    try {
        val code = Regex("KFS0[A-Za-z0-9_-]+").find(admin(listOf("setup")))!!.value
        runBlocking {
            withTimeout(120_000) {
                val p = Primitives(platformCrypto())
                val alex = TestPhone()
                val maya = TestPhone()
                val net = Net(server.transport)
                val a = Home(p, net, MemoryStorage(), alex, alex)
                val m = Home(p, server.transport, files, maya, maya)
                val ac = a.setUp(code)
                a.family.create(ac, "Alex", "Family")
                val mc = joined(a, m, "Maya")
                val stream = launch { mc.runStream(pingIntervalMs = 2_000) }
                TwoHomes.until("Maya's phone knows Alex") { maya.connected && m.family.ui.value.people.any { it.name == "Alex" } }
                block(TwoHomes(p, server, net, a, alex, ac, m, maya, mc))
                stream.cancelAndJoin()
            }
        }
    } finally {
        admin(listOf("limits", "reset", "envelopes_per_minute"))
    }
}

/** [who], on the new phone [new], joins the family of [by], who lets them in. */
internal suspend fun CoroutineScope.joined(by: Home, new: Home, who: String): Client {
    val invite = Invite.fromCode(by.family.invite()!!.code)
    new.family.setMyName(who)
    val c = new.forInvite(invite)
    new.family.joining = true
    val joining = async { c.join(invite, who, timeoutMs = 30_000) }
    var asks = by.family.pollAsks()
    while (asks.isEmpty()) {
        delay(100)
        asks = by.family.pollAsks()
    }
    by.family.allow(asks.single())
    joining.await()
    new.family.joining = false
    new.family.started(c)
    return c
}
