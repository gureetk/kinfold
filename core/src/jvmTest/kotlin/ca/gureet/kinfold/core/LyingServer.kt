// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.ClientListener
import ca.gureet.kinfold.core.client.Delivery
import ca.gureet.kinfold.core.client.DeviceKeys
import ca.gureet.kinfold.core.client.ForkedException
import ca.gureet.kinfold.core.client.HttpRequest
import ca.gureet.kinfold.core.client.HttpResponse
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Names
import ca.gureet.kinfold.core.client.Payloads
import ca.gureet.kinfold.core.client.SilenceAlert
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.core.client.TrustedClock
import ca.gureet.kinfold.core.client.WebSocket
import ca.gureet.kinfold.core.client.admit
import ca.gureet.kinfold.core.client.createCircle
import ca.gureet.kinfold.core.client.frames
import ca.gureet.kinfold.core.client.invite
import ca.gureet.kinfold.core.crypto.Label
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.SigningKey
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberTerms
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.objects.StoredObject
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.rendezvous.Joining
import ca.gureet.kinfold.core.server.Login
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking

/** A test server, in memory, that is free to lie about a circle's log, and a circle of two on it. */

/** What the client told its listener. */
internal class Seen : ClientListener {
    val refused = ArrayList<Reason>()

    /** The sender each refusal named, or null where it named none. */
    val refusedFrom = ArrayList<Device?>()

    /** Each envelope it opened whose sender sealed others' copies too weakly: the sender, and whose they were. */
    val downgraded = ArrayList<Pair<Bytes, List<Bytes>>>()
    val delivered = ArrayList<Delivery>()
    val differs = ArrayList<Device>()
    val failed = ArrayList<String>()
    val forked = ArrayList<Device>()
    val silences = ArrayList<SilenceAlert>()

    override suspend fun silence(alert: SilenceAlert) {
        silences.add(alert)
    }

    override suspend fun delivered(delivery: Delivery) {
        delivered.add(delivery)
    }

    override suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device?) {
        refused.add(reason)
        refusedFrom.add(sender)
    }

    override suspend fun downgraded(circleId: Bytes, sender: Device, receivers: List<Device>) {
        downgraded.add(sender.id to receivers.map { it.id })
    }

    override suspend fun stateDiffers(circleId: Bytes, sender: Device) {
        differs.add(sender)
    }

    override suspend fun forked(circleId: Bytes, sender: Device) {
        forked.add(sender)
    }

    override suspend fun failed(what: String, error: Throwable) {
        failed.add("$what: $error")
    }
}

/**
 * A server as the client sees one, in memory, and free to lie: [serve] is how much of the log
 * it shows (null for all of it), and [logFor] the circle whose log it serves under any ID.
 */
internal class LyingServer(private val p: Primitives, private val key: SigningKey) : Transport {
    /** The server's key, for what a test has it sign. */
    val signingKey: SigningKey get() = key

    val entries = ArrayList<ByteArray>()
    var circle: Bytes? = null
    var joinRequest: ByteArray? = null
    val uploads = ArrayList<ByteArray>()
    val objects = ArrayList<ByteArray>()

    /** The records the inbox holds, each `u64 received_at ‖ copy`, and how often it was fetched. */
    val inbox = ArrayList<ByteArray>()
    var inboxGets = 0

    /** How many login challenges it has signed. */
    var challenges = 0
    var serve: Int? = null

    /** How far the server's clock is from the true time, in milliseconds. */
    var skew = 0L

    /** How much further ahead its unsigned times are than its signed ones, as from someone who can answer for it without its key. */
    var unsignedSkew = 0L

    /** Answers everything with 503 and its time, as a server whose clock isn't synchronized did before API.md §2 forbade it. */
    var unavailable = false

    /** Asked before each request is answered, with its path: an answer of its own, a wait, or null to go on as usual. */
    var before: suspend (path: String, request: HttpRequest) -> HttpResponse? = { _, _ -> null }

    /**
     * Entries that reach the log just ahead of the next one a client posts, as from another
     * member's device. That post is refused as a conflict (API.md §8), and the client reads them.
     */
    val first = ArrayList<ByteArray>()

    /** Serves the log from the top whatever is asked, and reports one entry more than it has. */
    var teasing = false
    var logGets = 0

    override suspend fun connect(url: String, headers: Map<String, String>, pingIntervalMs: Long): WebSocket = throw TransportException("no stream here")

    override suspend fun exchange(request: HttpRequest): HttpResponse {
        val path = request.url.removePrefix(TEST_URL)
        val body = request.body ?: ByteArray(0)
        before(path, request)?.let { return it }
        val now = (System.currentTimeMillis() + skew + unsignedSkew).toULong()
        return when {
            unavailable -> HttpResponse(503, mapOf("Kinfold-Time" to now.toString()), Json.Obj(mapOf("error" to Json.Str("unavailable"))).encode())
            path == "/v1/auth/challenge" -> {
                val asked = assertNotNull(Json.parseObject(body, Json.Limits.MESSAGE))
                val device = Bytes.of(Base64Url.decode(asked.string("device_id")!!)!!)
                challenges++
                val challenge = p.random(32)
                val signedNow = (System.currentTimeMillis() + skew).toULong()
                val expires = signedNow + 60_000UL
                val sig = p.sign(key, Label.AUTH_CHALLENGE, Login.challengeSigned(challenge, device, expires))
                val nonce = asked.string("nonce")?.let { Base64Url.decode(it) }
                val time = if (nonce == null) emptyArray() else arrayOf(
                    "server_time" to Json.Num(signedNow.toLong()),
                    "time_sig" to str(p.sign(key, Label.SERVER_TIME, Login.timeSigned(nonce, signedNow))),
                )
                json("challenge" to str(challenge), "expires_at" to Json.Num(expires.toLong()), "challenge_sig" to str(sig), *time)
            }
            path == "/v1/auth/session" -> json("token" to str(p.random(32)), "expires_at" to Json.Num((now + 3_600_000UL).toLong()))
            path == "/v1/circles" && request.method == "POST" -> {
                entries.add(body)
                circle = LogEntry.circleId(p, body)
                json("circle_id" to str(circle!!.toByteArray()))
            }
            path.endsWith("/log") && request.method == "POST" && first.isNotEmpty() -> {
                entries.addAll(first)
                first.clear()
                val told = linkedMapOf("error" to Json.Str("conflict"), "seq" to Json.Num(entries.size - 1L), "head" to str(LogEntry.hash(p, entries.last()).toByteArray()))
                HttpResponse(409, mapOf("Kinfold-Time" to now.toString()), Json.Obj(told).encode())
            }
            path.endsWith("/log") && request.method == "POST" -> {
                entries.add(body)
                json("seq" to Json.Num(entries.size - 1L), "head" to str(LogEntry.hash(p, body).toByteArray()))
            }
            // Any circle's log is the one circle's: the server swaps logs (C-3).
            path.contains("/log") && request.method == "GET" -> {
                if (++logGets > 5_000) throw TransportException("the test has seen enough")
                val shown = entries.take(serve ?: entries.size)
                val after = if (teasing) -1 else Regex("after=(\\d+)").find(path)?.groupValues?.get(1)?.toInt() ?: -1
                HttpResponse(
                    200,
                    mapOf(
                        "Kinfold-Time" to now.toString(),
                        "Kinfold-Seq" to (shown.size - (if (teasing) 0 else 1)).toString(),
                        "Kinfold-Head" to Base64Url.encode(LogEntry.hash(p, shown.last()).toByteArray()),
                    ),
                    frames(*shown.drop(after + 1).toTypedArray()),
                )
            }
            path.contains("/objects/") && request.method == "PUT" -> {
                objects.add(body)
                json("rev" to Json.Num(StoredObject.parse(body).rev.toLong()))
            }
            path.startsWith("/v1/inbox") -> {
                inboxGets++
                HttpResponse(200, mapOf("Kinfold-Time" to now.toString(), "Kinfold-Cursor" to "end"), frames(*inbox.toTypedArray()))
            }
            path == "/v1/invites" -> json()
            path.endsWith("/requests") -> HttpResponse(200, emptyMap(), frames(assertNotNull(joinRequest)))
            path.endsWith("/result") -> HttpResponse(204, emptyMap(), ByteArray(0))
            path.endsWith("/envelopes") -> {
                uploads.add(body)
                json("received_at" to Json.Num(now.toLong()))
            }
            else -> HttpResponse(404, emptyMap(), Json.Obj(mapOf("error" to Json.Str("not_found"))).encode())
        }
    }

    private fun str(b: ByteArray) = Json.Str(Base64Url.encode(b))

    private fun json(vararg fields: Pair<String, Json>) =
        HttpResponse(200, mapOf("Kinfold-Time" to (System.currentTimeMillis() + skew + unsignedSkew).toString()), Json.Obj(linkedMapOf(*fields)).encode())
}

/** A circle of two: [a], a client, and B, whose keys the test holds, [ik]'s seed for the person's identity key, and whose phone it plays. */
internal class Two(
    val server: LyingServer,
    val serverKey: Bytes,
    val storage: MemoryStorage,
    val a: Client,
    val saw: Seen,
    val circle: Bytes,
    val b: DeviceKeys,
    val ik: ByteArray,
)

/**
 * With [teenForMs], B is invited as a teen whose settings end that soon, and admitted after they
 * have, or before if that is a minute or more. With [wall], A's wall clock is the test's to set, as its person could. With [monotonic],
 * so is the clock A counts elapsed time by, to let time pass without waiting.
 */
internal suspend fun two(p: Primitives, teenForMs: Long? = null, wall: (() -> Long)? = null, monotonic: (() -> Long)? = null): Two {
    val key = p.crypto.ed25519(p.random(32))
    val serverKey = Bytes.of(key.publicKey)
    val server = LyingServer(p, key)
    val storage = MemoryStorage()
    val clock = when {
        monotonic != null -> TrustedClock(monotonic = monotonic, wall = wall ?: System::currentTimeMillis)
        wall != null -> TrustedClock(wall = wall)
        else -> TrustedClock()
    }
    val a = Client.adopt(p, server, storage, clock, TEST_URL, serverKey, DeviceKeys.create(p, DeviceKind.PHONE, clock.now()))
    val saw = Seen()
    a.listener = saw
    val circle = a.createCircle("Family")
    val pending = if (teenForMs == null) {
        a.invite(circle, "Family", "A")
    } else {
        val terms = MemberTerms(Role.TEEN.code, clock.now() + teenForMs.toULong(), listOf(a.keys.accountId), Rules.DEFAULT)
        a.invite(circle, "Family", "A", terms = terms, guardianNames = listOf("A"))
    }
    val ik = p.random(32)
    val b = DeviceKeys.create(p, DeviceKind.PHONE, clock.now(), ik)
    val commit = pending.invite.termsCommit(p)
    val consent = Joining.consent(p, p.crypto.ed25519(ik), circle, pending.inviteId, b.cert, b.bundle, commit)
    server.joinRequest = Joining.request(p, pending.invite.secret, b.cert, b.chain, b.bundle, commit, consent, "B")
    if (teenForMs != null && teenForMs < 60_000) delay(teenForMs + 200)
    assertEquals(b.deviceId, assertNotNull(a.admit(pending)).deviceId)
    // A phone with an X-Wing key makes its new family require post-quantum encryption, and rekeys (§16.7).
    assertEquals(if (a.keys.bundle.pq) 3L else 1L, a.state(circle)!!.seq)
    return Two(server, serverKey, storage, a, saw, circle, b, ik)
}

/** A third member, C, admitted by A; the test holds C's keys. */
internal suspend fun third(p: Primitives, t: Two): DeviceKeys {
    val pending = t.a.invite(t.circle, "Family", "A")
    val ik = p.random(32)
    val c = DeviceKeys.create(p, DeviceKind.PHONE, t.a.clock.now(), ik)
    val commit = pending.invite.termsCommit(p)
    val consent = Joining.consent(p, p.crypto.ed25519(ik), t.circle, pending.inviteId, c.cert, c.bundle, commit)
    t.server.joinRequest = Joining.request(p, pending.invite.secret, c.cert, c.chain, c.bundle, commit, consent, "C")
    assertEquals(c.deviceId, assertNotNull(t.a.admit(pending)).deviceId)
    return c
}

const val TEST_URL = "https://kinfold.test"
