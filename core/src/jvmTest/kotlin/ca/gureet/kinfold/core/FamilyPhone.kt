// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyEvents
import ca.gureet.kinfold.core.app.FamilyHooks
import ca.gureet.kinfold.core.app.FamilyHost
import ca.gureet.kinfold.core.app.Reach
import ca.gureet.kinfold.core.app.Seen as Position
import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.MemoryStorage
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.StreamChange
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.envelope.MemoryReplayRecord
import ca.gureet.kinfold.core.envelope.Receipt
import ca.gureet.kinfold.core.payload.Json
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlin.test.assertIs

/** What went up from number [from] on, as B's phone reads it: its `t`, with the `state` of an SOS or a walk or the `k` of an event, and the payload. */
internal suspend fun Two.sent(p: Primitives, from: Int = 0): List<Pair<String, Json.Obj>> = server.uploads.drop(from).map { raw ->
    val h = Envelope.headerOf(raw)
    val r = Envelopes.open(p, Envelope.copyFor(raw, b.deviceId)!!, a.state(circle)!!, b.deviceId, b.hpkeKeys, MemoryReplayRecord(), h.sentAt)
    val o = assertIs<Receipt.Accepted>(r).payload
    listOfNotNull(o.string("t"), o.string("state") ?: o.string("k")).joinToString(" ") to o
}

/** A's phone as the app runs it, in a circle with B on a server in memory ([two]). Its records are in [storage], for a test that starts the app again. */
internal class FamilyPhone(private val p: Primitives, val t: Two, val storage: Storage = MemoryStorage()) {
    class Host(private val c: Client, override val storage: Storage) : FamilyHost {
        private var asker: Job? = null
        private var then: (suspend () -> Unit)? = null

        /** Runs [then] once, the next time the family asks for the client for the caller: what happens while it is on its way to send. */
        suspend fun meanwhile(then: suspend () -> Unit) {
            asker = currentCoroutineContext()[Job]
            this.then = then
        }

        override suspend fun client(): Client {
            // Not for what the family does in the background, which is on no one's way.
            if (then != null && currentCoroutineContext()[Job] == asker) then.also { then = null }?.invoke()
            return c
        }

        override fun hasDevice(): Boolean = true

        override fun deviceName(): String = "Test phone"

        override var watchConsent: Boolean? = null

        override fun log(event: String, fields: List<Pair<String, Any?>>) {}

        override fun now(): ULong = c.clock.now()

        override fun timeOfDay(ms: Long): String = "noon"
    }

    class Hooks : FamilyHooks {
        val shown = ArrayList<Alert>()

        /** Each start and end of this phone's SOS, as the app hears of them. */
        val sos = ArrayList<Boolean>()

        override fun sos(on: Boolean) {
            sos.add(on)
        }

        override fun sharing(): Boolean = false

        override fun live(forMs: Long, everyMs: Long) {}

        override fun silenceAlert(id: Int, title: String, text: String) {}

        override fun alert(alert: Alert) {
            shown.add(alert)
        }

        override fun joinRequest(name: String) {}

        override fun stream(change: StreamChange) {}
    }

    val host = Host(t.a, storage)
    val family = Family(host)
    val hooks = Hooks()

    init {
        t.a.listener = FamilyEvents(family, host, hooks, Reach { "noon" })
    }

    /** The app is stopped, with whatever it was still doing, and started again on the same files. */
    suspend fun startedAgain(): FamilyPhone {
        family.background.coroutineContext.job.cancelAndJoin()
        return FamilyPhone(p, t, storage)
    }

    fun now(): Long = t.a.clock.now().toLong()

    fun at(latE7: Long, ts: Long = now()) = Position(ts, latE7, -1_231_207_000, 10, null, null, null)

    /** The server signs a time [ms] from the true one, and from the next login on again the true one. */
    suspend fun serverIsOff(ms: Long) {
        t.server.skew = ms
        t.a.login()
    }

    suspend fun sent(from: Int = 0): List<Pair<String, Json.Obj>> = t.sent(p, from)

    suspend fun sosSent(from: Int = 0) = sent(from).filter { it.first.startsWith("sos") }
}
