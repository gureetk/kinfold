// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.Client
import ca.gureet.kinfold.core.client.DeviceLink
import ca.gureet.kinfold.core.client.KitLook
import ca.gureet.kinfold.core.client.Recovered
import ca.gureet.kinfold.core.client.Storage
import ca.gureet.kinfold.core.client.Transport
import ca.gureet.kinfold.core.client.lookIntoKit
import ca.gureet.kinfold.core.client.recover
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile
import kotlin.time.TimeSource

/** What only the app can tell the core. Plain calls, so that an app in any language can answer them. */
interface Platform {
    /** Whether a device has been set up on this phone. */
    fun hasDevice(): Boolean

    /** The name this phone gives itself in a profile's device list, such as its make and model. */
    fun deviceName(): String

    /** The person's answer on silence watches (PROTOCOL.md §14.1): null until they have answered. */
    var watchConsent: Boolean?

    /** Writes one line to the app's log, formatted by [LogLines]. */
    fun log(event: String, fields: List<Pair<String, Any?>>)

    /** [ms] as the phone shows a time of day. */
    fun timeOfDay(ms: Long): String

    /** The phone's own clock in milliseconds, for the time before there is a client. */
    fun wallMs(): Long

    /** Whether the app is on the screen now, and the phone unlocked: only then has the person seen what a screen shows. */
    fun inFront(): Boolean = true
}

/**
 * The core as an app holds it: the device's client, loaded, set up or registered from an invite
 * and handed the app's listener, and the family as this phone knows it. Both apps keep one.
 */
class Home(val p: Primitives, val transport: Transport, val storage: Storage, private val platform: Platform, hooks: FamilyHooks) {
    private val lock = Mutex()

    /** Reads the device set up before from its files. Tests give it clocks of their own. */
    internal var load: suspend () -> Client? = { Client.load(p, transport, storage) }

    /** The device's client, once loaded or set up. */
    @Volatile
    var client: Client? = null
        private set

    private val host = object : FamilyHost {
        override suspend fun client(): Client? = loadClient()

        override fun hasDevice(): Boolean = platform.hasDevice()

        override val storage: Storage get() = this@Home.storage

        override fun deviceName(): String = platform.deviceName()

        override var watchConsent: Boolean?
            get() = platform.watchConsent
            set(v) {
                platform.watchConsent = v
            }

        override fun log(event: String, fields: List<Pair<String, Any?>>) = platform.log(event, fields)

        override fun now(): ULong = this@Home.now()

        override fun timeOfDay(ms: Long): String = platform.timeOfDay(ms)

        override fun inFront(): Boolean = platform.inFront()
    }

    /** The family as this phone knows it: people, names, positions, watches. */
    val family: Family = Family(host)

    /** Whether the phone can reach its server, for the warning both apps show. */
    val reach: Reach = Reach(platform::timeOfDay)

    /** What the client tells the app: through [family] and [reach] to the app's hooks. */
    private val listener = FamilyEvents(family, host, hooks, reach)

    /** Writes one line to the app's log ([LogLines]). */
    internal fun log(event: String, fields: List<Pair<String, Any?>>) = platform.log(event, fields)

    /** Trusted time once there is a client (PROTOCOL.md §8.4), the phone's clock before. */
    fun now(): ULong = client?.clock?.now() ?: platform.wallMs().toULong()

    /** The device set up before, or null if this phone hasn't been set up. Not started yet. */
    suspend fun loadClient(): Client? = lock.withLock {
        client ?: run {
            val started = TimeSource.Monotonic.markNow()
            load()?.also {
                it.listener = listener
                client = it
                // The whole log of the family is checked again here, which an old phone may take long for.
                log("loaded", listOf("took_ms" to started.elapsedNow().inWholeMilliseconds, "entries" to it.circles().sumOf { id -> (it.state(id)?.seq ?: -1) + 1 }))
            }
        }
    }

    /**
     * Ends a short visit to the server by a phone that keeps no connection, such as one whose person
     * doesn't share: the app opened one, has everything that waited there ([FamilyHooks.caughtUp]),
     * and closes it again after this. Someone who waits to be let in is asked for, since the server
     * tells only an open stream of them. Then the phone keeps up what the family needs of it and
     * sends what it owes them, and this waits until that has gone or failed.
     */
    suspend fun finishVisit() {
        family.attempt("looking for someone who asks to join") { listener.joinAsks(onlyNew = true) }
        family.maintain("visit")
        family.attempt("sending what is owed") { family.owed.finish() }
        family.flush()
    }

    /**
     * Tells the person of someone new who asks to join, for an iPhone's extension, which leaves it
     * to the app to let in the rest of the way someone who was left half in.
     */
    internal suspend fun lookForAsks() {
        family.attempt("looking for someone who asks to join") { listener.joinAsks(onlyNew = true, finish = false) }
    }

    /**
     * Lets go of the loaded client, so that the next [loadClient] reads the files again: after
     * another process that shares them, such as an iPhone's app extension, changed them. The app
     * stops using the old client first.
     */
    suspend fun forget() = lock.withLock { client = null }

    /**
     * Deletes this person's account ([Family.deleteAccount]) and lets go of the client, which is of
     * no use after it. The app stops sharing first, and afterwards erases everything it keeps, keys
     * and files, to start again as a phone that was never set up.
     */
    suspend fun deleteAccount() {
        family.deleteAccount()
        lock.withLock { client = null }
    }

    /** Sets the phone up as a new account from the server's setup code (`kinfold setup`, PROTOCOL.md §13.1). */
    suspend fun setUp(code: String): Client = lock.withLock {
        if (client != null || platform.hasDevice()) throw SetUpAlreadyException()
        Client.setUp(p, transport, storage, code.trim()).also {
            it.listener = listener
            client = it
        }
    }

    /**
     * Starts adding this phone to its person's account from the code another of their phones shows
     * (PROTOCOL.md §10): the six digits to compare come with it. Then [finishLink].
     */
    suspend fun startLink(code: String, kind: DeviceKind): DeviceLink {
        if (client != null || platform.hasDevice()) throw SetUpAlreadyException()
        return DeviceLink.start(p, transport, storage, code, platform.deviceName(), kind)
    }

    /*
     * A new client starts outside [lock], since starting catches up each circle's log, which
     * tells the family, which asks [loadClient] for the client: under the lock, that waits for
     * itself forever. The client is this phone's just before it starts, so that the family finds it.
     */

    /** The phone as its person's, once the other phone confirmed: null if it didn't in time. */
    suspend fun finishLink(link: DeviceLink): Client? = link.finish(listener) { adopt(it) }

    /** What a recovery kit opens (PROTOCOL.md §10.4), for the person to see before [recover]; see [Client.Companion.lookIntoKit]. */
    suspend fun lookIntoKit(code: String): KitLook {
        lock.withLock { if (client != null || platform.hasDevice()) throw SetUpAlreadyException() }
        return Client.lookIntoKit(p, transport, storage, code)
    }

    /**
     * This phone as its person's, from a recovery kit they looked into (PROTOCOL.md §10.4), in the
     * families [only]; see [Client.Companion.recover].
     */
    suspend fun recover(look: KitLook, othersLost: Boolean, kind: DeviceKind, only: Collection<Bytes> = look.families.map { it.circleId }): Recovered {
        lock.withLock { if (client != null || platform.hasDevice()) throw SetUpAlreadyException() }
        return Client.recover(p, transport, storage, look, othersLost, only, kind, listener) { adopt(it) }
    }

    /** Sets the phone up from an invite, registering with the token it carries (PROTOCOL.md §9.2), or loads the device set up before. */
    suspend fun forInvite(invite: Invite): Client {
        var loaded = false
        val c = lock.withLock {
            var c = client ?: load()?.also { loaded = true }
            if (c == null) {
                if (platform.hasDevice()) throw SetUpAlreadyException()
                c = Client.forInvite(p, transport, storage, invite)
            }
            c.listener = listener
            client = c
            c
        }
        if (loaded) c.start()
        return c
    }

    private suspend fun adopt(c: Client) = lock.withLock {
        if (client != null) throw SetUpAlreadyException()
        client = c
    }
}
