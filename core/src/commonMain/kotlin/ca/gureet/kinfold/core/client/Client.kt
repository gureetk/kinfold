// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.XWingSelfTest
import ca.gureet.kinfold.core.envelope.Envelope
import ca.gureet.kinfold.core.envelope.EnvelopeHeader
import ca.gureet.kinfold.core.envelope.Envelopes
import ca.gureet.kinfold.core.envelope.Receipt
import ca.gureet.kinfold.core.envelope.ReplayRecord
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.log.Outcome
import ca.gureet.kinfold.core.log.Result as LogResult
import ca.gureet.kinfold.core.payload.EpochSecrets
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.ReportTimes
import ca.gureet.kinfold.core.push.PushMessage
import ca.gureet.kinfold.core.push.PushReceipt
import ca.gureet.kinfold.core.push.Pushes
import ca.gureet.kinfold.core.push.WatchGrant
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.server.Login
import ca.gureet.kinfold.core.server.ServerInfo
import ca.gureet.kinfold.core.server.Setup
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.Reader
import ca.gureet.kinfold.core.wire.concat
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.concurrent.Volatile
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random

/** An envelope that passed every check of PROTOCOL.md §7.6, and what the app needs to act on it. */
class Delivery(
    val circleId: Bytes,
    /** The sending device, as the verified log has it. */
    val sender: Device,
    /** [EnvelopeHeader.CIRCLE] or [EnvelopeHeader.DIRECT]. */
    val kind: Int,
    val payload: Json.Obj,
    /** The sender's trusted time when it sealed the envelope, which may lie ahead of this device's ([counted]). */
    val sentAt: ULong,
    /**
     * The envelope's sequence number, which strictly increases for each sending device in a circle
     * (PROTOCOL.md §7.1). An app never lets a lower one replace what a higher one set (§7.6).
     */
    val seq: ULong,
    /** The server's clock when it stored the envelope. */
    val receivedAt: ULong,
    /** This device's trusted time when it opened the envelope. */
    val openedAt: ULong,
    private val said: Delivery? = null,
) {
    /** The envelope as its sender sealed it, where this is what it counts for ([counted]). */
    val asSent: Delivery get() = said ?: this

    /** This envelope with the times that lie ahead lowered (§8.2, [ReportTimes]): what an app acts on. */
    fun counted(): Delivery {
        val t = ReportTimes.count(payload, sentAt, receivedAt, openedAt)
        return Delivery(circleId, sender, kind, t.payload, t.sentAt, seq, t.receivedAt, openedAt, asSent)
    }
}

/**
 * What [Client.renewKeys] did: whether it made a new encryption key, in how many circles it
 * published the current bundle, and how many retired keys it dropped.
 */
class KeyRenewal(val rotated: Boolean, val published: Int, val dropped: Int)

/** Whether this device uses post-quantum encryption (PROTOCOL.md §4.4), for its person to see. */
enum class PostQuantum {
    /**
     * Its bundle has an X-Wing key, which it can use, and the verified log of every family it is in
     * holds that bundle: wraps to and from devices that have one are X-Wing. A device in no family
     * yet has nothing to wait for, so it counts as on.
     */
    ON,

    /**
     * Its platform passes the self-test, but its X-Wing key isn't in every family's log yet: its
     * next bundle, made on the next round of [Client.renewKeys], will have one, or it has one that
     * the server refused or hasn't shown. Senders wrap to the key the log holds, so until it does,
     * what the device sends and receives is protected as before.
     */
    STARTING,

    /** Its system has no X-Wing (before iOS 26, or an Android without it): it is a classical device. */
    UNSUPPORTED,

    /** Its system offers X-Wing but fails the self-test: it is a classical device, and says so. */
    FAILED,

    /**
     * Its bundle has an X-Wing key and it can no longer use one (§4.4): it can make no new bundle, so
     * its key stays in use and can't be renewed, and it adds no device that has X-Wing. It should be
     * removed from the family and added again.
     */
    LOST,
}

/** A silence alert (PROTOCOL.md §14.1): [watchedDevice] has been quiet since [lastSeenAt], 0 if the server doesn't know. */
class SilenceAlert(val circleId: Bytes, val watchedDevice: Bytes, val lastSeenAt: ULong, val sentAt: ULong)

/** An event on the stream (API.md §7). Each is a hint, which the client has acted on where it can. */
sealed class ServerEvent {
    /** This device left [circleId] at entry [seq]; the client has fetched the log to check it. */
    class Removed(val circleId: Bytes, val seq: Long) : ServerEvent()

    /** Someone is waiting on an invite this account made. */
    class JoinRequest(val inviteId: Bytes) : ServerEvent()

    class ShareView(val linkId: Bytes, val views: Long) : ServerEvent()

    /** A watch this account held has ended: `expired`, `deleted` or `device_removed`. */
    class WatchEnded(val circleId: Bytes, val watchedDevice: Bytes, val reason: String) : ServerEvent()

    /** The push address stopped working; register again. */
    data object PushDropped : ServerEvent()

    /** `repair_mode`, `moving` or `restarting`. */
    class Notice(val code: String) : ServerEvent()

    /** A stored object of the circle changed; the client has listed what changed. */
    class Objects(val circleId: Bytes) : ServerEvent()
}

/** The stream connected, ended or stopped for good (API.md §7). */
sealed class StreamChange {
    data object Connected : StreamChange()

    /**
     * It ended with [code] (1006 when the network failed); the client tries again after [retryInMs].
     * [refused] is the HTTP status the server turned the connection away with, such as 503 while
     * its clock isn't synchronized; 0 if it opened, or if the server never answered.
     */
    class Disconnected(val code: Int, val retryInMs: Long, val refused: Int = 0) : StreamChange()

    /** It ended with [code] and the client won't reconnect: another connection replaced it (4409), or the app is too old (4426). */
    class Stopped(val code: Int) : StreamChange()
}

/**
 * What a [Client] tells the app as things happen. Each call comes from the coroutine doing the
 * work and holds it up, so return quickly. Nothing passed here holds a key; a [Delivery] holds what
 * an envelope carried, which an app logs only as times and distances, never as positions.
 */
interface ClientListener {
    suspend fun delivered(delivery: Delivery) {}

    /**
     * An envelope was discarded for [reason]; [circleId] is null when even that couldn't be read.
     * [sender] is the device whose signature on it verified (PROTOCOL.md §7.6 step 6), with the
     * account it belongs to in the verified log; null for a refusal before that, which names no one.
     * A `downgraded` one is how a server that holds the log back from [sender] comes to light, so
     * the app MUST tell its person, naming [sender] (§7.6).
     */
    suspend fun refused(circleId: Bytes?, reason: Reason, sender: Device? = null) {}

    /**
     * An envelope from [sender] in [circleId] was sound for this device, which goes on to deliver
     * it, but its copies for the devices in [receivers] were sealed without post-quantum encryption
     * where the log no longer allowed it (PROTOCOL.md §7.6). A server that holds the log back from
     * [sender] needn't deliver those copies, so the app tells its person here, as for a
     * `downgraded` refusal, naming [sender].
     */
    suspend fun downgraded(circleId: Bytes, sender: Device, receivers: List<Device>) {}

    /**
     * The envelope from [sender] in [circleId] with this [seq], just [refused], can only have failed
     * by [sender]'s own doing (PROTOCOL.md §7.6): it is faulty, or sends noise that the server can't
     * tell from real updates. The app counts them, each `seq` once, and tells its person of a device
     * that keeps sending them.
     */
    suspend fun unreadable(circleId: Bytes, sender: Device, seq: ULong) {}

    /**
     * An envelope from [sender] in [circleId], which this device goes on to deliver, was built on a
     * log from before a change to who receives the circle's envelopes that this device has known for
     * more than a day (PROTOCOL.md §7.6): a server may be keeping it from [sender]. What it sends
     * still goes to [goes], devices the log no longer holds, and not to [misses], which it does. The
     * app tells its person, naming [sender].
     */
    suspend fun unheard(circleId: Bytes, sender: Device, goes: List<FormerDevice>, misses: List<Device>) {}

    /**
     * An envelope from [sender] in [circleId], which this device goes on to deliver, doesn't name
     * [devices], though it was built on a log that has them (PROTOCOL.md §7.2). No server that
     * follows the protocol takes such an envelope. The app tells its person, naming [sender].
     */
    suspend fun leftOut(circleId: Bytes, sender: Device, devices: List<Device>) {}

    /**
     * For more than a day, by this device's own clock, the server has served less of [circleId]'s
     * log than this device has verified, outside repair mode (PROTOCOL.md §6.7). Told once, until a
     * fetch reaches this device's log again.
     */
    suspend fun serverBehind(circleId: Bytes) {}

    suspend fun silence(alert: SilenceAlert) {}

    suspend fun event(event: ServerEvent) {}

    suspend fun stream(change: StreamChange) {}

    /** The device has read everything the server says it holds for it: its inbox to the end, or on a stream all that waited. */
    suspend fun caughtUp() {}

    /**
     * [circleId]'s verified log grew to entry [seq]: someone may have joined or left. An app that
     * keeps data envelopes don't carry for long, such as its member's profile, sends it again
     * (PROTOCOL.md §8.6).
     */
    suspend fun logChanged(circleId: Bytes, seq: Long) {}

    /**
     * A heartbeat from [sender] carried a state hash (PROTOCOL.md §6.9) that differs from this
     * device's at the same head of [circleId]'s log: the two see the circle differently. Nothing
     * changes because of it; the app records it and tells the circle's admins.
     */
    suspend fun stateDiffers(circleId: Bytes, sender: Device) {}

    /**
     * An envelope or stored object of [circleId] from [sender], whose signature verified, names a
     * head of the log that the server doesn't serve to this device (PROTOCOL.md §7.7): the server
     * may be tampering with the circle, showing this device a different history from [sender]'s.
     * The device has stopped sending to the circle ([ForkedException]) until it sees that head,
     * or until the person, having checked, calls [Client.sendAgain]. The app tells the person,
     * naming [sender].
     */
    suspend fun forked(circleId: Bytes, sender: Device) {}

    /**
     * The server's log of [circleId] has branched from the one this device verified (PROTOCOL.md
     * §6.7): the server lost entries and took others in their place, or is showing this device
     * another history. The device has stopped sending to the circle until the server serves the
     * log it verified ([Client.branched]). Called once each time the mark is set.
     */
    suspend fun branched(circleId: Bytes) {}

    /**
     * This device was just linked (PROTOCOL.md §10.3) with a response sealed with X25519 alone,
     * though its request had an X-Wing key and [sender], the device that linked it, had one in its
     * bundle in the verified log when it added this device: [sender] had lost post-quantum
     * support (§4.4). The account's identity key and the family's epoch secrets came without it;
     * they have crossed, so refusing would protect nothing. The app tells its person.
     */
    suspend fun linkedWithoutPostQuantum(sender: Device) {}

    /**
     * This device's X-Wing key has stayed out of a circle's verified log for a day, though it kept
     * trying to publish it (PROTOCOL.md §4.5): the server may be refusing it, or holding it back.
     * Until it is there, senders wrap to the key the log holds. Called once for each stretch of
     * failing, which the key reaching every log ends; the app tells the person.
     */
    suspend fun keyNotPublished() {}

    /**
     * Some of the devices the person said were lost when recovering this phone with a kit are still
     * in a circle: this phone couldn't take them out ([removeLost], PROTOCOL.md §10.4). It keeps
     * trying on each round. Called once for the recovery; the app tells the person, who can remove
     * them another way.
     */
    suspend fun lostNotRemoved() {}

    /**
     * This phone, recovered with a kit, waits for [circleId]'s people before it sends to them, and
     * heard from one of them ([waitingFor], PROTOCOL.md §10.4). Once [over], it sends as ever.
     */
    suspend fun confirmed(circleId: Bytes, over: Boolean) {}

    /**
     * This phone stopped [circleId] requiring post-quantum encryption to let in a device that can't
     * use it, the device wasn't added after all, and this phone can't make the family require it
     * again: it can no longer use X-Wing itself, so it couldn't write the epoch that follows
     * ([requireAgain], PROTOCOL.md §16.7). The day for older devices that its entry opened runs
     * on, and another admin can end it; the app tells the person.
     */
    suspend fun notRequiredAgain(circleId: Bytes) {}

    /** A push was dropped without telling anyone (PROTOCOL.md §14.2); the reason is only for logs. */
    suspend fun pushDropped(reason: PushReceipt.Drop) {}

    /** Something went wrong that the client got past: [what] it was doing, and why it failed. */
    suspend fun failed(what: String, error: Throwable) {}

    /**
     * A signed server time set trusted time back by more than a minute (PROTOCOL.md §8.4): what the
     * app stamped or kept before may lie ahead of now. An app that compares later times with such
     * a one puts it right, or it would hold them back until real time caught up.
     */
    suspend fun timeSetBack() {}

    /**
     * A circle envelope from this device reached the server, in [circleId]. What goes beside one,
     * such as a `presence` to a Home Assistant install (PROTOCOL.md §8.2), goes now.
     */
    suspend fun uploaded(circleId: Bytes) {}

    /**
     * An envelope that was to wake phones reached the server without doing so ([Client.send]): the
     * hour's wake-ups are used up, or the last of them kept for what can't wait. Phones without a
     * stream see it when they next connect.
     */
    suspend fun unwoken(circleId: Bytes) {}

    /**
     * [item] is now the revision of a stored object (PROTOCOL.md §8.7) that this device holds: a
     * new object, a change, or a deletion. Calls for one object made at nearly the same moment may
     * arrive out of order; the higher [StoredItem.rev] is the newer, and [storedObject] has it.
     */
    suspend fun objectChanged(item: StoredItem) {}

    /**
     * The server served a revision of a stored object of [circleId] that this device refused for
     * [reason]. [author] is the device that signed it, when its signature verified: one that keeps
     * producing these at steps 8 to 10 is faulty or writing noise on purpose, and the person should
     * hear of it. Outside repair mode, `stale_rev` means the server holds an older revision than
     * this device does: it may be tampering with the circle.
     */
    suspend fun objectRefused(circleId: Bytes, objectId: Bytes?, author: Bytes?, reason: Reason) {}

    /**
     * This device put back [item] (§8.7): the server's revision was refused, or its author is no
     * longer in the circle. [replaced] is the device that wrote the revision it replaced, while
     * that device is still in the circle, for the app to name to the person.
     */
    suspend fun objectRewritten(item: StoredItem, replaced: Bytes?) {}

    companion object {
        val NONE: ClientListener = object : ClientListener {}
    }
}

/**
 * A device's side of its Kinfold server: the "sync" of the shared core. It keeps what the device
 * knows in [Storage], talks to the server through a [Transport], and leaves every rule to the rest
 * of the core: the server's identity and login (PROTOCOL.md §13), the member log (§6), envelopes
 * (§7), invites (§9), watch grants and pushes (§14).
 *
 * Make one with [setUp] (a setup code), [forInvite] (an invite), or [load] (a device set up
 * before), then call [start]. Its methods may be called from any coroutine.
 */
class Client private constructor(
    val p: Primitives,
    private val transport: Transport,
    private val storage: Storage,
    val clock: TrustedClock,
    /** The server's address and key, which the device trusts since it was set up (§13.1). */
    val serverUrl: String,
    val serverKey: Bytes,
    keys: DeviceKeys,
) {
    val api: ServerApi = ServerApi(transport, serverUrl, clock)

    /** The device's keys; a new encryption key replaces the current one each week ([renewKeys]). */
    @Volatile
    var keys: DeviceKeys = keys
        private set

    /** Set before [start]. */
    @Volatile
    var listener: ClientListener = ClientListener.NONE

    /**
     * Set while [Client.Companion.recover] is still at work on this phone (§10.4): it takes the
     * lost devices out itself before the phone sends the family anything, so an app's own round
     * waits for it to return.
     */
    @Volatile
    var recovering: Boolean = false
        internal set

    /** Set while [confirmLink] is adding a device: [finishAdding] leaves what it noted alone. */
    @Volatile
    internal var addingDevice: Boolean = false

    /** The server's discovery document, as of [start]. */
    @Volatile
    var discovery: Discovery? = null
        private set

    val features: Set<String> get() = discovery?.features ?: emptySet()

    /** Guards everything below and every use of [storage]. Nothing waits on the network while holding it. */
    internal val lock = Mutex()
    private val loginLock = Mutex()
    private val views = LinkedHashMap<Bytes, CircleView>()
    private var cursor: String? = null

    /** The records this device hasn't finished with (§7.6). Under [lock]. */
    private val pending = PendingRecords(storage, Bytes.of(Random.nextBytes(PendingRecord.RUN_SIZE)))

    /** Each circle's stored objects, read from [storage] when first needed. Under [lock]. */
    internal val objectViews = HashMap<Bytes, ObjectsView>()

    /** Held while listing a circle's objects, so that cursors only move forward. */
    internal val objectsListing = Mutex()

    /** When this device puts back objects that need it (§8.7, Rewriting), after waiting up to this long. */
    internal var rewriteWithinMs = REWRITE_WITHIN_MS

    @Volatile
    private var sessionExpiresAt: ULong = 0UL

    @Volatile
    internal var connection: StreamConnection? = null

    @Volatile
    private var clockSavedAt: Long = Long.MIN_VALUE

    /** A circle this device is a member of (§9.4): its verified log, epoch secrets and replay record. */
    /** A branch below the top, verified but not yet taken: see [CircleView.staged]. */
    private class Staged(var state: CircleState) {
        val entries = ArrayList<ByteArray>()
        val secrets = LinkedHashMap<Long, ByteArray>()
    }

    private class CircleView(val id: Bytes) {
        val entries = ArrayList<ByteArray>()
        var state = CircleState()
        val secrets = LinkedHashMap<Long, ByteArray>()
        val replay = Replay()

        /** The highest entry this device has verified, kept apart from the log's file (§6.7); null before the first. */
        var top: Top? = null

        /** Heads the person let through with [sendAgain], which mark no fork again, whichever device names them. */
        val letThrough = HashSet<Bytes>()

        /**
         * Entries verified while the log held less than [top], with the state they lead to and the
         * epoch secrets they bring, kept apart from the view until the entry at [top] matches: a
         * branch that ends below the top never reaches the file, the state or the secrets.
         */
        var staged: Staged? = null

        /** Whether this device holds less of the log than it has verified, and so mustn't send. */
        val behind: Boolean get() = (top?.seq ?: -1L) > state.seq

        /** Set while the server's log has branched from the one this device verified (§6.7), and kept, so that no process sends meanwhile. */
        var branched = false

        /** When each entry that gave a device its X-Wing key first stood in this log, by this device's own clock (§7.6); see [notePq]. */
        var pqSince: Map<Envelopes.PqEntry, ULong> = emptyMap()

        /** When each entry that opened a day for older devices, by its `seq`, first stood in this log, by this device's own clock (§16.7); see [noteDay]. */
        var daysSeen: Map<Long, ULong> = emptyMap()

        /** When each entry that changed the set of receiving devices, by its `seq`, first stood in this log, by this device's own clock (§7.6); see [noteChanges]. */
        var changesSeen: Map<Long, ULong> = emptyMap()

        /** How far [noteDay] has read the log, and the entry it found opening a day there, if any. */
        var dayReadTo = -2L
        var dayOpenedAt: Long? = null
    }

    /** Entry [seq] of a circle's log, whose hash is [head]. */
    private class Top(val seq: Long, val head: Bytes)

    // ---- starting ----

    /**
     * Checks the server against the key the device trusts (§13.1), finishes a registration an
     * earlier run left unfinished, logs in, and catches up the log of every circle the device is in.
     */
    suspend fun start() = start(catchUp = true)

    /** [start], without the circles' logs and objects unless [catchUp]: a recovery fetches the logs itself, in its own order. */
    internal suspend fun start(catchUp: Boolean) {
        checkServer()
        lock.withLock { storage.read(Names.PENDING_TOKEN) }?.let { register(Bytes.of(it)) }
        login()
        if (catchUp) catchUp()
    }

    /**
     * Fetches what each circle's log gained while this device wasn't listening, and the stored
     * objects that changed: at a start, and each time the stream opens, since the log frames and
     * events sent while it had none are gone (API.md §7).
     */
    internal suspend fun catchUp() {
        for (id in circles()) {
            val synced = attempt { sync(id) }
            synced.exceptionOrNull()?.let { listener.failed("catching up a circle's log", it) }
            // Objects send no event to a device without a stream, so each start and each new stream lists them (API.md §17).
            if (synced.isSuccess) attempt { syncObjects(id) }.exceptionOrNull()?.let { listener.failed("listing a circle's objects", it) }
        }
        // What an earlier run left, or another process, which no timer of this one counts yet.
        if (lock.withLock { views.keys.any { pending.of(it).isNotEmpty() } }) retrySoon()
    }

    /** Reads the discovery document and believes it only once its `ServerInfo` checks out (§13.1). */
    suspend fun checkServer() {
        val d = api.discovery()
        ServerInfo.check(p, d.serverInfo, serverUrl, serverKey)
        val revision = ServerApi.API_REVISION.toLong()
        if (revision !in d.apiMin..d.apiMax) throw ClientException("the server takes API revisions ${d.apiMin} to ${d.apiMax}, not $revision")
        discovery = d
        if (d.repair) lock.withLock { RepairNote.seen(storage, clock.wallNow()) }
    }

    /**
     * Whether repair mode still explains that the server serves an older revision of an object than
     * this device holds (§8.7): while the discovery document says so, but only for as long as repair
     * mode can last ([RepairNote]), or a server could say so for good and nobody would hear of it.
     */
    suspend fun repairExcuses(): Boolean = discovery?.repair == true && lock.withLock { RepairNote.holds(storage, clock.wallNow()) }

    /** Registers this device's account with [token] (API.md §5). A device registered already counts as success. */
    suspend fun register(token: Bytes) {
        val mine = lock.withLock { keysToPublish() }
        try {
            api.register(mine.cert, mine.chain, mine.bundle, token)
        } catch (e: ApiException) {
            // An earlier attempt may have registered the device and spent the token before its reply was lost.
            val registered = e.error == "already_registered" || (e.error == "bad_token" && attempt { login() }.isSuccess)
            if (!registered) throw e
        }
        lock.withLock { storage.delete(Names.PENDING_TOKEN) }
    }

    // ---- login ----

    /**
     * Logs in (§13.2): the device signs the server's challenge only after checking that the key it
     * trusts signed it. Then puts the push registration and the watches again (API.md §5).
     */
    suspend fun login() = renew(stale = null, force = true)

    /**
     * Logs in, unless another call has done so since [stale] was the session (or [force]). Calls
     * that find the session missing, ending or refused at the same moment then share one login,
     * rather than each signing a challenge of its own, which the server allows only a few times a
     * minute. The old session stays in use until the new one replaces it, so calls already under
     * way keep theirs.
     */
    private suspend fun renew(stale: ByteArray?, force: Boolean = false) {
        val renewed = loginLock.withLock {
            val current = api.token
            if (!force && current != null && current !== stale && !sessionEnding()) return@withLock false
            val nonce = p.random(Login.NONCE_SIZE)
            val ch = api.challenge(keys.deviceId, nonce)
            if (!Login.isChallengeSigned(p, serverKey, ch.challenge, keys.deviceId, ch.expiresAt, ch.sig)) {
                throw ClientException("the server's login challenge isn't signed by its key")
            }
            // The server's time, signed for this login's nonce: the only time that sets trusted
            // time back, and what raises the highest time (§8.4).
            val signedTime = ch.serverTime
            if (signedTime == null || ch.timeSig == null || !Login.isTimeSigned(p, serverKey, nonce, signedTime, ch.timeSig)) {
                throw ClientException("the server's login answer has no time signed by its key")
            }
            if (clock.observeSigned(signedTime)) listener.timeSetBack()
            val s = api.session(keys.deviceId, ch.challenge, Login.deviceSig(p, keys.signing, serverKey, ch.challenge, keys.deviceId))
            api.token = s.token
            sessionExpiresAt = s.expiresAt
            true
        }
        if (renewed) afterLogin()
    }

    private fun sessionEnding(): Boolean = clock.now() + SESSION_MARGIN_MS >= sessionExpiresAt

    /** Logs in again after the server refused [stale], unless another call already has. */
    internal suspend fun renewAfter(stale: ByteArray?) = renew(stale)

    /** The session the stream last opened with, so that its end renews that one alone. */
    @Volatile
    internal var streamSession: ByteArray? = null

    /** Ends the session on the server. */
    suspend fun logout() {
        attempt { api.endSession() }
        api.token = null
    }

    /**
     * The server's health (API.md §4), for an account its operator marked as one of the operators
     * (`kinfold operator add`); null for any other account.
     */
    suspend fun serverStatus(): ServerStatus? = try {
        authed { api.serverStatus() }
    } catch (e: ApiException) {
        if (e.status == 403 && e.error == "forbidden") null else throw e
    }

    /** Runs [call] with a session, logging in first when there is none or it is about to end, and once more on 401. */
    internal suspend fun <T> authed(call: suspend () -> T): T {
        var used = api.token
        if (used == null || sessionEnding()) {
            renew(used)
            used = api.token
        }
        val result = try {
            call()
        } catch (e: ApiException) {
            if (e.status != 401) {
                signTime()
                throw e
            }
            renew(used)
            call()
        }
        signTime()
        saveClock()
        return result
    }

    /**
     * Logs in for the server's signed time when an unsigned one called for it (§8.4,
     * [TrustedClock.askForSigned]), before anything goes by a trusted time that may be wrong.
     */
    internal suspend fun signTime() {
        if (clock.askForSigned()) loginForTime()
    }

    private suspend fun loginForTime() {
        attempt { login() }.exceptionOrNull()?.let { listener.failed("asking the server for its signed time", it) }
    }

    private suspend fun afterLogin() {
        val push = lock.withLock { storage.read(Names.PUSH) }
        if (push != null) attempt { api.putPush(ServerApi.obj(push)) }.exceptionOrNull()?.let { listener.failed("putting the push registration again", it) }
        for (grant in lock.withLock { watchedGrants() }) {
            attempt { api.putWatch(grant.circleId, grant.watchedDevice, grant.encode()) }.exceptionOrNull()?.let { e ->
                // A grant the server no longer takes is dropped: it expired, or the watched person ended the watch.
                if (e is ApiException && (e.status == 409 || e.status == 422 || e.status == 404)) {
                    lock.withLock { forgetGrant(grant.circleId, grant.watchedDevice) }
                } else {
                    listener.failed("putting a watch again", e)
                }
            }
        }
    }

    // ---- circles and their logs ----

    /** The circles this device is a member of (§9.4). */
    suspend fun circles(): List<Bytes> = lock.withLock { views.keys.toList() }

    /** A copy of [circleId]'s verified state, or null if the device isn't a member. */
    suspend fun state(circleId: Bytes): CircleState? = lock.withLock { views[circleId]?.state?.copy() }

    /** The epoch secrets this device holds for [circleId]. */
    suspend fun secrets(circleId: Bytes): Map<Long, ByteArray> = lock.withLock { views[circleId]?.secrets?.toMap() ?: emptyMap() }

    /**
     * Fetches the entries of [circleId]'s log this device doesn't hold yet and verifies each as
     * §6.3 requires before keeping it. [ClientException] when an entry breaks the log, or when the
     * server's reported head disagrees with the log it served (§7.7). Records that waited for
     * the log are tried again afterwards, on a coroutine of their own: whoever fetches the log may
     * hold what handling them needs.
     */
    suspend fun sync(circleId: Bytes) {
        fetchLog(circleId)
        if (recordsReady) retrySoon()
    }

    /** [sync], for one that goes on to [retryPending] itself. */
    private suspend fun fetchLog(circleId: Bytes) {
        // Those kept before the fetch began: the server had taken them, and with them the head
        // each names, so a log fetched from here on that still lacks it is a fork (§7.7).
        val (before, waiting) = lock.withLock {
            val seq = (views[circleId] ?: notMember()).state.seq
            seq to pending.of(circleId).filter { it.why == Why.LOG }.mapTo(HashSet()) { it.sentAs }
        }
        var genesisPosted = false
        var logRepaired = false
        // What a branch below the top staged goes unless the sync reaches the top: a server that
        // stops serving halfway leaves nothing of it behind.
        try {
            while (true) {
                val after = lock.withLock { (views[circleId] ?: notMember()).let { it.staged?.state ?: it.state }.seq }
                val page = try {
                    authed { api.log(circleId, after.takeIf { it >= 0 }) }
                } catch (e: ApiException) {
                    // A server restored from a backup older than the circle doesn't know it (§6.7).
                    if (e.status != 404 || genesisPosted || after < 0 || !repairing()) throw e
                    genesisPosted = true
                    repostGenesis(circleId)
                    continue
                }
                when (lock.withLock { applyPage(views[circleId] ?: notMember(), page, after) }) {
                    Caught.UP -> break
                    Caught.MORE -> {}
                    Caught.AHEAD -> {
                        if (logRepaired) serverBehind(circleId)
                        logRepaired = true
                        repairLog(circleId, page)
                    }
                    Caught.SHORT -> serverBehind(circleId, "the server holds less of the circle's log than this device verified")
                }
            }
        } finally {
            withContext(NonCancellable) {
                val news = lock.withLock {
                    views[circleId]?.staged = null
                    branchNews.toList().also { branchNews.clear() }
                }
                for (id in news) listener.branched(id)
            }
        }
        // A head the server held back, now served, ends the fork's mark, and a log that reaches
        // this device's own again ends the branch's; the log grew, so the app hears of it.
        val now = lock.withLock {
            val v = views[circleId] ?: return
            clearForkIfKnown(v)
            // Whoever set the mark, this process or another (an iPhone's extension), the log is whole again.
            v.branched = false
            storage.delete(Names.branched(v.id))
            if (storage.read(Names.behind(v.id)) != null) storage.delete(Names.behind(v.id))
            pendingReady(v) { it.sentAs in waiting }
            v.state.seq
        }
        if (now > before) {
            listener.logChanged(circleId, now)
            objectsAfterLog(circleId)
        }
    }

    /**
     * [sync], for a circle this device may have just left or failed to join, as when the server
     * tells of an entry at the moment the device drops the circle: nothing if it holds the circle
     * no longer.
     */
    internal suspend fun syncHeld(circleId: Bytes) = ifHeld(circleId) { sync(circleId) }

    /** [fetch] of [circleId]'s log, and nothing if this device holds the circle no longer. */
    private suspend inline fun ifHeld(circleId: Bytes, fetch: () -> Unit) {
        try {
            fetch()
        } catch (e: ClientException) {
            if (heldSeq(circleId) != null) throw e
        }
    }

    /** Where a device stands against the head the server reports, after a page of the log. */
    private enum class Caught {
        UP,
        /** Behind: another page follows. */
        MORE,
        /** Ahead: the server holds less of the log than this device does. */
        AHEAD,
        /** The same, where the device has lost part of its own copy too, so that it has nothing to put back. */
        SHORT,
    }

    /**
     * The server holds less of [circleId]'s log than this device verified, and the device can't put
     * it back (§6.7): the fetch fails. The device keeps its log and goes on sending by it. The first
     * such fetch starts a day, kept in [Names.behind] and counted by this device's own clock, which
     * no server sets; when it is over, the listener hears of it once ([ClientListener.serverBehind]).
     * A fetch that reaches this device's log again clears the record.
     */
    private suspend fun serverBehind(circleId: Bytes, why: String = "the server holds less of the circle's log than this device does"): Nothing {
        val tell = lock.withLock { circleId in views && dayUp(Names.behind(circleId), BEHIND_TELL_AFTER_MS) }
        if (tell) {
            try {
                listener.serverBehind(circleId)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                listener.failed("telling the person the server holds less of the family's log", e)
            }
        }
        throw ClientException(why)
    }

    /**
     * Applies a page of entries, asked for after entry [after]; where the device then stands
     * against the head the server reports. Every entry must belong to this circle (a server could
     * serve another circle's log under its ID), and the log must reach and hold the highest entry
     * this device has verified (§6.7), even if the log's file has lost it since.
     */
    private suspend fun applyPage(v: CircleView, page: LogPage, after: Long): Caught {
        // Another process (an iPhone's extension) may have verified more since this one loaded.
        readTop(v.id)?.let { stored -> if (stored.seq > (v.top?.seq ?: -1L)) v.top = stored }
        var served = false
        fun refuse(why: String): Nothing {
            v.staged = null
            throw ClientException(why)
        }
        try {
            for (raw in page.entries) {
                val seq = try {
                    LogEntry.parse(raw).header.seq.toLong()
                } catch (_: ProtocolException) {
                    refuse("an entry of the circle's log is malformed")
                }
                if (seq > after) served = true
                val staged = v.staged
                val cur = staged?.state ?: v.state
                if (seq <= cur.seq) continue // a sync running alongside took it first
                val secrets = if (staged == null || staged.secrets.isEmpty()) v.secrets else LinkedHashMap(v.secrets).apply { putAll(staged.secrets) }
                when (val o = MemberLog.apply(p, cur, raw, secrets)) {
                    is Outcome.Fatal -> {
                        // The entry after this device's own head doesn't follow it: another branch.
                        if (o.reason == Reason.BAD_PREV_HASH && staged == null && seq == v.state.seq + 1) branch(v)
                        refuse("the circle's log breaks at entry $seq: ${o.reason.code}")
                    }
                    is Outcome.Applied -> {
                        if (o.state.circleId != v.id) refuse("the server served another circle's log")
                        val top = v.top
                        if (top != null && seq == top.seq && o.state.head != top.head) {
                            branch(v)
                            refuse("the server's log of the circle has branched from the one this device verified")
                        }
                        // Before the next entry, which may need the new epoch's secret.
                        val wrap = if (o.state.epoch > cur.epoch && o.state.epoch !in secrets) openWrap(o.state, raw) else null
                        if (top != null && seq < top.seq) {
                            // Below the top: staged until the entry at the top shows this is the branch verified.
                            val st = staged ?: Staged(v.state).also { v.staged = it }
                            st.state = o.state
                            st.entries.add(raw)
                            wrap?.let { st.secrets[o.state.epoch] = it }
                        } else {
                            val held = staged?.entries ?: emptyList()
                            storage.append(Names.log(v.id), frames(*held.toTypedArray(), raw))
                            v.entries.addAll(held)
                            v.entries.add(raw)
                            v.state = o.state
                            val taken = LinkedHashMap<Long, ByteArray>()
                            staged?.secrets?.let(taken::putAll)
                            wrap?.let { taken[o.state.epoch] = it }
                            v.staged = null
                            taken.keys.removeAll(v.secrets.keys)
                            if (taken.isNotEmpty()) {
                                v.secrets.putAll(taken)
                                saveSecrets(v)
                            }
                        }
                    }
                }
            }
        } finally {
            // Raised as far as the file reaches, even when a later entry of the page fails.
            if (v.state.seq > (v.top?.seq ?: -1L)) {
                val top = Top(v.state.seq, v.state.head)
                v.top = top
                writeTop(v.id, top)
            }
            notePq(v)
            noteChanges(v)
            noteDay(v)
        }
        val top = v.top
        val cur = v.staged?.state ?: v.state
        return when {
            // A page with nothing past what was asked for can't bring the device closer.
            cur.seq < page.seq -> if (!served) refuse("the server reports entries it doesn't serve") else Caught.MORE
            cur.seq > page.seq -> {
                v.staged = null
                Caught.AHEAD
            }
            cur.head != page.head -> {
                // Nothing new, the same length, and another head: the server holds another entry
                // where this device holds its own (§6.7).
                if (!served) branch(v)
                refuse("the server's log of the circle has branched from this device's, or reports a head the log it served doesn't have")
            }
            top != null && top.seq > cur.seq -> {
                v.staged = null
                Caught.SHORT
            }
            else -> Caught.UP
        }
    }

    /**
     * Marks [v] as branched (§6.7), kept in storage so that every process of the device stops
     * sending, and has the app told after the lock is let go. Under [lock].
     */
    private fun branch(v: CircleView) {
        if (v.branched) return
        v.branched = true
        storage.write(Names.branched(v.id), byteArrayOf(1))
        branchNews.add(v.id)
    }

    /** Circles newly marked as branched, for the listener, outside [lock]. */
    private val branchNews = ArrayList<Bytes>()

    /** The top of [id]'s log as stored, which another process may have raised. */
    private fun readTop(id: Bytes): Top? = storage.read(Names.logTop(id))?.let { decodeTop(it) }

    /**
     * Notes the time, by this device's own wall clock, at which each device's first X-Wing entry
     * first stood in this device's verified log of [v]'s circle: a record for the entry at the
     * `pq_seq` of each device with an X-Wing key (§7.6). A sender whose head lacked a key may
     * still seal suite 0x0001 for a day after that entry, and both of the times the log and the
     * envelope give for that day are times a server moves by signing; the records and the wall
     * clock are what it can't move, and they end the day a day after the record, whatever those
     * times say (see [Envelopes.suiteRefusal]). Kept on the device only.
     *
     * A record ahead of the wall clock is lowered to it: the clock was set back since. No record is
     * ever dropped or replaced. The processes of this device share them, and each may hold more of
     * the log than another: after a device was removed and added again, the one that is behind still
     * judges by the entry before, whose record it would otherwise note again with a later time, and
     * so begin that day anew. An entry of the log has at most one, of 32 bytes. Under [lock].
     */
    private fun notePq(v: CircleView) {
        val wall = clock.wallNow()
        val want = v.state.activeDevices().filter { it.pq }.map { Envelopes.PqEntry(it.id, checkNotNull(it.pqSeq)) }
        if (want.all { stands(v.pqSince[it], wall) }) return
        var kept = v.pqSince
        storage.update(Names.pqSince(v.id)) { stored ->
            val had = stored?.let { decodePqSince(it) } ?: emptyMap()
            // Another process may have noted one first: the earlier time stands.
            kept = noted(had, want, wall)
            if (kept == had) null else encodePqSince(kept)
        }
        v.pqSince = kept
    }

    /** Whether a record stands at [at], with nothing to lower by the wall clock [wall]. */
    private fun stands(at: ULong?, wall: ULong): Boolean = at != null && at <= wall

    /** The records [had], none later than [wall], and one at [wall] for each of [want] that had none. */
    private fun <K> noted(had: Map<K, ULong>, want: List<K>, wall: ULong): Map<K, ULong> =
        want.associateWith { wall } + had.mapValues { (_, at) -> minOf(at, wall) }

    /**
     * Notes the time, by this device's own wall clock, at which each entry that changed the set of
     * receiving devices first stood in this device's verified log of [v]'s circle, by the rules of
     * [notePq]. A sender whose head is from before one that has stood there for more than a day
     * hasn't heard of it (§7.6, [Receipt.Accepted.unheard]). Kept on the device only. Under [lock].
     */
    private fun noteChanges(v: CircleView) {
        val wall = clock.wallNow()
        val want = v.state.receivingChanges
        if (want.all { stands(v.changesSeen[it], wall) }) return
        var kept = v.changesSeen
        storage.update(Names.changesSeen(v.id)) { stored ->
            val had = stored?.let { decodeSeqTimes(it) } ?: emptyMap()
            kept = noted(had, want, wall)
            if (kept == had) null else encodeSeqTimes(kept)
        }
        v.changesSeen = kept
    }

    private fun encodePqSince(records: Map<Envelopes.PqEntry, ULong>): ByteArray = encode {
        u8(PQ_SINCE_VERSION)
        for ((entry, at) in records.entries.sortedWith(compareBy({ it.key.device }, { it.key.seq }))) {
            bytes(entry.device)
            u64(entry.seq.toULong())
            u64(at)
        }
    }

    /** The records [encodePqSince] wrote; none from anything else, which only makes [notePq] note them again. */
    private fun decodePqSince(raw: ByteArray): Map<Envelopes.PqEntry, ULong>? = attempt {
        readAll(raw) {
            require(u8() == PQ_SINCE_VERSION)
            val out = HashMap<Envelopes.PqEntry, ULong>()
            repeat((raw.size - 1) / PQ_SINCE_RECORD) { out[Envelopes.PqEntry(Bytes.of(bytes(16)), u64().toLong())] = u64() }
            out
        }
    }.getOrNull()

    /**
     * Notes the time, by this device's own wall clock, at which the `SET_OPTIONS` that opened a
     * day for older devices (§16.7) first stood in this device's verified log of [v]'s circle.
     * The day ends a day after that entry's `created_at` by the highest time (§8.4), which a
     * server can't lower but can keep from running, by signing each new process of the device a
     * time already past; the record and the wall clock it can't touch, and the day ends by them
     * too ([olderDevicesUntil]). Kept on the device only, by the rules of [notePq]: a record ahead
     * of the wall clock is lowered to it, and none is dropped or replaced. A record is for one
     * entry, by its `seq`, so one left from an earlier day counts for nothing in the next, and is
     * still there for a process of this device that hasn't read that far. Under [lock].
     */
    private fun noteDay(v: CircleView) {
        if (v.dayReadTo != v.state.seq) {
            v.dayOpenedAt = if (requiresPostQuantum(v.state)) null else postQuantumCleared(v.entries)?.seq
            v.dayReadTo = v.state.seq
        }
        val opened = v.dayOpenedAt ?: return
        val wall = clock.wallNow()
        if (stands(v.daysSeen[opened], wall)) return
        var kept = v.daysSeen
        storage.update(Names.olderDay(v.id)) { stored ->
            val had = stored?.let { decodeSeqTimes(it) } ?: emptyMap()
            kept = noted(had, listOf(opened), wall)
            if (kept == had) null else encodeSeqTimes(kept)
        }
        v.daysSeen = kept
    }

    /** Records of when entries first stood in the log, each by the entry's `seq`. */
    private fun encodeSeqTimes(records: Map<Long, ULong>): ByteArray = encode {
        u8(SEQ_TIMES_VERSION)
        for ((seq, at) in records.entries.sortedBy { it.key }) {
            u64(seq.toULong())
            u64(at)
        }
    }

    /** The records [encodeSeqTimes] wrote; none from anything else, which only makes this device note them again. */
    private fun decodeSeqTimes(raw: ByteArray): Map<Long, ULong>? = attempt {
        readAll(raw) {
            require(u8() == SEQ_TIMES_VERSION)
            val out = HashMap<Long, ULong>()
            repeat((raw.size - 1) / SEQ_TIMES_RECORD) { out[u64().toLong()] = u64() }
            out
        }
    }.getOrNull()

    /**
     * What this device judges [circleId]'s day for older devices by (§16.7), read afresh at each
     * call: its highest time, whether that is running on a time signed since this process
     * started, its wall clock, and its own record for the entry that opened the day, noted here
     * if it wasn't yet. For a caller holding [lock], as inside an append, which judges by the
     * state it builds on.
     */
    internal fun dayClocks(circleId: Bytes): DayClocks {
        val v = views[circleId]
        if (v != null) noteDay(v)
        val seen = v?.dayOpenedAt?.let { seq -> v.daysSeen[seq]?.let { DaySeen(seq, it) } }
        return DayClocks(clock.highest(), clock.hasSigned, clock.wallNow(), seen)
    }

    /**
     * This device's own records and wall clock for [v]'s circle, for §7.6. An envelope that passed
     * step 11 at [passedAt], and was kept since, is judged by that time and not by how long it then
     * waited here. Under [lock].
     */
    private fun ownClock(v: CircleView, passedAt: ULong?): Envelopes.OwnClock {
        notePq(v)
        noteChanges(v)
        return Envelopes.OwnClock(v.pqSince, passedAt ?: clock.wallNow(), v.changesSeen)
    }

    private fun decodeTop(raw: ByteArray): Top? = attempt { readAll(raw) { Top(u64().toLong(), Bytes.of(bytes(32))) } }.getOrNull()

    /** Stores [top], unless what is stored is higher already: the top is never lowered. */
    private fun writeTop(id: Bytes, top: Top) {
        storage.update(Names.logTop(id)) { stored ->
            if ((stored?.let { decodeTop(it) }?.seq ?: -1L) >= top.seq) {
                null
            } else {
                encode {
                    u64(top.seq.toULong())
                    bytes(top.head)
                }
            }
        }
    }

    /**
     * The server holds less of the circle's log than this device does, as after it was restored
     * from a backup (§6.7). While it is in repair mode, and only if what it holds is the start of
     * this device's own verified log, the device posts the rest, in order, on the repair path
     * (API.md §6). Any other shorter log is a rollback attempt, and nothing goes up.
     */
    private suspend fun repairLog(circleId: Bytes, server: LogPage) {
        val missing = lock.withLock {
            val v = views[circleId] ?: notMember()
            val at = server.seq
            if (at < 0 || at >= v.entries.size || LogEntry.hash(p, v.entries[at.toInt()]) != server.head) {
                branch(v)
                throw ClientException("the server's log of the circle has branched from this device's")
            }
            v.entries.subList(at.toInt() + 1, v.entries.size).toList()
        }
        if (!repairing()) serverBehind(circleId)
        for (raw in missing) {
            val (_, head) = authed { api.repairEntry(circleId, raw) }
            if (head != LogEntry.hash(p, raw)) throw ClientException("the server took an entry back under another head")
        }
    }

    /**
     * Posts the circle's `GENESIS` again, to a server in repair mode that lost the whole circle
     * (API.md §6); its other entries follow on the repair path.
     */
    private suspend fun repostGenesis(circleId: Bytes) {
        val genesis = lock.withLock { (views[circleId] ?: notMember()).entries.firstOrNull() } ?: throw ClientException("this device holds none of the circle's log")
        if (authed { api.createCircle(genesis) } != circleId) throw ClientException("the server took the circle back under another ID")
    }

    /**
     * Whether the server is in repair mode now (API.md §6), by its discovery document, read again:
     * a server restored from a backup starts in repair mode, and its operator ends it.
     */
    private suspend fun repairing(): Boolean {
        attempt { checkServer() }
        return discovery?.repair == true
    }

    /**
     * This device's wrap of the new epoch's secret in [raw], an entry that started an epoch (§5.6),
     * if it opens and matches the commitment in [state], the state [raw] leads to. A device with no
     * wrap there, such as one catching up on the log from before it joined, has the secret from its
     * welcome. One whose wrap fails is locked out of the epoch: it goes without the secret, and
     * §6.5's rule for missing secrets freezes its private state from the next entry that needs it,
     * until a `refresh` brings the secret (§8.5).
     */
    private suspend fun openWrap(state: CircleState, raw: ByteArray): ByteArray? {
        val epoch = state.epoch
        val opened = EpochWraps.open(p, raw, keys.deviceId, keys.hpkeKeys) as? EpochWraps.Opened.Secret ?: return null
        return opened.secret.takeIf { Details.epochCommit(p, epoch, it) == state.commits[epoch] }
    }

    /**
     * Stores [v]'s epoch secrets, with any that another process (an iPhone's extension) stored
     * meanwhile and this one doesn't hold: those are taken at the next load, with a replay. Under
     * [lock].
     */
    private fun saveSecrets(v: CircleView) {
        storage.update(Names.secrets(v.id)) { stored ->
            val all = LinkedHashMap<Long, ByteArray>()
            stored?.let { attempt { decodeSecrets(it) }.getOrNull() }?.let(all::putAll)
            all.putAll(v.secrets)
            encodeSecrets(all)
        }
    }

    /**
     * Starts keeping [id] as a circle this device is a member of, with any epoch secrets it already
     * holds. [log] is the circle's log from `GENESIS`, as this device has just read and verified
     * it, for a device that was added on it (§10.4): the circle starts from that log, with its last
     * entry as the highest this device has verified (§6.7), so that the device never holds the
     * circle without the entry that added it, and a server can't serve it less of the log first.
     */
    internal suspend fun addCircle(id: Bytes, secrets: Map<Long, ByteArray> = emptyMap(), log: List<ByteArray> = emptyList()) {
        lock.withLock {
            if (id in views) throw ClientException("this device is already in the circle")
            val v = CircleView(id)
            v.secrets.putAll(secrets)
            if (log.isNotEmpty()) {
                val (state, outcomes) = MemberLog.replay(p, log, v.secrets)
                if (outcomes.size != log.size || outcomes.any { it is Outcome.Fatal } || state.circleId != id) throw ClientException("a circle's log doesn't verify")
                v.state = state
                v.entries.addAll(log)
            }
            // A circle this device was in before: what it took then, it doesn't take again (§7.6).
            loadReplay(v)
            changeLeft { it - id }
            views[id] = v
            if (secrets.isNotEmpty()) storage.write(Names.secrets(id), encodeSecrets(v.secrets))
            if (log.isNotEmpty()) {
                storage.write(Names.log(id), frames(*log.toTypedArray()))
                val top = Top(v.state.seq, v.state.head)
                v.top = top
                writeTop(id, top)
                notePq(v)
                noteChanges(v)
            }
            changeCircles { it + id }
        }
    }

    /**
     * Changes the list of the circles this device is in, as another process that shares the files
     * may have done since this one read it. Under [lock].
     */
    private fun changeCircles(change: (Set<Bytes>) -> Set<Bytes>) = storage.update(Names.CIRCLES) { raw ->
        val before = raw?.let { framesLenient(it) }.orEmpty().filter { it.size == 16 }.mapTo(LinkedHashSet()) { Bytes.of(it) }
        frames(*change(before).map { it.toByteArray() }.toTypedArray())
    }

    /**
     * Forgets [id] and everything kept for it but what counts if the device comes back to the
     * circle: the replay record, for as long as an envelope from before could be sent to it again
     * (§7.6), and the number of the next envelope it sends there (§7.1). False if this device held
     * nothing for it.
     */
    internal suspend fun dropCircle(id: Bytes): Boolean {
        lock.withLock {
            val v = views.remove(id) ?: return false
            changeLeft { it + id }
            // A server can show whoever recovers with a kit made before this that the account is still in.
            if (v.state.members[keys.accountId]?.devices?.values?.any { it.kind == DeviceKind.RECOVERY } == true) storage.write(Names.KIT_OLD, byteArrayOf(1))
            objectViews.remove(id)
            for (name in Names.ofCircle(id)) storage.delete(name)
            changeCircles { it - id }
        }
        return true
    }

    /** Changes which circles this device left and still keeps the replay record of. Under [lock]. */
    private fun changeLeft(change: (Set<Bytes>) -> Set<Bytes>) = storage.update(Names.LEFT) { raw ->
        val before = raw?.let { r -> (0 until r.size / 16).mapTo(LinkedHashSet()) { Bytes.of(r.copyOfRange(it * 16, it * 16 + 16)) } } ?: emptySet()
        val after = change(before)
        if (after == before) null else concat(*after.map { it.toByteArray() }.toTypedArray())
    }

    /** [circleId]'s verified state itself, not a copy, for a caller holding [lock]; null if the device isn't a member. */
    internal fun liveState(circleId: Bytes): CircleState? = views[circleId]?.state

    /** The raw entries of [circleId]'s verified log, from `GENESIS`, for a caller holding [lock]; empty if the device isn't a member. */
    internal fun liveEntries(circleId: Bytes): List<ByteArray> = views[circleId]?.entries ?: emptyList()

    /** The epoch secrets this device holds for [circleId], for a caller holding [lock]. */
    internal fun liveSecrets(circleId: Bytes): Map<Long, ByteArray> = views[circleId]?.secrets ?: emptyMap()

    /** The circles this device is in, for a caller holding [lock]. */
    internal fun liveCircles(): List<Bytes> = views.keys.toList()

    /** The raw entries of [circleId]'s verified log, from `GENESIS`. */
    internal suspend fun entries(circleId: Bytes): List<ByteArray> = lock.withLock { views[circleId]?.entries?.toList() ?: notMember() }

    /**
     * Takes epoch secrets for [circleId] that the log commits to (§8.5), and runs the log again with
     * them, so that the private rules apply (§6.5). Whether anything new was taken.
     */
    internal suspend fun takeSecrets(circleId: Bytes, secrets: Map<Long, ByteArray>): Boolean {
        val changed = lock.withLock {
            val v = views[circleId] ?: return false
            val new = secrets.filterKeys { it !in v.secrets }
            if (new.isEmpty()) return@withLock false
            v.secrets.putAll(new)
            saveSecrets(v)
            val (state, outcomes) = MemberLog.replay(p, v.entries, v.secrets)
            if (outcomes.size != v.entries.size || outcomes.any { it is Outcome.Fatal }) throw ClientException("the circle's log no longer verifies")
            v.state = state
            pendingReady(v)
            true
        }
        if (changed) {
            retryPending()
            objectsAfterLog(circleId)
        }
        return changed
    }

    /**
     * Appends an entry that [build] makes from the circle's current state and epoch secrets, then
     * fetches it back and verifies it like any other. When another entry got there first, catches
     * up and builds it again. The entry's bytes. [ClientException] when the server answered that it
     * took the entry and the log it then serves doesn't hold it: an append counts only once it is
     * in the verified log, so that whoever asked for it hears that it failed, and tries again or
     * tells its person. Without [syncAfter], as when the device leaves with the entry and forgets
     * the circle, there is no log to look in.
     */
    internal suspend fun appendEntry(
        circleId: Bytes,
        syncAfter: Boolean = true,
        leaving: Boolean = false,
        build: suspend (CircleState, Map<Long, ByteArray>) -> ByteArray,
    ): ByteArray {
        repeat(APPEND_TRIES) {
            val raw = lock.withLock {
                val v = views[circleId] ?: notMember()
                // A device may always leave; nothing else goes on a membership in doubt (§7.7).
                if (!leaving) checkCanSend(circleId)
                build(v.state, v.secrets).also {
                    // A phone that waits for its family (§10.4) takes devices and people out, and appends nothing else.
                    if (!leaving && !takesOut(it)) checkConfirmed(circleId)
                    checkOwn(v.state, v.secrets, it)
                }
            }
            try {
                authed { api.append(circleId, raw) }
                if (syncAfter) {
                    sync(circleId)
                    // A server that answers yes and keeps nothing serves a log without the entry.
                    val hash = LogEntry.hash(p, raw)
                    if (lock.withLock { views[circleId]?.state?.hasEntry(hash) } == false) {
                        throw ClientException("the server took an entry that its log of the circle doesn't hold")
                    }
                }
                return raw
            } catch (e: ApiException) {
                if (e.status != 409 || e.error != "conflict") throw e
                sync(circleId)
            }
        }
        throw ClientException("the circle's log kept moving while this device appended to it")
    }

    /**
     * Checks, before an admin stops [circleId] requiring post-quantum encryption to let in a device
     * without an X-Wing key (§16.7), that the entry [build] makes for that device would pass the
     * log's rules once bit 3 is clear: built on a copy of the circle's state with bit 3 clear, and
     * checked as [appendEntry] checks each entry it posts (§6.7). Throws what that check would. So a
     * family doesn't stop requiring post-quantum encryption, with an alert to everyone, for an add
     * that the log or this device would refuse anyway: one while a rekey is pending, into a full
     * family, or with an invite whose terms have lapsed.
     */
    internal suspend fun checkWithoutPqOnly(circleId: Bytes, build: suspend (CircleState, Map<Long, ByteArray>) -> ByteArray) {
        lock.withLock {
            val v = views[circleId] ?: notMember()
            checkCanSend(circleId)
            checkConfirmed(circleId)
            checkWithoutPqOnly(v.state, v.secrets, build)
        }
    }

    /**
     * [checkWithoutPqOnly] on [state], for a caller that holds [lock]: the entry that clears bit 3
     * runs it from inside its own append ([allowOlderDevices]), on the state that entry builds on,
     * so that when another entry gets there first the check is made again on the log as it then is.
     */
    internal suspend fun checkWithoutPqOnly(state: CircleState, secrets: Map<Long, ByteArray>, build: suspend (CircleState, Map<Long, ByteArray>) -> ByteArray) {
        val cleared = state.copy().apply { options = options and Options.PQ_ONLY.inv() }
        checkOwn(cleared, secrets, build(cleared, secrets))
    }

    /**
     * Whether this device can write [circleId]'s wraps with X-Wing now (§4.6): it still passes the
     * self-test with the key it holds, and that circle's verified log shows it with an X-Wing key.
     * That is what the epoch after bit 3 is set takes (§6.4), in that circle alone: where its key
     * stands in another circle's log, which [postQuantum] also counts, plays no part.
     */
    internal suspend fun sealsPostQuantum(circleId: Bytes): Boolean {
        val k = keys
        if (!k.bundle.pq || k.encryptionPq == null || !p.xwingReady()) return false
        return lock.withLock { views[circleId]?.state?.device(k.deviceId)?.pq == true }
    }

    /**
     * Whether this device may write an entry that starts an epoch on [state] (§4.4): not once it has
     * lost support, with an X-Wing key in that log and an X-Wing that fails the self-test. It would
     * seal the epoch's secret with the library that failed, and every other device could be left
     * without it, which only another epoch would mend. A device whose key there is classical seals
     * suite 0x0001 alone (§4.6), whatever its X-Wing does.
     */
    internal suspend fun startsEpochs(state: CircleState): Boolean = state.device(keys.deviceId)?.pq != true || p.xwingReady()

    /**
     * §6.7: a client validates an entry it authors with the full rules before posting, and posts
     * none that would break the log or be refused; nor, while its private state is frozen, a
     * `POLICY` or `ADD_MEMBER` (§6.5).
     */
    private suspend fun checkOwn(state: CircleState, secrets: Map<Long, ByteArray>, raw: ByteArray) {
        when (val o = MemberLog.apply(p, state, raw, secrets)) {
            is Outcome.Fatal -> throw ClientException("this device would write an entry the log refuses: ${o.reason.code}")
            is Outcome.Applied -> when (o.result) {
                LogResult.REJECTED -> throw ClientException("this device would write an entry the rules refuse: ${o.reason?.code}")
                LogResult.DEFERRED -> {
                    val type = EntryType.of(LogEntry.parse(raw).header.typeCode)
                    if (type == EntryType.POLICY || type == EntryType.ADD_MEMBER) throw ClientException("this device doesn't hold the circle's current secrets")
                }
                LogResult.ACCEPTED -> if (o.state.flags.any { it.first == o.state.seq && it.second == Reason.BAD_DETAILS }) {
                    // §6.5 would take it with its details ignored: a teen invited with terms that
                    // no longer hold would join as an adult, which nothing can undo.
                    val type = EntryType.of(LogEntry.parse(raw).header.typeCode)
                    if (type == EntryType.ADD_MEMBER) throw TermsLapsedException()
                    throw ClientException("this device would write an entry whose details the log can't use")
                }
            }
        }
    }

    // ---- keys ----

    /**
     * Where this device stands with post-quantum encryption, which the self-test of §4.4 decides.
     * It is [PostQuantum.ON] only once every circle's verified log holds this device's current
     * bundle with an X-Wing key: a bundle made and stored here changes nothing for a sender, which
     * wraps to the key its log holds (§4.6), so a server that refuses or holds back the
     * `UPDATE_KEY` leaves every wrap to this device on X25519 while the device holds the key. And
     * it is [PostQuantum.LOST] only while a log holds an X-Wing key of this device: one that never
     * got that far gives way to a key without ([keysToPublish]).
     */
    suspend fun postQuantum(): PostQuantum {
        val ready = p.xwingReady()
        return lock.withLock {
            val k = keys
            when {
                ready -> if (k.bundle.pq && publishedEverywhere(k)) PostQuantum.ON else PostQuantum.STARTING
                heldToXWing(k) -> PostQuantum.LOST
                p.crypto.xwing == null -> PostQuantum.UNSUPPORTED
                else -> PostQuantum.FAILED
            }
        }
    }

    /**
     * Whether every later bundle of this device must have an X-Wing key (§4.4, §6.4): a circle's
     * verified log holds one of it, or may, where [k]'s bundle has one and this device doesn't hold
     * all it has verified of that log. Under [lock].
     */
    private fun heldToXWing(k: DeviceKeys): Boolean =
        views.values.any { v -> v.state.device(k.deviceId)?.pq == true || (k.bundle.pq && (v.state.seq < 0 || v.behind)) }

    /**
     * This device's keys as their bundle may leave it now (§4.4). Every way a bundle goes out asks
     * here first: the registration, `GENESIS`, the request to join a circle, and `UPDATE_KEY`. A
     * bundle made and stored by an earlier run says nothing about this one, after an update of the
     * system or of the app, so one with an X-Wing key goes out only while the platform passes the
     * self-test in this run and the key opens as read back from storage: whatever a log holds,
     * every other device seals to.
     *
     * An X-Wing key that may not go out and that no log holds gives way to new keys without one,
     * stored before they are used. The device is classical then, and says why ([postQuantum]).
     * Nothing is lost: at most the server has sealed a push to the old key, which is kept as any
     * retired key is. Where a log does hold one, no bundle without may follow it (§6.4), and
     * there is nothing to send: [PostQuantumLostException]. Under [lock].
     */
    internal suspend fun keysToPublish(): DeviceKeys {
        val k = keys
        val held = heldToXWing(k)
        if (if (k.bundle.pq) p.xwingReady() && opensOwnKey(k) else !held) return k
        if (held) throw PostQuantumLostException()
        val classical = k.withoutXWing(p, keyTime() ?: clock.now())
        storage.write(Names.DEVICE, classical.encode())
        keys = classical
        listener.failed("using the device's post-quantum key", ClientException("it failed the self-test before any log held it, so the device goes on without"))
        return classical
    }

    /** Whether this process has opened a fresh secret with [k]'s X-Wing key as read back from storage (§4.4), or can now. If not, X-Wing has failed for the run. Under [lock]. */
    private suspend fun opensOwnKey(k: DeviceKeys): Boolean {
        if (pqKeyChecked == k.keyId) return true
        val opens = keepsPqKey(p, storage, k)
        if (opens) pqKeyChecked = k.keyId else p.xwingFailed()
        return opens
    }

    /**
     * The self-test of §4.4 as a process starts, an iPhone's extension as much as the app, before
     * it seals or opens anything with X-Wing: the platform's known answer, and a fresh secret opened
     * with the key this device holds, which has just come from storage. A process that fails it goes
     * on opening and sealing with what it has, and publishes nothing ([keysToPublish]).
     */
    private suspend fun testXWing() {
        val k = keys
        if (!p.xwingReady() || !k.bundle.pq) return
        val key = k.encryptionPq
        if (key != null && XWingSelfTest.opens(p.crypto, k.bundle.pqPub.toByteArray(), key)) pqKeyChecked = k.keyId else p.xwingFailed()
    }

    /**
     * The time this device dates its keys and its `UPDATE_KEY` entries by (§4.5, §8.4): the
     * highest time held on the server's signature, or null until a signed time has been taken in
     * this process (one saved by an earlier process is as old as that process). Never trusted
     * time, which takes any later unsigned time, so a server could push it years ahead: a bundle
     * dated by that would start in the future, the device would take it for new and stop renewing
     * its keys, no honest log would take it until then, and retired keys marked by it would be
     * kept, X-Wing seeds and all, for years. An `UPDATE_KEY` dated by it would set the device's
     * `pq_at` ahead and stretch the day §7.6 gives its suite 0x0001 envelopes. Nor is any key held
     * back while trusted time runs ahead of this one: an unsigned time would then stop rotation,
     * and a phone gaining X-Wing would stay classical.
     */
    private fun keyTime(): ULong? = if (clock.hasSigned) clock.highest() else null

    /**
     * Whether every circle this device is in holds its current bundle, with an X-Wing key, in the
     * verified log; true for a device in no circle, which has nothing to wait for. A circle whose
     * log hasn't been verified yet, as one just added, doesn't. Under [lock].
     */
    private fun publishedEverywhere(k: DeviceKeys): Boolean =
        views.values.all { v -> v.state.seq >= 0 && (v.state.device(k.deviceId)?.let { it.pq && it.keyId == k.keyId } ?: true) }

    /**
     * Run at the end of each round of [renewKeys]. While the device's X-Wing key is missing from a
     * circle's log after a round, whether the server refused the `UPDATE_KEY` or took it and never
     * showed it, or the device passed the self-test and has made no X-Wing key yet, as while it
     * holds no signed time ([keyTime]), the first such round starts a day, kept in [Names.PQ_UNPUBLISHED]; when it is up
     * the listener hears of it once ([ClientListener.keyNotPublished]), and the record keeps that
     * across restarts. The key reaching every log clears the record, so the next stretch of
     * failing is told again. The day runs by this device's own clock, as for [notePq]: nobody
     * sets it, and a person who moves it only changes when they are told.
     */
    private suspend fun watchPublishing() {
        // A device that passed the self-test and is still classical after a round is waiting too:
        // its X-Wing key isn't even made yet. One that fails it publishes none, so it isn't the
        // server that keeps a key from the logs.
        val gaining = p.xwingReady()
        val tell = lock.withLock {
            val k = keys
            if (!gaining || (k.bundle.pq && publishedEverywhere(k))) {
                if (storage.read(Names.PQ_UNPUBLISHED) != null) storage.delete(Names.PQ_UNPUBLISHED)
                return@withLock false
            }
            dayUp(Names.PQ_UNPUBLISHED, PUBLISH_TELL_AFTER_MS)
        }
        if (!tell) return
        try {
            listener.keyNotPublished()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            listener.failed("telling the person the device's key isn't published", e)
        }
    }

    /**
     * Whether something that goes on failing has done so for [after] ms by this device's own clock,
     * and its person hasn't been told; if so, they count as told. The record [name] holds since when,
     * and that they were told; the first call starts it, and the caller deletes it once it no longer
     * fails. Under [lock].
     */
    private fun dayUp(name: String, after: ULong): Boolean {
        val now = clock.wallNow()
        var due = false
        storage.update(name) { stored ->
            val since = stored?.let { decodeFailing(it) }
            when {
                // The first failure, or a record that can't be read.
                since == null -> encodeFailing(now, told = false)
                // The device's clock was set back past the start: start again from here.
                since.at > now -> encodeFailing(now, since.told)
                since.told || now - since.at < after -> null
                else -> {
                    due = true
                    encodeFailing(since.at, told = true)
                }
            }
        }
        return due
    }

    private class Failing(val at: ULong, val told: Boolean)

    private fun encodeFailing(at: ULong, told: Boolean): ByteArray = encode {
        u64(at)
        flag(told)
    }

    private fun decodeFailing(raw: ByteArray): Failing? = attempt { readAll(raw) { Failing(u64(), flag()) } }.getOrNull()

    /**
     * Keeps this device's key bundle fresh (§4.5), and costs nothing when there's nothing to do:
     *
     * - once the bundle is a week old by the time held on the server's signature ([keyTime]), a
     *   new encryption key and a two-week bundle for it ([DeviceKeys.rotated]), stored before
     *   anything is sent; at once when the device has just become able to use X-Wing (§4.5), so
     *   that its bundle gets an X-Wing key; and at once when the bundle starts after that time,
     *   as one made from a server time pushed forward would;
     * - once the key has been in use for a week by this device's own clock too ([KeyAges]), so that
     *   a server that goes on signing the time of an earlier day can't keep one key in use;
     * - before a new X-Wing key is published, the last step of the self-test again, with the key
     *   as read back from storage (§4.4): if it doesn't open, the record goes back to what it was,
     *   and the device publishes no X-Wing key and says so ([postQuantum]);
     * - `UPDATE_KEY` with the current bundle in every circle whose log holds an older one of this
     *   device, so that senders wrap to the new key and the server seals pushes to it;
     * - each retired key kept while a log still holds it, then 32 days more by whichever of the
     *   two counts gets there first, then dropped;
     * - an X-Wing key that no log holds yet, on a device that no longer passes the self-test,
     *   replaced by keys without one ([keysToPublish]).
     *
     * [force] rotates now, for tests. The device's app calls this on its rounds; an extension
     * doesn't. A circle the append fails in is tried again next time, and its log keeps the old
     * key, which the device still holds. A round that is cancelled or can't store its keys leaves
     * nothing behind, and the next one tries again.
     */
    suspend fun renewKeys(force: Boolean = false): KeyRenewal {
        var lostNewKey = false
        val before = keys.keyId
        val dropped = lock.withLock {
            val inLogs = views.values.mapNotNull { it.state.device(keys.deviceId)?.keyId }.toSet()
            fun count() = KeyAges.count(storage, clock.wallNow(), keys.keyId, keys.retired.map { it.keyId }, inLogs)
            val counted = count()
            val now = keyTime() ?: return@withLock 0
            if (!heldToXWing(keys)) keysToPublish()
            val k = keys
            val age = if (now > k.bundle.notBefore) now - k.bundle.notBefore else 0UL
            var next = k
            // A bundle from a version without a feature this one has is replaced at once (§16.7),
            // and so is one without an X-Wing key on a device that has just passed the self-test
            // (§4.5): once it fails, a new key or the key as kept, it is classical for the run.
            val gainPq = !k.bundle.pq && p.xwingReady()
            val ahead = k.bundle.notBefore > now + KeyBundle.SKEW_MS
            val week = age >= ROTATE_EVERY_MS || (k.keyId == before && counted.inUseFor(ROTATE_EVERY_MS))
            if (force || ahead || week || k.bundle.features != DeviceKeys.FEATURES || gainPq) {
                try {
                    next = k.rotated(p, now)
                } catch (e: PostQuantumLostException) {
                    // Senders keep sealing to the bundle, so its key stays in use and can't be
                    // renewed (§4.4); the person sees why (postQuantum()).
                    listener.failed("making the device's next key bundle", e)
                }
            }
            val ranOut = counted.outOfUseFor(DeviceKeys.KEEP_RETIRED_MS)
            next = next.withRetired(inLogs, now, ranOut)
            if (next !== k) {
                // Stored first: a crash after an UPDATE_KEY must not lose the private key it names.
                storage.write(Names.DEVICE, next.encode())
                if (next.keyId != k.keyId && next.bundle.pq) {
                    val kept = try {
                        keepsPqKey(p, storage, next)
                    } catch (e: CancellationException) {
                        // Cancelled before the key was checked: the record goes back, so that no
                        // later start publishes a key nobody read back.
                        storage.write(Names.DEVICE, k.encode())
                        throw e
                    }
                    if (kept) {
                        pqKeyChecked = next.keyId
                    } else {
                        // A key this device can't read back would be lost with the next start, and
                        // with it whatever is sealed to it (§4.4). It was never published, so the
                        // keys go back to what they were, and are renewed next time without X-Wing,
                        // or not at all if a log holds an X-Wing key of this device already. The
                        // record is put back before anything else can suspend.
                        p.xwingFailed()
                        lostNewKey = true
                        next = k.withRetired(inLogs, now, ranOut)
                        storage.write(Names.DEVICE, next.encode())
                    }
                }
                keys = next
            }
            // A new key's time starts now, not with the next round.
            if (keys.keyId != before) count()
            k.retired.size + (if (next.keyId != k.keyId) 1 else 0) - next.retired.size
        }
        if (lostNewKey) listener.failed("keeping the device's new post-quantum key", ClientException("the key didn't open as read back"))
        var published = 0
        for (id in circles()) {
            val due = lock.withLock {
                val stale = views[id]?.state?.device(keys.deviceId)?.let { it.keyId != keys.keyId } ?: false
                val failedAt = publishFailedAt[id]
                // Nothing is dated before a signed time ([keyTime]); the next round, after a login, publishes.
                stale && keyTime() != null && (force || failedAt == null || monotonicMillis() - failedAt >= PUBLISH_RETRY_MS)
            }
            if (!due) continue
            val ok = attempt {
                appendEntry(id) { state, _ ->
                    // Dated as the bundle is: this entry's created_at becomes the device's pq_at
                    // when it is its first with an X-Wing key (§6.4, §7.6).
                    val at = keyTime() ?: throw ClientException("no time held on the server's signature yet")
                    val header = EntryHeader(
                        Protocol.VERSION, Protocol.SUITE, EntryType.UPDATE_KEY.code, id, (state.seq + 1).toULong(), state.head,
                        at, keys.deviceId, state.epoch,
                    )
                    LogEntry.build(p, keys.signing, header, Body.UpdateKey(keysToPublish().bundle).encode())
                }
            }
            lock.withLock { if (ok.isSuccess) publishFailedAt.remove(id) else publishFailedAt[id] = monotonicMillis() }
            ok.exceptionOrNull()?.let { listener.failed("publishing the device's new key", it) }
            if (ok.isSuccess) published++
        }
        watchPublishing()
        return KeyRenewal(keys.keyId != before, published, dropped)
    }

    /**
     * The self-test's last step on the X-Wing key of a phone just linked, as it keeps it (§4.4).
     * Its bundle travelled before it had a certificate to keep its keys under (§10.2), so this
     * comes once they are stored: a key that doesn't open as read back means the
     * phone has lost support from the start, and says so ([postQuantum]).
     */
    internal suspend fun checkKeptPqKey() {
        if (lock.withLock { !keys.bundle.pq || opensOwnKey(keys) }) return
        listener.failed("keeping the device's post-quantum key", PostQuantumLostException())
    }

    /** The key ID of the X-Wing key this process last read back from storage and opened with (§4.4). Under [lock]. */
    private var pqKeyChecked: Bytes? = null

    /** When publishing a bundle last failed in each circle, on the monotonic clock: tried again after [PUBLISH_RETRY_MS]. Under [lock]. */
    private val publishFailedAt = HashMap<Bytes, Long>()

    // ---- sending ----

    /**
     * Seals [payload] (§7.3) and uploads it: to every other receiving device of the circle, or, for
     * a direct envelope, to the devices in [to]. [wake] asks the server to wake recipients that have
     * no stream open (§14.3). When the server says the envelope was built on an old view of the
     * log, the device catches up and builds it again, once. What became of it, or null when the
     * circle had no one else to send to. A circle envelope that went up is then told to the
     * listener ([ClientListener.uploaded]). After a failure, [mayHaveArrived] says whether the
     * family can have it all the same.
     *
     * The server wakes no one for this device past a number of times an hour (API.md §3). The
     * envelope then goes without ([Sent.woke]), rather than not at all, and so does one of a kind
     * that can wait while the hour's last wake-ups are kept for what can't ([SendLimits]).
     *
     * The server keeps the envelope for [ttlS] seconds. Left out, that is what every other
     * envelope like it lives, so that it doesn't tell the server what this one carries: two weeks
     * for one that wakes phones with a notification, a day for any other (§7.5).
     *
     * A direct envelope may instead name one presence device alone (§1.3), with a `ttl_s` of
     * [Envelopes.PRESENCE_TTL_S] and no wake-up (§7.5).
     *
     * [still] is asked as the envelope is about to be sealed, and nothing goes once it says no, as
     * for an update of an SOS that has ended: envelopes are numbered in the order they are sealed,
     * and receivers go by it (§7.6).
     */
    suspend fun send(
        circleId: Bytes,
        payload: Json.Obj,
        to: Collection<Bytes>? = null,
        wake: Wake? = null,
        ttlS: Long = if (wake == Wake.NOTIFY) WAKING_TTL_S else DEFAULT_TTL_S,
        still: () -> Boolean = { true },
    ): Sent? {
        require(wake != Wake.LOCATE || to != null) { "locate is for direct envelopes" }
        var again = true
        while (true) {
            val sealed = lock.withLock { if (still()) seal(circleId, payload, to, ttlS, wake) else null } ?: return null
            val sent = try {
                uploadWaking(circleId, sealed, wake, SendLimits.urgent(payload))
            } catch (e: ApiException) {
                if (!again || e.reason !in RESEAL) throw e
                again = false
                sync(circleId)
                continue
            }
            if (to == null) {
                try {
                    listener.uploaded(circleId)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    listener.failed("sending what goes with an upload", e)
                }
            }
            if (wake != null && !sent.woke) listener.unwoken(circleId)
            return sent
        }
    }

    /** An envelope ready to go, and whether it counts towards the device's uploads: those to a presence device have a limit of their own (API.md §3). */
    private class Sealed(val raw: ByteArray, val counts: Boolean)

    private suspend fun seal(circleId: Bytes, payload: Json.Obj, to: Collection<Bytes>?, ttlS: Long, wake: Wake?): Sealed? {
        val v = views[circleId] ?: notMember()
        if (v.state.device(keys.deviceId) == null) throw ClientException("this device is no longer in the circle")
        checkCanSend(circleId)
        if (!goesWhileWaiting(payload.string("t"))) checkConfirmed(circleId)
        val presence = to?.singleOrNull()?.let { v.state.device(it) }?.takeIf { it.kind.isPresence }
        val recipients = if (to == null) {
            Envelopes.circleRecipients(v.state, keys.deviceId)
        } else if (presence != null) {
            // One install, in the one shape a server takes for it (§7.5).
            if (!keys.kind.isPhoneOrTablet) throw ClientException("only a phone or tablet sends to a Home Assistant install")
            if (ttlS != Envelopes.PRESENCE_TTL_S || wake != null) throw ClientException("an envelope to a Home Assistant install lives a day and wakes nothing")
            listOf(presence)
        } else {
            val named = to.toSet()
            v.state.receivingDevices().filter { it.id in named }.also {
                if (it.size != named.size) throw ClientException("a device named isn't a receiving device of the circle")
            }
        }
        if (recipients.isEmpty()) return null
        val kind = if (to == null) EnvelopeHeader.CIRCLE else EnvelopeHeader.DIRECT
        val header = EnvelopeHeader(kind, circleId, keys.deviceId, nextSeq(circleId), clock.now(), ttlS, v.state.head)
        // The suite of each body follows from the bundles in this device's verified log (§4.6).
        val senderPq = v.state.device(keys.deviceId)?.pq == true
        return Sealed(Envelope.seal(p, keys.signing, header, recipients, withStateHash(payload, v.state).encode(), senderPq), counts = presence == null)
    }

    /**
     * A heartbeat carries the state hash at the head its envelope names (§6.9), so it is added
     * here, under the lock, from the same state. None while the private state is frozen.
     */
    private suspend fun withStateHash(payload: Json.Obj, state: CircleState): Json.Obj {
        if (payload.string("t") != "hb" || "sh" in payload.fields) return payload
        val sh = state.stateHash(p) ?: return payload
        return Json.Obj(payload.fields + ("sh" to Json.Str(Base64Url.encode(sh.toByteArray()))))
    }

    /**
     * Whether [payload], a heartbeat sent at [head], carries a state hash other than this device's
     * own at that head. Only compared at the head this device is at now; an older head would need
     * the log replayed, and heads rarely move between heartbeats.
     */
    private suspend fun stateDiffers(circleId: Bytes, head: Bytes, payload: Json.Obj): Boolean {
        if (payload.string("t") != "hb") return false
        val theirs = payload.string("sh")?.let { Base64Url.decode(it) } ?: return false
        val mine = lock.withLock {
            val st = views[circleId]?.state ?: return false
            if (st.head != head) return false
            st.stateHash(p) ?: return false
        }
        return !mine.toByteArray().contentEquals(theirs)
    }

    /**
     * The next envelope sequence number in [circleId], stored as used before it is (§7.1). Through
     * [Storage.next], so that an iPhone's app extensions, which send as the same device, never
     * take a number the app took. A device that counted over all its circles before goes on in each
     * from the number it had reached, so that none is used twice.
     */
    private fun nextSeq(circleId: Bytes): ULong =
        storage.next(Names.seq(circleId), storage.read(Names.SEQ)?.let { raw -> readAll(raw) { u64() } } ?: 1UL)

    /**
     * [upload], with the wake-up while the server has one left for this device. Once it hasn't, it
     * refuses the whole upload and keeps nothing (API.md §3), so the same bytes go once more
     * without: phones that have no stream open see the message when they next connect.
     */
    private suspend fun uploadWaking(circleId: Bytes, e: Sealed, wake: Wake?, urgent: Boolean): Sent {
        if (wake != Wake.NOTIFY) return Sent(upload(circleId, e, wake), woke = wake != null)
        var refused: ApiException? = null
        if (lock.withLock { limits.mayWake(urgent) }) {
            try {
                return Sent(upload(circleId, e, wake), woke = true)
            } catch (x: ApiException) {
                // It doesn't say which limit it was. If it was the one for uploads, the next is refused as well,
                // and isn't tried when the device knows already.
                if (x.status != 429 || lock.withLock { limits.held() }) throw x
                refused = x
            }
        }
        val at = try {
            upload(circleId, e, null)
        } catch (x: Exception) {
            refused?.let { x.addSuppressed(it) }
            throw x
        }
        refused?.let { x -> lock.withLock { limits.wakesRefused(x.retryAfterS) } }
        return Sent(at, woke = false)
    }

    /**
     * Uploads on the stream where the server takes that (`stream_post`), otherwise by HTTP. When
     * both fail, the first failure is in the second, for [mayHaveArrived].
     */
    private suspend fun upload(circleId: Bytes, e: Sealed, wake: Wake?): ULong {
        val raw = e.raw
        suspend fun count() {
            if (e.counts) lock.withLock { limits.uploading(wake == Wake.NOTIFY) }
        }
        var earlier: Exception? = null
        val conn = connection
        // Not from the coroutine that reads the stream, as when a listener sends while handling a
        // message: the answer would wait behind it, and the upload with it, until it timed out.
        if (conn != null && "stream_post" in features && currentCoroutineContext()[StreamReader.Key] == null) {
            count()
            try {
                return conn.post(raw, wake)
            } catch (x: TransportException) {
                // the stream went away or didn't answer: the same bytes by HTTP, which is safe (API.md §1)
                earlier = x
            } catch (x: WebSocketClosed) {
                earlier = x
            } catch (x: ApiException) {
                if (e.counts && wake == null) held(x)
                throw x
            }
        }
        count()
        try {
            return authed { api.post(circleId, raw, wake) }
        } catch (x: Exception) {
            earlier?.let { x.addSuppressed(it) }
            if (x is ApiException && e.counts && wake == null) held(x)
            throw x
        }
    }

    /** Notes that the server took no upload of this device, if that is what [x] says: its positions wait as long as the server said. */
    private suspend fun held(x: ApiException) {
        if (x.status == 429) lock.withLock { limits.uploadsRefused(x.retryAfterS) }
    }

    /** What this device has used of the server's limits. Under [lock]. */
    private val limits = SendLimits(storage) { clock.now() }

    /** When the server wakes phones for this device again, by trusted time, while it refuses to; null if it doesn't. */
    suspend fun wakesFrom(): ULong? = lock.withLock { limits.wakesFrom() }

    /** How far apart, in milliseconds, this device's positions should go now, during an [sos] or not: 0 for as they come, null for none. */
    suspend fun positionsEvery(sos: Boolean): Long? = lock.withLock { limits.positionsEvery(sos) }

    // ---- receiving ----

    /**
     * Fetches and handles every record the inbox holds past the device's cursor (API.md §7), and
     * moves the cursor on; then those kept from before that are due. How many records there were.
     */
    suspend fun fetchInbox(): Int = fetchRecords().also { retryPending() }

    private suspend fun fetchRecords(): Int {
        var count = 0
        repeat(MAX_LIST_PAGES) {
            val since = lock.withLock { cursor }
            val page = authed { api.inbox(since) }
            withContext(Backlog) {
                for (record in page.records) {
                    receiveSafely(record)
                    count++
                }
            }
            page.cursor?.let { saveCursor(it) }
            if (!page.more || page.records.isEmpty() || page.cursor == since) {
                listener.caughtUp()
                return count
            }
        }
        return count // the rest comes with the next fetch
    }

    /**
     * Handles a push that came by a route other than the stream (PROTOCOL.md §14.2): Apple, the
     * relay or a UnifiedPush distributor. It opens with the device's keys only if the server
     * signed it for this device within 10 minutes of trusted time, and then counts as the stream's
     * pushes do: a silence alert for the listener, records handled as if fetched, or the inbox
     * fetched for a wake-up. A push that doesn't check out is dropped without a word to anyone but
     * the listener's log. What became of it.
     *
     * One the server did sign, but at another time than now, may mean that this device's clock is
     * off: a process that a push started hasn't heard the server yet, and goes by the wall clock.
     * So the device logs in for the server's signed time and judges the push again. One that is
     * still out counts as a wake-up ([PushReceipt.Late]): the inbox is fetched, whose records are
     * each judged on their own, and the push's own body isn't used.
     */
    suspend fun pushed(sealed: ByteArray): PushReceipt {
        suspend fun judge() = Pushes.open(p, sealed, keys.deviceId, keys.hpkeKeys, serverKey, clock.now())
        fun badTime(r: PushReceipt) = r is PushReceipt.Dropped && r.reason == PushReceipt.Drop.BAD_TIME
        var receipt = judge()
        if (badTime(receipt) && clock.askForSignedUnlessRecent()) {
            loginForTime()
            receipt = judge()
        }
        if (badTime(receipt)) {
            fetchInbox()
            return PushReceipt.Late
        }
        handle(receipt)
        return receipt
    }

    /** What a push asks once it has opened, or the listener told why it was dropped. */
    internal suspend fun handle(receipt: PushReceipt) {
        when (receipt) {
            is PushReceipt.Dropped -> listener.pushDropped(receipt.reason)
            is PushReceipt.Late -> {} // [pushed] has fetched the inbox
            is PushReceipt.Opened -> when (val m = receipt.message) {
                is PushMessage.Silence -> listener.silence(SilenceAlert(m.circleId, m.watchedDevice, m.lastSeenAt, m.sentAt))
                is PushMessage.Records -> for (rec in m.records) receiveSafely(encode {
                    u64(rec.receivedAt)
                    bytes(rec.envelope)
                })
                is PushMessage.Wake -> fetchInbox()
            }
        }
    }

    /**
     * [receive], with what goes wrong reported rather than thrown, so that one bad record doesn't
     * stop the rest. [NotKeptException] is thrown all the same: then the server must give the
     * record again, so the cursor may not move past it.
     */
    internal suspend fun receiveSafely(record: ByteArray) {
        attempt { receive(record) }.exceptionOrNull()?.let {
            if (it is NotKeptException) throw it
            listener.failed("opening a record", it)
        }
        if (recordsReady) retryPending()
    }

    /**
     * Handles one delivery record, `u64 received_at ‖ copy` (API.md §7), from the inbox, the
     * stream or a push: opens it as §7.6 requires, after catching up the log if the envelope names
     * a head or a sender the device doesn't know yet, and acts on what it carries.
     *
     * The server gives a record once, so one that can't be handled now is kept, and tried again
     * ([retryPending]): when its log can't be fetched, when it waits for a secret, and when acting
     * on it fails. Its pair joins the replay record once it was acted on, and not before. It is
     * then handed to the listener once, by whichever process of the device gets to it; a process
     * stopped in the middle leaves it to be handed over again, perhaps for the second time.
     */
    suspend fun receive(record: ByteArray) {
        if (record.size < 8) return listener.refused(null, Reason.MALFORMED)
        val h = try {
            Envelope.headerOf(record.copyOfRange(8, record.size))
        } catch (e: ProtocolException) {
            return listener.refused(null, e.reason)
        }
        val key = h.circleId to h.sentAs
        var kept: PendingRecord? = null
        val mine = lock.withLock {
            kept = if (h.circleId in views) pending.find(h.circleId, h.sentAs) else null
            // One that failed waits for its turn, however often the server gives it again, and one
            // in another process's hands is that one's.
            val waits = kept?.let { it.why == Why.HAND_OVER && pending.dueIn(it, clock.wallNow()) != 0L } == true
            !waits && handling.add(key)
        }
        if (!mine) return retryLater()
        try {
            handle(h, record, kept)
        } catch (e: CancellationException) {
            throw e
        } catch (e: NotKeptException) {
            throw e
        } catch (e: Exception) {
            keep(h, record, if (e is NoLogException) Why.LOG else Why.HAND_OVER)
            retryLater()
            throw if (e is NoLogException) e.why else e
        } finally {
            withContext(NonCancellable) { lock.withLock { handling.remove(key) } }
        }
    }

    /** Envelopes being handled in this process now, which no second copy of theirs joins. Under [lock]. */
    private val handling = HashSet<Pair<Bytes, SentAs>>()

    /** [record], whose envelope's header is [h], which the log it needs couldn't be fetched for. */
    private class NoLogException(val why: Throwable) : Exception(why)

    /** Opens and acts on [record], as it was [kept] if it was. */
    private suspend fun handle(h: EnvelopeHeader, record: ByteArray, kept: PendingRecord?) {
        val circleId = h.circleId
        val receivedAt = readAll(record.copyOf(8)) { u64() }
        val raw = record.copyOfRange(8, record.size)
        // One that waited for the log, which was fetched since: what it lacks the server doesn't serve.
        var fetched = kept?.why == Why.LOG && kept.ready
        suspend fun fetch() {
            fetched = true
            attempt { ifHeld(circleId) { fetchLog(circleId) } }.exceptionOrNull()?.let { throw NoLogException(it) }
        }
        val held = heldSeq(circleId) ?: return listener.refused(circleId, Reason.WRONG_CIRCLE)
        if (held < 0 && !fetched) fetch() // a circle being joined: its log comes first
        var receipt = open(h, record, raw, kept) ?: return listener.refused(circleId, Reason.WRONG_CIRCLE)
        if (receipt is Receipt.Refused && receipt.reason in RESYNC && !fetched) {
            fetch()
            receipt = open(h, record, raw, kept) ?: return listener.refused(circleId, Reason.WRONG_CIRCLE)
        }
        when (receipt) {
            is Receipt.Refused -> {
                // Still unknown after fetching all the server offers, from a sender whose
                // signature verified (§7.6 steps 5 and 6 come before 7): a fork (§7.7).
                if (receipt.reason == Reason.UNKNOWN_LOG_HEAD) markForked(circleId, h.sender, h.logHead)
                if (kept?.record?.contentEquals(record) == true) lock.withLock { if (circleId in views) pending.drop(circleId, h.sentAs) }
                listener.refused(circleId, receipt.reason, receipt.sender)
                val sender = receipt.sender
                val seq = receipt.against
                if (sender != null && seq != null) listener.unreadable(circleId, sender, seq)
            }
            is Receipt.Held -> {} // [open] kept it
            is Receipt.Accepted -> handOver(receipt, record, receivedAt)
        }
    }

    /**
     * §7.6 for one envelope of a circle the device is in, but for the replay record, which it joins
     * once it was acted on; null for any other circle. One whose payload has to wait for a secret
     * is kept.
     */
    private suspend fun open(h: EnvelopeHeader, record: ByteArray, raw: ByteArray, kept: PendingRecord?): Receipt? = lock.withLock {
        val v = views[h.circleId] ?: return null
        v.replay.write(storage, Names.replay(v.id)) // what couldn't be written before, as on a full disk
        val asked = object : ReplayRecord {
            override fun contains(sender: Bytes, seq: ULong): Boolean = v.replay.contains(sender, seq)

            override fun add(sender: Bytes, seq: ULong, sentAt: ULong) {}
        }
        val receipt = Envelopes.open(p, raw, v.state, keys.deviceId, keys.hpkeKeys, asked, clock.now(), clock.highest(), ownClock(v, kept?.passedAt))
        if (receipt is Receipt.Held) keepLocked(h, record, Why.HELD, tried = false, passedAt = clock.wallNow())
        receipt
    }

    /**
     * Acts on an envelope that passed every check, and hands it to the listener, unless another
     * process of this device did, or is about to: on an iPhone the app and its push extensions
     * often get the same one at the same moment.
     */
    private suspend fun handOver(receipt: Receipt.Accepted, record: ByteArray, receivedAt: ULong) {
        val h = receipt.envelope.header
        val circleId = h.circleId
        val t = receipt.payload.string("t")
        if (t == "ik" && vault === IdentityVault.IN_THE_APP) return keep(h, record, Why.APP, tried = false, passedAt = clock.wallNow())
        val taken = lock.withLock {
            val v = views[circleId] ?: return
            attempt { pending.take(circleId, h.sentAs, record, clock.wallNow(), v.replay) }.getOrElse { throw NotKeptException(it) }
        }
        when (taken) {
            Taken.SEEN -> return listener.refused(circleId, Reason.REPLAY, receipt.sender)
            Taken.ELSEWHERE -> return retryLater()
            Taken.MINE -> {}
        }
        try {
            if (receipt.downgradedFor.isNotEmpty()) listener.downgraded(circleId, receipt.sender, receipt.downgradedFor)
            if (receipt.unheard.isNotEmpty()) tellUnheard(circleId, receipt)
            if (receipt.leftOut.isNotEmpty()) listener.leftOut(circleId, receipt.sender, receipt.leftOut)
            if (t == "welcome" || t == "refresh") {
                attempt { takeEpochSecrets(circleId, receipt.payload) }.exceptionOrNull()?.let { throw NoLogException(it) }
            }
            if (t == "refresh") lock.withLock { refreshHeardAt[circleId] = monotonicMillis() }
            if (t == "refresh_req") answerRefreshSoon(circleId, receipt.payload)
            if (t == "ik") takeIdentity(receipt.payload)
            if (stateDiffers(circleId, h.logHead, receipt.payload)) listener.stateDiffers(circleId, receipt.sender)
            listener.delivered(Delivery(circleId, receipt.sender, h.kind, receipt.payload, h.sentAt, h.seq, receivedAt, clock.now()))
        } catch (e: CancellationException) {
            // Stopped halfway, which is no failure: it is due at once.
            keep(h, record, Why.HAND_OVER, tried = false)
            throw e
        }
        withContext(NonCancellable) {
            lock.withLock {
                val v = views[circleId] ?: return@withLock
                attempt { pending.done(circleId, h, v.replay) }.exceptionOrNull()?.let { throw NotKeptException(it) }
            }
        }
        // Whom a phone recovered with a kit still waits for (§10.4). The message itself is dealt with.
        attempt {
            heardFrom(circleId, receipt.sender, t, h.logHead)?.let { listener.confirmed(circleId, over = it.over) }
        }.exceptionOrNull()?.let { listener.failed("counting who has confirmed this phone", it) }
    }

    /** Tells the app whose device sent [receipt]'s envelope by an old log, and what that means for who gets it. */
    private suspend fun tellUnheard(circleId: Bytes, receipt: Receipt.Accepted) {
        val (entries, state) = lock.withLock { views[circleId]?.let { it.entries.toList() to it.state.copy() } } ?: return
        val named = receipt.envelope.recipients.map { it.id }.toSet()
        listener.unheard(
            circleId, receipt.sender,
            goes = formerDevices(p, entries, named.filter { state.device(it) == null }.toSet()),
            misses = Envelopes.circleRecipients(state, receipt.sender.id).filter { it.id !in named && it.id != keys.deviceId },
        )
    }

    // ---- what is kept to be tried again (§7.6) ----

    /** Whether records are due that waited for a log or a secret which has come since. */
    @Volatile
    private var recordsReady = false

    /** Which of the timers of [retryLater] counts, and when it is up by the wall clock. Under [lock]. */
    private var retryTurn = 0
    private var retryAt: ULong? = null

    /** Keeps [record] to be tried again. [NotKeptException] if it can't be, and wasn't before. */
    private suspend fun keep(h: EnvelopeHeader, record: ByteArray, why: Why, tried: Boolean = true, passedAt: ULong? = null) = withContext(NonCancellable) {
        lock.withLock { keepLocked(h, record, why, tried, passedAt) }
    }

    /** [keep], under [lock]. */
    private suspend fun keepLocked(h: EnvelopeHeader, record: ByteArray, why: Why, tried: Boolean = true, passedAt: ULong? = null) {
        if (h.circleId !in views) return
        val dropped = attempt { pending.keep(h.circleId, h.sentAs, record, why, clock.wallNow(), tried, passedAt) }.getOrElse { e ->
            // As when the disk is full. What is on it already stays, and is tried again from there.
            if (attempt { pending.find(h.circleId, h.sentAs) }.getOrNull() == null) throw NotKeptException(e)
            0
        }
        if (dropped > 0) listener.failed("keeping records", ClientException("$dropped of a circle's records had to go: there are too many"))
    }

    /**
     * What some of [v]'s records waited for has come: a log for those [fetched] picks, and, once
     * the private state isn't frozen, a secret for those held. Under [lock].
     */
    private fun pendingReady(v: CircleView, fetched: (PendingRecord) -> Boolean = { false }) {
        val open = v.state.privateUnknownFrom == null
        if (pending.ready(v.id) { it.why == Why.LOG && fetched(it) || it.why == Why.HELD && open }) recordsReady = true
    }

    /**
     * Tries the records again that are due: those whose log or secret has come, and those that
     * have waited long enough since they failed. Those of one circle that wait for its log need
     * one fetch between them, and another circle's never wait for it.
     */
    internal suspend fun retryPending() {
        recordsReady = false
        for (id in circles()) {
            suspend fun due(): List<PendingRecord> = lock.withLock {
                if (id !in views) return@withLock emptyList()
                val now = clock.wallNow()
                pending.of(id).filter { pending.dueIn(it, now) == 0L && (id to it.sentAs) !in handling }
            }
            if (due().any { it.why == Why.LOG && !it.ready }) {
                attempt { ifHeld(id) { fetchLog(id) } }.exceptionOrNull()?.let {
                    lock.withLock { if (id in views) attempt { pending.logFailed(id, clock.wallNow()) } }
                    listener.failed("catching up a circle's log", it)
                }
            }
            for (k in due()) attempt { receive(k.record) }.exceptionOrNull()?.let { listener.failed("opening a record again", it) }
        }
        retryLater()
    }

    /** [retryPending], on a coroutine of its own. */
    private fun retrySoon() {
        background.launch { attempt { retryPending() }.exceptionOrNull()?.let { listener.failed("opening records again", it) } }
    }

    /** Has [retryPending] run when the next record is due, while this process lives. */
    private suspend fun retryLater() {
        val (turn, wait) = lock.withLock {
            val now = clock.wallNow()
            val next = views.keys.mapNotNull { id -> pending.of(id).filter { (id to it.sentAs) !in handling }.mapNotNull { pending.dueIn(it, now) }.minOrNull() }.minOrNull() ?: return
            val wait = next.coerceAtLeast(RETRY_SOONEST_MS)
            // One that is up no later is set already, unless the clock was set back since.
            retryAt?.let { if (it <= now + wait.toULong() && it > now) return }
            retryAt = now + wait.toULong()
            ++retryTurn to wait
        }
        background.launch {
            delay(wait)
            lock.withLock {
                if (turn != retryTurn) return@launch
                retryAt = null
            }
            retrySoon()
        }
    }

    private suspend fun takeEpochSecrets(circleId: Bytes, payload: Json.Obj) {
        repeat(2) { round ->
            val got = lock.withLock { views[circleId]?.let { EpochSecrets.from(p, it.state, payload) } } ?: return
            when (got) {
                is EpochSecrets.Received.HeadUnknown -> if (round == 0) sync(circleId) else return
                is EpochSecrets.Received.Secrets -> {
                    takeSecrets(circleId, got.byEpoch)
                    return
                }
            }
        }
    }

    // ---- refresh (§8.5) ----

    /** Work done after a random wait so that one device does it, not all: answers to `refresh_req`, and objects put back. */
    internal val background = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** When this device last asked each circle for secrets, and last heard a `refresh` in it, on the monotonic clock. Under [lock]. */
    private val refreshAskedAt = HashMap<Bytes, Long>()
    private val refreshHeardAt = HashMap<Bytes, Long>()

    /** The longest a phone or tablet waits before it answers a `refresh_req` (§8.5). */
    internal var refreshWithinMs = REFRESH_WITHIN_MS

    /**
     * Asks [circleId] for the epoch secrets this device lacks (§8.5): those the log commits to that
     * it doesn't hold, as when a wrap didn't open, at most 256 at a time and at most every
     * [REFRESH_ASK_EVERY_MS]. A device still waiting for its welcome shouldn't ask. The epochs it
     * asked for, or none.
     */
    suspend fun askForMissingSecrets(circleId: Bytes): List<Long> {
        val missing = lock.withLock {
            val v = views[circleId] ?: return emptyList()
            if (v.state.device(keys.deviceId) == null) return emptyList()
            val missing = v.state.commits.keys.filter { it !in v.secrets }.sorted().take(Payloads.MAX_EPOCHS)
            val askedAt = refreshAskedAt[circleId]
            if (missing.isEmpty() || askedAt != null && monotonicMillis() - askedAt < REFRESH_ASK_EVERY_MS) return emptyList()
            refreshAskedAt[circleId] = monotonicMillis()
            missing
        }
        send(circleId, Payloads.refreshRequest(missing))
        return missing
    }

    /**
     * A device asked [circleId] for secrets: a phone or tablet that holds any of them answers with
     * a `refresh` after a random wait of up to [refreshWithinMs], unless another device's `refresh`
     * arrives first (§8.5). Every member's device is entitled to every epoch secret, so the answer
     * goes to the whole circle, and discloses nothing.
     */
    private fun answerRefreshSoon(circleId: Bytes, request: Json.Obj) {
        if (keys.kind != DeviceKind.PHONE && keys.kind != DeviceKind.TABLET) return
        val asked = (request.fields["epochs"] as? Json.Arr)?.items?.mapNotNull { (it as? Json.Num)?.value?.takeIf { e -> e >= 0 } } ?: return
        if (asked.isEmpty()) return
        val heard = monotonicMillis()
        val wait = Random.nextLong(refreshWithinMs + 1)
        background.launch {
            delay(wait)
            val answer = lock.withLock {
                if ((refreshHeardAt[circleId] ?: Long.MIN_VALUE) >= heard) return@launch
                val v = views[circleId] ?: return@launch
                if (v.state.device(keys.deviceId) == null) return@launch
                Payloads.refresh(v.secrets, asked, v.state.head)
            } ?: return@launch
            attempt { send(circleId, answer) }.exceptionOrNull()?.let { listener.failed("answering a refresh_req", it) }
        }
    }

    internal suspend fun saveCursor(value: String) = lock.withLock {
        cursor = value
        storage.write(Names.CURSOR, value.encodeToByteArray())
    }

    /** Forgets the inbox cursor, for a server that no longer knows it; the replay record catches what comes again. */
    internal suspend fun dropCursor() = lock.withLock {
        cursor = null
        storage.delete(Names.CURSOR)
    }

    internal suspend fun cursor(): String? = lock.withLock { cursor }

    /** The `seq` this device holds of [circleId]'s log, or null if it isn't a member. */
    internal suspend fun heldSeq(circleId: Bytes): Long? = lock.withLock { views[circleId]?.state?.seq }

    /** Keeps the latest server time, the highest time and the signed clock for the next run (§8.4), at most once a minute. */
    internal suspend fun saveClock() {
        val now = monotonicMillis()
        if (clockSavedAt != Long.MIN_VALUE && now - clockSavedAt < CLOCK_SAVE_MS) return
        clockSavedAt = now
        lock.withLock { writeClock() }
    }

    /**
     * Writes the clock's times, keeping the later highest time of this process and of any other
     * that wrote since (an iPhone's extensions), and takes that one in.
     */
    private fun writeClock() {
        storage.update(Names.CLOCK) { raw ->
            val before = raw?.let { readClock(it) }
            before?.let { clock.raiseHighest(it.highest) }
            encode {
                u64(clock.lastServerTime)
                u64(clock.highestToSave())
                u64(clock.signedToSave() ?: before?.signed ?: 0UL)
            }
        }
    }

    // ---- the stream ----

    /**
     * Keeps the stream open (API.md §7) until cancelled: records as they arrive, log heads, silence
     * alerts, events and the server's time, and uploads where the server takes them on the stream.
     * Reconnects with backoff from 1 second to 5 minutes, with jitter, and logs in again when the
     * session ends. Returns the close code that stopped it for good: 4409 when another connection
     * of this device replaced it, 4426 when the server needs a newer app.
     */
    suspend fun runStream(pingIntervalMs: Long = DEFAULT_PING_MS): Int = StreamRunner(this, pingIntervalMs).run()

    /** Opens one stream connection from the device's cursor. */
    internal suspend fun openStream(pingIntervalMs: Long): WebSocket {
        val before = api.token
        if (before == null || sessionEnding()) renew(before)
        val token = api.token ?: throw ClientException("no session")
        streamSession = token
        val since = cursor()
        val url = "wss://" + serverUrl.removePrefix("https://") + "/v1/stream" + (since?.let { "?since=" + percentEncode(it) } ?: "")
        val headers = mapOf("Authorization" to "Bearer " + Base64Url.encode(token), "Kinfold-Api" to ServerApi.API_REVISION)
        return transport.connect(url, headers, pingIntervalMs)
    }

    // ---- push and watches ----

    /** Whether the server took this device's push registration, and so can wake it while it has no stream. */
    suspend fun pushRegistered(): Boolean = lock.withLock { storage.read(Names.PUSH) != null }

    /** Replaces this device's push registration (API.md §12), and keeps it to put again after every login. */
    suspend fun registerPush(registration: Json.Obj) {
        authed { api.putPush(registration) }
        lock.withLock { storage.write(Names.PUSH, registration.encode()) }
    }

    suspend fun removePush() {
        authed { api.deletePush() }
        lock.withLock { storage.delete(Names.PUSH) }
    }

    /** The grants this account registered as a watcher, kept to put again after every login. */
    internal fun watchedGrants(): List<WatchGrant> = decodeGrants(storage.read(Names.WATCHING))

    /** Keeps [grant] in place of any older grant for the same circle and device. */
    internal fun keepGrant(grant: WatchGrant) = changeGrants(grant.circleId, grant.watchedDevice, grant)

    internal fun forgetGrant(circleId: Bytes, watchedDevice: Bytes) = changeGrants(circleId, watchedDevice, null)

    private fun changeGrants(circleId: Bytes, watchedDevice: Bytes, now: WatchGrant?) = storage.update(Names.WATCHING) { raw ->
        val others = decodeGrants(raw).filterNot { it.circleId == circleId && it.watchedDevice == watchedDevice }
        frames(*(others + listOfNotNull(now)).map { it.encode() }.toTypedArray())
    }

    private fun decodeGrants(raw: ByteArray?): List<WatchGrant> = raw?.let { framesLenient(it) }.orEmpty().mapNotNull { attempt { WatchGrant.parse(it) }.getOrNull() }

    // ---- storage of pending invites, for Rendezvous.kt ----

    /** Keeps [next] as this device's keys, stored first. Under [lock]. */
    internal fun replaceKeys(next: DeviceKeys) {
        storage.write(Names.DEVICE, next.encode())
        keys = next
    }

    /** What seals the identity key (§4.1). */
    internal val vault: IdentityVault get() = storage.identityVault

    /**
     * The identity key's seed of a device made in this run to join a family, so that agreeing to
     * join, a moment later, doesn't ask the person again: in memory only, and dropped once the
     * join request is signed ([withIdentityKey]).
     */
    @Volatile
    internal var freshIdentity: ByteArray? = null

    internal fun storageRead(name: String): ByteArray? = storage.read(name)

    internal fun storageWrite(name: String, data: ByteArray) = storage.write(name, data)

    internal fun storageUpdate(name: String, change: (ByteArray?) -> ByteArray?) = storage.update(name, change)

    internal fun storageDelete(name: String) = storage.delete(name)

    internal fun storageAppend(name: String, data: ByteArray) = storage.append(name, data)

    internal fun storageNext(name: String, first: ULong): ULong = storage.next(name, first)

    // ---- forks (§7.7) ----

    /**
     * Notes that [sender], whose signature verified, named [head], which the server doesn't serve
     * to this device even after a full fetch: this device stops sending to [circleId], and the
     * listener hears of it, naming the sender.
     */
    internal suspend fun markForked(circleId: Bytes, sender: Bytes, head: Bytes) {
        val device = lock.withLock {
            val v = views[circleId] ?: return
            readLetThrough(v) // another process of this device may have let it through since
            if (v.state.hasEntry(head) || head in v.letThrough) return
            val device = v.state.device(sender) ?: return
            addFork(v, sender, head)
            device
        }
        listener.forked(circleId, device)
    }

    /** Marks [v] as forked by [head], which [device] named, here and in storage. Under [lock]. */
    private fun addFork(v: CircleView, device: Bytes, head: Bytes) = changeForks(v) { all ->
        if (head in all) return@changeForks all
        val own = all.filterValues { it == device }.keys
        all - own.take((own.size + 1 - MAX_FORKS_OF_DEVICE).coerceAtLeast(0)).toSet() + (head to device)
    }

    /** Changes [v]'s hidden heads, as [readForks] gives them. Under [lock]. */
    private fun changeForks(v: CircleView, change: (Map<Bytes, Bytes>) -> Map<Bytes, Bytes>) = storage.update(Names.forked(v.id)) { raw ->
        val before = decodeForks(raw)
        val after = change(before)
        if (after == before) null else concat(*after.flatMap { (head, device) -> listOf(device.toByteArray(), head.toByteArray()) }.toTypedArray())
    }

    /**
     * The heads the server doesn't serve to this device, each with a device whose signature
     * verified and that named it, the first named first: while there is one, the server seems to
     * show this device another history than a member's (§7.7). From storage each time, where
     * another process of the device may have added one or let one through. Under [lock].
     */
    private fun readForks(v: CircleView): Map<Bytes, Bytes> = decodeForks(storage.read(Names.forked(v.id))).filterKeys { !v.state.hasEntry(it) }

    /** `device ‖ head` for each, as an older version wrote the one it kept. */
    private fun decodeForks(raw: ByteArray?): Map<Bytes, Bytes> {
        val all = LinkedHashMap<Bytes, Bytes>()
        for (i in 0 until (raw?.size ?: 0) / 48) {
            val one = checkNotNull(raw).copyOfRange(i * 48, i * 48 + 48)
            all[Bytes.of(one.copyOfRange(16, 48))] = Bytes.of(one.copyOf(16))
        }
        return all
    }

    private fun readLetThrough(v: CircleView) {
        val raw = storage.read(Names.letThrough(v.id)) ?: return
        for (i in 0 until raw.size / 32) v.letThrough.add(Bytes.of(raw.copyOfRange(i * 32, i * 32 + 32)))
    }

    /**
     * The ID of the device whose history differs from what the server shows this device, while
     * [circleId] is marked as forked: of several, the one whose head was named first.
     */
    suspend fun forkedBy(circleId: Bytes): Bytes? = lock.withLock { views[circleId]?.let { readForks(it) }?.values?.firstOrNull() }

    /**
     * Lets this device send to [circleId] again after a fork was noted, once the person has
     * checked with the device named ([forkedBy]) that they see the same family. The heads it has
     * named mark no fork again, whichever device names them: the person's check was about those
     * changes. A later head, which the server won't serve either, does, and one that only another
     * device has named keeps the mark, with that device's name.
     */
    suspend fun sendAgain(circleId: Bytes) = lock.withLock {
        val v = views[circleId] ?: return@withLock
        val hidden = readForks(v)
        val device = hidden.values.firstOrNull() ?: return@withLock
        val checked = hidden.filterValues { it == device }.keys
        readLetThrough(v)
        v.letThrough.addAll(checked)
        storage.write(Names.letThrough(circleId), concat(*v.letThrough.map { it.toByteArray() }.toTypedArray()))
        changeForks(v) { it - checked }
    }

    /**
     * Whether this device holds less of [circleId]'s log than it has verified (§6.7): the server
     * is serving a log cut back below what it served before, and the device sends nothing until
     * it serves the rest.
     */
    suspend fun behind(circleId: Bytes): Boolean = lock.withLock { views[circleId]?.behind == true }

    /**
     * Whether the server's log of [circleId] has branched from the one this device verified
     * (§6.7), as when it was restored from a backup and took other entries in place of those it
     * lost. The device sends nothing to the circle until the server serves its log again.
     */
    suspend fun branched(circleId: Bytes): Boolean = lock.withLock { views[circleId]?.branched == true }

    /**
     * Throws [ForkedException] while [circleId] is marked as forked, and [ClientException] while
     * this device holds less of its log than it has verified: either way the membership it would
     * send to is in doubt. Under [lock]. A phone that waits for its family sends a little all the
     * same, so that is asked apart from this ([checkConfirmed]).
     */
    internal fun checkCanSend(circleId: Bytes) {
        val v = views[circleId] ?: return
        // Another process (an iPhone's extension) may have set or lifted the mark since this one loaded.
        if (readForks(v).isNotEmpty()) throw ForkedException()
        if (v.behind) throw ClientException("this device holds less of the family's log than it has verified, and sends nothing until the server serves the rest")
        if (!v.branched && storage.read(Names.branched(v.id)) != null) v.branched = true
        if (v.branched) throw ClientException("the server's log of the family has branched from this device's, and it sends nothing until the server serves this device's")
    }

    /**
     * [checkCanSend] for every circle: what goes past the circles, a share link's updates, stops with
     * them (§12). Under [lock].
     */
    internal fun checkCanSendAny() {
        for (id in views.keys) checkCanSend(id)
    }

    /** Whether this device has stopped sending to a circle it is in, and to its share links with it ([checkCanSend]). */
    suspend fun stoppedSending(): Boolean = lock.withLock { attempt { checkCanSendAny() }.isFailure }

    /** What the monotonic clock read when each share link's time began to count, by the link's secret. In memory only: it means nothing to another process. Under [lock]. */
    internal val linkClocks = HashMap<Bytes, Long>()

    /** Forgets the hidden heads that are in the verified log now: the mark ends with the last of them. Under [lock]. */
    private fun clearForkIfKnown(v: CircleView) = changeForks(v) { all -> all.filterKeys { !v.state.hasEntry(it) } }

    // ---- loading ----

    /**
     * Reads back everything a previous run kept. A circle's log keeps the longest start that
     * verifies, never less: an entry added twice, as by an iPhone's app and its extension, is
     * skipped, and bytes a crash cut short are dropped, and the file is written again without them.
     * Another entry at a seq the log holds already, or a log that holds another entry than the
     * one at the top this device verified, means the server showed two histories: the circle is
     * marked as forked (§7.7).
     */
    private suspend fun loadState() {
        cursor = storage.read(Names.CURSOR)?.decodeToString()
        val ids = storage.read(Names.CIRCLES)?.let { framesLenient(it) } ?: emptyList()
        for (id in ids.filter { it.size == 16 }.map { Bytes.of(it) }) {
            val v = CircleView(id)
            storage.read(Names.secrets(id))?.let { v.secrets.putAll(decodeSecrets(it)) }
            v.branched = storage.read(Names.branched(id)) != null
            v.pqSince = storage.read(Names.pqSince(id))?.let { decodePqSince(it) } ?: emptyMap()
            v.daysSeen = storage.read(Names.olderDay(id))?.let { decodeSeqTimes(it) } ?: emptyMap()
            v.changesSeen = storage.read(Names.changesSeen(id))?.let { decodeSeqTimes(it) } ?: emptyMap()
            readLetThrough(v)
            // An entry that contradicts this log, and the device that signed it.
            var conflict: Pair<Bytes, Bytes>? = null
            val data = storage.read(Names.log(id)) ?: ByteArray(0)
            val kept = framesLenient(data)
            var whole = kept.sumOf { 4 + it.size } == data.size
            for (raw in kept) {
                val seq = attempt { LogEntry.parse(raw).header.seq.toLong() }.getOrNull()
                if (seq != null && seq <= v.state.seq) {
                    whole = false
                    // The same entry twice is harmless; another at a seq already taken, which a
                    // member signed, is the server showing two histories. One that only parses is
                    // damage, and names no one.
                    val hash = LogEntry.hash(p, raw)
                    if (!v.state.hasEntry(hash) && conflict == null && hash !in v.letThrough && signedAt(v, seq, raw)) {
                        conflict = LogEntry.parse(raw).header.author to hash
                    }
                    continue
                }
                val o = MemberLog.apply(p, v.state, raw, v.secrets)
                if (o !is Outcome.Applied || o.state.circleId != id) {
                    whole = false
                    break
                }
                v.state = o.state
                v.entries.add(raw)
            }
            if (!whole) {
                // Written back with whatever another process added since it was read, and only if
                // nothing else changed it meanwhile.
                val clean = frames(*v.entries.toTypedArray())
                storage.update(Names.log(id)) { now ->
                    if (now != null && now.size >= data.size && now.copyOfRange(0, data.size).contentEquals(data)) {
                        clean + now.copyOfRange(data.size, now.size)
                    } else {
                        null
                    }
                }
            }
            v.top = readTop(id)
            // The log reaches the top this device verified but holds another entry there.
            val top = v.top
            if (conflict == null && top != null && top.seq <= v.state.seq && !v.state.hasEntry(top.head) && top.head !in v.letThrough) {
                conflict = v.entries.getOrNull(top.seq.toInt())?.let { LogEntry.parse(it).header.author to top.head }
            }
            conflict?.let { (device, head) -> addFork(v, device, head) }
            loadReplay(v)
            views[id] = v
        }
        // The replay records of circles left go once they hold nothing an envelope could still repeat.
        changeLeft { left ->
            left.filterTo(LinkedHashSet()) { id ->
                val keep = id !in views && Replay.prune(storage, Names.replay(id), clock.highest())
                if (!keep && id !in views) storage.delete(Names.replay(id))
                keep
            }
        }
    }

    /** Whether [raw], an entry at [seq], verifies on the log [v] holds before it: signed by a member's device at that point. */
    private suspend fun signedAt(v: CircleView, seq: Long, raw: ByteArray): Boolean {
        if (seq < 0 || seq > v.entries.size) return false
        val (before, outcomes) = MemberLog.replay(p, v.entries.subList(0, seq.toInt()), v.secrets)
        if (outcomes.any { it is Outcome.Fatal }) return false
        return MemberLog.apply(p, before, raw, v.secrets) is Outcome.Applied
    }

    /**
     * The replay record, without pairs older than the record must keep by the highest time
     * (§8.4); written back without them. The highest time is stored first, so that no later
     * process judges by a lower one an envelope whose pair is gone.
     */
    private fun loadReplay(v: CircleView) {
        writeClock()
        v.replay.load(storage, Names.replay(v.id), clock.highest())
    }

    private fun notMember(): Nothing = throw ClientException("this device isn't a member of the circle")

    companion object {
        /** The soonest a record that failed is tried again. */
        private const val RETRY_SOONEST_MS = 1_000L

        /**
         * The most hidden heads kept for one device that names them (§7.7), the newest: whoever
         * serves one of them serves those before it too.
         */
        private const val MAX_FORKS_OF_DEVICE = 8

        /** Envelopes live a day unless the sender says otherwise. */
        const val DEFAULT_TTL_S = 86_400L

        /** What asks to wake phones with a notification lives two weeks, whatever it carries, for a phone that was off that long (§7.5). */
        const val WAKING_TTL_S = 14 * 86_400L

        /** A device makes a new encryption key and bundle each week (§4.5). */
        const val ROTATE_EVERY_MS: ULong = 604_800_000UL

        private const val PUBLISH_RETRY_MS = 15 * 60_000L

        /** How long the X-Wing key may stay out of a circle's log before the person is told (see [watchPublishing]). */
        private const val PUBLISH_TELL_AFTER_MS: ULong = 86_400_000UL

        /** How long the server may serve less of a circle's log than this device verified before the listener hears of it (§6.7). */
        private const val BEHIND_TELL_AFTER_MS: ULong = 86_400_000UL

        /** A ping a minute: well inside the 35 minutes after which the server closes a quiet stream. */
        const val DEFAULT_PING_MS = 60_000L

        /** A session is renewed this long before it ends. */
        private const val SESSION_MARGIN_MS: ULong = 60_000UL

        private const val CLOCK_SAVE_MS = 60_000L

        /** The stored form of a circle's own records (§7.6): this byte, then a device ID, a `seq` and a time for each. */
        private const val PQ_SINCE_VERSION = 1
        private const val PQ_SINCE_RECORD = 32

        /** The same for the days for older devices (§16.7) and the changes to who receives (§7.6): this byte, then a `seq` and a time for each. */
        private const val SEQ_TIMES_VERSION = 1
        private const val SEQ_TIMES_RECORD = 16
        private const val APPEND_TRIES = 3

        /** The most pages one listing of the inbox or of a circle's objects asks for; the rest comes with the next. */
        internal const val MAX_LIST_PAGES = 200

        /** A device asks for missing secrets at most every 10 minutes; a phone answers within 5 seconds (§8.5). */
        const val REFRESH_ASK_EVERY_MS = 600_000L
        const val REFRESH_WITHIN_MS = 5_000L

        /** Devices other than the one that removed an object's author put it back within a minute (§8.7). */
        const val REWRITE_WITHIN_MS = 60_000L

        /** The clock as another process left it (§8.4): its trusted time, highest time and signed clock. */
        private class SavedTimes(val trusted: ULong, val highest: ULong, val signed: ULong)

        /** The stored clock: `u64 trusted ‖ u64 highest ‖ u64 signed`, where older versions wrote the first alone, or the first two. */
        private fun readClock(raw: ByteArray): SavedTimes = readAll(raw) {
            val trusted = u64()
            val highest = if (remaining >= 8) u64() else 0UL
            SavedTimes(trusted, highest, if (remaining >= 8) u64() else trusted)
        }

        /** `sender[16] ‖ u64 seq ‖ u64 sent_at`. */
        private const val REPLAY_ENTRY = 32

        /** The replay record keeps a pair 31 days after `sent_at` (§7.6); a day more for clocks. */
        private const val REPLAY_KEEP_MS: ULong = 2_764_800_000UL

        /** Refusals that mean the device's log is behind: catch up and try again. */
        private val RESYNC = setOf(Reason.UNKNOWN_LOG_HEAD, Reason.SENDER_NOT_ACTIVE)

        /** Refusals of an upload that mean it was built on an old view of the log. */
        private val RESEAL = setOf(Reason.STALE_HEAD, Reason.BAD_WRAPS, Reason.UNKNOWN_LOG_HEAD)

        /** The device kept in [storage] before, or null if it holds none. Call [start] next. */
        suspend fun load(p: Primitives, transport: Transport, storage: Storage): Client? = load(p, transport, storage, wall = ::wallMillis)

        /** [load] with [wall] as the device's own clock, which tests move to pass a day, and [monotonic] as the time since it started. */
        internal suspend fun load(p: Primitives, transport: Transport, storage: Storage, monotonic: () -> Long = ::monotonicMillis, wall: () -> Long): Client? {
            val server = storage.read(Names.SERVER) ?: return null
            val device = storage.read(Names.DEVICE) ?: return null
            val (url, key) = readAll(server) { utf8() to Bytes.of(bytes(32)) }
            val times = storage.read(Names.CLOCK)?.let { readClock(it) } ?: SavedTimes(0UL, 0UL, 0UL)
            val clock = TrustedClock(times.trusted, monotonic, wall, savedHighest = times.highest, savedSigned = times.signed, registered = true)
            return Client(p, transport, storage, clock, url, key, DeviceKeys.decode(p, device)).also {
                it.loadState()
                it.testXWing()
            }
        }

        /**
         * A new device for the server in a setup code (§13.1): it trusts the code's key, makes its
         * keys, registers with the code's token and logs in.
         */
        suspend fun setUp(p: Primitives, transport: Transport, storage: Storage, setupCode: String, kind: DeviceKind = DeviceKind.PHONE): Client {
            val setup = Setup.fromCode(setupCode.trim())
            return create(p, transport, storage, setup.serverUrl, setup.serverKey, setup.regToken, kind, p.random(32)).also { it.start() }
        }

        /**
         * A new device for the server an invite names (§9.2): it trusts the invite's key, makes its
         * keys, registers with the invite's token if it carries one, and logs in. [join] comes next.
         */
        suspend fun forInvite(p: Primitives, transport: Transport, storage: Storage, invite: Invite, kind: DeviceKind = DeviceKind.PHONE): Client {
            if (invite.regToken.size == 0) throw ClientException("the invite carries no registration token: the server's operator issues one")
            val ikSeed = p.random(32)
            return create(p, transport, storage, invite.serverUrl, invite.serverKey, invite.regToken, kind, ikSeed).also {
                it.freshIdentity = ikSeed
                it.start()
            }
        }

        /**
         * Names the server in [storage]. Always the last of what a new device writes: only storage
         * that holds this too holds a device ([load], [forgetUnadopted]), so one that stops before
         * it leaves a phone that can be set up, linked or recovered again.
         */
        private fun writeServer(storage: Storage, url: String, key: Bytes) = storage.write(Names.SERVER, encode {
            vec16(url.encodeToByteArray())
            bytes(key)
        })

        /**
         * A device whose keys another device of its account registered with the server, linking it
         * (§10.3). It keeps the server and the keys, and needs no registration of its own.
         */
        internal fun adopt(p: Primitives, transport: Transport, storage: Storage, clock: TrustedClock, url: String, key: Bytes, keys: DeviceKeys): Client {
            check(storage.read(Names.DEVICE) == null) { "this storage already holds a device" }
            storage.write(Names.DEVICE, keys.encode())
            writeServer(storage, url, key)
            return Client(p, transport, storage, clock, url, key, keys)
        }

        /**
         * [adopt], for a phone recovered with a kit (§10.4), whose keys are in [storage] already.
         * [logs] is each circle the kit added it to, with that circle's verified log as the
         * recovery read it, the phone's own `ADD_DEVICE` at its end; [lost] is the devices its
         * person said were lost ([keepLost]). Both, and whom the phone waits for in each circle
         * before it sends anything ([waitForFamily]), are kept before the storage names a server,
         * which is what makes it a device that a later start loads: so a phone that stops here, or
         * whose first fetch of a log fails or comes back short, still holds every circle with
         * itself and the lost devices in it, and the list of what to take out.
         */
        internal suspend fun adoptRecovered(
            p: Primitives,
            transport: Transport,
            storage: Storage,
            clock: TrustedClock,
            url: String,
            key: Bytes,
            keys: DeviceKeys,
            logs: Map<Bytes, List<ByteArray>>,
            lost: List<Pair<Bytes, Bytes>>,
        ): Client {
            check(storage.read(Names.SERVER) == null) { "this storage already holds a device" }
            val client = Client(p, transport, storage, clock, url, key, keys)
            for ((id, log) in logs) {
                client.addCircle(id, log = log)
                client.waitForFamily(id, lost.filter { it.first == id }.map { it.second }.toSet())
            }
            client.keepLost(lost)
            writeServer(storage, url, key)
            // What earlier tries added is in the list now.
            storage.delete(Names.HALF_ADDED)
            return client
        }

        /**
         * Forgets what a set-up, link or recovery that stopped before its end left in [storage],
         * if it holds no device: a device's keys without the server they are for, or the other way
         * round. None of it was a device yet, and the next try makes new keys. The device may have
         * been added to its account's circles by then, with nobody left who has its keys, so its ID
         * is noted, for the next try to take it out ([HalfAdded]).
         */
        internal suspend fun forgetUnadopted(p: Primitives, storage: Storage) {
            val named = storage.read(Names.SERVER) != null
            val device = attempt { storage.read(Names.DEVICE) }
            if (named && device.getOrThrow() != null) return
            device.getOrNull()?.let { raw -> attempt { DeviceKeys.decode(p, raw).deviceId }.getOrNull() }?.let { HalfAdded.note(storage, it) }
            wipeUnadopted(storage)
        }

        /** The rest of [forgetUnadopted], which nothing can interrupt: everything kept so far, and the keys last. */
        internal fun wipeUnadopted(storage: Storage) {
            storage.delete(Names.SERVER)
            val ids = storage.read(Names.CIRCLES)?.let { framesLenient(it) } ?: emptyList()
            for (id in ids.filter { it.size == 16 }.map { Bytes.of(it) }) {
                for (name in Names.ofCircle(id)) storage.delete(name)
            }
            storage.delete(Names.CIRCLES)
            storage.delete(Names.LOST)
            storage.delete(Names.PENDING_TOKEN)
            storage.delete(Names.DEVICE)
        }

        private suspend fun create(p: Primitives, transport: Transport, storage: Storage, url: String, key: Bytes, token: Bytes, kind: DeviceKind, ikSeed: ByteArray): Client {
            forgetUnadopted(p, storage)
            check(storage.read(Names.DEVICE) == null) { "this storage already holds a device" }
            storage.identityVault.requireLock()
            if (!url.startsWith("https://") || url.endsWith("/")) throw ClientException("a server's address is https, without a trailing slash")
            val clock = TrustedClock()
            // The server's identity first, and its time with it: the new bundle must be current by the server's clock.
            ServerInfo.check(p, ServerApi(transport, url, clock).discovery().serverInfo, url, key)
            var keys = DeviceKeys.create(p, kind, clock.now(), ikSeed, storage.identityVault)
            storage.write(Names.PENDING_TOKEN, token.toByteArray())
            storage.write(Names.DEVICE, keys.encode())
            // Nothing is published until [start] registers the device: an X-Wing key it can't read
            // back is replaced first by keys without one (§4.4), and the device says why.
            if (keys.bundle.pq && !keepsPqKey(p, storage, keys)) {
                p.xwingFailed()
                keys = DeviceKeys.create(p, kind, clock.now(), ikSeed, storage.identityVault)
                storage.write(Names.DEVICE, keys.encode())
            }
            writeServer(storage, url, key)
            // A device of another account can't take out what a recovery cut short left in that one.
            storage.delete(Names.HALF_ADDED)
            return Client(p, transport, storage, clock, url, key, keys)
        }

        /**
         * The last step of the self-test of §4.4 on [expected]'s X-Wing key as this device keeps
         * it: the record in [storage], read back and decoded as the next start reads it, holds
         * [expected]'s bundle, and its X-Wing key opens a secret freshly sealed to that bundle. On a
         * phone the record is sealed by the security hardware, so this covers the whole way there
         * and back. False for anything that fails on the way.
         */
        internal suspend fun keepsPqKey(p: Primitives, storage: Storage, expected: DeviceKeys): Boolean {
            val back = try {
                storage.read(Names.DEVICE)?.let { DeviceKeys.decode(p, it) }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
            if (back == null || back.keyId != expected.keyId || !back.bundle.pq) return false
            val key = back.encryptionPq ?: return false
            return XWingSelfTest.opens(p.crypto, back.bundle.pqPub.toByteArray(), key)
        }
    }
}

/** The names a [Client] keeps in its [Storage]. */
internal object Names {
    const val SERVER = "server"
    const val DEVICE = "device"
    const val PENDING_TOKEN = "pending-token"
    const val CLOCK = "clock"

    /** The next envelope number of a device that counted over all its circles, before each had a counter of its own ([seq]). Never written now. */
    const val SEQ = "seq"
    const val CURSOR = "cursor"
    const val CIRCLES = "circles"
    const val PUSH = "push"
    const val WATCHING = "watching"
    const val INVITES = "invites"
    /** The share links this device made ([Kept]), each with the secret its address carries. */
    const val LINKS = "links"

    /** The same before how long each lasts was kept: taken over once, and deleted. */
    const val SHARES = "shares"
    const val SHARE_SEQ = "share-seq"

    /** The certificate of the account's recovery device, once this phone has made a kit (§10.4). */
    const val RECOVERY = "recovery"

    /** The kits this phone began to make whose code nobody has said they have, and those they replace ([BegunKits], [kitLeft]). */
    const val KIT_BEGUN = "kit-begun"

    /** How many links of this device's identity chain the server has taken, while it lacks some (§4.3, API.md §5). */
    const val IDENTITY_SERVER = "identity-server"

    /** Present while the account's other phones are owed this device's identity key: a rotation reached a circle while the key was sealed (§4.1). */
    const val IDENTITY_OWED = "identity-owed"

    fun log(circleId: Bytes): String = "log-" + circleId.hex

    /** The number of the next envelope this device sends in a circle (§7.1). Never deleted: the device may come back to the circle, and goes on from there. */
    fun seq(circleId: Bytes): String = "seq-" + circleId.hex

    /** How long each of this device's encryption keys has been in use, or out of it, by its own clock (§4.5, [KeyAges]). */
    const val KEY_AGES = "key-ages"

    /** What this device has used of the server's limits in the last hour ([SendLimits]). */
    const val LIMITS = "limits"

    /** When this device first saw the server in repair mode ([RepairNote]). */
    const val REPAIR = "repair"

    /** Everything kept for one circle, which goes when the device forgets it: all but its [replay] record ([LEFT]) and its counter ([seq]). */
    fun ofCircle(id: Bytes): List<String> =
        listOf(log(id), logTop(id), forked(id), branched(id), behind(id), letThrough(id), secrets(id), pending(id), objects(id), objectState(id), pqSince(id), olderDay(id), changesSeen(id), waiting(id))

    /** The seq and hash of the highest entry of a circle's log this device has verified (§6.7). */
    fun logTop(circleId: Bytes): String = "logtop-" + circleId.hex

    /** The heads the server seems to hide from this device, each after the device that named it, `device ‖ head` (§7.7). */
    fun forked(circleId: Bytes): String = "forked-" + circleId.hex

    /** The heads the person let through after a fork (§7.7), which mark none again. */
    fun letThrough(circleId: Bytes): String = "forkok-" + circleId.hex

    /** Present while the server's log of the circle has branched from this device's (§6.7). */
    fun branched(circleId: Bytes): String = "branched-" + circleId.hex

    /**
     * Present while the server serves less of the circle's log than this device verified (§6.7):
     * `u64 first_fetch_at ‖ flag told`, by the device's own clock.
     */
    fun behind(circleId: Bytes): String = "behind-" + circleId.hex

    fun secrets(circleId: Bytes): String = "secrets-" + circleId.hex

    /** The replay record of §7.6 step 9 ([Replay]). It outlives the device's time in the circle by a month ([LEFT]). */
    fun replay(circleId: Bytes): String = "replay-" + circleId.hex

    /** The IDs of the circles this device has left, whose replay records it still keeps (§7.6). */
    const val LEFT = "left"

    /** The records of a circle this device hasn't finished with (§7.6, [PendingRecords]). */
    fun pending(circleId: Bytes): String = "pending-" + circleId.hex

    /** For each entry that gave a device its X-Wing key in a circle: the device, the entry's `seq`, and when by its own clock this device first verified it (§7.6). */
    fun pqSince(circleId: Bytes): String = "pqsince-" + circleId.hex

    /**
     * The `seq` of each entry that opened a day for older devices in a circle, and when by its own
     * clock this device first verified it (§16.7): `u8 version`, then `u64 seq ‖ u64 at` for each
     * ([Client.dayClocks]).
     */
    fun olderDay(circleId: Bytes): String = "olderday-" + circleId.hex

    /**
     * The `seq` of each entry that changed the set of receiving devices in a circle, and when by its
     * own clock this device first verified it (§7.6), as [olderDay] holds them.
     */
    fun changesSeen(circleId: Bytes): String = "changesseen-" + circleId.hex

    /**
     * Present while the device's X-Wing key is missing from a circle's log after a round of publishing:
     * `u64 first_round_at ‖ flag told`, by the device's own clock ([Client.renewKeys]).
     */
    const val PQ_UNPUBLISHED = "pq-unpublished"

    /**
     * The devices of the account still to take out of its circles and off the server: those its
     * person said were lost when recovering this phone with a kit, until it has taken them out
     * (§10.4, [removeLost]), and those removed from this phone since that didn't go at once ([keepRemoving]).
     */
    const val LOST = "lost"

    /** Whom a phone recovered with a kit still waits for in a circle before it sends there (§10.4, [FamilyWait]). */
    fun waiting(circleId: Bytes): String = "waiting-" + circleId.hex

    /** Present once the account has left a circle its recovery kit opens, until there is a new kit ([kitIsOld]). */
    const val KIT_OLD = "kit-old"

    /** Devices this phone was going to be, in recoveries and links that were cut short ([HalfAdded]). */
    const val HALF_ADDED = "half-added"

    /** The devices this phone is adding to its account, until each has its answer or is out again ([Adding]). */
    const val ADDING = "adding"

    fun invite(inviteId: Bytes): String = "invite-" + inviteId.hex

    /** The revisions of a circle's stored objects this device accepted, one record each, added at the end. */
    fun objects(circleId: Bytes): String = "objects-" + circleId.hex

    /** The cursor of a circle's objects, and the revisions held, being written, or to put back. */
    fun objectState(circleId: Bytes): String = "objstate-" + circleId.hex
}

/** Runs [block], keeping any failure but cancellation, which must go on up. */
internal inline fun <T> attempt(block: () -> T): Result<T> = try {
    Result.success(block())
} catch (e: CancellationException) {
    throw e
} catch (e: Exception) {
    Result.failure(e)
}

/** Frames as kept in storage: whole frames only, so that a cut-off last addition is left out. */
internal fun framesLenient(data: ByteArray): List<ByteArray> {
    val out = ArrayList<ByteArray>()
    var at = 0
    while (data.size - at >= 4) {
        var n = 0L
        for (i in 0 until 4) n = (n shl 8) or (data[at + i].toLong() and 0xff)
        if (n > data.size - at - 4) break
        out.add(data.copyOfRange(at + 4, at + 4 + n.toInt()))
        at += 4 + n.toInt()
    }
    return out
}

private fun encodeSecrets(secrets: Map<Long, ByteArray>): ByteArray = encode {
    for ((epoch, secret) in secrets) {
        u32(epoch)
        bytes(secret)
    }
}

private fun decodeSecrets(data: ByteArray): Map<Long, ByteArray> {
    val r = Reader(data)
    val out = LinkedHashMap<Long, ByteArray>()
    while (r.remaining >= 36) out[r.u32()] = r.bytes(32)
    return out
}
