// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.SigningKey
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.Ids
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.Outcome
import ca.gureet.kinfold.core.rendezvous.RecoveryKit
import ca.gureet.kinfold.core.rendezvous.RendezvousException
import ca.gureet.kinfold.core.server.Login
import ca.gureet.kinfold.core.server.ServerInfo
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.log.Result as LogResult

// Recovering an account with its kit (PROTOCOL.md §10.4), in two parts. [lookIntoKit] reads what
// the server shows for the account and changes nothing, so that the person can see each family
// before their new phone is in it. [recover] then joins exactly what they were shown.

/** Someone in a family as a kit shows it. A kit reads no names, so what tells them apart is when they joined. */
class KitPerson(
    /** Whether this is the kit's own person. */
    val isMe: Boolean,
    val admin: Boolean,
    /** When the entry that let them in says it was written, in Unix ms; for the founder, the family's founding. */
    val joinedAt: Long,
)

/** One of the account's own devices in a family, as a kit shows it. */
class KitDevice(
    val kind: DeviceKind,
    val addedAt: Long,
    /** When its newest entry in the family's log says it was written, or null if it wrote none. */
    val wroteAt: Long?,
    /** This is the phone in hand, from an earlier recovery that was cut short: it is taken out ([HalfAdded]). */
    val cutShort: Boolean,
)

/** A family the kit opens, as the server shows it now. */
class KitFamily internal constructor(
    val circleId: Bytes,
    internal val head: Bytes,
    /** Its people, in the order they joined. */
    val people: List<KitPerson>,
    /** The account's own phones, tablets, browsers and other devices in it, the kit's left out. */
    val myDevices: List<KitDevice>,
    /** When the newest entry by one of the account's own devices says it was written. Each device writes at least one a week (§4.5). */
    val iWroteAt: Long?,
    /** When the newest entry by anyone says so. */
    val lastWroteAt: Long,
)

/** What a kit opens, before anything is changed. */
class KitLook internal constructor(
    internal val code: String,
    val families: List<KitFamily>,
    /** How many families the server names that the kit can't open. */
    val missed: Int,
)

/** What the kit opens is no longer what the person was shown: show them again ([lookIntoKit]). */
class KitMovedException : ClientException("your family changed while you were looking at it")

/**
 * What recovering with a kit did: [circles] are those it opened, and [missed] those it couldn't.
 * [lostOut] is whether every device the person said was lost is out of every circle; until then,
 * the account's key can't be replaced ([rotateIdentity]).
 */
class Recovered(val client: Client, val circles: List<Bytes>, val missed: List<Bytes>, val lostOut: Boolean)

/**
 * Reads a recovery kit (§10.4), from this app's own scanner only, logs in to its server as the
 * kit's recovery device, and verifies the log of each circle the account is in: what to show the
 * person before [recover]. The kit is all this phone has to go by, so a server could show it a log
 * that ends anywhere after the kit was made, with someone in the family who was removed since. The
 * person may notice; nothing else on this phone can. It registers nothing, writes nothing to any
 * log, and keeps nothing in [storage].
 */
suspend fun Client.Companion.lookIntoKit(p: Primitives, transport: Transport, storage: Storage, kitCode: String): KitLook {
    storage.identityVault.requireLock()
    val half = HalfAdded.read(storage)
    return KitSession.open(p, transport, kitCode).use { s ->
        val read = s.logs()
        KitLook(s.code, read.opened.map { it.show(half) }, read.missed.size)
    }
}

/**
 * Makes this new phone or tablet one of the account whose kit was looked into ([look]), when its
 * phones are gone. It logs in as the kit's recovery device, checks that every circle's log is
 * still the one the person was shown ([KitMovedException] otherwise), registers its own new keys,
 * and appends `ADD_DEVICE` for itself in each of the circles in [only]: all of them, unless the
 * person left one out. It keeps each of those circles with the log it verified, and with it the
 * devices its person said were lost and whom it waits for, before it is a device at all, so that
 * no failed or short answer afterwards, and no restart, leaves it holding a circle without itself
 * in it or without that. Then it logs in as itself and catches up.
 *
 * When [othersLost], it then appends `REMOVE_DEVICE` itself for every other phone and tablet the
 * account had in each circle, starting a new epoch when the account is an admin (§6.4), before it
 * sends anything ([removeLost]); and only then asks each circle for the epoch secrets it lacks
 * (`refresh_req`, §8.5). It sends a circle nothing else but an SOS until everyone in it was heard
 * from ([waitingFor]). Every member is told that a kit was used (§6.8). [Recovered.missed] are
 * circles the recovery device isn't in, which the kit can't open.
 *
 * [PostQuantumRequiredException], before anything changes, when this phone can't use post-quantum
 * encryption and a family requires it, or every device in it can ([olderNeedsAdmin]): a recovery
 * device may not change a circle's options (§6.3), so a kit can't let it in. During a day an admin
 * opened for older devices (§16.7) it can, as anyone in the family can then. [listener] hears the
 * new client from its start, and [adopted] has it just before then, so that whatever the listener
 * calls can find it.
 */
suspend fun Client.Companion.recover(
    p: Primitives,
    transport: Transport,
    storage: Storage,
    look: KitLook,
    othersLost: Boolean,
    only: Collection<Bytes> = look.families.map { it.circleId },
    kind: DeviceKind = DeviceKind.PHONE,
    listener: ClientListener = ClientListener.NONE,
    adopted: suspend (Client) -> Unit = {},
): Recovered {
    forgetUnadopted(p, storage)
    check(storage.read(Names.DEVICE) == null) { "this storage already holds a device" }
    if (!kind.isPhoneOrTablet) throw ClientException("only a phone or tablet recovers an account")
    storage.identityVault.requireLock()
    // Each circle the kit opened, with its verified log as read here, this phone's ADD_DEVICE at its end.
    val done = LinkedHashMap<Bytes, List<ByteArray>>()
    var missed = emptyList<Bytes>()
    val client = KitSession.open(p, transport, look.code).use { s ->
        // Nothing is written before every circle is as the person was shown it.
        val read = s.logs()
        val shown = look.families.associate { it.circleId to it.head }
        if (read.opened.associate { it.circleId to it.state.head } != shown) throw KitMovedException()
        missed = read.missed
        val join = read.opened.filter { it.circleId in only }

        // Dated by the signed time, not by trusted time, which the session's answer could have pushed ahead (§8.4).
        val keyTime = s.clock.highest()
        suspend fun newKeys() = try {
            DeviceKeys.createFor(p, kind, s.kit.ikSeed.toByteArray(), s.kit.chain, storage.identityVault, keyTime)
        } catch (_: ProtocolException) {
            throw ClientException("the kit's identity key isn't its account's")
        }
        var keys = newKeys()
        val half = HalfAdded.read(storage) - keys.deviceId
        // The keys are stored, and an X-Wing key read back (§4.4), before the bundle goes anywhere: a
        // key this phone can't read back is replaced by keys without one, as at setup, so it is never
        // registered or added, and the lost phones are never removed for it.
        storage.write(Names.DEVICE, keys.encode())
        try {
            if (keys.bundle.pq && !Client.keepsPqKey(p, storage, keys)) {
                p.xwingFailed()
                keys = newKeys()
                storage.write(Names.DEVICE, keys.encode())
            }
            // A phone without an X-Wing key looks first, so that a family that won't take one stops it before anything changes.
            if (!keys.bundle.pq) join.forEach { it.checkOlder() }
            try {
                s.api.addDevice(keys.cert, keys.bundle)
            } catch (e: ApiException) {
                if (e.error != "already_registered") throw e
            }
            val lost = ArrayList<Pair<Bytes, Bytes>>()
            for (c in join) {
                done[c.circleId] = c.add(keys)
                // With the lost ones, what an earlier try on this phone added and has no keys for any more.
                c.others().filter { othersLost || it in half }.forEach { lost.add(c.circleId to it) }
            }
            // Then off the server too, once each is out of every circle.
            (lost.map { it.second } + half).distinct().forEach { lost.add(ON_SERVER to it) }
            // The circles, each with the log just verified, and the person's choice of what is lost are
            // kept before the phone is one a later start loads: whatever the server serves it from here
            // on, and wherever it stops, it holds itself and the lost devices in every circle, and the
            // list of exactly those to take out.
            adoptRecovered(p, transport, storage, s.clock, s.kit.serverUrl, s.kit.serverKey, keys, done, lost)
        } catch (e: Throwable) {
            // Nothing to keep: the next try makes new keys, and takes this device out where it was added.
            HalfAdded.note(storage, keys.deviceId)
            wipeUnadopted(storage)
            throw e
        }
    }
    val circles = done.keys.toList()
    client.listener = listener
    // Until this returns, the app's own rounds leave the lost devices, and everything they would send, to it.
    client.recovering = true
    val lostOut: Boolean
    try {
        adopted(client)
        // As [Client.start] does for a device with no circle yet; then each circle's log alone.
        client.start(catchUp = false)
        for (id in circles) {
            attempt { client.sync(id) }.exceptionOrNull()?.let { client.listener.failed("catching up a recovered circle", it) }
        }
        // The lost devices go before this phone sends anything to the family, the refresh requests included.
        lostOut = client.removeLost(tries = LOST_TRIES, recovery = true)
        for (id in circles) {
            attempt { client.askForMissingSecrets(id) }.exceptionOrNull()?.let { client.listener.failed("catching up a recovered circle", it) }
        }
    } finally {
        client.recovering = false
    }
    return Recovered(client, circles, missed, lostOut)
}

/** How many times [recover] tries to take out the lost devices before telling the person. */
private const val LOST_TRIES = 3

/** A login as a kit's recovery device (§13.2), the only one a kit gives, for as long as [use] runs. */
private class KitSession private constructor(
    val p: Primitives,
    val code: String,
    val kit: RecoveryKit,
    val api: ServerApi,
    val clock: TrustedClock,
    val recovery: SigningKey,
    val recoveryId: Bytes,
) {
    /** The logs of the account's circles, those that hold the recovery device and those that don't or that the server won't show it. */
    class Logs(val opened: List<KitCircle>, val missed: List<Bytes>)

    suspend fun <T> use(block: suspend (KitSession) -> T): T = try {
        block(this)
    } finally {
        attempt { api.endSession() }
        api.token = null
    }

    suspend fun logs(): Logs {
        val opened = ArrayList<KitCircle>()
        val missed = ArrayList<Bytes>()
        for (head in api.circles()) {
            val c = read(head.circleId)
            if (c == null) missed.add(head.circleId) else opened.add(c)
        }
        return Logs(opened, missed)
    }

    /** A circle's whole log, verified; null when the server won't show it to the recovery device, or the device isn't in it. */
    private suspend fun read(circleId: Bytes): KitCircle? {
        val entries = ArrayList<ByteArray>()
        while (true) {
            val page = try {
                api.log(circleId, if (entries.isEmpty()) null else entries.size.toLong() - 1)
            } catch (e: ApiException) {
                if (e.status == 404) return null
                throw e
            }
            entries.addAll(page.entries)
            if (page.entries.isEmpty() || entries.size.toLong() - 1 >= page.seq) break
        }
        val (state, outcomes) = MemberLog.replay(p, entries, null)
        if (outcomes.size != entries.size || outcomes.any { it is Outcome.Fatal } || state.circleId != circleId) {
            throw ClientException("a circle's log doesn't verify")
        }
        if (state.device(recoveryId)?.accountId != kit.accountId) return null
        return KitCircle(this, circleId, state, entries)
    }

    companion object {
        suspend fun open(p: Primitives, transport: Transport, kitCode: String): KitSession {
            val code = kitCode.trim()
            val kit = try {
                RecoveryKit.fromCode(code)
            } catch (_: ProtocolException) {
                throw ClientException("that isn't a recovery kit")
            } catch (_: RendezvousException) {
                throw ClientException("that isn't a recovery kit")
            }
            if (!kit.serverUrl.startsWith("https://") || kit.serverUrl.endsWith("/")) throw ClientException("a server's address is https, without a trailing slash")
            val clock = TrustedClock()
            val api = ServerApi(transport, kit.serverUrl, clock)
            ServerInfo.check(p, api.discovery().serverInfo, kit.serverUrl, kit.serverKey)
            if (DeviceKeys.accountOf(p, p.crypto.ed25519(kit.ikSeed.toByteArray()).publicKey, kit.chain) != kit.accountId) throw ClientException("the kit's identity key isn't its account's")
            val recovery = p.crypto.ed25519(kit.recoveryDskSeed.toByteArray())
            val recoveryId = Ids.device(p, recovery.publicKey)
            val nonce = p.random(Login.NONCE_SIZE)
            val ch = api.challenge(recoveryId, nonce)
            if (!Login.isChallengeSigned(p, kit.serverKey, ch.challenge, recoveryId, ch.expiresAt, ch.sig)) {
                throw ClientException("the server's login challenge isn't signed by its key")
            }
            // The new phone's clock starts from the server's signed time, as every phone's login does (§8.4).
            val signedTime = ch.serverTime
            if (signedTime == null || ch.timeSig == null || !Login.isTimeSigned(p, kit.serverKey, nonce, signedTime, ch.timeSig)) {
                throw ClientException("the server's login answer has no time signed by its key")
            }
            clock.observeSigned(signedTime)
            api.token = try {
                api.session(recoveryId, ch.challenge, Login.deviceSig(p, recovery, kit.serverKey, ch.challenge, recoveryId)).token
            } catch (e: ApiException) {
                if (e.status == 401 || e.status == 403 || e.status == 404) throw ClientException("the server doesn't know this kit: a newer one replaced it, or it was removed")
                throw e
            }
            return KitSession(p, code, kit, api, clock, recovery, recoveryId)
        }
    }
}

/** A circle the kit opens: its verified log from `GENESIS`, the state it leads to, and what the recovery device does there. */
private class KitCircle(val s: KitSession, val circleId: Bytes, val state: CircleState, val entries: List<ByteArray>) {
    /** What the person sees of it before they join. [half] are devices this phone was going to be before. */
    suspend fun show(half: Set<Bytes>): KitFamily {
        val me = s.kit.accountId
        val joined = LinkedHashMap<Bytes, Long>()
        val added = HashMap<Bytes, Long>()
        val wrote = HashMap<Bytes, Long>()
        // Every device the account ever had here but its kits, those gone since included: one of them may have written last.
        val mine = HashSet<Bytes>()
        for (raw in entries) {
            val e = LogEntry.parse(raw)
            val at = e.header.createdAt.toLong()
            wrote[e.header.author] = at
            val cert = when (val body = EntryType.of(e.header.typeCode)?.let { Body.parse(it, e.body) }) {
                is Body.Genesis -> body.cert
                is Body.AddMember -> body.cert
                is Body.AddDevice -> body.cert
                is Body.RemoveMember -> null.also { joined.remove(body.accountId) }
                else -> null
            } ?: continue
            val id = cert.deviceId(s.p)
            added[id] = at
            joined.getOrPut(cert.accountId) { at }
            if (cert.accountId == me) mine.add(id)
        }
        return KitFamily(
            circleId,
            state.head,
            joined.filterKeys { it in state.members }.map { (account, at) -> KitPerson(account == me, state.members.getValue(account).admin, at) },
            state.members[me]?.devices?.values.orEmpty().filter { it.kind != DeviceKind.RECOVERY }.map { KitDevice(it.kind, added[it.id] ?: 0, wrote[it.id], it.id in half) }.sortedBy { it.addedAt },
            mine.mapNotNull { wrote[it] }.maxOrNull(),
            LogEntry.parse(entries.last()).header.createdAt.toLong(),
        )
    }

    /** The account's phones and tablets here, in device ID order. */
    fun others(): List<Bytes> = state.members[s.kit.accountId]?.devices?.values?.filter { it.kind.isPhoneOrTablet }.orEmpty().map { it.id }.sorted()

    /**
     * Refuses a phone without an X-Wing key where the circle requires them, or where every device
     * has one and no day for older devices is under way ([olderNeedsAdmin], §16.7), by the clocks of
     * a phone being recovered: only an admin's phone or tablet can let one in, or open that day.
     */
    fun checkOlder() {
        if (olderNeedsAdmin(state, entries, recoveryDayClocks(s.clock, entries))) throw PostQuantumRequiredException(canAllow = false, required = requiresPostQuantum(state))
    }

    /**
     * Appends `ADD_DEVICE` for the phone with [keys], and nothing else (§6.3): the log it then
     * starts from. Checked first with the full public rules, as §6.7 asks of an author.
     */
    suspend fun add(keys: DeviceKeys): List<ByteArray> {
        if (!keys.bundle.pq) checkOlder()
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.ADD_DEVICE.code, circleId, (state.seq + 1).toULong(), state.head, s.clock.highest(), s.recoveryId, state.epoch,
        )
        val raw = LogEntry.build(s.p, s.recovery, header, Body.AddDevice(keys.cert, keys.bundle).encode())
        val o = MemberLog.apply(s.p, state, raw, null)
        if (o !is Outcome.Applied || o.result == LogResult.REJECTED) throw ClientException("the recovery device would write an entry the log refuses")
        try {
            s.api.append(circleId, raw)
        } catch (e: ApiException) {
            // Another entry got there first: the person looks again at what they join.
            if (e.status == 409 && e.error == "conflict") throw KitMovedException()
            throw e
        }
        return entries + raw
    }
}
