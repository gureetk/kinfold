// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.crypto.SigningKey
import ca.gureet.kinfold.core.identity.DeviceCert
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.IdentityChain
import ca.gureet.kinfold.core.identity.Ids
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.log.Outcome
import ca.gureet.kinfold.core.payload.EpochSecrets
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.rendezvous.LinkCode
import ca.gureet.kinfold.core.rendezvous.LinkRequest
import ca.gureet.kinfold.core.rendezvous.Linking
import ca.gureet.kinfold.core.rendezvous.RecoveryKit
import ca.gureet.kinfold.core.rendezvous.RendezvousException
import ca.gureet.kinfold.core.server.Login
import ca.gureet.kinfold.core.server.ServerInfo
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll
import ca.gureet.kinfold.core.log.Result as LogResult
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.withLock

// Adding a phone or tablet to its person's account (PROTOCOL.md §10, direction 1), a web browser
// or Home Assistant install from the code it shows (direction 2), and recovery kits (§10.4). Each
// signs with the identity key, and direction 1 and kits move it, so the app asks for the phone's
// passcode or biometrics before [confirmLink] and [makeRecoveryKit].

/** The limits of linking a device. */
object DeviceLinks {
    /**
     * How long a link code lasts, by trusted time: under the 120 seconds §10.1 allows, for clocks.
     * The whole exchange, comparing the codes included, happens in that time.
     */
    const val LIFE_MS: ULong = 110_000UL

    /** The phone doesn't start adding a device with less of the code's time left than this. */
    const val FINISH_MS: ULong = 15_000UL

    /** The new device waits this long past the code's end for an answer that was posted in time. */
    const val GRACE_MS: ULong = 15_000UL

    /** The longest one read of a mailbox slot waits (API.md §10). */
    internal const val WAIT_S = 25

    /**
     * The longest a code may claim to last, by direction (§10.1: 120 and 300 seconds), with a few
     * seconds for two clocks that both follow the server. A code made by someone else and shown
     * later is held to its short life.
     */
    internal fun maxLifeMs(direction: Int): ULong = (if (direction == Linking.FROM_EXISTING) 120_000UL else 300_000UL) + CLOCKS_MS

    private const val CLOCKS_MS: ULong = 5_000UL

    /** Refuses [expiresAt] for a code of [direction] at [now]: past, or further off than a code lasts. */
    internal fun checkLife(direction: Int, expiresAt: ULong, now: ULong) {
        if (expiresAt <= now) throw ClientException("the code ran out: show a new one")
        if (expiresAt - now > maxLifeMs(direction)) throw ClientException("that code claims to last longer than a code can: show a new one")
    }
}

/**
 * This phone's side of adding a device to its person's account: the code it shows for a phone or
 * tablet (§10.1, direction 1), or the code it scanned from a web browser or Home Assistant install
 * (direction 2).
 */
class LinkOffer internal constructor(
    internal val link: LinkCode,
    internal val linkId: Bytes,
    /** In direction 2, the kind of device the person said they are adding; a request of another kind is refused (§10.1). */
    internal val wanted: DeviceKind? = null,
) {
    /** What the QR code holds, for this phone's own screen and nowhere else (§10.1). */
    val qr: String get() = link.code

    /** When the code stops working, by trusted time. */
    val expiresAt: ULong get() = link.expiresAt
}

/** A new device asking to be added, once its request checks out (§10.2 step 5). */
class LinkAsk internal constructor(internal val offer: LinkOffer, internal val request: LinkRequest) {
    val kind: DeviceKind get() = request.kind

    /** The name the new device gave itself: its own words, to show as such. */
    val name: String get() = request.name

    /** The six digits both screens show. The person confirms that they match. */
    val code: String get() = request.code

    /** Whether the device asking can use post-quantum encryption: its bundle has an X-Wing key (§4.4). */
    val postQuantum: Boolean get() = request.bundle.pq

    /** By when, in trusted time, the person must confirm: later, [confirmLink] refuses. */
    val expiresAt: ULong get() = offer.expiresAt - DeviceLinks.FINISH_MS
}

/**
 * Starts adding a phone or tablet to this account (§10.1, direction 1): a mailbox on the server
 * and the code to show, good for [DeviceLinks.LIFE_MS]. Only a phone or tablet adds one.
 */
suspend fun Client.offerLink(): LinkOffer {
    if (!keys.kind.isPhoneOrTablet) throw ClientException("only a phone or tablet adds a device")
    val secret = Bytes.of(p.random(16))
    val link = LinkCode(
        Linking.FROM_EXISTING, serverUrl, serverKey, secret, clock.now() + DeviceLinks.LIFE_MS,
        keys.accountId, Bytes.of(keys.identityPub),
    )
    val linkId = Linking.linkId(p, secret)
    authed { api.createLinkBox(linkId, Linking.FROM_EXISTING, link.expiresAt) }
    return LinkOffer(link, linkId)
}

/**
 * Starts adding the web browser or Home Assistant install that shows [code] (§10.1, direction 2),
 * of the [kind] the person chose before scanning: checks that the code is one for this server and
 * still good, and that a family this account is in, and the server, allow such devices (§16.7),
 * then posts this phone's offer, which names the account and its identity key. The app calls this
 * only with a code from its own scanner, after saying in plain words what the device will see
 * (§10.1). [awaitLinkAsk] then refuses a request of another kind.
 */
suspend fun Client.scanWebLink(code: String, kind: DeviceKind = DeviceKind.WEB): LinkOffer {
    if (!keys.kind.isPhoneOrTablet) throw ClientException("only a phone or tablet adds a device")
    require(kind == DeviceKind.WEB || kind == DeviceKind.HOME_ASSISTANT) { "direction 2 adds a browser or Home Assistant" }
    val link = try {
        LinkCode.fromCode(code)
    } catch (_: ProtocolException) {
        throw ClientException("that isn't a code for adding a device")
    }
    if (link.direction != Linking.FROM_NEW) throw ClientException("that code adds a phone or tablet: scan it with the new phone instead")
    if (link.serverUrl != serverUrl || link.serverKey != serverKey) throw ClientException("that code is for another Kinfold server")
    DeviceLinks.checkLife(link.direction, link.expiresAt, clock.now())
    if (kind == DeviceKind.HOME_ASSISTANT) {
        if ("presence_devices" !in features) throw ClientException("your server doesn't take Home Assistant: whoever runs it can turn that on")
        if (webCircles(kind).isEmpty()) throw ClientException("your family doesn't allow Home Assistant yet: an admin turns it on in the family's settings")
    } else if (webCircles(kind).isEmpty()) {
        throw ClientException("no family you're in allows web browsers yet: an admin turns them on in the family's settings")
    }
    val linkId = Linking.linkId(p, link.secret)
    val offer = Linking.seal(p, link.secret, Linking.OFFER, keys.accountId.toByteArray() + keys.identityPub)
    try {
        authed { api.putLinkSlot(linkId, "offer", offer) }
    } catch (e: ApiException) {
        if (e.status == 404 || e.status == 410) throw ClientException("the code ran out or was used: show a new one")
        if (e.error == "slot_taken") throw ClientException("another phone answered that code first: show a new one")
        throw e
    }
    return LinkOffer(link, linkId, kind)
}

/** The circles this account is in whose options allow a device of [kind] (§16.7). */
internal suspend fun Client.webCircles(kind: DeviceKind): List<Bytes> = circles().filter { id ->
    val options = state(id)?.options ?: 0L
    when (kind) {
        DeviceKind.WEB -> options and Options.WEB != 0L
        DeviceKind.HOME_ASSISTANT -> options and Options.HOME_ASSISTANT != 0L
        else -> true
    }
}

/**
 * Waits for the new device to answer [offer] (§10.2 steps 2 to 5): its commitment, then this
 * phone's random value, then its request, which must be the one committed to, of a kind the
 * code's direction allows, with a bundle valid in this account. Null if the code ran out first.
 */
suspend fun Client.awaitLinkAsk(offer: LinkOffer): LinkAsk? {
    val secret = offer.link.secret
    val commit = waitLinkSlot(offer, "commit") ?: return null
    val rOld = p.random(32)
    authed { api.putLinkSlot(offer.linkId, "nonce", Linking.seal(p, secret, Linking.NONCE, rOld)) }
    val request = waitLinkSlot(offer, "request") ?: return null
    val req = try {
        Linking.openRequest(p, secret, offer.link.direction, keys.accountId, commit, rOld, request, clock.now())
    } catch (e: RendezvousException) {
        throw ClientException("the new device's request doesn't check out (${e.message})")
    }
    // The person chose what they are adding before scanning (§10.1).
    if (offer.wanted != null && req.kind != offer.wanted) {
        throw ClientException(if (req.kind == DeviceKind.WEB) "that's a web browser, not Home Assistant: start again and choose a browser" else "that's Home Assistant, not a web browser: start again and choose Home Assistant")
    }
    return LinkAsk(offer, req)
}

/** A slot of [offer]'s mailbox, waiting for it until the code runs out; null then. */
private suspend fun Client.waitLinkSlot(offer: LinkOffer, slot: String): ByteArray? {
    while (clock.now() < offer.expiresAt) {
        val left = ((offer.expiresAt - clock.now()) / 1000UL).toLong().coerceIn(1, DeviceLinks.WAIT_S.toLong()).toInt()
        try {
            authed { api.linkSlot(offer.linkId, slot, left) }?.let { return it }
        } catch (e: ApiException) {
            if (e.status == 404 || e.status == 410) return null
            throw e
        }
    }
    return null
}

/**
 * Adds the device that [ask] is from (§10.2 step 6, §10.3), once the person has seen the same six
 * digits on both screens and passed the phone's passcode or biometric check: registers it with the
 * server, appends `ADD_DEVICE` to every circle, and answers with its certificate, the identity key
 * and each circle's epoch secrets. A web browser or Home Assistant install (direction 2) is added
 * only to the circles that allow its kind, and gets neither the identity key nor the chain. Refused
 * with too little of the code's time left to finish; if the answer can't be posted, the device is
 * taken out again, since it would never get its keys.
 *
 * [PostQuantumRequiredException], before the passcode, when the device can't use post-quantum
 * encryption ([LinkAsk.postQuantum]) and a family requires it, or every device in it can and no
 * day for older devices is under way ([olderNeedsAdmin], §16.7); each `ADD_DEVICE` asks again,
 * on the state it builds on. With [allowOlder], once an admin has been told what it means and
 * agreed, those families stop requiring it first, if they do; but only once the `ADD_DEVICE` is
 * known to pass each log's rules without it, and if the device isn't added after all, they
 * require it again at once.
 *
 * A phone whose bundle has an X-Wing key and which no longer passes the self-test (§4.4) could
 * answer only with suite 0x0001: the identity key and every epoch secret would go under X25519
 * alone to a device that has an X-Wing key. If the new device's bundle has one, it refuses with
 * [PostQuantumLostException] before asking for the identity key or registering anything (§10.3);
 * the person adds the device from another phone. A device without an X-Wing key is added as ever.
 */
suspend fun Client.confirmLink(ask: LinkAsk, allowOlder: Boolean = false) {
    if (clock.now() > ask.expiresAt) throw ClientException("the code ran out: start again")
    if (keys.bundle.pq && ask.request.bundle.pq && !p.xwingReady()) throw PostQuantumLostException(PostQuantumLostException.LINKING)
    // Before the passcode: a device a family can't take now needn't ask for it.
    if (!ask.postQuantum) {
        // For each family that takes such a device only with an admin's yes: whether this person is
        // an admin of it, and whether it requires post-quantum encryption.
        val guarded = linkTargets(ask).mapNotNull { id ->
            lock.withLock { liveState(id)?.takeIf { olderNeedsAdmin(id, it) }?.let { (it.members[keys.accountId]?.admin == true) to requiresPostQuantum(it) } }
        }
        val admin = guarded.all { it.first }
        if (guarded.isNotEmpty() && !(allowOlder && admin)) throw PostQuantumRequiredException(admin, guarded.any { it.second })
    }
    withIdentityKey(IdentityUse.ADD_DEVICE) { seed, ik -> confirmLink(ask, seed, ik, allowOlder) }
}

/** The circles [ask]'s device goes into: all of this account's, or for a web browser or Home Assistant, those that allow it. */
private suspend fun Client.linkTargets(ask: LinkAsk): List<Bytes> =
    if (ask.offer.link.direction == Linking.FROM_NEW) webCircles(ask.request.kind) else circles()

private suspend fun Client.confirmLink(ask: LinkAsk, seed: ByteArray, ik: SigningKey, allowOlder: Boolean) {
    // The passcode prompt lasts as long as its person takes: a code that ran out meanwhile adds
    // no device, and no family stops requiring post-quantum encryption for it.
    if (clock.now() > ask.expiresAt) throw ClientException("the code ran out: start again")
    // A circle still on an earlier identity key would refuse a certificate under the current one.
    finishRotation(seed)
    val req = ask.request
    val targets = linkTargets(ask)
    if (targets.isEmpty()) throw ClientException("no family you're in allows ${if (req.kind == DeviceKind.WEB) "web browsers" else "Home Assistant"}")
    val cert = DeviceCert.issue(p, ik, keys.accountId, req.dskPub.toByteArray(), req.kind, clock.now())
    // The admin was told what an older device means, and agreed (§16.7).
    val cleared = if (allowOlder && !req.bundle.pq) letOlderIn(targets) { st, _ -> addDeviceEntry(st, cert, req.bundle) } else emptyList()
    try {
        registerDevice(cert, req.bundle)
        answer(ask, seed, cert, targets, allowOlder)
    } catch (e: Exception) {
        // The device isn't in after all: where bit 3 was cleared for it, the family requires post-quantum encryption again.
        if (e !is CancellationException) requireAgain(cleared)
        throw e
    }
}

/** Adds the registered device [cert] to [targets] and posts [ask]'s answer; takes the device out again if that fails. */
private suspend fun Client.answer(ask: LinkAsk, seed: ByteArray, cert: DeviceCert, targets: List<Bytes>, allowOlder: Boolean) {
    val offer = ask.offer
    val req = ask.request
    val fromNew = offer.link.direction == Linking.FROM_NEW
    val newId = cert.deviceId(p)
    val added = ArrayList<Bytes>()
    try {
        val answers = ArrayList<Json>()
        for (id in targets) {
            appendDevice(id, cert, req.bundle, allowOlder)
            added.add(id)
            val st = state(id) ?: continue
            val held = secrets(id)
            // Every epoch from 0 to the current one, in order (§10.3); one this phone lacks is left empty and dropped there.
            // A Home Assistant install gets none: it follows the log as a server does, and sees only `presence`.
            val epochs = if (req.kind.isPresence) emptyList() else (0..st.epoch).map { e -> Json.Str(held[e]?.let { Base64Url.encode(it) } ?: "") }
            answers.add(Json.Obj(linkedMapOf("id" to Json.Str(Base64Url.encode(id.toByteArray())), "epochs" to Json.Arr(epochs))))
        }
        val fields = linkedMapOf<String, Json>("cert" to Json.Str(Base64Url.encode(cert.encode())))
        if (!fromNew) {
            fields["ik"] = Json.Str(Base64Url.encode(seed))
            fields["chain"] = Json.Str(Base64Url.encode(keys.chain.encode()))
        }
        fields["confirm"] = Json.Str(Base64Url.encode(Linking.linkConfirm(p, offer.link.secret)))
        fields["circles"] = Json.Arr(answers)
        val payload = Json.Obj(fields)
        // The suite is settled once, here: X-Wing can fail between the check above and now, as
        // when a key renewal finds it can't read its new key back, and a phone with an X-Wing key
        // then answers no device that has one (§4.4, §10.3). What was registered is taken back.
        val suite = Linking.responseSuite(p, req.bundle)
        if (keys.bundle.pq && req.bundle.pq && suite != Protocol.SUITE_XWING) throw PostQuantumLostException(PostQuantumLostException.LINKING)
        val response = Linking.response(p, offer.link.secret, keys.signing, keys.cert, req.bundle, newId, payload.encode(), suite)
        authed { api.putLinkSlot(offer.linkId, "response", response) }
    } catch (e: Exception) {
        if (e !is CancellationException) takeBack(newId, added)
        throw e
    }
}

/** Registers another device of this account with the server; one registered already counts. */
private suspend fun Client.registerDevice(cert: DeviceCert, bundle: KeyBundle?) {
    try {
        authed { api.addDevice(cert, bundle) }
    } catch (e: ApiException) {
        if (e.error != "already_registered") throw e
    }
}

/**
 * Appends `ADD_DEVICE` for [cert] to [circleId], unless the device is in it already. A device
 * without an X-Wing key goes in where [olderNeedsAdmin] holds only with [allowOlder] from an admin,
 * and never while the family requires post-quantum encryption (§16.7).
 */
private suspend fun Client.appendDevice(circleId: Bytes, cert: DeviceCert, bundle: KeyBundle, allowOlder: Boolean) {
    val id = cert.deviceId(p)
    try {
        appendEntry(circleId) { st, _ ->
            if (st.device(id) != null) throw AlreadyDone()
            val admin = st.members[keys.accountId]?.admin == true
            if (!bundle.pq && (requiresPostQuantum(st) || olderNeedsAdmin(circleId, st) && !(allowOlder && admin))) throw PostQuantumRequiredException(admin, requiresPostQuantum(st))
            addDeviceEntry(st, cert, bundle)
        }
    } catch (_: AlreadyDone) {
    }
}

/** `ADD_DEVICE` for [cert] on [st], with every check but whether the family takes a device without an X-Wing key. */
private suspend fun Client.addDeviceEntry(st: CircleState, cert: DeviceCert, bundle: KeyBundle): ByteArray {
    if (!presenceGateAllows(st, cert.kind ?: DeviceKind.PHONE, bundle)) {
        throw ClientException("that device needs a newer version of its app, since this family lets Home Assistant in")
    }
    return LogEntry.build(p, keys.signing, nextHeader(st, EntryType.ADD_DEVICE), Body.AddDevice(cert, bundle).encode())
}

/** Takes out again a device that never got its keys: from [circles], then from the server. */
private suspend fun Client.takeBack(deviceId: Bytes, circles: List<Bytes>) {
    for (id in circles) attempt { removeDevice(id, deviceId) }.exceptionOrNull()?.let { listener.failed("taking back a device that wasn't linked", it) }
    attempt { authed { api.deleteDevice(deviceId) } }.exceptionOrNull()?.let { listener.failed("deregistering a device that wasn't linked", it) }
}

/**
 * A phone or tablet being added to its person's account by a phone they already have (§10,
 * direction 1), from the code that phone shows. [start] posts its request; the person compares
 * [code] with the other phone's screen; [finish] waits for the answer.
 */
class DeviceLink private constructor(
    private val p: Primitives,
    private val transport: Transport,
    private val storage: Storage,
    private val clock: TrustedClock,
    private val api: ServerApi,
    private val link: LinkCode,
    private val linkId: Bytes,
    private val kind: DeviceKind,
    private val half: Half,
    /** The six digits to compare with the other phone's screen. */
    val code: String,
) {
    /**
     * Waits for the other phone's answer and checks it (§10.3): then this device is the account's,
     * logged in, with each circle's log verified, its own `ADD_DEVICE` found there, and the epoch
     * secrets that match the log. Null if no answer came: the person didn't confirm in time, or
     * declined. [listener] hears the new client from its start, and [adopted] has it just before
     * then, so that whatever the listener calls can find it.
     */
    suspend fun finish(listener: ClientListener = ClientListener.NONE, adopted: suspend (Client) -> Unit = {}): Client? {
        val msg = waitSlot("response", link.expiresAt + DeviceLinks.GRACE_MS) ?: return null
        val obj = try {
            Linking.openResponse(p, link.secret, checkNotNull(link.accountId), checkNotNull(link.ikPub), msg, half.deviceKey(p), Bytes.of(half.dskPub), kind)
        } catch (e: RendezvousException) {
            throw ClientException("the other phone's answer doesn't check out (${e.message})")
        }
        val (sender, suite) = Linking.sealedBy(msg)
        val ik = obj.string("ik")?.let { Base64Url.decode(it) } ?: throw ClientException("the other phone sent no identity key")
        val cert = DeviceCert.parse(Base64Url.decode(obj.string("cert") ?: "") ?: ByteArray(0))
        val keys = try {
            // openResponse has checked that the chain proves the account (§10.3).
            val chain = IdentityChain.parse(obj.string("chain")?.let { Base64Url.decode(it) } ?: ByteArray(0))
            DeviceKeys.whole(p, kind, ik, chain, half, cert, storage.identityVault)
        } catch (_: ProtocolException) {
            throw ClientException("the other phone's certificate doesn't fit this device's keys")
        }
        val client = Client.adopt(p, transport, storage, clock, link.serverUrl, link.serverKey, keys)
        client.listener = listener
        client.checkKeptPqKey()
        adopted(client)
        client.start()
        client.takeLinkedCircles((obj["circles"] as? Json.Arr)?.items ?: emptyList())
        client.takeOutHalfAdded()
        // Suite 0x0001 though this device's request had an X-Wing key (§10.3): the other phone
        // couldn't use X-Wing. Only the log tells whether it should have.
        if (suite == Protocol.SUITE && half.bundle.pq) client.checkLinkedSuite(sender.deviceId(p))
        return client
    }

    private suspend fun waitSlot(slot: String, until: ULong): ByteArray? {
        while (clock.now() < until) {
            val left = ((until - clock.now()) / 1000UL).toLong().coerceIn(1, DeviceLinks.WAIT_S.toLong()).toInt()
            try {
                api.linkSlot(linkId, slot, left)?.let { return it }
            } catch (e: ApiException) {
                if (e.status == 404 || e.status == 410) return null
                throw e
            }
        }
        return null
    }

    companion object {
        /**
         * Reads the code another phone of the person shows (§10.1), from this app's own scanner
         * only, checks that the server is the one the code names, makes this device's keys and
         * posts its request (§10.2 steps 2 to 4). [name] is what the other phone shows for it.
         */
        suspend fun start(p: Primitives, transport: Transport, storage: Storage, code: String, name: String, kind: DeviceKind = DeviceKind.PHONE): DeviceLink {
            Client.forgetUnadopted(p, storage)
            check(storage.read(Names.DEVICE) == null) { "this storage already holds a device" }
            storage.identityVault.requireLock()
            val link = try {
                LinkCode.fromCode(code.trim())
            } catch (_: ProtocolException) {
                throw ClientException("that isn't a code for adding a device")
            } catch (_: RendezvousException) {
                throw ClientException("that isn't a code for adding a device")
            }
            if (link.direction != Linking.FROM_EXISTING) throw ClientException("that code is for adding a browser or a home hub, not a phone")
            if (!Linking.kindFits(link.direction, kind)) throw ClientException("only a phone or tablet is added this way")
            if (!link.serverUrl.startsWith("https://") || link.serverUrl.endsWith("/")) throw ClientException("a server's address is https, without a trailing slash")
            val clock = TrustedClock()
            val api = ServerApi(transport, link.serverUrl, clock)
            ServerInfo.check(p, api.discovery().serverInfo, link.serverUrl, link.serverKey)
            DeviceLinks.checkLife(link.direction, link.expiresAt, clock.now())
            val accountId = checkNotNull(link.accountId)
            val half = DeviceKeys.half(p, accountId, clock.now())
            // The other phone adds this device before its answer gets here, so it may be in the
            // family without its keys if this phone stops waiting.
            HalfAdded.note(storage, Ids.device(p, half.dskPub))
            val body = Linking.requestBody(Bytes.of(half.dskPub), kind, half.bundle, name)
            val rNew = p.random(32)
            val linkId = Linking.linkId(p, link.secret)
            api.putLinkSlot(linkId, "commit", Linking.seal(p, link.secret, Linking.COMMIT, Linking.commit(p, link.secret, rNew, body)))
            val pending = DeviceLink(p, transport, storage, clock, api, link, linkId, kind, half, "")
            val nonce = pending.waitSlot("nonce", link.expiresAt) ?: throw ClientException("the other phone didn't answer in time")
            val rOld = try {
                Linking.open(p, link.secret, Linking.NONCE, nonce)
            } catch (_: RendezvousException) {
                throw ClientException("the other phone's answer doesn't check out")
            }
            if (rOld.size != 32) throw ClientException("the other phone's answer doesn't check out")
            api.putLinkSlot(linkId, "request", Linking.seal(p, link.secret, Linking.REQUEST, rNew + body))
            return DeviceLink(p, transport, storage, clock, api, link, linkId, kind, half, Linking.code(p, link.secret, rOld, rNew, body))
        }
    }
}

/**
 * The circles a linking phone named (§10.3), for this new device: each one's log fetched and
 * verified, kept only if it holds the `ADD_DEVICE` with the certificate this device received
 * (§9.4), with the secrets that match the log, and a `refresh_req` for those still missing.
 */
private suspend fun Client.takeLinkedCircles(circles: List<Json>) {
    for (item in circles) {
        val c = item as? Json.Obj ?: continue
        val id = c.string("id")?.let { Base64Url.decode(it) }?.takeIf { it.size == 16 }?.let { Bytes.of(it) } ?: continue
        addCircle(id)
        val taken = attempt {
            sync(id)
            if (!addsThisDevice(id)) throw ClientException("the circle's log doesn't add this device as the other phone said")
            val st = state(id) ?: throw ClientException("not in the circle")
            val payload = Json.Obj(linkedMapOf("head" to Json.Str(Base64Url.encode(st.head.toByteArray())), "epochs" to (c["epochs"] ?: Json.Arr(emptyList()))))
            val got = EpochSecrets.from(p, st, payload)
            if (got is EpochSecrets.Received.Secrets) takeSecrets(id, got.byEpoch)
            askForMissingSecrets(id)
        }
        taken.exceptionOrNull()?.let {
            dropCircle(id)
            listener.failed("taking a circle the other phone named", it)
        }
    }
}

/** Whether [circleId]'s log holds an `ADD_DEVICE` with this device's own certificate. */
private suspend fun Client.addsThisDevice(circleId: Bytes): Boolean = addedThisDevice(circleId) != null

/** The `seq` of the `ADD_DEVICE` in [circleId]'s log with this device's own certificate, or null. */
private suspend fun Client.addedThisDevice(circleId: Bytes): Long? {
    val mine = keys.cert.encode()
    for (raw in entries(circleId)) {
        val entry = LogEntry.parse(raw)
        if (entry.header.typeCode != EntryType.ADD_DEVICE.code) continue
        val body = Body.parse(EntryType.ADD_DEVICE, entry.body) as? Body.AddDevice ?: continue
        if (body.cert.encode().contentEquals(mine)) return entry.header.seq.toLong()
    }
    return null
}

/**
 * After a link response in suite 0x0001 to a request with an X-Wing key (§10.3): if [sender], the
 * device that answered, had an X-Wing key in the verified log when it added this device (at the
 * head its `ADD_DEVICE` was written on), it had lost post-quantum support, and the identity key
 * and epoch secrets came under X25519 alone. They have crossed by now, so refusing the response
 * would protect nothing: the person is told, once ([ClientListener.linkedWithoutPostQuantum]).
 * The log is read as it stood then, so a sender removed since, or a response held back until it
 * was, is still found.
 */
private suspend fun Client.checkLinkedSuite(sender: Bytes) {
    for (id in circles()) {
        val added = addedThisDevice(id) ?: continue
        val (then, _) = MemberLog.replay(p, entries(id).take(added.toInt()), null)
        val d = then.device(sender) ?: continue
        if (d.pq) {
            listener.linkedWithoutPostQuantum(d)
            return
        }
    }
}

// ---- recovery kits (§10.4) ----

/**
 * Makes a recovery kit for this account (§10.4), once the person has passed the phone's passcode
 * or biometric check: takes out the account's old recovery device first, if it has one, then
 * makes the recovery signing key, registers its device with the server and appends `ADD_RECOVERY`
 * to every circle. Gives the kit, to show once for printing or writing down; this phone keeps only
 * the recovery device's certificate, to add it to circles the account joins later.
 */
suspend fun Client.makeRecoveryKit(): RecoveryKit {
    if (!keys.kind.isPhoneOrTablet) throw ClientException("only a phone or tablet makes a recovery kit")
    return withIdentityKey(IdentityUse.RECOVERY_KIT) { ikSeed, ik ->
        finishRotation(ikSeed)
        removeRecoveryDevice()
        val seed = p.random(32)
        val now = clock.now()
        val cert = DeviceCert.issue(p, ik, keys.accountId, p.crypto.ed25519(seed).publicKey, DeviceKind.RECOVERY, now)
        registerDevice(cert, null)
        lock.withLock { storageWrite(Names.RECOVERY, cert.encode()) }
        for (id in circles()) appendRecovery(id, cert)
        RecoveryKit(serverUrl, serverKey, keys.accountId, Bytes.of(ikSeed), keys.chain, Bytes.of(seed), now)
    }
}

/**
 * Takes the account's recovery device out (§10.4), once the person has passed the same check:
 * from every circle, then from the server, so that its kit adds nothing any more. With
 * [keepTrying], what doesn't work now is tried again on each round ([keepRemoving]): for a kit
 * that is worth nothing any more. Without, as before making a new kit, a try that fails leaves
 * the old one good until the person tries again.
 */
suspend fun Client.removeRecoveryDevice(keepTrying: Boolean = false) {
    val old = LinkedHashSet<Bytes>()
    for (id in circles()) {
        state(id)?.members?.get(keys.accountId)?.devices?.values?.filter { it.kind == DeviceKind.RECOVERY }?.forEach { old.add(it.id) }
    }
    if (keepTrying) {
        lock.withLock { storageDelete(Names.RECOVERY) }
        keepRemoving(old)
    }
    for (id in circles()) {
        for (d in old) if (state(id)?.device(d) != null) removeDevice(id, d)
    }
    for (d in authed { api.devices() }) {
        if (d.kind == DeviceKind.RECOVERY.code) authed { api.deleteDevice(d.deviceId) }
    }
    lock.withLock { storageDelete(Names.RECOVERY) }
}

/**
 * Takes one of this account's devices off the server (API.md §5): its sessions, push registration
 * and watches end, and it can't log in again. For a device already removed from every circle.
 */
suspend fun Client.deregisterDevice(deviceId: Bytes) {
    if (deviceId == keys.deviceId) throw ClientException("this device can't deregister itself here")
    try {
        authed { api.deleteDevice(deviceId) }
    } catch (e: ApiException) {
        if (e.status != 404) throw e
    }
}

/** Whether this account has a recovery device in [circleId]. */
suspend fun Client.hasRecoveryDevice(circleId: Bytes): Boolean =
    state(circleId)?.members?.get(keys.accountId)?.devices?.values?.any { it.kind == DeviceKind.RECOVERY } == true

/**
 * Adds the recovery device this phone made a kit for to each circle the account has joined since
 * (§10.4), as when it creates or joins one. Nothing without a kit, or where the device is already.
 */
suspend fun Client.spreadRecovery() {
    val cert = lock.withLock { storageRead(Names.RECOVERY) }?.let { attempt { DeviceCert.parse(it) }.getOrNull() } ?: return
    for (id in circles()) {
        attempt { appendRecovery(id, cert) }.exceptionOrNull()?.let { listener.failed("adding the recovery device to a circle", it) }
    }
}

/** Appends `ADD_RECOVERY` for [cert] to [circleId], unless the account has a recovery device there. */
private suspend fun Client.appendRecovery(circleId: Bytes, cert: DeviceCert) {
    try {
        appendEntry(circleId) { st, _ ->
            if (st.members[keys.accountId]?.devices?.values?.any { it.kind == DeviceKind.RECOVERY } == true) throw AlreadyDone()
            LogEntry.build(p, keys.signing, nextHeader(st, EntryType.ADD_RECOVERY), Body.AddRecovery(cert).encode())
        }
    } catch (_: AlreadyDone) {
    }
}

/**
 * What recovering with a kit did: [circles] are those it opened, and [missed] those it couldn't.
 * [lostOut] is whether every device the person said was lost is out of every circle; until then,
 * the account's key can't be replaced ([rotateIdentity]).
 */
class Recovered(val client: Client, val circles: List<Bytes>, val missed: List<Bytes>, val lostOut: Boolean)

/**
 * A new phone or tablet for the account in a recovery kit (§10.4), when its phones are gone. It
 * reads the kit from this app's own scanner only, logs in to the server as the kit's recovery
 * device, registers its own new keys, and in each circle the account is in verifies the log and
 * appends `ADD_DEVICE` for itself. It keeps each of those circles with the log it verified, and
 * with it the devices its person said were lost, before it is a device at all, so that no failed
 * or short answer afterwards, and no restart, leaves it holding a circle without itself in it or
 * without that list. Then it logs in as itself and catches up. When [othersLost], it then appends
 * `REMOVE_DEVICE` itself for every other phone and tablet the account had in each circle,
 * starting a new epoch when the account is an admin (§6.4), before it sends anything
 * ([removeLost]); and only then asks each circle for the epoch secrets it lacks (`refresh_req`,
 * §8.5). Every member is told that a kit was used (§6.8). [Recovered.missed] are circles the
 * recovery device isn't in, which the kit can't open. [PostQuantumRequiredException], before
 * anything changes, when this phone can't use post-quantum encryption and a family requires it,
 * or every device in it can ([olderNeedsAdmin]): a recovery device may not change a circle's
 * options (§6.3), so a kit can't let it in. During a day an admin opened for older devices
 * (§16.7) it can, as anyone in the family can then. [listener] hears the new client from its
 * start, and [adopted] has it just before then, so that whatever the listener calls can find it.
 */
suspend fun Client.Companion.recover(
    p: Primitives,
    transport: Transport,
    storage: Storage,
    kitCode: String,
    othersLost: Boolean,
    kind: DeviceKind = DeviceKind.PHONE,
    listener: ClientListener = ClientListener.NONE,
    adopted: suspend (Client) -> Unit = {},
): Recovered {
    forgetUnadopted(p, storage)
    check(storage.read(Names.DEVICE) == null) { "this storage already holds a device" }
    if (!kind.isPhoneOrTablet) throw ClientException("only a phone or tablet recovers an account")
    storage.identityVault.requireLock()
    val kit = try {
        RecoveryKit.fromCode(kitCode.trim())
    } catch (_: ProtocolException) {
        throw ClientException("that isn't a recovery kit")
    } catch (_: RendezvousException) {
        throw ClientException("that isn't a recovery kit")
    }
    if (!kit.serverUrl.startsWith("https://") || kit.serverUrl.endsWith("/")) throw ClientException("a server's address is https, without a trailing slash")
    val clock = TrustedClock()
    val api = ServerApi(transport, kit.serverUrl, clock)
    ServerInfo.check(p, api.discovery().serverInfo, kit.serverUrl, kit.serverKey)
    val ikSeed = kit.ikSeed.toByteArray()
    if (DeviceKeys.accountOf(p, p.crypto.ed25519(ikSeed).publicKey, kit.chain) != kit.accountId) throw ClientException("the kit's identity key isn't its account's")
    val recovery = p.crypto.ed25519(kit.recoveryDskSeed.toByteArray())
    val recoveryId = Ids.device(p, recovery.publicKey)
    // Logged in as the recovery device (§13.2): the session that lets it register this phone and append for it.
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
    // Dated by the signed time, not by trusted time, which the session's answer could have pushed ahead (§8.4).
    val keyTime = clock.highest()
    suspend fun newKeys() = try {
        DeviceKeys.createFor(p, kind, ikSeed, kit.chain, storage.identityVault, keyTime)
    } catch (_: ProtocolException) {
        throw ClientException("the kit's identity key isn't its account's")
    }
    var keys = newKeys()
    // The keys are stored, and an X-Wing key read back (§4.4), before the bundle goes anywhere: a
    // key this phone can't read back is replaced by keys without one, as at setup, so it is never
    // registered or added, and the lost phones are never removed for it.
    storage.write(Names.DEVICE, keys.encode())
    // Each circle the kit opened, with its verified log as read here, this phone's ADD_DEVICE at its end.
    val done = LinkedHashMap<Bytes, List<ByteArray>>()
    val missed = ArrayList<Bytes>()
    val lost = ArrayList<Pair<Bytes, Bytes>>()
    val half = HalfAdded.read(storage) - keys.deviceId
    val client = try {
        if (keys.bundle.pq && !Client.keepsPqKey(p, storage, keys)) {
            p.xwingFailed()
            keys = newKeys()
            storage.write(Names.DEVICE, keys.encode())
        }
        // A phone without an X-Wing key looks first, so that a family that won't take one stops it before anything changes.
        if (!keys.bundle.pq) for (head in api.circles()) RecoverySteps(p, api, clock, head.circleId, recovery, recoveryId, keys).checkOlder()
        try {
            api.addDevice(keys.cert, keys.bundle)
        } catch (e: ApiException) {
            if (e.error != "already_registered") throw e
        }
        for (head in api.circles()) {
            val added = RecoverySteps(p, api, clock, head.circleId, recovery, recoveryId, keys).run()
            if (added == null) {
                missed.add(head.circleId)
            } else {
                done[head.circleId] = added.log
                // With them, what an earlier try on this phone added and has no keys for any more.
                added.others.filter { othersLost || it in half }.forEach { lost.add(head.circleId to it) }
            }
        }
        // Then off the server too, once each is out of every circle.
        (lost.map { it.second } + half).distinct().forEach { lost.add(ON_SERVER to it) }
        // The circles, each with the log just verified, and the person's choice of what is lost are
        // kept before the phone is one a later start loads: whatever the server serves it from here
        // on, and wherever it stops, it holds itself and the lost devices in every circle, and the
        // list of exactly those to take out.
        adoptRecovered(p, transport, storage, clock, kit.serverUrl, kit.serverKey, keys, done, lost)
    } catch (e: Throwable) {
        // Nothing to keep: the next try makes new keys, and takes this device out where it was added.
        HalfAdded.note(storage, keys.deviceId)
        wipeUnadopted(storage)
        throw e
    } finally {
        attempt { api.endSession() }
        api.token = null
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

/** How many times [Client.Companion.recover] tries to take out the lost devices before telling the person. */
private const val LOST_TRIES = 3

/** The wait before each further try, times the number of tries so far. */
private const val LOST_RETRY_MS = 2_000L

/** Stands where a circle's ID does in [Names.LOST], for a device to take off the server. No circle has this ID. */
private val ON_SERVER = Bytes.of(ByteArray(16))

/**
 * Keeps [devices], pairs of circle and device ID, as the ones its person said were lost when
 * recovering this phone with a kit (§10.4), for [removeLost] to take out: in [Names.LOST], as
 * `flag told ‖ u16(n) ‖ n × (circle_id ‖ device_id)`.
 */
internal suspend fun Client.keepLost(devices: List<Pair<Bytes, Bytes>>) {
    lock.withLock {
        if (devices.isEmpty()) storageDelete(Names.LOST) else storageWrite(Names.LOST, encodeLost(false, devices))
    }
}

/**
 * Adds [devices] of this account to those to take out ([keepLost]): from each circle that lists
 * them now, and then from the server. [removeLost] does it, on this call's heels or on a later
 * round. Whoever calls this tells the person how the first try went, so no alert follows for it.
 */
internal suspend fun Client.keepRemoving(devices: Collection<Bytes>) {
    if (devices.isEmpty()) return
    val pairs = ArrayList<Pair<Bytes, Bytes>>()
    for (id in circles()) {
        val st = state(id) ?: continue
        for (d in devices) if (st.device(d)?.accountId == keys.accountId) pairs.add(id to d)
    }
    devices.forEach { pairs.add(ON_SERVER to it) }
    lock.withLock {
        val kept = storageRead(Names.LOST)?.let { decodeLost(it) }
        storageWrite(Names.LOST, encodeLost(kept?.first ?: true, (kept?.second.orEmpty() + pairs).distinct()))
    }
}

/**
 * Takes another device of this account out of every circle this phone holds that lists it, and
 * off the server, so that it can't log in again. What fails is tried again on each round until it
 * is done ([removeLost]), and until then the account's key can't be replaced, which would give
 * the new one to a phone still in ([rotateIdentity]). Throws what went wrong when the device is
 * still in a circle.
 */
suspend fun Client.takeOut(deviceId: Bytes) {
    if (deviceId == keys.deviceId) throw ClientException("this device can't take itself out here")
    keepRemoving(listOf(deviceId))
    var failed: Throwable? = null
    for (id in circles()) {
        if (state(id)?.device(deviceId)?.accountId != keys.accountId) continue
        attempt { removeDevice(id, deviceId) }.exceptionOrNull()?.let { if (failed == null) failed = it }
    }
    failed?.let { throw it }
    removeLostOnce()
}

/** Which devices are still to be taken out of [circleId], or of any circle when null, and still in it. */
internal suspend fun Client.stillIn(circleId: Bytes? = null): Set<Bytes> {
    val kept = lock.withLock { storageRead(Names.LOST)?.let { decodeLost(it) } } ?: return emptySet()
    return kept.second.filter { (circle, device) ->
        if (circle == ON_SERVER || circleId != null && circle != circleId) return@filter false
        val st = state(circle) ?: return@filter false
        // A log without this phone in it says nothing about anyone else ([removeLostOnce]).
        st.seq < 0 || st.device(keys.deviceId) == null || st.device(device) != null
    }.mapTo(HashSet()) { it.second }
}

/** [stillIn] in any circle, without a recovery device: only a phone or another device its person uses. */
internal suspend fun Client.devicesStillIn(): Set<Bytes> {
    val kits = HashSet<Bytes>()
    for (id in circles()) state(id)?.members?.get(keys.accountId)?.devices?.values?.forEach { if (it.kind == DeviceKind.RECOVERY) kits.add(it.id) }
    return stillIn() - kits
}

/**
 * Takes out the devices its person said were lost when recovering this phone with a kit
 * ([keepLost], §10.4), from this phone, now that it is in each circle, and those a removal from
 * this phone couldn't take out yet ([keepRemoving]). The kit's recovery device
 * has no bundle, so the new epoch of a removal it wrote would be wrapped with suite 0x0001 to
 * every device while the family doesn't require post-quantum encryption (§4.6), even where every
 * device has an X-Wing key. This phone's wraps follow its own bundle: with X-Wing to every device
 * that has a key for it. A device that is gone already, by another's hand, needs nothing more.
 * Each one is also taken off the server once it is out of every circle.
 *
 * Each pass tries every removal still to make; up to [tries] passes, the later ones after a short
 * wait. What is left stays kept, and the app's next round tries again ([Family.maintain]). When a
 * call ends with some still in a circle, the listener hears of it once for the whole recovery
 * ([ClientListener.lostNotRemoved]), so that the person can remove them another way. Whether
 * every one is out of every circle. While the recovery itself is still at work
 * ([Client.recovering]) only its own call, with [recovery], does anything: any other finds the
 * devices still in, and tells nobody.
 */
suspend fun Client.removeLost(tries: Int = 1): Boolean = removeLost(tries, recovery = false)

internal suspend fun Client.removeLost(tries: Int, recovery: Boolean): Boolean {
    if (recovering && !recovery) return lock.withLock { storageRead(Names.LOST) } == null
    repeat(tries) { n ->
        if (n > 0) delay(LOST_RETRY_MS * n)
        if (removeLostOnce()) return true
    }
    val tell = lock.withLock {
        val kept = storageRead(Names.LOST)?.let { decodeLost(it) } ?: return true
        if (kept.first) return false
        storageWrite(Names.LOST, encodeLost(true, kept.second))
        true
    }
    if (tell) {
        try {
            listener.lostNotRemoved()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            listener.failed("telling the person their lost devices are still in", e)
        }
    }
    return false
}

/**
 * One pass of [removeLost]: true once nothing is left to take out of a circle. A pair leaves the
 * list only when this phone knows there is nothing more to do for it: the device is out of a log
 * that holds this phone, or this phone no longer holds the circle. A log that doesn't hold this
 * phone, as one not fetched yet or served short, says nothing about anyone else, so the pair stays
 * and the log is fetched once more. A device goes off the server only after its last circle.
 */
private suspend fun Client.removeLostOnce(): Boolean {
    val kept = lock.withLock { storageRead(Names.LOST)?.let { decodeLost(it) } } ?: return true
    val settled = HashSet<Pair<Bytes, Bytes>>()
    val fetched = HashSet<Bytes>()
    fun inLog(st: CircleState) = st.seq >= 0 && st.device(keys.deviceId) != null
    val (onServer, inCircles) = kept.second.partition { it.first == ON_SERVER }
    for (pair in inCircles) {
        val (circle, device) = pair
        // A circle this phone holds no longer, having left it or been taken out since, needs nothing more.
        var st = state(circle)
        if (st != null && !inLog(st)) {
            if (fetched.add(circle)) attempt { sync(circle) }.exceptionOrNull()?.let { listener.failed("catching up a recovered circle", it) }
            st = state(circle)
        }
        if (st == null) {
            settled.add(pair)
            continue
        }
        if (!inLog(st)) continue
        if (st.device(device) != null) {
            attempt { removeDevice(circle, device) }.exceptionOrNull()?.let { listener.failed("removing a lost device", it) }
            st = state(circle)
        }
        if (st == null || inLog(st) && st.device(device) == null) settled.add(pair)
    }
    for (pair in onServer) {
        if (inCircles.any { it.second == pair.second && it !in settled }) continue
        attempt { deregisterDevice(pair.second) }
            .onSuccess { settled.add(pair) }
            .onFailure { listener.failed("taking a removed device off the server", it) }
    }
    lock.withLock {
        // Kept again only as it shrank: the told mark stays with what is left.
        val now = storageRead(Names.LOST)?.let { decodeLost(it) } ?: return true
        val still = now.second.filter { it !in settled }
        if (still.isEmpty()) storageDelete(Names.LOST) else storageWrite(Names.LOST, encodeLost(now.first, still))
        return still.all { it.first == ON_SERVER }
    }
}

/**
 * Takes out what earlier tries to recover or add this phone put in its account's circles and lost
 * the keys of ([HalfAdded]), now that the phone is a device of an account: on the next round.
 */
internal suspend fun Client.takeOutHalfAdded() {
    val half = HalfAdded.decode(lock.withLock { storageRead(Names.HALF_ADDED) }) - keys.deviceId
    keepRemoving(half)
    lock.withLock { storageDelete(Names.HALF_ADDED) }
}

/**
 * The devices this phone made keys for and then forgot, in a recovery or a link that was cut
 * short (§10): one may have been added to the account's circles by then, and nobody holds its
 * keys. Kept in [Names.HALF_ADDED], device IDs one after another, until the phone is a device of
 * an account and can take them out.
 */
internal object HalfAdded {
    /** Tries that got nowhere note a device too, so only the latest are kept. */
    private const val MOST = 32

    fun read(storage: Storage): Set<Bytes> = decode(storage.read(Names.HALF_ADDED))

    fun decode(raw: ByteArray?): Set<Bytes> {
        raw ?: return emptySet()
        return (0 until raw.size / 16).mapTo(LinkedHashSet()) { Bytes.of(raw.copyOfRange(it * 16, it * 16 + 16)) }
    }

    fun note(storage: Storage, deviceId: Bytes) {
        val ids = (read(storage) - deviceId + deviceId).toList().takeLast(MOST)
        storage.write(Names.HALF_ADDED, ids.fold(ByteArray(0)) { all, id -> all + id.toByteArray() })
    }
}

private fun encodeLost(told: Boolean, devices: List<Pair<Bytes, Bytes>>): ByteArray = encode {
    flag(told)
    u16(devices.size)
    for ((circle, device) in devices) {
        bytes(circle)
        bytes(device)
    }
}

/** A record [encodeLost] wrote, or null for one that doesn't read: nothing is removed by guess. */
private fun decodeLost(raw: ByteArray): Pair<Boolean, List<Pair<Bytes, Bytes>>>? = attempt {
    readAll(raw) {
        val told = flag()
        val n = u16()
        told to List(n) { Bytes.of(bytes(16)) to Bytes.of(bytes(16)) }
    }
}.getOrNull()

/** What the recovery device does in one circle (§10.4). */
private class RecoverySteps(
    val p: Primitives,
    val api: ServerApi,
    val clock: TrustedClock,
    val circleId: Bytes,
    val recovery: SigningKey,
    val recoveryId: Bytes,
    val keys: DeviceKeys,
) {
    /** A circle's verified log from `GENESIS`, and the state it leads to. */
    private class Verified(val state: CircleState, val entries: List<ByteArray>)

    /**
     * What [run] did in a circle: its verified log with this phone's `ADD_DEVICE` in it, and the
     * account's other phones and tablets there, in device ID order.
     */
    class Added(val log: List<ByteArray>, val others: List<Bytes>)

    /**
     * Adds this phone to the circle: only that. The circle's log as verified here, for the phone to
     * start from, and the account's other phones and tablets there, which this phone takes out
     * itself if its person says they are lost ([removeLost]); null when the recovery device isn't
     * in the circle, so the kit can do nothing there.
     */
    suspend fun run(): Added? {
        repeat(TRIES) {
            val read = log() ?: return null
            if (read.state.device(recoveryId)?.accountId != keys.accountId) return null
            try {
                var now = read.state
                val entries = ArrayList(read.entries)
                if (now.device(keys.deviceId) == null) {
                    if (!keys.bundle.pq && olderNeedsAdmin(now, entries)) throw PostQuantumRequiredException(canAllow = false, required = requiresPostQuantum(now))
                    val raw = entry(now, EntryType.ADD_DEVICE, Body.AddDevice(keys.cert, keys.bundle).encode())
                    now = post(now, raw)
                    entries.add(raw)
                }
                val others = now.members[keys.accountId]?.devices?.values?.filter { it.kind.isPhoneOrTablet && it.id != keys.deviceId }.orEmpty().map { it.id }.sorted()
                return Added(entries, others)
            } catch (e: ApiException) {
                // Another entry got there first: read the log again and build on it.
                if (e.status != 409 || e.error != "conflict") throw e
            }
        }
        throw ClientException("the circle's log kept moving while recovering")
    }

    /**
     * Refuses a phone without an X-Wing key where the circle requires them, or where every device
     * has one and no day for older devices is under way ([olderNeedsAdmin], §16.7): only an
     * admin's phone or tablet can let one in, or open that day.
     */
    suspend fun checkOlder() {
        val read = log() ?: return
        val st = read.state
        if (st.device(recoveryId)?.accountId == keys.accountId && olderNeedsAdmin(st, read.entries)) {
            throw PostQuantumRequiredException(canAllow = false, required = requiresPostQuantum(st))
        }
    }

    /** [olderNeedsAdmin] for [st] and [entries], its log, by the clocks of a phone being recovered ([recoveryDayClocks]). */
    private fun olderNeedsAdmin(st: CircleState, entries: List<ByteArray>): Boolean = olderNeedsAdmin(st, entries, recoveryDayClocks(clock, entries))

    /** The circle's whole log, verified; null when the server won't show it to the recovery device. */
    private suspend fun log(): Verified? {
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
        return Verified(state, entries)
    }

    private fun header(st: CircleState, type: EntryType): EntryHeader = EntryHeader(
        Protocol.VERSION, Protocol.SUITE, type.code, circleId, (st.seq + 1).toULong(), st.head, clock.highest(), recoveryId, st.epoch,
    )

    private suspend fun entry(st: CircleState, type: EntryType, body: ByteArray): ByteArray = LogEntry.build(p, recovery, header(st, type), body)

    /** Checks [raw] with the full public rules, as §6.7 asks of an author, posts it, and gives the state after it. */
    private suspend fun post(st: CircleState, raw: ByteArray): CircleState {
        val o = MemberLog.apply(p, st, raw, null)
        if (o !is Outcome.Applied || o.result == LogResult.REJECTED) throw ClientException("the recovery device would write an entry the log refuses")
        api.append(circleId, raw)
        return o.state
    }

    companion object {
        private const val TRIES = 3
    }
}
