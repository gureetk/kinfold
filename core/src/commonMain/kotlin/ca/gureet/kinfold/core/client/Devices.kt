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
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.payload.EpochSecrets
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.rendezvous.LinkCode
import ca.gureet.kinfold.core.rendezvous.LinkRequest
import ca.gureet.kinfold.core.rendezvous.Linking
import ca.gureet.kinfold.core.rendezvous.RecoveryKit
import ca.gureet.kinfold.core.rendezvous.RendezvousException
import ca.gureet.kinfold.core.server.ServerInfo
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll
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

    /** The name the new device gave itself: its own words, to show as such. Empty when it gave none. */
    val name: String get() = PlainText.line(request.name) ?: ""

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
    checkConfirmed()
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
    checkConfirmed()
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
    // One that an earlier run of the app was stopped at first, while the account's key is out for this one anyway.
    attempt { finishAdding() }.exceptionOrNull()?.let { listener.failed("settling a device that was being added", it) }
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
    val adding = Adding(cert.deviceId(p), ask.offer.linkId, ask.offer.link.expiresAt)
    addingDevice = true
    try {
        note(adding)
        registerDevice(cert, req.bundle)
        answer(ask, seed, cert, targets, allowOlder, adding)
        noteDone(adding.deviceId)
    } catch (e: Exception) {
        // The device isn't in after all: where bit 3 was cleared for it, the family requires post-quantum encryption again.
        if (e !is CancellationException) {
            takeBack(adding.deviceId)
            requireAgain(cleared)
        }
        throw e
    } finally {
        addingDevice = false
    }
}

/** Adds the registered device [cert] to [targets] and posts [ask]'s answer. */
private suspend fun Client.answer(ask: LinkAsk, seed: ByteArray, cert: DeviceCert, targets: List<Bytes>, allowOlder: Boolean, adding: Adding) {
    val offer = ask.offer
    val req = ask.request
    val fromNew = offer.link.direction == Linking.FROM_NEW
    val newId = cert.deviceId(p)
    val answers = ArrayList<Json>()
    for (id in targets) {
        appendDevice(id, cert, req.bundle, allowOlder)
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
    note(adding.answered())
    authed { api.putLinkSlot(offer.linkId, "response", response) }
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

/**
 * A device this phone is adding to its account (§10.3), kept in [Names.ADDING] from before the
 * server or any circle has it until it has its answer or is out again. An app that is stopped in
 * between finds it there ([finishAdding]): otherwise the family would go on sealing to a device
 * that nobody holds the secrets for, or holds at all.
 */
private class Adding(val deviceId: Bytes, val linkId: Bytes, val until: ULong, val answered: Boolean = false) {
    /** The same, from just before the answer goes to the server: from then on the device may have it. */
    fun answered(): Adding = Adding(deviceId, linkId, until, answered = true)

    fun encode(): ByteArray = encode {
        bytes(deviceId)
        bytes(linkId)
        u64(until)
        flag(answered)
    }

    companion object {
        fun decode(raw: ByteArray): Adding? = attempt {
            readAll(raw) { Adding(Bytes.of(bytes(16)), Bytes.of(bytes(16)), u64(), flag()) }
        }.getOrNull()
    }
}

private fun Client.adding(): List<Adding> = storageRead(Names.ADDING)?.let { framesLenient(it) }?.mapNotNull { Adding.decode(it) } ?: emptyList()

private fun Client.writeAdding(all: List<Adding>) {
    if (all.isEmpty()) storageDelete(Names.ADDING) else storageWrite(Names.ADDING, frames(*all.map { it.encode() }.toTypedArray()))
}

private suspend fun Client.note(device: Adding) = lock.withLock { writeAdding(adding().filter { it.deviceId != device.deviceId } + device) }

private suspend fun Client.noteDone(deviceId: Bytes) = lock.withLock { writeAdding(adding().filter { it.deviceId != deviceId }) }

/** Takes out again a device that never got its answer: from every circle that has it, then from the server ([keepRemoving]). */
private suspend fun Client.takeBack(deviceId: Bytes) {
    // The entry whose answer was lost is in the log all the same. A log that can't be fetched now is looked at again on a later round.
    val behind = circles().filter { id -> attempt { sync(id) }.onFailure { listener.failed("taking back a device that wasn't linked", it) }.isFailure }
    keepRemoving(listOf(deviceId))
    if (behind.isEmpty()) noteDone(deviceId) else lock.withLock { writeAdding(adding().map { if (it.deviceId == deviceId) Adding(it.deviceId, it.linkId, it.until) else it }) }
    removeLostOnce()
}

/**
 * Settles the devices an earlier run of the app was stopped at while it added them ([Adding]), on
 * the app's rounds and before another is added. One that never got its answer is taken out again:
 * its person sees on it that nothing came, and adds it anew. One that may have got it stays if it
 * did: the server still has the answer, or the device has logged in since. When neither is so, it
 * may have the answer and no connection yet, so it has a day.
 */
suspend fun Client.finishAdding() {
    if (addingDevice) return
    for (device in lock.withLock { adding() }) {
        val has = if (device.answered) hasAnswer(device) else false
        if (has == true) noteDone(device.deviceId) else if (has == false) takeBack(device.deviceId)
    }
}

/** Whether [device] has the answer this phone was posting to it when it was stopped; null while nobody can tell. */
private suspend fun Client.hasAnswer(device: Adding): Boolean? {
    try {
        return authed { api.linkSlot(device.linkId, "response", 0) } != null
    } catch (e: ApiException) {
        if (e.status != 404 && e.status != 410) throw e
    }
    // The mailbox has ended.
    val registered = authed { api.devices() }.firstOrNull { it.deviceId == device.deviceId } ?: return false
    if (registered.lastSeenAt > 0UL) return true
    return if (clock.now() < device.until + ANSWER_LASTS_MS) null else false
}

/** How long after its code ran out a device that may have its answer has to log in, before it is taken out again. */
private const val ANSWER_LASTS_MS = 86_400_000UL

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
 *
 * The old kit is gone, and the new one in the family, before anyone has seen its code. So this
 * phone notes from the start that it began one, and [kitLeft] says what came of it until the
 * person has it ([confirmKit]).
 */
suspend fun Client.makeRecoveryKit(): RecoveryKit {
    if (!keys.kind.isPhoneOrTablet) throw ClientException("only a phone or tablet makes a recovery kit")
    checkConfirmed()
    return withIdentityKey(IdentityUse.RECOVERY_KIT) { ikSeed, ik ->
        finishRotation(ikSeed)
        val seed = p.random(32)
        val now = clock.now()
        val cert = DeviceCert.issue(p, ik, keys.accountId, p.crypto.ed25519(seed).publicKey, DeviceKind.RECOVERY, now)
        val there = recoveryDevices()
        lock.withLock {
            val begun = begunKits()
            storageWrite(Names.KIT_BEGUN, BegunKits(begun.unseen + cert.deviceId(p), begun.before + (there - begun.unseen)).encode())
        }
        removeRecoveryDevice()
        registerDevice(cert, null)
        lock.withLock {
            storageWrite(Names.RECOVERY, cert.encode())
            storageDelete(Names.KIT_OLD)
        }
        for (id in circles()) appendRecovery(id, cert)
        RecoveryKit(serverUrl, serverKey, keys.accountId, Bytes.of(ikSeed), keys.chain, Bytes.of(seed), now)
    }
}

/** The account's recovery devices in the circles this device is in. */
private suspend fun Client.recoveryDevices(): Set<Bytes> = circles().flatMapTo(LinkedHashSet()) { id ->
    state(id)?.members?.get(keys.accountId)?.devices?.values.orEmpty().filter { it.kind == DeviceKind.RECOVERY }.map { it.id }
}

/**
 * The recovery devices of the kits this phone began to make ([makeRecoveryKit]) since the person
 * last said that they have one: [unseen] are the new ones', and [before] those of the kits they had.
 */
private class BegunKits(val unseen: Set<Bytes>, val before: Set<Bytes>) {
    fun encode(): ByteArray = frames(frames(*unseen.map { it.toByteArray() }.toTypedArray()), frames(*before.map { it.toByteArray() }.toTypedArray()))

    companion object {
        fun decode(raw: ByteArray): BegunKits {
            val (unseen, before) = List(2) { i -> framesLenient(raw).getOrNull(i)?.let { framesLenient(it) }.orEmpty().mapTo(LinkedHashSet()) { Bytes.of(it) } }
            return BegunKits(unseen, before)
        }
    }
}

/** Under the lock. */
private fun Client.begunKits(): BegunKits = storageRead(Names.KIT_BEGUN)?.let { BegunKits.decode(it) } ?: BegunKits(emptySet(), emptySet())

/** What the making of a recovery kit left behind, where it stopped half way or nobody said they have the kit. */
enum class KitLeft {
    /** The family has a kit whose code nobody may have seen: the app closed over it, or an answer was lost. */
    UNSEEN,

    /** The kit there was is out, and no new one is in. */
    GONE,
}

/**
 * What is left of the last recovery kit this phone began to make, as the family's log has it: null
 * once the person has it ([confirmKit]) or took it out, or where another kit is in since.
 */
suspend fun Client.kitLeft(): KitLeft? {
    val begun = lock.withLock { begunKits() }
    if (begun.unseen.isEmpty() || circles().isEmpty()) return null
    val there = recoveryDevices()
    return when {
        there.any { it in begun.unseen } -> KitLeft.UNSEEN
        there.isEmpty() && begun.before.isNotEmpty() -> KitLeft.GONE
        else -> null
    }
}

/** The person has the recovery kit this phone made last: they printed it, or wrote it down. */
suspend fun Client.confirmKit() = lock.withLock { storageDelete(Names.KIT_BEGUN) }

/**
 * Takes the account's recovery device out (§10.4), once the person has passed the same check:
 * from every circle, then from the server, so that its kit adds nothing any more. With
 * [keepTrying], what doesn't work now is tried again on each round ([keepRemoving]): for a kit
 * that is worth nothing any more. Without, as before making a new kit, a try that fails leaves
 * the old one good until the person tries again.
 */
suspend fun Client.removeRecoveryDevice(keepTrying: Boolean = false) {
    val old = recoveryDevices()
    if (keepTrying) {
        lock.withLock {
            storageDelete(Names.RECOVERY)
            storageDelete(Names.KIT_BEGUN)
        }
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

/** The wait before each further try to take a device out, times the number of tries so far. */
private const val LOST_RETRY_MS = 2_000L

/** Stands where a circle's ID does in [Names.LOST], for a device to take off the server. No circle has this ID. */
internal val ON_SERVER = Bytes.of(ByteArray(16))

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
