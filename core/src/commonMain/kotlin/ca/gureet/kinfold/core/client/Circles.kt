// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.MemberTerms
import ca.gureet.kinfold.core.log.PolicyChange
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import ca.gureet.kinfold.core.push.WatchGrant
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.rendezvous.JoinRequestContents
import ca.gureet.kinfold.core.rendezvous.Joining
import ca.gureet.kinfold.core.rendezvous.RendezvousException
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.cancellation.CancellationException

/** An invite this device made and keeps until someone joins with it or it ends (PROTOCOL.md §9.1). */
class PendingInvite(val invite: Invite, val inviteId: Bytes) {
    /** What the invitee scans or pastes: `KFI0` and the invite. */
    val code: String get() = invite.code

    /**
     * Whether a new phone can register with the server through this invite: false when the
     * server minted no registration token with it, as when its operator hasn't turned on member
     * tokens (API.md §9). Only a phone already on the server could join with it then.
     */
    val canRegister: Boolean get() = invite.regToken.size > 0
}

/** Someone admitted to a circle through an invite. [name] is what they typed; nothing verifies it. */
class Admitted(val accountId: Bytes, val deviceId: Bytes, val name: String)

/**
 * A circle this device joined. [detailsMatched] is false when the entry that added it carries
 * details that didn't open to the terms it accepted: it has then joined as an adult (§9.4).
 */
class Joined(val circleId: Bytes, val detailsMatched: Boolean)

/** The terms for an adult (§5.5): no guardians, and the rules a teen would have, which don't apply. */
fun adultTerms(): MemberTerms = MemberTerms(Role.ADULT.code, 0UL, emptyList(), Rules.DEFAULT)

/**
 * Creates a circle with this device as its founder and only admin (PROTOCOL.md §5.3): a `GENESIS`
 * entry under a fresh epoch secret, with [name] in its encrypted details. On a device with an
 * X-Wing key, the circle then requires post-quantum encryption at once, with a new epoch (§16.7).
 * The circle's ID.
 */
suspend fun Client.createCircle(name: String): Bytes {
    val nameBytes = name.encodeToByteArray()
    require(nameBytes.size in 1..128) { "a circle's name is 1 to 128 bytes" }
    val mine = lock.withLock { keysToPublish() }
    val secret = p.random(32)
    val header = EntryHeader(
        Protocol.VERSION, Protocol.SUITE, EntryType.GENESIS.code, Bytes.zero(16), 0UL, Bytes.zero(32), clock.now(), mine.deviceId, 0,
    )
    val details = Details.seal(p, secret, header.encode(), Details.encodeGenesis(name))
    val body = Body.Genesis(mine.cert, mine.chain, mine.bundle, Details.epochCommit(p, 0, secret), details)
    val genesis = LogEntry.build(p, mine.signing, header, body.encode())
    val circleId = LogEntry.circleId(p, genesis)
    // The secret is kept before the circle exists on the server, so that a crash can't leave a circle nobody can read.
    addCircle(circleId, mapOf(0L to secret))
    try {
        val created = authed { api.createCircle(genesis) }
        if (created != circleId) throw ClientException("the server named the new circle wrongly")
        sync(circleId)
    } catch (e: Exception) {
        dropCircle(circleId)
        throw e
    }
    // A circle founded on a phone with an X-Wing key requires them straight away (§16.7); if that
    // doesn't get through now, the admin's phone tries again as it keeps the family up.
    if (keys.bundle.pq) {
        try {
            requirePostQuantum(circleId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            listener.failed("requiring post-quantum encryption", e)
        }
    }
    spreadRecovery()
    return circleId
}

/**
 * Appends a `POLICY` entry (PROTOCOL.md §5.3, §6.5) that makes [change]: a teen's rules or
 * guardians, a pause granted or revoked, teen settings ended, or the circle's name. Every phone
 * checks it against the private rules; one they refuse stays in the log, flagged, and changes
 * nothing. A device that lacks an epoch secret may not author one (§6.5).
 */
suspend fun Client.policy(circleId: Bytes, change: PolicyChange) {
    appendEntry(circleId) { state, secrets ->
        if (state.privateUnknownFrom != null) throw ClientException("this device can't change the circle's settings until it has every epoch secret")
        val secret = secrets[state.epoch] ?: throw ClientException("this device lacks the circle's current epoch secret")
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.POLICY.code, circleId, (state.seq + 1).toULong(), state.head,
            clock.now(), keys.deviceId, state.epoch,
        )
        val details = Details.seal(p, secret, header.encode(), change.encode())
        LogEntry.build(p, keys.signing, header, Body.Policy(details).encode())
    }
}

/**
 * Makes an invite to [circleId] (§9.1) offering [terms], and registers it with the server, which
 * mints a registration token with it where the operator allows that. [circleName], [inviterName]
 * and [guardianNames] (one for each guardian in [terms], in order) are hints for the join screen.
 * The invite is kept until it is used or ends.
 */
suspend fun Client.invite(
    circleId: Bytes,
    circleName: String,
    inviterName: String,
    validForMs: ULong = 86_400_000UL,
    terms: MemberTerms = adultTerms(),
    guardianNames: List<String> = emptyList(),
): PendingInvite {
    require(guardianNames.isEmpty() || guardianNames.size == terms.guardians.size) { "one name for each guardian, or none" }
    require(guardianNames.none { '\n' in it }) { "a guardian's name has no line breaks" }
    lock.withLock { checkConfirmed(circleId) }
    val secret = Bytes.of(p.random(16))
    val salt = Bytes.of(p.random(16))
    val inviteId = Joining.inviteId(p, secret)
    val expiresAt = clock.now() + validForMs
    val token = authed { api.createInvite(circleId, inviteId, expiresAt, regToken = true) } ?: Bytes.of(ByteArray(0))
    val invite = Invite(
        serverUrl, serverKey, circleId, secret, Bytes.of(keys.identityPub), expiresAt, token, salt,
        Bytes.of(terms.encode()), circleName, inviterName, guardianNames,
    )
    lock.withLock {
        storageWrite(Names.invite(inviteId), invite.encode())
        storageWrite(Names.INVITES, frames(*(pendingInviteIds() + inviteId).map { it.toByteArray() }.toTypedArray()))
    }
    return PendingInvite(invite, inviteId)
}

/**
 * The invites this device made that haven't been used and haven't ended, and those that ended while
 * someone was half let in ([halfAdmitted]), who is still owed the rest. Every other one is forgotten
 * here a day after its end, with its secret: a day, so that a phone whose clock was ahead for a
 * moment loses none that is still open.
 */
suspend fun Client.pendingInvites(): List<PendingInvite> {
    val now = clock.now()
    val open = ArrayList<PendingInvite>()
    for ((id, invite) in lock.withLock { pendingInviteIds().map { it to readInvite(it) } }) {
        val pending = invite?.let { PendingInvite(it, id) }
        if (pending != null && (invite.expiresAt > now || halfAdmitted(pending))) {
            open.add(pending)
        } else if (invite == null || invite.expiresAt + INVITE_KEPT_MS < now) {
            forgetInvite(id)
        }
    }
    return open
}

/** The invite [id] as this device keeps it; null for one that can't be read, which nobody can be let in with. Under the lock. */
private fun Client.readInvite(id: Bytes): Invite? = try {
    storageRead(Names.invite(id))?.let { Invite.parse(it) }
} catch (_: ProtocolException) {
    null
} catch (_: StorageDamagedException) {
    null
}

/**
 * Someone asking to join with [PendingInvite]'s invite, whose request checked out (§9.2): the name
 * they gave, and the keys the inviter's app needs for the safety code (§11) before the person taps
 * Allow. [name] is what the invitee typed, empty if nothing; nothing verifies it.
 */
class JoinAsk internal constructor(
    val name: String,
    val accountId: Bytes,
    val deviceId: Bytes,
    /** The invitee's identity key, for [ca.gureet.kinfold.core.identity.SafetyCode]. */
    val ikPub: Bytes,
    internal val contents: JoinRequestContents,
) {
    /** Whether the phone asking can use post-quantum encryption: its bundle has an X-Wing key (§4.4). */
    val postQuantum: Boolean get() = contents.bundle.pq
}

/**
 * The requests waiting on [pending] that check out (§9.2), opened but not acted on, so that an app
 * can show each name and safety code first. A request that doesn't check out is reported to the
 * listener and left out. Empty when nobody is waiting; [ApiException] with 410 once the invite has
 * ended, after which it is forgotten.
 */
suspend fun Client.joinAsks(pending: PendingInvite): List<JoinAsk> {
    val requests = try {
        authed { api.joinRequests(pending.inviteId) }
    } catch (e: ApiException) {
        if (e.status == 410) forgetInvite(pending.inviteId)
        throw e
    }
    return requests.mapNotNull { msg ->
        try {
            val req = Joining.openRequest(p, pending.invite, msg, clock.now())
            JoinAsk(PlainText.line(req.name) ?: "", req.cert.accountId, req.cert.deviceId(p), req.cert.ikPub, req)
        } catch (e: RendezvousException) {
            listener.failed("opening a join request", e)
            null
        }
    }
}

/**
 * Admits [ask] (§9.2), once the person has seen its name and safety code and tapped Allow: appends
 * `ADD_MEMBER` with exactly the invite's salt and terms, sends `welcome` to the new device and
 * posts the result. The invite is used up.
 *
 * Any of the three requests can fail. Until the last is done the invite is kept, so this can be
 * called again, and goes on from where it stopped: someone whose entry is in the log already gets
 * no second one. [finishAdmitting] does the same without [ask], which the server forgets as the
 * entry goes in; [decline] takes them out again.
 *
 * [PostQuantumRequiredException] when the phone asking can't use post-quantum encryption
 * ([JoinAsk.postQuantum]) and the family requires it, or every device in it can and no day for
 * older devices is under way ([olderNeedsAdmin], §16.7), judged on the state the `ADD_MEMBER`
 * builds on. With [allowOlder], once the admin has been told what it means and agreed, the family
 * stops requiring it first, if it does; but only once the `ADD_MEMBER` is known to pass the log's
 * rules without it, and if the add still fails, the family requires it again at once.
 */
suspend fun Client.admit(pending: PendingInvite, ask: JoinAsk, asAdmin: Boolean = false, allowOlder: Boolean = false): Admitted {
    // An answer to an earlier try may have been lost: the family doesn't stop requiring anything for someone who is in.
    if (allowOlder && !ask.postQuantum) sync(pending.invite.circleId)
    if (addedWith(pending) == null) append(pending, ask, asAdmin, allowOlder)
    val added = addedWith(pending)
    if (added == null || added.member.cert.deviceId(p) != ask.deviceId || added.member.consentSig != ask.contents.consent) {
        throw ClientException("the invite has been used: make a new one")
    }
    finish(pending, added)
    return Admitted(ask.accountId, ask.deviceId, ask.name)
}

/** The `ADD_MEMBER` for [ask], unless the log has one with [pending]'s invite by the time it gets there. */
private suspend fun Client.append(pending: PendingInvite, ask: JoinAsk, asAdmin: Boolean, allowOlder: Boolean) {
    val invite = pending.invite
    val req = ask.contents
    // The entry, with every check but whether the family takes a phone without an X-Wing key.
    val build: suspend (CircleState, Map<Long, ByteArray>) -> ByteArray = { state, secrets ->
        val secret = secrets[state.epoch] ?: throw ClientException("this device lacks the circle's current epoch secret")
        if (!presenceGateAllows(state, req.cert.kind ?: DeviceKind.PHONE, req.bundle)) {
            throw ClientException("their phone needs a newer version of the app to join this family, since it lets Home Assistant in")
        }
        val header = EntryHeader(
            Protocol.VERSION, Protocol.SUITE, EntryType.ADD_MEMBER.code, invite.circleId, (state.seq + 1).toULong(), state.head,
            clock.now(), keys.deviceId, state.epoch,
        )
        val details = Details.seal(p, secret, header.encode(), Details.encodeMember(invite.termsSalt.toByteArray(), invite.terms))
        val body = Body.AddMember(req.cert, req.chain, req.bundle, pending.inviteId, req.termsCommit, req.consent, asAdmin, details)
        LogEntry.build(p, keys.signing, header, body.encode())
    }
    val older = !req.bundle.pq
    val cleared = if (allowOlder && older) letOlderIn(listOf(invite.circleId), build) else emptyList()
    try {
        appendEntry(invite.circleId) { state, secrets ->
            if (pending.inviteId in state.usedInvites) throw AlreadyDone()
            if (older && (requiresPostQuantum(state) || !allowOlder && olderNeedsAdmin(invite.circleId, state))) {
                throw PostQuantumRequiredException(state.members[keys.accountId]?.admin == true, requiresPostQuantum(state))
            }
            build(state, secrets)
        }
    } catch (_: AlreadyDone) {
        // The answer to an earlier try was lost, and the log has the entry.
    } catch (e: Exception) {
        if (e !is CancellationException) requireAgain(cleared)
        throw e
    }
}

/** The entry that let someone in with an invite, and its hash. */
private class AddedWith(val member: Body.AddMember, val head: Bytes)

/** The `ADD_MEMBER` with [pending]'s invite, as long as whom it added is in the circle by it. */
private suspend fun Client.addedWith(pending: PendingInvite): AddedWith? {
    val circleId = pending.invite.circleId
    val st = state(circleId) ?: return null
    if (pending.inviteId !in st.usedInvites) return null
    val later = HashSet<Bytes>()
    for (raw in entries(circleId).asReversed()) {
        val entry = LogEntry.parse(raw)
        if (entry.header.typeCode != EntryType.ADD_MEMBER.code) continue
        val member = Body.parse(EntryType.ADD_MEMBER, entry.body) as? Body.AddMember ?: continue
        if (member.inviteId == pending.inviteId) {
            // Someone taken out since, and let in again with another invite, owes this one nothing.
            val there = member.cert.accountId !in later && st.device(member.cert.deviceId(p)) != null
            return if (there) AddedWith(member, LogEntry.hash(p, raw)) else null
        }
        later.add(member.cert.accountId)
    }
    return null
}

/**
 * What follows the entry: the new device's welcome, and the result it waits for. Either may go
 * twice. A result the server holds already is one whose answer was lost. Once the invite has ended,
 * nothing can be posted for it: it is forgotten, and [ApiException] tells the caller.
 */
private suspend fun Client.finish(pending: PendingInvite, added: AddedWith) {
    val circleId = pending.invite.circleId
    send(circleId, Payloads.welcome(secrets(circleId), added.head), to = listOf(added.member.cert.deviceId(p)), wake = Wake.NOTIFY)
    try {
        authed { api.putJoinResult(pending.inviteId, Joining.result(p, pending.invite.secret, Joining.ADDED, added.head)) }
    } catch (e: ApiException) {
        if (e.status == 404 || e.status == 410) forgetInvite(pending.inviteId)
        if (e.error != "slot_taken") throw e
    }
    forgetInvite(pending.inviteId)
}

/** Whether the log has someone by [pending]'s invite whom [admit] hasn't finished letting in. */
suspend fun Client.halfAdmitted(pending: PendingInvite): Boolean = addedWith(pending) != null

/**
 * Lets in the rest of the way whoever the log has by [pending]'s invite, where [admit] was cut
 * short after its entry: the person said yes to them, and their phone waits for its welcome and the
 * result. The app calls it on its rounds, since the server keeps no request to show again once the
 * entry is in. Null when the log has nobody by it. [Admitted.name] is empty.
 */
suspend fun Client.finishAdmitting(pending: PendingInvite): Admitted? {
    val added = addedWith(pending) ?: return null
    finish(pending, added)
    return Admitted(added.member.cert.accountId, added.member.cert.deviceId(p), "")
}

/**
 * Admits the first person waiting on [pending] whose request checks out, without asking anyone:
 * for a test harness. An app uses [joinAsks] and shows each one before [admit]. Null when nobody
 * is waiting.
 */
suspend fun Client.admit(pending: PendingInvite, asAdmin: Boolean = false): Admitted? =
    joinAsks(pending).firstOrNull()?.let { admit(pending, it, asAdmin) }

/**
 * Turns down whoever is waiting on [pending] (§9.3): posts a declined result, so the invitee stops
 * waiting, and forgets the invite. An invite answers only once, so it is over; the server keeps
 * the result for a day, long enough for the invitee to read it (API.md §9), and then ends it.
 *
 * Someone whom an [admit] that was cut short had put in the family's log goes out of it first, with
 * a new epoch, as any member an admin removes.
 */
suspend fun Client.decline(pending: PendingInvite) {
    val circleId = pending.invite.circleId
    // The log as the server has it now: the answer to the entry may be what was lost.
    attempt { sync(circleId) }.exceptionOrNull()?.let { listener.failed("looking for someone half let in", it) }
    val added = addedWith(pending)
    if (added != null) removeMember(circleId, added.member.cert.accountId)
    try {
        authed { api.putJoinResult(pending.inviteId, Joining.result(p, pending.invite.secret, Joining.DECLINED, Bytes.of(ByteArray(32)))) }
    } catch (e: ApiException) {
        // They are out, which is what counts, though the invite has ended or told them they were in.
        if (added == null || e.error != "slot_taken" && e.status != 404 && e.status != 410) throw e
    }
    forgetInvite(pending.inviteId)
}

/** Ends [pending] before anyone uses it: the server deletes it, and this device forgets it. */
suspend fun Client.endInvite(pending: PendingInvite) {
    try {
        authed { api.deleteInvite(pending.inviteId) }
    } catch (e: ApiException) {
        if (e.status != 404 && e.status != 410) throw e
    }
    forgetInvite(pending.inviteId)
}

/**
 * Joins the circle of [invite] (§9.2–9.4): posts a join request, waits for the inviter's answer,
 * fetches and verifies the log, checks the entry that added this device, and takes the welcome.
 * The app shows the invite's terms and gets the person's agreement before calling this.
 */
suspend fun Client.join(invite: Invite, name: String, timeoutMs: Long = 600_000L): Joined {
    if (invite.serverUrl != serverUrl || invite.serverKey != serverKey) throw ClientException("the invite is for another server")
    val circleId = invite.circleId
    val inviteId = invite.inviteId(p)
    val termsCommit = invite.termsCommit(p)
    val mine = lock.withLock { keysToPublish() }
    val consent = withIdentityKey(IdentityUse.JOIN) { _, ik -> Joining.consent(p, ik, circleId, inviteId, mine.cert, mine.bundle, termsCommit) }
    val request = Joining.request(p, invite.secret, mine.cert, mine.chain, mine.bundle, termsCommit, consent, name)
    val deadline = monotonicMillis() + timeoutMs
    // Kept from the start, so that the welcome, which can come on the stream at any moment, finds the circle.
    addCircle(circleId)
    val head: Bytes
    try {
        authed { api.postJoinRequest(inviteId, request) }
        var result: ByteArray? = null
        while (result == null) {
            if (monotonicMillis() > deadline) throw ClientException("no answer to the join request in time")
            result = authed { api.joinResult(inviteId, RESULT_WAIT_S) }
        }
        val (outcome, h) = Joining.openResult(p, invite.secret, result)
        if (outcome != Joining.ADDED) throw ClientException("the inviter declined")
        head = h
        sync(circleId)
        checkAdded(invite, inviteId, termsCommit, consent, head)
    } catch (e: Exception) {
        // Not added, or not by the entry this device asked for: it isn't a member (§9.4).
        dropCircle(circleId)
        throw e
    }
    while (true) {
        val state = state(circleId) ?: throw ClientException("this device left the circle while joining")
        if (state.epoch in secrets(circleId)) {
            spreadRecovery()
            val seq = state.hashes.indexOf(head).toLong()
            return Joined(circleId, state.flags.none { it.first == seq && it.second == Reason.BAD_DETAILS })
        }
        if (monotonicMillis() > deadline) throw ClientException("no welcome in time")
        if (fetchInbox() == 0) delay(WELCOME_POLL_MS)
    }
}

/**
 * What §9.4 asks of a new member: the log is the invite's circle, and the entry the result names
 * adds this device with its own invite ID, terms commitment and consent, authored by a device of
 * the account whose identity key is in the invite, as the log stood before that entry.
 */
private suspend fun Client.checkAdded(invite: Invite, inviteId: Bytes, termsCommit: Bytes, consent: Bytes, head: Bytes) {
    val state = state(invite.circleId) ?: throw ClientException("not in the circle")
    if (state.circleId != invite.circleId) throw ClientException("the log isn't the invite's circle")
    val seq = state.hashes.indexOf(head)
    if (seq < 0) throw ClientException("the log doesn't hold the entry the inviter named")
    val all = entries(invite.circleId)
    val entry = LogEntry.parse(all[seq])
    val body = if (entry.header.typeCode == EntryType.ADD_MEMBER.code) Body.parse(EntryType.ADD_MEMBER, entry.body) as? Body.AddMember else null
    if (body == null || body.cert.deviceId(p) != keys.deviceId || body.inviteId != inviteId || body.termsCommit != termsCommit || body.consentSig != consent) {
        throw ClientException("the entry the inviter named doesn't answer this device's request")
    }
    val before = MemberLog.replay(p, all.subList(0, seq), null).first
    val author = before.device(entry.header.author)
    if (author == null || before.members[author.accountId]?.ikPub != invite.inviterIkPub) {
        throw ClientException("the entry adding this device wasn't made by the inviter")
    }
}

private suspend fun Client.forgetInvite(inviteId: Bytes) {
    lock.withLock {
        storageDelete(Names.invite(inviteId))
        storageWrite(Names.INVITES, frames(*pendingInviteIds().filter { it != inviteId }.map { it.toByteArray() }.toTypedArray()))
    }
}

/** How long an invite is kept after its end, by this phone's trusted clock ([pendingInvites]). */
private const val INVITE_KEPT_MS: ULong = 86_400_000uL

private fun Client.pendingInviteIds(): List<Bytes> =
    storageRead(Names.INVITES)?.let { framesLenient(it) }?.filter { it.size == 16 }?.map { Bytes.of(it) } ?: emptyList()

/**
 * Issues a silence-watch grant (§14.1) from this device to [watcher]'s account, telling it after
 * [afterMin] minutes of silence, for [validForMs], and sends it to the circle as `watch_grant`.
 * A phone issues one only with its person's agreement, or under a teen's rules.
 */
suspend fun Client.grantWatch(
    circleId: Bytes,
    watcher: Bytes,
    afterMin: Int,
    validForMs: ULong = WEEK_MS,
    issued: suspend (WatchGrant) -> Unit = {},
): WatchGrant {
    val now = clock.now()
    val grant = WatchGrant.issue(p, keys.signing, circleId, keys.deviceId, watcher, afterMin, now, now + validForMs)
    // Before it goes, so that an ending can name it even if the send is cut short.
    issued(grant)
    send(circleId, Payloads.watchGrant(grant))
    return grant
}

/**
 * Registers a grant this account was given (API.md §8), once it checks out as the server will
 * check it. It is put again after every login, until it ends.
 */
suspend fun Client.registerWatch(grant: WatchGrant) {
    val state = state(grant.circleId) ?: throw ClientException("not a member of the grant's circle")
    if (grant.watcherAccount != keys.accountId || !grant.isValidAt(p, state, clock.now())) {
        throw ClientException("the grant isn't a valid one for this account")
    }
    authed { api.putWatch(grant.circleId, grant.watchedDevice, grant.encode()) }
    lock.withLock { keepGrant(grant) }
}

/** The watches this account holds in [circleId], and those on its devices (API.md §8). */
suspend fun Client.watches(circleId: Bytes): List<WatchInfo> = authed { api.watches(circleId) }

/**
 * Ends [watcher]'s watch on this device (API.md §8), as its person may at any time (§14.1). The
 * server then refuses every grant this device issued up to [newest], the `issued_at` of the
 * newest grant it gave [watcher], so the watcher can't bring the watch back with one it kept,
 * and takes the next one at once. Without [newest] the server refuses every grant issued up to 10
 * minutes after now. Nothing happens if there was no such watch.
 */
suspend fun Client.endWatch(circleId: Bytes, watcher: Bytes, newest: ULong? = null) {
    try {
        authed { api.deleteWatch(circleId, keys.deviceId, watcher, newest) }
    } catch (e: ApiException) {
        if (e.status != 404) throw e
    }
}

/** The grant a `watch_grant` payload carries, or null if it carries none that parses. */
fun grantOf(payload: Json.Obj): WatchGrant? {
    if (payload.string("t") != "watch_grant") return null
    val raw = payload.string("grant")?.let { Base64Url.decode(it) } ?: return null
    return try {
        WatchGrant.parse(raw)
    } catch (_: ProtocolException) {
        null
    }
}

/** A push registration for an app the family builds itself, which its server reaches through Apple directly (API.md §12). */
fun apnsRegistration(notifyToken: ByteArray, locateToken: ByteArray?, environment: String): Json.Obj {
    val fields = LinkedHashMap<String, Json>()
    fields["kind"] = Json.Str("apns")
    fields["notify"] = Json.Str(Base64Url.encode(notifyToken))
    locateToken?.let { fields["locate"] = Json.Str(Base64Url.encode(it)) }
    fields["environment"] = Json.Str(environment)
    return Json.Obj(fields)
}

/** How long a join waits for the inviter's answer in one call (API.md §9). */
private const val RESULT_WAIT_S = 25

private const val WELCOME_POLL_MS = 2_000L

private const val WEEK_MS: ULong = 604_800_000UL

