// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.Protocol
import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.crypto.DeviceKey
import ca.gureet.kinfold.core.crypto.Label
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.identity.KeyBundle
import ca.gureet.kinfold.core.identity.Wrap
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryHeader
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.cancellation.CancellationException

/**
 * Epoch wraps (PROTOCOL.md §5.6): a new epoch's secret, sealed to every receiving device active
 * after the entry that starts it.
 */
internal object EpochWraps {
    /** What opening this device's wrap in an entry gave. */
    sealed class Opened {
        /** The entry has no wrap for this device, as for a device that joined after it. */
        data object NotARecipient : Opened()

        /** It has one, but it doesn't open with any key this device holds: locked out of the epoch. */
        data object Failed : Opened()

        class Secret(val secret: ByteArray) : Opened()
    }

    /**
     * info = H("epoch-wrap", circle_id ‖ u64(seq) ‖ prev_hash ‖ u32(new epoch) ‖ recipient_device_id ‖ key_id ‖ u16(suite)),
     * from the entry's header.
     */
    suspend fun info(p: Primitives, header: EntryHeader, newEpoch: Long, recipient: Bytes, keyId: Bytes, suite: Int): ByteArray = p.h(
        Label.EPOCH_WRAP,
        encode {
            bytes(header.circleId)
            u64(header.seq)
            bytes(header.prevHash)
            u32(newEpoch)
            bytes(recipient)
            bytes(keyId)
            u16(suite)
        },
    )

    /**
     * [secret], for the epoch after [header]'s, sealed to each of [devices] under its current key, in
     * device ID order, each with the suite §4.6 requires between the entry's author and that device,
     * both judged by [state], the log the entry follows.
     */
    suspend fun seal(p: Primitives, state: CircleState, header: EntryHeader, devices: List<Device>, secret: ByteArray): List<Wrap> {
        val author = state.device(header.author) ?: throw ClientException("the author isn't a device of the circle")
        val senderPq = state.authorPq(author)
        return devices.sortedBy { it.id }.map { d ->
            val bundle = d.bundle ?: throw ClientException("a receiving device has no key bundle")
            val keyId = d.keyId ?: bundle.keyId(p)
            val suite = Protocol.wrapSuite(senderPq, bundle.pq)
            Wrap.seal(p, d.id, bundle, suite, info(p, header, header.epoch + 1, d.id, keyId, suite), secret)
        }
    }

    /** This device's wrap in [raw], an entry that starts an epoch, opened with the key its `key_id` names among [keys]. */
    suspend fun open(p: Primitives, raw: ByteArray, me: Bytes, keys: Map<Bytes, DeviceKey>): Opened {
        val entry = LogEntry.parse(raw)
        val type = EntryType.of(entry.header.typeCode) ?: return Opened.NotARecipient
        val wraps = try {
            when (val b = Body.parse(type, entry.body)) {
                is Body.RemoveMember -> b.wraps
                is Body.RemoveDevice -> b.wraps
                is Body.Rekey -> b.wraps
                else -> return Opened.NotARecipient
            }
        } catch (_: ProtocolException) {
            return Opened.NotARecipient
        }
        val wrap = wraps.firstOrNull { it.recipient == me } ?: return Opened.NotARecipient
        val key = keys[wrap.keyId] ?: return Opened.Failed
        val secret = wrap.open(key, info(p, entry.header, entry.header.epoch + 1, me, wrap.keyId, wrap.suite)) ?: return Opened.Failed
        return Opened.Secret(secret)
    }
}

/** A removal's body when it starts no epoch (§5.3): a zero commitment and no wraps. */
internal val NO_EPOCH: Pair<Bytes, List<Wrap>> = Bytes.zero(32) to emptyList()

/** Nothing left to do: the change the caller asked for is already made, by someone else or before. */
internal class AlreadyDone : Exception("already done")

/** The header of the entry this device appends next to [state]. */
internal fun Client.nextHeader(state: CircleState, type: EntryType): EntryHeader = EntryHeader(
    Protocol.VERSION, Protocol.SUITE, type.code, state.circleId ?: throw ClientException("the circle has no log yet"),
    (state.seq + 1).toULong(), state.head, clock.now(), keys.deviceId, state.epoch,
)

/** A new epoch for the entry [header] starts on [state]: its commitment, and its secret wrapped to every receiving device that [stays]. */
private suspend fun Client.newEpoch(state: CircleState, header: EntryHeader, stays: (Device) -> Boolean): Pair<Bytes, List<Wrap>> {
    val secret = p.random(32)
    val wraps = EpochWraps.seal(p, state, header, state.receivingDevices().filter(stays), secret)
    return Details.epochCommit(p, state.epoch + 1, secret) to wraps
}

private fun Client.isAdmin(state: CircleState): Boolean = state.members[keys.accountId]?.admin == true

/**
 * Removes [account] from [circleId] (PROTOCOL.md §6.4). An admin removing someone else starts a new
 * epoch, wrapped to every device that stays, so the person removed can read nothing sent after.
 * Anyone may remove themselves, which is leaving ([leave]); that starts no epoch, since they would
 * know its secret, and leaves a rekey pending for an admin. Refused locally, as the log would
 * refuse it, when this device may not (§6.7).
 */
suspend fun Client.removeMember(circleId: Bytes, account: Bytes) {
    if (account == keys.accountId) return leave(circleId)
    beforeRemoving(circleId)
    try {
        appendEntry(circleId) { st, _ ->
            if (account !in st.members) throw AlreadyDone()
            val header = nextHeader(st, EntryType.REMOVE_MEMBER)
            val (commit, wraps) = if (isAdmin(st)) newEpoch(st, header) { it.accountId != account } else NO_EPOCH
            LogEntry.build(p, keys.signing, header, Body.RemoveMember(account, commit, wraps).encode())
        }
    } catch (_: AlreadyDone) {
        return
    }
    putBack(circleId)
}

/**
 * The device that removes another holds the latest revision of every object first, so that it can
 * put back at once what the removed device wrote, once the removal is in the log (§8.7, Rewriting).
 */
private suspend fun Client.beforeRemoving(circleId: Bytes) {
    attempt { syncObjects(circleId) }.exceptionOrNull()?.let { listener.failed("listing a circle's objects", it) }
}

/**
 * This account leaves [circleId] (§6.4): every one of its devices is out, and this one forgets the
 * circle. Its removal starts no epoch and leaves a rekey pending. The only admin can't leave while
 * others remain: they make someone else an admin first ([setAdmin]).
 *
 * While the server's log of the circle has branched from this device's ([branched], §6.7), the
 * device can append nothing there, so it only forgets the circle. The server still lists the account
 * there until an admin removes it, and won't delete the account before then.
 */
suspend fun Client.leave(circleId: Bytes) {
    if (branched(circleId)) {
        dropCircle(circleId)
        return
    }
    val me = keys.accountId
    appendEntry(circleId, syncAfter = false, leaving = true) { st, _ ->
        val header = nextHeader(st, EntryType.REMOVE_MEMBER)
        LogEntry.build(p, keys.signing, header, Body.RemoveMember(me, NO_EPOCH.first, NO_EPOCH.second).encode())
    }
    dropCircle(circleId)
}

/**
 * Deletes this device's account from the server (API.md §5): its devices, this one among them,
 * their sessions, push registrations and watches, its invites and its share links. The account
 * leaves every circle first ([leave]); while this device knows it to be a member of one,
 * [ClientException]. A circle it was removed from doesn't count, nor one whose log has branched
 * from this device's ([branched]), where it can't leave: the server refuses while it lists the
 * account there.
 *
 * When the server no longer lets this device log in, the account is taken to be gone already, as
 * it is once another of its devices deleted it: the device can reach nothing more of it either
 * way. The device is of no use after this, and the app erases what it keeps.
 */
suspend fun Client.deleteAccount() {
    if (circles().any { state(it)?.members?.containsKey(keys.accountId) == true && !branched(it) }) throw ClientException("the account is still in a circle: leave it first")
    try {
        authed { api.deleteAccount() }
    } catch (e: ApiException) {
        if (e.status != 401) throw e
    }
    api.token = null
}

/**
 * Removes the device [deviceId] from [circleId] (§6.4): one of this account's, or, for an admin,
 * anyone's. An admin removing a device from another of their devices starts a new epoch wrapped
 * to every other receiving device; otherwise, and for a recovery device, none starts, and a
 * receiving device's removal leaves a rekey pending. Removing this device itself leaves the
 * circle from this device, which then forgets it.
 */
suspend fun Client.removeDevice(circleId: Bytes, deviceId: Bytes) {
    val self = deviceId == keys.deviceId
    if (!self) beforeRemoving(circleId)
    try {
        appendEntry(circleId, syncAfter = !self, leaving = self) { st, _ ->
            val target = st.device(deviceId) ?: throw AlreadyDone()
            val header = nextHeader(st, EntryType.REMOVE_DEVICE)
            val starts = !self && target.kind.receives && isAdmin(st)
            val (commit, wraps) = if (starts) newEpoch(st, header) { it.id != deviceId } else NO_EPOCH
            LogEntry.build(p, keys.signing, header, Body.RemoveDevice(deviceId, commit, wraps).encode())
        }
    } catch (_: AlreadyDone) {
        return
    }
    if (self) dropCircle(circleId) else putBack(circleId)
}

/**
 * Starts a new epoch in [circleId] while a rekey is pending (§6.4), as an admin's phone or tablet
 * does after someone leaves or removes their own device. False if none is pending any more:
 * another admin's device got there first.
 */
suspend fun Client.rekey(circleId: Bytes): Boolean = try {
    appendEntry(circleId) { st, _ ->
        if (!st.rekeyPending) throw AlreadyDone()
        val header = nextHeader(st, EntryType.REKEY)
        val (commit, wraps) = newEpoch(st, header) { true }
        LogEntry.build(p, keys.signing, header, Body.Rekey(commit, wraps).encode())
    }
    true
} catch (_: AlreadyDone) {
    false
}

/**
 * Changes the circle's options (§16.7): sets the bits [set], clears the bits [clear] and leaves
 * every other bit as the log has it. Bits 0 and 2 say which kinds of device it allows besides
 * phones and tablets. Only an admin may; everyone in the circle is told. Turning a kind off adds
 * no more such devices, and leaves those already in. Home Assistant can be turned on only once
 * every receiving device knows presence devices (§4.7); [withoutPresence] names whose don't.
 *
 * `SET_OPTIONS` replaces the whole options word (§6.4), so the new word is worked out inside the
 * append, from the state it builds on, and again from the new state after a conflict. A switch
 * shown from a copy of the state that has since moved then changes only its own bit: it can't
 * undo another admin's switch, nor bit 3, which an admin's phone sets by itself. Clearing bit 3
 * lets in devices without an X-Wing key, which only [allowOlderDevices] does, once an admin has
 * read what that means; asked to clear it here, this throws.
 */
suspend fun Client.setOptions(circleId: Bytes, set: Long = 0L, clear: Long = 0L) {
    require((set or clear) and Options.DEFINED.inv() == 0L) { "unknown option bits" }
    require(set and clear == 0L) { "an option bit both set and cleared" }
    require(clear and Options.PQ_ONLY == 0L) { "only letting in a device without an X-Wing key stops requiring post-quantum encryption" }
    try {
        appendEntry(circleId) { st, _ ->
            val options = (st.options or set) and clear.inv()
            if (st.options == options) throw AlreadyDone()
            if (st.members[keys.accountId]?.admin != true) throw ClientException("only the family's admins can change that")
            if (options and Options.HOME_ASSISTANT != 0L && st.options and Options.HOME_ASSISTANT == 0L && withoutPresence(st).isNotEmpty()) {
                throw ClientException("someone's device needs a newer version of the app before Home Assistant can be turned on")
            }
            if (options and Options.PQ_ONLY != 0L && !requiresPostQuantum(st) && withoutPostQuantum(st).isNotEmpty()) {
                throw ClientException("someone's device can't use post-quantum encryption yet, so the family can't require it")
            }
            LogEntry.build(p, keys.signing, nextHeader(st, EntryType.SET_OPTIONS), Body.SetOptions(options).encode())
        }
    } catch (_: AlreadyDone) {
    }
}

/** Whether [st] requires post-quantum encryption (§16.7, option bit 3): every device added needs an X-Wing key. */
fun requiresPostQuantum(st: CircleState): Boolean = st.options and Options.PQ_ONLY != 0L

/**
 * The accounts with a device whose current bundle has no X-Wing key (§4.4): until each has one,
 * the family can't require post-quantum encryption (§16.7).
 */
fun withoutPostQuantum(st: CircleState): Set<Bytes> = st.activeDevices().filter { it.bundle != null && !it.pq }.mapTo(LinkedHashSet()) { it.accountId }

/**
 * How long admins' phones leave a family open to devices without an X-Wing key after an admin
 * stops it requiring them (§16.7): a day, so that someone who isn't an admin can add one.
 */
const val OLDER_DEVICES_FOR_MS: Long = 24 * 60 * 60 * 1000L

/**
 * How far ahead of trusted time the entry that opens that day may be dated and still open it
 * (§16.7): the 10 minutes an honest server allows a `created_at` (§6.7).
 */
const val OLDER_DEVICES_AHEAD_MS: Long = 600_000L

/** The `SET_OPTIONS` that last cleared option bit 3 (§16.7): when its author dated it, and which device wrote it. */
internal class PostQuantumCleared(val at: ULong, val by: Bytes)

/**
 * The `SET_OPTIONS` in [entries] that last cleared option bit 3 (§16.7), or null if none did or
 * the latest one sets it. A later one that leaves bit 3 clear changes another bit, and neither
 * moves the day nor counts as clearing it. Every `SET_OPTIONS` in a verified log was accepted:
 * its rules are public, and breaking them is fatal (§6.4).
 */
internal fun postQuantumCleared(entries: List<ByteArray>): PostQuantumCleared? {
    var cleared: PostQuantumCleared? = null
    for (raw in entries.asReversed()) {
        // The type code is the header's fourth byte (§5.2): only a SET_OPTIONS is worth parsing.
        if (raw[3].toInt() and 0xFF != EntryType.SET_OPTIONS.code) continue
        val e = LogEntry.parse(raw)
        val options = (Body.parse(EntryType.SET_OPTIONS, e.body) as Body.SetOptions).options
        if (options and Options.PQ_ONLY != 0L) return cleared
        cleared = PostQuantumCleared(e.header.createdAt, e.header.author)
    }
    return null
}

/**
 * When the day ends that admins' phones leave [st] open to devices without an X-Wing key (§16.7):
 * a day after the `created_at` of the `SET_OPTIONS` in [entries] that last cleared option bit 3.
 * Null if [st] requires them, no admin ever cleared it, or the day was over at [now], trusted time.
 *
 * Clients don't judge `created_at` against a clock, so the entry's author, or a server that moved
 * the admin's trusted time forward before the admin cleared bit 3, could date it years ahead and
 * keep admins' phones from requiring post-quantum encryption for as long. No honest server takes
 * one more than [OLDER_DEVICES_AHEAD_MS] ahead of its own clock (§6.7), so once this device has
 * [heard] its server since it started, an entry further ahead of [now] opens no day, and admins'
 * phones require it again at once. Not before: until then trusted time is the later of the wall
 * clock and the time saved (§8.4), which can lag a day an admin opened in good faith. Times are
 * compared by subtraction (Appendix C), and the end stops at the top of the range.
 */
fun olderDevicesUntil(st: CircleState, entries: List<ByteArray>, now: ULong, heard: Boolean): ULong? {
    if (requiresPostQuantum(st)) return null
    val at = postQuantumCleared(entries)?.at ?: return null
    if (heard && at > now && at - now > OLDER_DEVICES_AHEAD_MS.toULong()) return null
    val day = OLDER_DEVICES_FOR_MS.toULong()
    if (at <= now && now - at >= day) return null
    return if (at > ULong.MAX_VALUE - day) ULong.MAX_VALUE else at + day
}

/** [olderDevicesUntil] for [circleId] at this device's trusted time (§8.4). */
suspend fun Client.olderDevicesUntil(circleId: Bytes): ULong? = lock.withLock {
    olderDevicesUntil(liveState(circleId) ?: return null, liveEntries(circleId), clock.now(), clock.hasHeard)
}

/**
 * Whether adding a member or device without an X-Wing key to [st] takes an admin's agreement, as
 * the apps decide it (§16.7), with [entries] the log [st] comes from, at trusted time [now]:
 * while the family requires post-quantum encryption (bit 3), and also while it doesn't yet but
 * every device with a bundle has an X-Wing key. Bit 3 then follows from an admin's phone after a
 * wait, by an append the server can refuse, so the apps don't wait for it: they warn an admin, who
 * may let the device in, and refuse anyone else and a recovery kit, just as under bit 3. With bit
 * 3 clear the admin's yes has nothing to clear.
 *
 * The exception is the day after an admin cleared bit 3 ([olderDevicesUntil]): that is what the
 * admin cleared it for, so that anyone in the family, and a recovery kit, can add a device
 * without an X-Wing key, which takes nobody's agreement until the day ends. The log's rules
 * (§6.4) look at bit 3 alone; this is the apps' rule, and every gate asks it here.
 */
fun olderNeedsAdmin(st: CircleState, entries: List<ByteArray>, now: ULong, heard: Boolean): Boolean {
    if (requiresPostQuantum(st)) return true
    if (olderDevicesUntil(st, entries, now, heard) != null) return false
    return withoutPostQuantum(st).isEmpty()
}

/**
 * [olderNeedsAdmin] for [st] and [entries], its log, at this device's trusted time: for a caller
 * holding [Client.lock], as inside an append, which judges by the state it builds on.
 */
internal fun Client.olderNeedsAdmin(st: CircleState, entries: List<ByteArray>): Boolean = olderNeedsAdmin(st, entries, clock.now(), clock.hasHeard)

/** [olderNeedsAdmin] for [circleId] as this device holds it now; false if the device isn't in it. */
suspend fun Client.olderNeedsAdmin(circleId: Bytes): Boolean = lock.withLock {
    val st = liveState(circleId) ?: return false
    olderNeedsAdmin(st, liveEntries(circleId))
}

/**
 * Makes [circleId] require post-quantum encryption (§16.7, option bit 3), as an admin's phone does
 * by itself once every device with a bundle has an X-Wing key, and then starts the new epoch that
 * setting it calls for (§6.4), so that the next secret has never travelled under X25519 alone.
 * False when there is nothing to do: this person isn't an admin, the family requires it already,
 * some device can't yet, or it is less than a day at [now] since an admin let older devices in
 * ([olderDevicesUntil]). False too while this phone's own post-quantum encryption isn't
 * [PostQuantum.ON]: one that has lost it would set bit 3 and then fail to write the new epoch,
 * whose wraps must all be suite 0x0002, and the rekey left pending would refuse new members and
 * teens' rules until another admin's phone wrote it. A rekey that fails stays pending, for an
 * admin's next try.
 */
suspend fun Client.requirePostQuantum(circleId: Bytes): Boolean = requirePostQuantum(circleId, clock.now())

internal suspend fun Client.requirePostQuantum(circleId: Bytes, now: ULong): Boolean = setPostQuantumOnly(circleId, now) { false }

/**
 * "Require it again now": what [requirePostQuantum] does, but within the day too, which it ends
 * (§16.7). An admin may set bit 3 at any time; only their phone's setting it by itself waits for
 * the day's end. So a day opened by mistake, or one in which someone added an older device that an
 * admin then removed, needn't run its course. The same conditions apart from the day: this person
 * is an admin, every device with a bundle has an X-Wing key, and this phone's own post-quantum
 * encryption is [PostQuantum.ON]. Whether it wrote the entry.
 */
suspend fun Client.requirePostQuantumNow(circleId: Bytes): Boolean = setPostQuantumOnly(circleId, clock.now()) { true }

/**
 * Sets bit 3 of [circleId] and rekeys, unless this person isn't an admin, it is set, some device
 * can't use X-Wing, this phone's own post-quantum encryption isn't on, or a day for older devices
 * is under way at [now] and [endsDay] says this one isn't to be ended, given the entry that opened
 * it. Judged inside the append, on the state and entries it builds on, and again after a conflict.
 */
private suspend fun Client.setPostQuantumOnly(circleId: Bytes, now: ULong, endsDay: (PostQuantumCleared) -> Boolean): Boolean {
    if (postQuantum() != PostQuantum.ON) return false
    try {
        appendEntry(circleId) { st, _ ->
            if (!isAdmin(st) || requiresPostQuantum(st) || withoutPostQuantum(st).isNotEmpty()) throw AlreadyDone()
            val entries = liveEntries(circleId)
            if (olderDevicesUntil(st, entries, now, clock.hasHeard) != null && postQuantumCleared(entries)?.let(endsDay) != true) throw AlreadyDone()
            LogEntry.build(p, keys.signing, nextHeader(st, EntryType.SET_OPTIONS), Body.SetOptions(st.options or Options.PQ_ONLY).encode())
        }
    } catch (_: AlreadyDone) {
        return false
    }
    rekey(circleId)
    return true
}

/**
 * Stops [circleId] requiring post-quantum encryption (§16.7), as an admin does, once told what
 * that means, to add a device without an X-Wing key, or to let anyone in the family add one for
 * the next day ([olderDevicesUntil]). Everyone is told (§6.8). This is the only call that clears
 * bit 3, and it changes no other bit: the word is worked out inside the append, from the state it
 * builds on. Whether it wrote the entry: false if the family didn't require it. An add goes
 * through [letOlderIn], which checks the add first.
 */
suspend fun Client.allowOlderDevices(circleId: Bytes): Boolean {
    try {
        appendEntry(circleId) { st, _ ->
            if (!requiresPostQuantum(st)) throw AlreadyDone()
            if (st.members[keys.accountId]?.admin != true) throw PostQuantumRequiredException(canAllow = false)
            LogEntry.build(p, keys.signing, nextHeader(st, EntryType.SET_OPTIONS), Body.SetOptions(st.options and Options.PQ_ONLY.inv()).encode())
        }
    } catch (_: AlreadyDone) {
        return false
    }
    return true
}

/**
 * Readies [circles] for a device without an X-Wing key, as an admin does once told what that
 * means (§16.7). First the entry that adds it, which [build] makes, is checked in every circle on
 * its state with bit 3 clear ([Client.checkWithoutPqOnly]): an add the log would refuse anyway
 * fails here, before anything changes. Only then does each circle that requires post-quantum
 * encryption stop requiring it ([allowOlderDevices]). The circles where this device cleared bit 3,
 * for [requireAgain] should the add still fail.
 */
internal suspend fun Client.letOlderIn(circles: List<Bytes>, build: suspend (CircleState, Map<Long, ByteArray>) -> ByteArray): List<Bytes> {
    for (id in circles) checkWithoutPqOnly(id, build)
    val cleared = ArrayList<Bytes>()
    try {
        for (id in circles) if (allowOlderDevices(id)) cleared.add(id)
    } catch (e: Exception) {
        if (e !is CancellationException) requireAgain(cleared)
        throw e
    }
    return cleared
}

/**
 * An add that [letOlderIn] cleared bit 3 of [circles] for didn't go through after all, as when the
 * connection dropped or the server refused it: each requires post-quantum encryption again at
 * once, from this phone, rather than stay open to older devices until an admin's phone next looks
 * (§16.7). Clearing bit 3 opened a day for older devices, which would keep [requirePostQuantum]
 * from setting it again for a day, for nothing; so the day this phone's own entry opened is ended
 * as "Require it again now" ends one ([requirePostQuantumNow]). A day another admin opened since
 * is theirs, and left to run. Each finds nothing to do if the device got in after all. One that
 * fails is left to that next look.
 */
internal suspend fun Client.requireAgain(circles: List<Bytes>) {
    for (id in circles) {
        attempt { setPostQuantumOnly(id, clock.now()) { it.by == keys.deviceId } }
            .exceptionOrNull()?.let { listener.failed("requiring post-quantum encryption again", it) }
    }
}

/**
 * The accounts with a receiving device whose current bundle lacks the `presence` feature (§4.7):
 * until each has updated, a circle can't let Home Assistant in.
 */
fun withoutPresence(st: CircleState): Set<Bytes> =
    st.receivingDevices().filter { (it.bundle?.features ?: 0L) and KeyBundle.FEATURE_PRESENCE == 0L }.mapTo(LinkedHashSet()) { it.accountId }

/**
 * Whether a receiving device with [bundle] may join [st] (§4.7): while the circle lets Home
 * Assistant in, only one that knows presence devices.
 */
internal fun presenceGateAllows(st: CircleState, kind: DeviceKind, bundle: KeyBundle): Boolean =
    !kind.receives || st.options and Options.HOME_ASSISTANT == 0L || bundle.features and KeyBundle.FEATURE_PRESENCE != 0L

/** Makes [account] an admin of [circleId], or not (§6.4). The last admin can't stop being one. */
suspend fun Client.setAdmin(circleId: Bytes, account: Bytes, admin: Boolean) {
    try {
        appendEntry(circleId) { st, _ ->
            val m = st.members[account] ?: throw ClientException("they aren't in the circle")
            if (m.admin == admin) throw AlreadyDone()
            LogEntry.build(p, keys.signing, nextHeader(st, EntryType.SET_ADMIN), Body.SetAdmin(account, admin).encode())
        }
    } catch (_: AlreadyDone) {
    }
}
