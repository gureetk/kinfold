// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.encode
import ca.gureet.kinfold.core.wire.readAll
import kotlinx.coroutines.sync.withLock

// A phone recovered with a kit has nothing to compare the server's log with, so the server could
// show it the circle as it was before someone was removed. Until the circle's other members show
// that they hold the log it was given, it sends them nothing but what can't wait (PROTOCOL.md §10.4).

/**
 * Whom a phone recovered with a kit still waits for in a circle: other members, by [accounts], any
 * of whose phones or tablets will do, and this account's own [devices] that its person still has,
 * each of them. Fixed when the phone joined, so that nobody can end the wait by removing the ones
 * who would object: someone removed since simply doesn't answer.
 */
class FamilyWait internal constructor(
    /** The `seq` of this phone's own `ADD_DEVICE`: whoever names that entry's hash or a later one holds the log this phone was given. */
    internal val from: Long,
    val accounts: Set<Bytes>,
    val devices: Set<Bytes>,
) {
    internal val over: Boolean get() = from >= 0 && accounts.isEmpty() && devices.isEmpty()

    internal fun without(d: Device): FamilyWait = FamilyWait(from, accounts - d.accountId, devices - d.id)

    internal fun encode(): ByteArray = encode {
        u8(VERSION)
        u64(from.toULong())
        for (ids in listOf(accounts, devices)) {
            u16(ids.size)
            ids.sorted().forEach { bytes(it) }
        }
    }

    internal companion object {
        private const val VERSION = 1

        /** What an unreadable record says: this phone waits, and only its person can end that. */
        private val UNKNOWN = FamilyWait(-1, emptySet(), emptySet())

        fun decode(raw: ByteArray): FamilyWait = attempt {
            readAll(raw) {
                require(u8() == VERSION)
                val from = u64().toLong()
                val ids = List(2) { List(u16()) { Bytes.of(bytes(16)) }.toSet() }
                FamilyWait(from, ids[0], ids[1])
            }
        }.getOrDefault(UNKNOWN)
    }
}

/** This phone, recovered with a kit, waits until the family's phones confirm the log it was given ([Client.waitingFor]). */
class WaitingException : ClientException("your family's phones haven't confirmed this one yet, and until they have it sends nothing but an SOS")

/** What a phone may send while it waits. Neither says that its sender knows the log to be the current one. */
private val WHILE_WAITING = setOf("refresh_req", "sos")

/**
 * From here on this phone, whose own `ADD_DEVICE` ends the log it holds of [circleId], sends that
 * circle nothing but an SOS and requests for epoch secrets, and appends nothing but removals,
 * until everyone in [FamilyWait] was heard from or its person says otherwise ([stopWaiting]).
 * [lost] are the account's devices that are on their way out. Kept in storage, so that every
 * process of the app and every start knows it.
 */
internal suspend fun Client.waitForFamily(circleId: Bytes, lost: Set<Bytes>) = lock.withLock {
    val st = liveState(circleId) ?: return@withLock
    val others = st.members.values.filter { m -> m.accountId != keys.accountId && m.devices.values.any { it.kind.isPhoneOrTablet } }
    val mine = st.members[keys.accountId]?.devices?.values.orEmpty().filter { it.kind.isPhoneOrTablet && it.id != keys.deviceId && it.id !in lost }
    val wait = FamilyWait(st.seq, others.map { it.accountId }.toSet(), mine.map { it.id }.toSet())
    if (!wait.over) storageWrite(Names.waiting(circleId), wait.encode())
}

/** Whom this phone still waits for in [circleId] before it sends there; null when it doesn't wait. */
suspend fun Client.waitingFor(circleId: Bytes): FamilyWait? = lock.withLock { liveWait(circleId) }

/** Read from storage each time: another process, an iPhone's extension, may have heard from someone since. Under [Client.lock]. */
private fun Client.liveWait(circleId: Bytes): FamilyWait? = storageRead(Names.waiting(circleId))?.let { FamilyWait.decode(it) }?.takeIf { !it.over }

/** This phone's person looked at who is in the family, and lets it send without waiting any longer. */
suspend fun Client.stopWaiting(circleId: Bytes) = lock.withLock { storageDelete(Names.waiting(circleId)) }

/** Throws [WaitingException] while this phone waits in [circleId]. Under [Client.lock]. */
internal fun Client.checkConfirmed(circleId: Bytes) {
    if (liveWait(circleId) != null) throw WaitingException()
}

/** Throws [WaitingException] while this phone waits in any circle, for what isn't one circle's alone: a new device, a kit, the account's key, a share link. */
internal suspend fun Client.checkConfirmed() = lock.withLock { liveCircles().forEach { checkConfirmed(it) } }

/** Whether a payload of [type] may go while this phone waits. */
internal fun goesWhileWaiting(type: String?): Boolean = type in WHILE_WAITING

/** Whether [raw], an entry this phone would append, only takes someone or something out: that may go while it waits, and no other does. */
internal fun takesOut(raw: ByteArray): Boolean = LogEntry.parse(raw).header.typeCode.let { it == EntryType.REMOVE_DEVICE.code || it == EntryType.REMOVE_MEMBER.code }

/**
 * Counts an envelope that passed every check, from [sender], of [type], naming the log's entry
 * [head], as its sender's word that they hold the log this phone was given. It counts only from a
 * phone or tablet this phone waits for, only at its own `ADD_DEVICE` or later, and only if it is
 * of a type that a phone which waits itself never sends: another recovered phone knows no more
 * than this one. A log entry counts for nothing, for the same reason. What is left of the wait, or
 * null if this changed nothing.
 */
internal suspend fun Client.heardFrom(circleId: Bytes, sender: Device, type: String?, head: Bytes): FamilyWait? {
    if (type == null || goesWhileWaiting(type) || !sender.kind.isPhoneOrTablet) return null
    return lock.withLock {
        val wait = liveWait(circleId) ?: return null
        if (sender.accountId !in wait.accounts && sender.id !in wait.devices) return null
        val at = liveState(circleId)?.seqOf(head) ?: return null
        if (wait.from < 0 || at < wait.from) return null
        var left = wait
        storageUpdate(Names.waiting(circleId)) { raw -> raw?.let { FamilyWait.decode(it) }?.without(sender)?.also { left = it }?.encode() }
        if (left.over) storageDelete(Names.waiting(circleId))
        left
    }
}

/**
 * Whether the account's recovery kit is due for replacing (§10.4). A server can show a phone
 * recovered with a kit the circle as it stood when the kit was made, but no earlier. So a new kit
 * is worth making once someone or something was removed since, once the circle has begun to require
 * post-quantum encryption, and once the account has left a circle. False without a kit.
 */
suspend fun Client.kitIsOld(circleId: Bytes): Boolean {
    val st = state(circleId) ?: return false
    val kit = st.members[keys.accountId]?.devices?.values?.firstOrNull { it.kind == DeviceKind.RECOVERY } ?: return false
    if (lock.withLock { storageRead(Names.KIT_OLD) } != null) return true
    var options = 0L
    var atKit = 0L
    var removed = false
    for (raw in entries(circleId)) {
        val entry = LogEntry.parse(raw)
        when (val type = EntryType.of(entry.header.typeCode)) {
            EntryType.SET_OPTIONS -> options = (Body.parse(type, entry.body) as Body.SetOptions).options
            EntryType.REMOVE_MEMBER, EntryType.REMOVE_DEVICE -> removed = true
            EntryType.ADD_RECOVERY -> if ((Body.parse(type, entry.body) as Body.AddRecovery).cert.deviceId(p) == kit.id) {
                atKit = options
                removed = false
            }
            else -> {}
        }
    }
    return removed || requiresPostQuantum(st) && atKit and Options.PQ_ONLY == 0L
}
