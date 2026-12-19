// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.ProtocolException
import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.Body
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.Device
import ca.gureet.kinfold.core.log.Details
import ca.gureet.kinfold.core.log.EntryType
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.Outcome
import ca.gureet.kinfold.core.log.PolicyChange
import ca.gureet.kinfold.core.log.Result
import ca.gureet.kinfold.core.log.Role
import ca.gureet.kinfold.core.wire.Bytes

/**
 * A change to the circle that everyone in it is told about (PROTOCOL.md §6.8). [by] is the account
 * whose device wrote the entry; null where the change followed from another one, as when a teen's
 * last guardian leaves and others take over (§6.6).
 */
sealed class CircleChange {
    abstract val by: Bytes?

    /**
     * A new member, let in by [by]. [guardians] are a teen's, as the terms they accepted named them.
     * [noXWing] when a device they came with has no X-Wing key, which the alert says (§6.8).
     */
    data class Joined(
        val account: Bytes,
        val admin: Boolean,
        val teen: Boolean,
        val guardians: List<Bytes>,
        override val by: Bytes,
        val noXWing: Boolean = false,
    ) : CircleChange()

    /** A member who left on their own; a teen may (§6.4). [guardians] were theirs, if they were a teen. */
    data class Left(val account: Bytes, val wasTeen: Boolean, val guardians: List<Bytes>) : CircleChange() {
        override val by: Bytes get() = account
    }

    /** A member an admin removed. */
    data class Removed(val account: Bytes, override val by: Bytes) : CircleChange()

    /**
     * A device added to [account], by one of its own devices; [byRecovery] when that was its recovery
     * device (§10.4). [noXWing] when its bundle has no X-Wing key, which the alert says (§6.8).
     */
    data class DeviceAdded(val account: Bytes, val kind: DeviceKind, val byRecovery: Boolean, override val by: Bytes, val noXWing: Boolean = false) : CircleChange()

    /** A device of [account]'s removed, by that account or by an admin. */
    data class DeviceRemoved(val account: Bytes, val kind: DeviceKind, override val by: Bytes) : CircleChange()

    /** A recovery device added to [account]: it can add a device to that account later. */
    data class RecoveryAdded(val account: Bytes, override val by: Bytes) : CircleChange()

    /**
     * [account]'s recovery device wrote an entry that added no device (§6.8). The rules let it write
     * nothing else (§6.3), so no log that passes them tells this. It is here so that whatever a
     * recovery device's entry changed, an alert names the kit.
     */
    data class KitUsed(val account: Bytes) : CircleChange() {
        override val by: Bytes get() = account
    }

    /** [account]'s identity key replaced, so their safety code changed (§4.3, §11). */
    data class KeyRotated(val account: Bytes, val oldKey: Bytes, val newKey: Bytes, override val by: Bytes) : CircleChange()

    /** An identity key that a rotation retired is [account]'s current key again. */
    data class OldKeyBack(val account: Bytes, override val by: Bytes) : CircleChange()

    /** The circle's options (§16.7): the bits [allowed] were set and the bits [stopped] cleared. */
    data class Options(val allowed: Long, val stopped: Long, override val by: Bytes) : CircleChange()

    /** [account] became an admin, or stopped being one. */
    data class Admin(val account: Bytes, val admin: Boolean, override val by: Bytes) : CircleChange()

    /** A teen's guardians are now [guardians]. */
    data class Guardians(val teen: Bytes, val guardians: List<Bytes>, override val by: Bytes?) : CircleChange()

    /** A teen's teen settings ended: they are an adult in the circle now. */
    data class TeenEnded(val teen: Bytes, override val by: Bytes?) : CircleChange()

    /** A teen's rules were replaced. */
    data class Rules(val teen: Bytes, override val by: Bytes) : CircleChange()

    /** The circle's name changed. */
    data class Renamed(val name: String, override val by: Bytes) : CircleChange()

    /**
     * A `POLICY` entry the rules refused (§6.5): it stays in the log and changes nothing.
     * [subtype] and [target] say what it tried, when its details opened.
     */
    data class Refused(val subtype: Int?, val target: Bytes?, val reason: Reason, override val by: Bytes) : CircleChange()

    /** A new member whose terms didn't hold, so they joined as an adult and the entry is flagged (§6.5). */
    data class BadTerms(val account: Bytes, override val by: Bytes) : CircleChange()
}

/** Finds the changes of §6.8 in one entry of a circle's log. */
object CircleChanges {
    /**
     * What [raw] changed: [applied] is its outcome on [before]. [retired] holds identity keys that
     * rotations retired. [secrets] opens a refused entry's details, to say what it tried. Changes
     * to the private state (roles, guardians, rules, the name) are found only while the device
     * holds the secrets for them (§6.5). Nothing for `GENESIS`, which nobody else sees happen.
     */
    suspend fun of(
        p: Primitives,
        before: CircleState,
        applied: Outcome.Applied,
        raw: ByteArray,
        retired: Set<Bytes>,
        secrets: Map<Long, ByteArray>,
    ): List<CircleChange> {
        val entry = LogEntry.parse(raw)
        val type = EntryType.of(entry.header.typeCode) ?: return emptyList()
        val author = before.device(entry.header.author) ?: return emptyList()
        val by = author.accountId
        val after = applied.state
        val known = before.privateUnknownFrom == null && after.privateUnknownFrom == null
        // Guardians changing, or teen settings ending, without a POLICY entry is the repair of §6.6.
        val teenBy = by.takeIf { type == EntryType.POLICY }
        val out = ArrayList<CircleChange>()

        for (account in (before.members.keys + after.members.keys).sorted()) {
            val was = before.members[account]
            val now = after.members[account]
            when {
                was == null && now != null -> {
                    val teen = known && now.role == Role.TEEN
                    out += CircleChange.Joined(account, now.admin, teen, if (teen) now.guardians else emptyList(), by, now.devices.values.any { it.withoutXWing() })
                    if (known && applied.reason == Reason.BAD_DETAILS) out += CircleChange.BadTerms(account, by)
                    if (now.ikPub in retired) out += CircleChange.OldKeyBack(account, by)
                }
                was != null && now == null -> {
                    val teen = known && was.role == Role.TEEN
                    out += if (account == by) CircleChange.Left(account, teen, if (teen) was.guardians else emptyList()) else CircleChange.Removed(account, by)
                }
                was != null && now != null -> {
                    for (id in (was.devices.keys + now.devices.keys).sorted()) {
                        val d0 = was.devices[id]
                        val d1 = now.devices[id]
                        when {
                            d0 == null && d1 != null && d1.kind == DeviceKind.RECOVERY -> out += CircleChange.RecoveryAdded(account, by)
                            d0 == null && d1 != null -> out += CircleChange.DeviceAdded(account, d1.kind, author.kind == DeviceKind.RECOVERY, by, d1.withoutXWing())
                            d0 != null && d1 == null -> out += CircleChange.DeviceRemoved(account, d0.kind, by)
                        }
                    }
                    if (was.ikPub != now.ikPub) {
                        out += CircleChange.KeyRotated(account, was.ikPub, now.ikPub, by)
                        if (now.ikPub in retired) out += CircleChange.OldKeyBack(account, by)
                    }
                    if (was.admin != now.admin) out += CircleChange.Admin(account, now.admin, by)
                    if (known && was.role == Role.TEEN) {
                        if (now.role != Role.TEEN) {
                            out += CircleChange.TeenEnded(account, teenBy)
                        } else {
                            if (was.guardians != now.guardians) out += CircleChange.Guardians(account, now.guardians, teenBy)
                            if (!sameRules(was.rules, now.rules)) out += CircleChange.Rules(account, by)
                        }
                    }
                }
            }
        }
        if (before.options != after.options) {
            out += CircleChange.Options(after.options and before.options.inv(), before.options and after.options.inv(), by)
        }
        if (known && before.name != after.name) out += CircleChange.Renamed(after.name, by)
        if (applied.result == Result.REJECTED) {
            val reason = applied.reason ?: Reason.BAD_DETAILS
            val change = refused(p, entry, type, secrets)
            out += CircleChange.Refused(change?.first, change?.second, reason, by)
        }
        // §6.8: the alert for an entry a recovery device wrote names the kit, whatever the entry
        // changed. A device it added says so itself.
        if (author.kind == DeviceKind.RECOVERY && out.none { it is CircleChange.DeviceAdded && it.byRecovery }) {
            out.add(0, CircleChange.KitUsed(by))
        }
        return out
    }

    private fun sameRules(a: ca.gureet.kinfold.core.log.Rules?, b: ca.gureet.kinfold.core.log.Rules?): Boolean =
        if (a == null || b == null) a == b else a.encode().contentEquals(b.encode())

    /** A refused `POLICY` entry's subtype and target, from its details; null if they don't open or parse. */
    private suspend fun refused(p: Primitives, entry: LogEntry, type: EntryType, secrets: Map<Long, ByteArray>): Pair<Int, Bytes?>? {
        if (type != EntryType.POLICY) return null
        val secret = secrets[entry.header.epoch] ?: return null
        return try {
            val body = Body.parse(type, entry.body) as? Body.Policy ?: return null
            val plain = Details.open(p, secret, entry.headerBytes, body.details) ?: return null
            when (val c = PolicyChange.parse(plain)) {
                is PolicyChange.SetRules -> PolicyChange.SET_RULES to c.target
                is PolicyChange.SetGuardians -> PolicyChange.SET_GUARDIANS to c.target
                is PolicyChange.GrantPause -> PolicyChange.GRANT_PAUSE to c.target
                is PolicyChange.RevokePause -> PolicyChange.REVOKE_PAUSE to c.target
                is PolicyChange.EndTeen -> PolicyChange.END_TEEN to c.target
                is PolicyChange.SetCircleName -> PolicyChange.SET_CIRCLE_NAME to null
                is PolicyChange.Unknown -> c.subtype to null
            }
        } catch (_: ProtocolException) {
            null
        }
    }
}

/** Whether the device has a bundle without an X-Wing key (§4.4); a recovery device has no bundle, so it never does. */
private fun Device.withoutXWing(): Boolean = bundle != null && !pq
