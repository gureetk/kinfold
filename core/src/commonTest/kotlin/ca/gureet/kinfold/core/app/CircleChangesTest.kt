// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.Vectors
import ca.gureet.kinfold.core.crypto.Primitives
import ca.gureet.kinfold.core.hex
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.int
import ca.gureet.kinfold.core.list
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.log.Outcome
import ca.gureet.kinfold.core.log.PolicyChange
import ca.gureet.kinfold.core.platformCrypto
import ca.gureet.kinfold.core.str
import ca.gureet.kinfold.core.sync
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.hexBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * What everyone in a circle is told (PROTOCOL.md §6.8), entry by entry, over the `log` vectors:
 * the main log, and the cases where people leave, teen settings end, guardians are repaired, a
 * recovery kit is used and the rules refuse an entry.
 */
class CircleChangesTest {
    private val p = Primitives(platformCrypto())
    private val v = Vectors.group("log")
    private val entries = v.list("entries").map { it.hex("raw") }
    private val secrets: Map<Long, ByteArray> =
        v.getAsJsonObject("epoch_secrets").entrySet().associate { it.key.toLong() to hexBytes(it.value.asString) }

    /** The main log's states, after each entry. */
    private val states: List<CircleState> by lazy {
        var st = CircleState()
        val out = ArrayList<CircleState>()
        sync {
            for (raw in entries) {
                st = (MemberLog.apply(p, st, raw, secrets) as Outcome.Applied).state
                out += st
            }
        }
        out
    }

    private val jordan by lazy { states[0].members.keys.single() }
    private val alex by lazy { (states[1].members.keys - jordan).single() }
    private val maya by lazy { (states[2].members.keys - jordan - alex).single() }

    @Test
    fun mainLog() = sync {
        val guardians = states[2].members.getValue(maya).guardians
        assertEquals(setOf(jordan, alex), guardians.toSet())
        val oldKey = states[18].members.getValue(alex).ikPub
        val newKey = states[19].members.getValue(alex).ikPub
        val expected = mapOf(
            1 to listOf(CircleChange.Joined(alex, admin = true, teen = false, guardians = emptyList(), by = jordan)),
            2 to listOf(CircleChange.Joined(maya, admin = false, teen = true, guardians = guardians, by = alex)),
            3 to listOf(CircleChange.Rules(maya, jordan)),
            5 to listOf(CircleChange.DeviceAdded(jordan, DeviceKind.TABLET, byRecovery = false, by = jordan)),
            7 to listOf(CircleChange.DeviceRemoved(jordan, DeviceKind.TABLET, jordan)),
            8 to listOf(CircleChange.Admin(alex, admin = false, by = jordan)),
            9 to listOf(CircleChange.Renamed(states[9].name, jordan)),
            12 to listOf(CircleChange.Refused(PolicyChange.GRANT_PAUSE, maya, Reason.NOT_GUARDIAN, maya)),
            13 to listOf(CircleChange.Guardians(maya, listOf(jordan), alex)),
            14 to listOf(CircleChange.Options(allowed = Options.WEB or Options.HOME_ASSISTANT, stopped = 0, by = jordan)),
            15 to listOf(CircleChange.DeviceAdded(jordan, DeviceKind.WEB, byRecovery = false, by = jordan)),
            16 to listOf(CircleChange.DeviceAdded(jordan, DeviceKind.HOME_ASSISTANT, byRecovery = false, by = jordan)),
            17 to listOf(CircleChange.RecoveryAdded(jordan, jordan)),
            19 to listOf(CircleChange.KeyRotated(alex, oldKey, newKey, alex)),
            20 to listOf(CircleChange.DeviceAdded(alex, DeviceKind.TABLET, byRecovery = false, by = alex)),
        )
        // Genesis, a pause granted and revoked, new encryption keys and new epochs tell nobody anything.
        for (seq in entries.indices) {
            val before = if (seq == 0) CircleState() else states[seq - 1]
            assertEquals(expected[seq] ?: emptyList(), changes(before, entries[seq], secrets), "entry $seq")
        }
    }

    @Test
    fun aKeyThatComesBackIsTold() = sync {
        val newKey = states[19].members.getValue(alex).ikPub
        val told = changes(states[18], entries[19], secrets, retired = setOf(newKey))
        assertTrue(CircleChange.OldKeyBack(alex, alex) in told)
    }

    @Test
    fun leavingAndTeenSettings() = sync {
        assertEquals(listOf(listOf(CircleChange.Left(maya, wasTeen = true, guardians = listOf(jordan)))), case("accepted_teen_leaves"))
        assertEquals(listOf(listOf(CircleChange.TeenEnded(maya, jordan))), case("accepted_end_teen_by_guardian"))
        assertEquals(listOf(listOf(CircleChange.TeenEnded(maya, maya))), case("accepted_end_teen_by_teen"))
        assertEquals(
            listOf(listOf(CircleChange.Refused(PolicyChange.SET_RULES, maya, Reason.NOT_GUARDIAN, maya))),
            case("rejected_teen_self_rules"),
        )
        assertEquals(
            listOf(listOf(CircleChange.Refused(PolicyChange.END_TEEN, maya, Reason.TEEN_UNTIL_NOT_REACHED, maya))),
            case("rejected_teen_until_not_reached"),
        )
    }

    @Test
    fun guardiansRepairedWhenTheLastOneLeaves() = sync {
        assertEquals(
            listOf(
                listOf(CircleChange.Admin(alex, admin = true, by = jordan)),
                listOf(CircleChange.Left(jordan, wasTeen = false, guardians = emptyList()), CircleChange.Guardians(maya, listOf(alex), by = null)),
            ),
            case("accepted_guardian_repair"),
        )
        assertEquals(
            listOf(
                listOf(CircleChange.Admin(maya, admin = true, by = jordan)),
                listOf(CircleChange.Removed(alex, jordan)),
                listOf(CircleChange.Left(jordan, wasTeen = false, guardians = emptyList()), CircleChange.TeenEnded(maya, by = null)),
            ),
            case("accepted_guardian_repair_no_adults"),
        )
    }

    @Test
    fun recoveryKitUsed() = sync {
        assertEquals(
            listOf(
                listOf(CircleChange.DeviceAdded(jordan, DeviceKind.PHONE, byRecovery = true, by = jordan)),
                listOf(CircleChange.DeviceRemoved(jordan, DeviceKind.PHONE, jordan)),
            ),
            case("accepted_recovery_kit_used"),
        )
        assertEquals(listOf(listOf(CircleChange.DeviceRemoved(jordan, DeviceKind.RECOVERY, jordan))), case("accepted_remove_recovery_device"))
    }

    @Test
    fun badTermsAreToldToAdmins() = sync {
        val told = case("accepted_add_member_teen_guardian").single()
        val sam = (told.first() as CircleChange.Joined).account
        assertEquals(listOf(CircleChange.Joined(sam, admin = false, teen = false, guardians = emptyList(), by = jordan), CircleChange.BadTerms(sam, jordan)), told)
    }

    /** Without an epoch's secret, only public changes are told: a new member, but not that she is a teen, nor her rules (§6.5). */
    @Test
    fun withoutTheSecretsOnlyPublicChanges() = sync {
        var st = CircleState()
        val told = ArrayList<List<CircleChange>>()
        for (raw in entries.take(4)) {
            val o = MemberLog.apply(p, st, raw, emptyMap()) as Outcome.Applied
            told += CircleChanges.of(p, st, o, raw, emptySet(), emptyMap())
            st = o.state
        }
        assertEquals(
            listOf(
                emptyList(),
                listOf(CircleChange.Joined(alex, admin = true, teen = false, guardians = emptyList(), by = jordan)),
                listOf(CircleChange.Joined(maya, admin = false, teen = false, guardians = emptyList(), by = alex)),
                emptyList(),
            ),
            told,
        )
    }

    private suspend fun changes(before: CircleState, raw: ByteArray, keys: Map<Long, ByteArray>, retired: Set<Bytes> = emptySet()): List<CircleChange> {
        val o = MemberLog.apply(p, before, raw, keys) as Outcome.Applied
        return CircleChanges.of(p, before, o, raw, retired, keys)
    }

    /** A vector case's entries, applied on the main log through its base, and what each tells. */
    private suspend fun case(name: String): List<List<CircleChange>> {
        val c = v.list("cases").single { it.str("name") == name }
        val keys = secrets.toMutableMap()
        c.optObject("new_epoch_secrets")?.entrySet()?.forEach { keys[it.key.toLong()] = hexBytes(it.value.asString) }
        var st = states[c.int("base_seq")]
        return c.list("entries").map { e ->
            val raw = e.hex("raw")
            val o = MemberLog.apply(p, st, raw, keys) as Outcome.Applied
            assertEquals(LogEntry.parse(raw).header.seq.toLong(), o.state.seq)
            CircleChanges.of(p, st, o, raw, emptySet(), keys).also { st = o.state }
        }
    }
}
