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
import ca.gureet.kinfold.core.log.Result
import ca.gureet.kinfold.core.platformCrypto
import ca.gureet.kinfold.core.str
import ca.gureet.kinfold.core.sync
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.core.wire.hexBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * What everyone in a circle is told (PROTOCOL.md §6.8), entry by entry, over the `log` vectors:
 * the main log, and the cases where people leave, teen settings end, guardians are repaired, a
 * recovery kit is used and the rules refuse an entry. The main log's devices have no X-Wing keys,
 * so each member and device it adds is told as one that can't use post-quantum encryption; the
 * post-quantum log tells both ways.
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
            1 to listOf(CircleChange.Joined(alex, admin = true, teen = false, guardians = emptyList(), by = jordan, noXWing = true)),
            2 to listOf(CircleChange.Joined(maya, admin = false, teen = true, guardians = guardians, by = alex, noXWing = true)),
            3 to listOf(CircleChange.Rules(maya, jordan)),
            5 to listOf(CircleChange.DeviceAdded(jordan, DeviceKind.TABLET, byRecovery = false, by = jordan, noXWing = true)),
            7 to listOf(CircleChange.DeviceRemoved(jordan, DeviceKind.TABLET, jordan)),
            8 to listOf(CircleChange.Admin(alex, admin = false, by = jordan)),
            9 to listOf(CircleChange.Renamed(states[9].name, jordan)),
            12 to listOf(CircleChange.Refused(PolicyChange.GRANT_PAUSE, maya, Reason.NOT_GUARDIAN, maya)),
            13 to listOf(CircleChange.Guardians(maya, listOf(jordan), alex)),
            14 to listOf(CircleChange.Options(allowed = Options.WEB or Options.HOME_ASSISTANT, stopped = 0, by = jordan)),
            15 to listOf(CircleChange.DeviceAdded(jordan, DeviceKind.WEB, byRecovery = false, by = jordan, noXWing = true)),
            16 to listOf(CircleChange.DeviceAdded(jordan, DeviceKind.HOME_ASSISTANT, byRecovery = false, by = jordan, noXWing = true)),
            17 to listOf(CircleChange.RecoveryAdded(jordan, jordan)),
            19 to listOf(CircleChange.KeyRotated(alex, oldKey, newKey, alex)),
            20 to listOf(CircleChange.DeviceAdded(alex, DeviceKind.TABLET, byRecovery = false, by = alex, noXWing = true)),
        )
        // Genesis, a pause granted and revoked, new encryption keys and new epochs tell nobody anything.
        for (seq in entries.indices) {
            val before = if (seq == 0) CircleState() else states[seq - 1]
            assertEquals(expected[seq] ?: emptyList(), changes(before, entries[seq], secrets), "entry $seq")
        }
    }

    /** A member or device whose bundle has no X-Wing key is told as such (§6.8), and one with a key is not. */
    @Test
    fun aDeviceWithoutAnXWingKeyIsTold() = sync {
        val log = Vectors.group("post_quantum").getAsJsonObject("log")
        val pqSecrets = log.getAsJsonObject("epoch_secrets").entrySet().associate { it.key.toLong() to hexBytes(it.value.asString) }
        var st = CircleState()
        val told = ArrayList<List<CircleChange>>()
        val states = ArrayList<CircleState>()
        for (e in log.list("entries")) {
            val raw = e.hex("raw")
            val o = MemberLog.apply(p, st, raw, pqSecrets) as Outcome.Applied
            told += CircleChanges.of(p, st, o, raw, emptySet(), pqSecrets)
            st = o.state
            states += st
        }
        val nora = states[0].members.keys.single()
        val theo = (states[4].members.keys - nora).single()
        val lena = (states[7].members.keys - nora - theo).single()
        assertEquals(listOf(CircleChange.DeviceAdded(nora, DeviceKind.TABLET, byRecovery = false, by = nora, noXWing = false)), told[3])
        assertEquals(listOf(CircleChange.Joined(theo, admin = true, teen = false, guardians = emptyList(), by = nora, noXWing = false)), told[4])
        assertEquals(listOf(CircleChange.Options(allowed = Options.WEB, stopped = Options.PQ_ONLY, by = nora)), told[5])
        assertEquals(listOf(CircleChange.DeviceAdded(nora, DeviceKind.WEB, byRecovery = false, by = nora, noXWing = true)), told[6])
        assertEquals(listOf(CircleChange.Joined(lena, admin = false, teen = false, guardians = emptyList(), by = nora, noXWing = true)), told[7])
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
                listOf(CircleChange.DeviceAdded(jordan, DeviceKind.PHONE, byRecovery = true, by = jordan, noXWing = true)),
                listOf(CircleChange.DeviceRemoved(jordan, DeviceKind.PHONE, jordan)),
            ),
            case("accepted_recovery_kit_used"),
        )
        assertEquals(listOf(listOf(CircleChange.DeviceRemoved(jordan, DeviceKind.RECOVERY, jordan))), case("accepted_remove_recovery_device"))
    }

    /**
     * A recovery device may add a device and write nothing else (§6.3), so its removal of a phone
     * breaks the log and tells nothing. Were such an entry ever applied, what it tells would name
     * the kit first (§6.8): here the removal is told as if the rules had let it through, with the
     * state the new phone's own removal of that phone leaves.
     */
    @Test
    fun whateverAKitWroteNamesTheKit() = sync {
        val refused = v.list("cases").single { it.str("name") == "fatal_recovery_removes_phone" }
        val used = v.list("cases").single { it.str("name") == "accepted_recovery_kit_used" }
        assertEquals(refused.int("base_seq"), used.int("base_seq"))
        val (added, byKit) = refused.list("entries").map { it.hex("raw") }
        val byPhone = used.list("entries").last().hex("raw")
        assertEquals(added.toList(), used.list("entries").first().hex("raw").toList(), "both cases add the phone with the kit")
        val keys = secrets.toMutableMap()
        used.optObject("new_epoch_secrets")?.entrySet()?.forEach { keys[it.key.toLong()] = hexBytes(it.value.asString) }

        val before = (MemberLog.apply(p, states[refused.int("base_seq")], added, keys) as Outcome.Applied).state
        assertEquals(DeviceKind.RECOVERY, before.device(LogEntry.parse(byKit).header.author)?.kind)
        assertEquals(Reason.KIND_NOT_ALLOWED, assertIs<Outcome.Fatal>(MemberLog.apply(p, before, byKit, keys)).reason)

        val after = (MemberLog.apply(p, before, byPhone, keys) as Outcome.Applied).state
        assertEquals(
            listOf(CircleChange.KitUsed(jordan), CircleChange.DeviceRemoved(jordan, DeviceKind.PHONE, jordan)),
            CircleChanges.of(p, before, Outcome.Applied(after, Result.ACCEPTED, null), byKit, emptySet(), keys),
        )
        // An entry of the kit's that changed nothing else still names it.
        assertEquals(
            listOf<CircleChange>(CircleChange.KitUsed(jordan)),
            CircleChanges.of(p, before, Outcome.Applied(before, Result.ACCEPTED, null), byKit, emptySet(), keys),
        )
    }

    @Test
    fun badTermsAreToldToAdmins() = sync {
        val told = case("accepted_add_member_teen_guardian").single()
        val sam = (told.first() as CircleChange.Joined).account
        assertEquals(listOf(CircleChange.Joined(sam, admin = false, teen = false, guardians = emptyList(), by = jordan, noXWing = true), CircleChange.BadTerms(sam, jordan)), told)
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
                listOf(CircleChange.Joined(alex, admin = true, teen = false, guardians = emptyList(), by = jordan, noXWing = true)),
                listOf(CircleChange.Joined(maya, admin = false, teen = false, guardians = emptyList(), by = alex, noXWing = true)),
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
