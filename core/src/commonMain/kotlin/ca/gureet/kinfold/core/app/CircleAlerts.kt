// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.Reason
import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.identity.DeviceKind
import ca.gureet.kinfold.core.log.CircleState
import ca.gureet.kinfold.core.log.LogEntry
import ca.gureet.kinfold.core.log.MemberLog
import ca.gureet.kinfold.core.log.Options
import ca.gureet.kinfold.core.log.Outcome
import ca.gureet.kinfold.core.log.PolicyChange
import ca.gureet.kinfold.core.wire.Base64Url
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Tells the person of each change to their circle (PROTOCOL.md §6.8), once each: walks the log
 * from the last entry it told of, and compares the circle's state before and after every entry
 * ([CircleChanges]). Changes this device made itself aren't told. The first walk in a circle
 * starts at the log's end, so a phone that has just joined isn't told of what came before it;
 * it does learn the identity keys that earlier rotations retired, so that it can warn if one
 * comes back.
 */
internal class CircleAlerts(private val f: Family) {
    private val walking = Mutex()

    /** The circle's state at the last entry told of, kept between walks, and the epochs whose secrets built it. */
    private var at: CircleState? = null
    private var atEpochs: Set<Long> = emptySet()

    suspend fun check() {
        walking.withLock { walk() }
    }

    private suspend fun walk() {
        if (f.joining) return
        val c = f.client() ?: return
        val id = c.circles().firstOrNull() ?: return
        val entries = try {
            c.entries(id)
        } catch (_: ClientException) {
            return
        }
        val secrets = c.secrets(id)
        val key = Family.b64(id)
        val (from, retired) = f.lock.withLock {
            f.rec.changesSeq.takeIf { f.rec.changesCircle == key } to f.rec.retiredKeys.mapNotNull { k -> Base64Url.decode(k)?.let { Bytes.of(it) } }.toMutableSet()
        }
        val last = entries.size - 1L
        if (from != null && from >= last) return
        val start = from ?: -1L
        var state = at?.takeIf { it.circleId == id && it.seq == start && atEpochs == secrets.keys }
            ?: MemberLog.replay(c.p, entries.subList(0, (start + 1).toInt()), secrets).first
        if (state.seq != start) return
        val told = ArrayList<Pair<CircleChange, CircleState>>()
        for (i in (start + 1)..last) {
            val raw = entries[i.toInt()]
            val o = MemberLog.apply(c.p, state, raw, secrets) as? Outcome.Applied ?: break
            val changes = CircleChanges.of(c.p, state, o, raw, retired, secrets)
            for (ch in changes) if (ch is CircleChange.KeyRotated) retired += ch.oldKey
            if (from != null && LogEntry.parse(raw).header.author != c.keys.deviceId) changes.forEach { told += it to o.state }
            state = o.state
        }
        at = state
        atEpochs = secrets.keys
        // A device that was removed has nothing more to be told.
        if (state.device(c.keys.deviceId) != null) {
            for ((change, after) in told) {
                try {
                    tell(change, after, c.keys.accountId)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    f.log("failed", "what" to "telling of a change to the circle", "error" to describe(e))
                }
            }
        }
        f.lock.withLock {
            f.rec.changesCircle = key
            f.rec.changesSeq = state.seq
            f.rec.retiredKeys.clear()
            retired.mapTo(f.rec.retiredKeys) { Family.b64(it) }
            f.save()
        }
        if (told.isNotEmpty()) f.log("circle", "state" to "changed", "changes" to told.size, "seq" to state.seq)
    }

    /** One change as an alert, worded for [me]; [st] is the circle's state right after it. */
    private suspend fun tell(ch: CircleChange, st: CircleState, me: Bytes) {
        val by = ch.by?.let { who(it, me) }
        when (ch) {
            is CircleChange.Joined -> {
                val who = when {
                    ch.teen -> "$by let them in as a teen, with ${people(ch.guardians, me)} as ${guardians(ch.guardians)}."
                    ch.admin -> "$by let them in as an admin."
                    else -> "$by let them in. They can see where everyone in the family is."
                }
                // §6.8: a device that can't use post-quantum encryption weakens what the family shares while it stays.
                val text = listOfNotNull(who, PostQuantumWords.noXWing("Their device").takeIf { ch.noXWing }).joinToString(" ")
                alert(AlertKind.FAMILY, ch.account, "${f.nameOf(ch.account) ?: "Someone new"} joined the family", text)
            }
            is CircleChange.Left -> {
                val text = when {
                    ch.wasTeen && me in ch.guardians -> "You were their guardian. A teen may leave on their own; the family no longer sees where they are."
                    ch.wasTeen -> "A teen may leave on their own. The family no longer sees where they are."
                    else -> "The family no longer sees where they are, and they no longer see the family."
                }
                alert(AlertKind.FAMILY, ch.account, "${name(ch.account)} left the family", text)
            }
            is CircleChange.Removed -> alert(AlertKind.FAMILY, ch.account, "${name(ch.account)} is no longer in the family", "$by removed them.")
            is CircleChange.DeviceAdded -> {
                // §6.8: a device that can't use post-quantum encryption weakens what the family shares while it stays.
                val older = PostQuantumWords.noXWing("It", ch.kind.isPresence).takeIf { ch.noXWing }
                if (ch.account == me) {
                    val text = if (ch.byRecovery) {
                        "With your recovery kit. If you didn't do this, someone has your kit: open Your family and remove the ${noun(ch.kind)} now."
                    } else {
                        "From another of your devices. If you didn't do this, open Your family and remove it now."
                    }
                    alert(AlertKind.MY_DEVICE, ch.account, "${upper(a(ch.kind))} was added to your account", listOfNotNull(text, older).joinToString(" "))
                } else {
                    val text = when {
                        ch.byRecovery -> "With their recovery kit, as when a phone is lost. If that surprises you, check with them."
                        ch.kind.isPresence -> "It sees only whether people who allow it are home, and nothing until you do."
                        else -> "It can see where everyone in the family is."
                    }
                    alert(AlertKind.DEVICE, ch.account, "${name(ch.account)} added ${a(ch.kind)}", listOfNotNull(text, older).joinToString(" "))
                }
            }
            is CircleChange.DeviceRemoved -> {
                val title = when {
                    ch.by != ch.account && ch.account == me -> "$by removed your ${noun(ch.kind)}"
                    ch.by != ch.account -> "$by removed ${name(ch.account)}'s ${noun(ch.kind)}"
                    ch.account == me -> "${upper(a(ch.kind))} was removed from your account"
                    else -> "${name(ch.account)} removed ${a(ch.kind)}"
                }
                val text = when {
                    ch.kind.isPresence -> "It no longer sees who is home."
                    ch.kind != DeviceKind.RECOVERY -> "It no longer gets the family's locations."
                    ch.account == me -> "It can no longer add a device to your account."
                    else -> "It can no longer add a device to their account."
                }
                alert(AlertKind.DEVICE, ch.account, title, text)
            }
            is CircleChange.RecoveryAdded -> if (ch.account == me) {
                alert(AlertKind.MY_DEVICE, ch.account, "A recovery kit was made for your account", "From another of your devices. If you didn't do this, open Your family and remove it now.")
            } else {
                alert(AlertKind.DEVICE, ch.account, "${name(ch.account)} made a recovery kit", "If they lose their phone, it can add a new one to their account.")
            }
            is CircleChange.KitUsed -> if (ch.account == me) {
                alert(AlertKind.MY_DEVICE, ch.account, "Your recovery kit was used", "A change to the family was made with it. If you didn't do this, someone has your kit: open Your family and remove the kit now.")
            } else {
                alert(AlertKind.DEVICE, ch.account, "${name(ch.account)}'s recovery kit was used", "A change to the family was made with it. If that surprises you, check with them.")
            }
            is CircleChange.KeyRotated -> if (ch.account == me) {
                alert(AlertKind.SAFETY_CODE, ch.account, "Your safety code changed", "Your identity key was replaced from another of your devices. If you didn't do this, tell your family now.")
            } else {
                alert(AlertKind.SAFETY_CODE, ch.account, "${name(ch.account)}'s safety code changed", "Their identity key was replaced, as when a phone is lost. Compare safety codes with them when you next meet.")
            }
            is CircleChange.OldKeyBack -> if (ch.account == me) {
                alert(AlertKind.OLD_KEY, ch.account, "Your old identity key is back", "A key you replaced is in use again: someone may have your old phone. Tell your family now.")
            } else {
                alert(AlertKind.OLD_KEY, ch.account, "${name(ch.account)}'s old identity key is back", "A key they replaced is in use again: someone may have their old phone. Compare safety codes with them in person.")
            }
            is CircleChange.Options -> {
                val pq = Options.PQ_ONLY
                val setBy = when (by) {
                    null -> "an admin's phone"
                    "You" -> "your phone"
                    else -> "$by's phone"
                }
                val text = listOfNotNull(
                    (ch.allowed and pq.inv()).takeIf { it != 0L }?.let { "$by allowed ${kinds(it)} in the family." },
                    (ch.stopped and pq.inv()).takeIf { it != 0L }?.let { "$by stopped allowing ${kinds(it)}; any already added stay until removed." },
                    "Every device in the family can use post-quantum encryption, so it's now required (set by $setBy): a device that can't use it is added only if an admin allows it.".takeIf { ch.allowed and pq != 0L },
                    PostQuantumWords.stoppedRequiring(by ?: "An admin").takeIf { ch.stopped and pq != 0L },
                ).joinToString(" ")
                alert(AlertKind.SETTINGS, null, "The family's settings changed", text)
            }
            is CircleChange.Admin -> when {
                ch.account == me && ch.admin -> alert(AlertKind.FAMILY, ch.account, "You are an admin now", "$by made you one. Admins let people in and can remove them.")
                ch.account == me -> alert(AlertKind.FAMILY, ch.account, "You are no longer an admin", "$by changed it.")
                ch.admin -> alert(AlertKind.FAMILY, ch.account, "${name(ch.account)} is an admin now", "$by made them one. Admins let people in and can remove them.")
                else -> alert(AlertKind.FAMILY, ch.account, "${name(ch.account)} is no longer an admin", "$by changed it.")
            }
            is CircleChange.Guardians -> {
                val mine = ch.teen == me
                val text = if (by == null) {
                    "${if (mine) "Your" else "Their"} last guardian left the family, so ${people(ch.guardians, me)} took over."
                } else {
                    "$by made ${people(ch.guardians, me)} ${if (mine) "your" else "their"} ${guardians(ch.guardians)}."
                }
                alert(AlertKind.GUARDIANS, ch.teen, if (mine) "Your guardians changed" else "${name(ch.teen)}'s guardians changed", text)
            }
            is CircleChange.TeenEnded -> if (ch.teen == me) {
                alert(AlertKind.TEEN_ENDED, ch.teen, "Your teen settings ended", "You choose how you share now, like any adult in the family.")
            } else {
                alert(AlertKind.TEEN_ENDED, ch.teen, "${name(ch.teen)}'s teen settings ended", "They choose how they share, like any adult in the family.")
            }
            is CircleChange.Rules -> when {
                ch.teen == me -> alert(AlertKind.GUARDIANS, ch.teen, "Your rules changed", "$by changed them. Settings shows them.")
                st.members[ch.teen]?.guardians?.contains(me) == true -> alert(AlertKind.GUARDIANS, ch.teen, "${name(ch.teen)}'s rules changed", "$by changed them.")
            }
            is CircleChange.Renamed -> alert(AlertKind.NAME, null, "The family is called ${ch.name} now", "$by renamed it.")
            is CircleChange.Refused -> if (st.members[me]?.admin == true) {
                alert(AlertKind.REFUSED, ch.by, "$by tried to ${tried(ch, me)}", "It changed nothing: ${refusal(ch.reason)}")
            }
            is CircleChange.BadTerms -> if (st.members[me]?.admin == true) {
                alert(AlertKind.REFUSED, ch.account, "A new member's terms didn't hold", "$by let someone in whose invite terms were damaged, so they joined as an adult.")
            }
        }
    }

    private suspend fun alert(kind: AlertKind, account: Bytes?, title: String, text: String) {
        f.addAlert(kind, account, title, text)
    }

    private suspend fun name(account: Bytes): String = f.nameOrSomeone(account)

    /** Who did it, at the start of a sentence. */
    private suspend fun who(account: Bytes, me: Bytes): String = if (account == me) "You" else name(account)

    /** People in the middle of a sentence: "Alex", "Alex and you", "Alex, Jordan and you". */
    private suspend fun people(accounts: List<Bytes>, me: Bytes): String {
        val names = accounts.filter { it != me }.map { f.nameOf(it) ?: "someone" } + if (me in accounts) listOf("you") else emptyList()
        return when (names.size) {
            0 -> "no one"
            1 -> names[0]
            else -> names.dropLast(1).joinToString(", ") + " and " + names.last()
        }
    }

    private fun guardians(accounts: List<Bytes>): String = if (accounts.size == 1) "guardian" else "guardians"

    /** What a refused entry tried, after "tried to". */
    private suspend fun tried(ch: CircleChange.Refused, me: Bytes): String {
        val target = ch.target
        val own = target == ch.by
        val whose = when {
            target == null -> "someone's"
            target == me -> "your"
            else -> name(target) + "'s"
        }
        return when (ch.subtype) {
            PolicyChange.SET_RULES -> if (own) "change their own rules" else "change $whose rules"
            PolicyChange.SET_GUARDIANS -> if (own) "choose their own guardians" else "change $whose guardians"
            PolicyChange.GRANT_PAUSE -> if (own) "allow themselves a pause" else "allow ${if (target == me) "you" else whose.removeSuffix("'s")} a pause"
            PolicyChange.REVOKE_PAUSE -> "end $whose pause"
            PolicyChange.END_TEEN -> if (own) "end their teen settings early" else "end $whose teen settings"
            PolicyChange.SET_CIRCLE_NAME -> "rename the family"
            else -> "change the family's settings"
        }
    }

    private fun refusal(reason: Reason): String = when (reason) {
        Reason.NOT_GUARDIAN -> "only a teen's guardians may do that."
        Reason.NOT_ADMIN -> "only admins may do that."
        Reason.TEEN_UNTIL_NOT_REACHED -> "teen settings end on the date they were given, not before."
        Reason.NOT_TEEN -> "that's only for teens."
        Reason.NOT_MEMBER -> "that person isn't in the family."
        else -> "the change wasn't valid."
    }

    private fun noun(kind: DeviceKind): String = when (kind) {
        DeviceKind.PHONE -> "phone"
        DeviceKind.TABLET -> "tablet"
        DeviceKind.WEB -> "web browser"
        DeviceKind.HOME_ASSISTANT -> "Home Assistant install"
        DeviceKind.RECOVERY -> "recovery kit"
    }

    private fun a(kind: DeviceKind): String = "a " + noun(kind)

    private fun upper(s: String): String = s.replaceFirstChar { it.uppercaseChar() }

    /** Option bits (§16.7) as words: "web browsers and Home Assistant". */
    private fun kinds(bits: Long): String = listOfNotNull(
        "web browsers".takeIf { bits and Options.WEB != 0L },
        "Home Assistant".takeIf { bits and Options.HOME_ASSISTANT != 0L },
    ).ifEmpty { listOf("new kinds of device") }.joinToString(" and ")
}
