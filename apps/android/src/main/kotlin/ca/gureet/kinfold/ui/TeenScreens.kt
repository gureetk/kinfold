// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FailureWords
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.PauseAsk
import ca.gureet.kinfold.core.app.Person
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.app.Schedules
import ca.gureet.kinfold.core.app.TeenRules
import ca.gureet.kinfold.core.app.TeenTerms
import ca.gureet.kinfold.core.app.TeenWords
import ca.gureet.kinfold.core.app.Units
import ca.gureet.kinfold.core.log.MemberTerms
import ca.gureet.kinfold.core.log.Rules
import ca.gureet.kinfold.core.log.Window
import ca.gureet.kinfold.core.rendezvous.Invite
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.share.SharingService
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

// Teens and guardians (PROTOCOL.md §5.5, §8.4, §9): what a teen agrees to when they join, how they
// share and ask, and what a guardian answers and sets.

/**
 * A teen invite's terms, which the join screen must show before the teen agrees (§9): that they
 * join as a teen, their guardians, when the teen settings end, and the rules.
 */
@Composable
fun TeenTermsBlock(invite: Invite, terms: MemberTerms) {
    Text("You'll join as a teen.", style = MaterialTheme.typography.titleMedium)
    Text(
        "Your family sees where you are, and you see where they are. Your guardians decide when you may pause or share an " +
            "approximate location, and they can change these rules after you join. You'll always be able to see them.",
    )
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Your guardians", style = MaterialTheme.typography.titleSmall)
            val names = invite.guardianNames.filter { it.isNotBlank() }
            Text(if (names.size == terms.guardians.size) names.joinToString(", ") else "${terms.guardians.size} adults in the family")
            Text("Teen settings end", style = MaterialTheme.typography.titleSmall)
            Text(dateText(terms.teenUntil.toLong()))
            Text("From then on you can end them yourself, and choose how you share like any adult.", style = MaterialTheme.typography.bodySmall)
        }
    }
    RulesCard("Your rules", terms.rules)
}

/** Whether a teen invite's terms can be accepted: what this app shows is all there is to them. */
fun teenTermsOk(terms: MemberTerms): Boolean = TeenRules.termsOk(terms, Kinfold.now().toLong())

@Composable
private fun RulesCard(title: String, rules: Rules, units: Units = Kinfold.family.ui.value.units) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            for ((label, value) in TeenWords.lines(rules, units)) {
                Row(Modifier.fillMaxWidth()) {
                    Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    Text(value, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

/** On a teen's home screen: how they share now, what they may do without asking, and their asks. */
@Composable
fun TeenCard(family: FamilyState, onAsk: () -> Unit, onRules: () -> Unit) {
    val teen = family.teen ?: return
    val act = rememberAct()
    fun choose(p: Precision) = act.run("changing the precision") { Kinfold.family.setPrecision(p) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                when (family.precision) {
                    Precision.EXACT -> "You share your exact location"
                    Precision.APPROX -> "You share an approximate location"
                    Precision.PAUSED -> "Your sharing is paused"
                },
                style = MaterialTheme.typography.titleMedium,
            )
            teen.sharesUntil?.let { Text("Until ${dayAndTime(it)}.") }
            if (teen.zoneUnknown) {
                Text("This phone doesn't know your rules' time zone, so your schedule can't start. Tell a guardian.", color = MaterialTheme.colorScheme.error)
            }
            if (teen.lockedOut) {
                Text("This phone is catching up with your family. Until it has, you can't ask to pause.", color = MaterialTheme.colorScheme.error)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (family.precision != Precision.EXACT) Button(enabled = !act.busy, onClick = { choose(Precision.EXACT) }) { Text("Share exactly") }
                if (teen.canPause && family.precision != Precision.PAUSED) OutlinedButton(enabled = !act.busy, onClick = { choose(Precision.PAUSED) }) { Text("Pause") }
                if (teen.canApprox && family.precision != Precision.APPROX) OutlinedButton(enabled = !act.busy, onClick = { choose(Precision.APPROX) }) { Text("Approximate") }
            }
            Failed(act)
            for (a in teen.asks.take(3)) {
                Text("${TeenWords.ask(a.kind)}, ${spanText(a.start, a.end)}: ${TeenWords.answer(a.answer)}", style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (teen.mayAskPause || teen.mayAskApprox) TextButton(onClick = onAsk) { Text("Ask your guardians") }
                TextButton(onClick = onRules) { Text("Your rules") }
            }
        }
    }
}

/** On a guardian's home screen: each teen's ask waiting for an answer, to allow or decline with a note. */
@Composable
fun PauseAsksCards(family: FamilyState) {
    val act = rememberAct()
    var declining by rememberSaveable { mutableStateOf<PauseAsk?>(null) }
    if (family.pauseAsks.isNotEmpty()) NoOverlays()
    for (ask in family.pauseAsks) {
        val name = family.people.firstOrNull { it.accountId == ask.teen }?.name ?: "A teen"
        Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("$name asks to " + TeenWords.ask(ask.kind).replaceFirstChar { it.lowercase() }, style = MaterialTheme.typography.titleMedium)
                Text(spanText(ask.start, ask.end).replaceFirstChar { it.uppercase() } + ".")
                ask.note?.let { Text("“$it”") }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(enabled = !act.busy, onClick = { act.run("allowing a pause") { Kinfold.family.teens.allow(ask) } }) { Text("Allow") }
                    OutlinedButton(enabled = !act.busy, onClick = { declining = ask }) { Text("Decline") }
                }
            }
        }
    }
    if (family.pauseAsks.isNotEmpty()) Failed(act)
    declining?.let { ask ->
        var note by rememberSaveable(ask.id.hex) { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { declining = null },
            title = { Text("Decline") },
            text = {
                OutlinedTextField(note, { note = it.take(Family.MAX_NOTE) }, label = { Text("A note for them (optional)") }, modifier = Modifier.fillMaxWidth())
            },
            confirmButton = {
                Button(onClick = {
                    declining = null
                    act.run("declining a pause") { Kinfold.family.teens.decline(ask, note) }
                }) { Text("Decline") }
            },
            dismissButton = { TextButton(onClick = { declining = null }) { Text("Back") } },
        )
    }
}

/** A teen asks their guardians to pause, or to share approximately, for a while (§8.4). */
@Composable
fun AskPauseScreen(family: FamilyState, onBack: () -> Unit) {
    val teen = family.teen
    val act = rememberAct()
    var kind by rememberSaveable { mutableIntStateOf(if (teen?.mayAskPause != false) TeenRules.PAUSE else TeenRules.APPROX) }
    var startIn by rememberSaveable { mutableIntStateOf(0) }
    var forMin by rememberSaveable { mutableIntStateOf(60) }
    var note by rememberSaveable { mutableStateOf("") }
    Page("Ask your guardians", onBack) {
        if (teen == null || !(teen.mayAskPause || teen.mayAskApprox)) {
            Text("Your rules don't let you ask now.")
            return@Page
        }
        Column(Modifier.selectableGroup()) {
            for (k in listOf(TeenRules.PAUSE, TeenRules.APPROX)) {
                val allowed = if (k == TeenRules.PAUSE) teen.mayAskPause else teen.mayAskApprox
                if (!allowed) continue
                Row(
                    Modifier.fillMaxWidth().selectable(selected = kind == k, role = Role.RadioButton, onClick = { kind = k }).padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = kind == k, onClick = null)
                    Column(Modifier.padding(start = 12.dp)) {
                        Text(TeenWords.ask(k))
                        Text(
                            if (k == TeenRules.PAUSE) "Your family sees that you paused, not where you are." else "Your family sees the area you're in, ${family.units.cellAcross}.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }
        Choice("Starting", listOf(0, 15, 30, 60, 120, 180, 240, 480, 720), startIn, { if (it == 0) "Now" else "In " + Family.minutes(it) }) { startIn = it }
        Choice("For", listOf(15, 30, 60, 90, 120, 180, 240, 360, 480, 720, 1440), forMin, { Family.minutes(it) }) { forMin = it }
        OutlinedTextField(note, { note = it.take(Family.MAX_NOTE) }, label = { Text("A note for them (optional)") }, modifier = Modifier.fillMaxWidth())
        Text(
            "Until a guardian answers, you share as you do now. If they allow it, your phone " +
                (if (kind == TeenRules.PAUSE) "pauses" else "shares approximately") + " by itself from the start.",
            style = MaterialTheme.typography.bodySmall,
        )
        Failed(act)
        Button(enabled = !act.busy, modifier = Modifier.fillMaxWidth(), onClick = {
            act.run("asking to pause", "The ask didn't go. Check that you're connected, and try again.", onBack) {
                val start = Kinfold.home.now().toLong() + startIn * 60_000L
                Kinfold.family.teens.askToPause(kind, start, start + forMin * 60_000L, note)
            }
        }) { Text("Ask") }
    }
}

/**
 * A teen's rules: what they and every member see, and what a guardian changes. A guardian also
 * sees the pauses granted, ending one early; chooses the guardians; and can end the teen settings,
 * as the teen can once their date has come.
 */
@Composable
fun TeenRulesScreen(family: FamilyState, account: Bytes, onBack: () -> Unit) {
    val person = family.people.firstOrNull { it.accountId == account }
    val info = person?.teen
    val act = rememberAct()
    var ending by rememberSaveable { mutableStateOf(false) }
    val title = when {
        person?.isMe == true -> "Your rules"
        else -> (person?.name ?: "Teen") + "'s rules"
    }
    Page(title, onBack) {
        if (person == null || info == null) {
            Text(if (person?.isMe == true) "You're not a teen in the family." else "They're not a teen in the family.")
            return@Page
        }
        val guardians = info.guardians.map { g -> family.people.firstOrNull { it.accountId == g }?.let { if (it.isMe) "You" else it.name } ?: "Someone" }
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Guardians", style = MaterialTheme.typography.titleSmall)
                Text(guardians.joinToString(", "))
                Text("Teen settings end", style = MaterialTheme.typography.titleSmall)
                Text(dateText(info.until))
            }
        }
        if (info.pauses.isNotEmpty()) {
            Text("Granted", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            for (p in info.pauses) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("${TeenWords.ask(p.kind)}, ${spanText(p.start, p.end)}", Modifier.weight(1f))
                    if (info.guardedByMe) {
                        TextButton(enabled = !act.busy, onClick = { act.run("ending a pause") { Kinfold.family.teens.revoke(account, p.id) } }) { Text("End it") }
                    }
                }
            }
        }
        if (info.guardedByMe) {
            RulesEditor(account, info.rules, family.units)
            GuardiansEditor(family, account, info.guardians)
        } else {
            RulesCard("Rules", info.rules)
            if (!person.isMe) Text("Only their guardians can change these.", style = MaterialTheme.typography.bodySmall)
        }
        val canEnd = info.guardedByMe || (person.isMe && family.teen?.canEnd == true)
        if (canEnd) {
            OutlinedButton(enabled = !act.busy, onClick = { ending = true }, modifier = Modifier.fillMaxWidth()) {
                Text(if (person.isMe) "End my teen settings" else "End their teen settings")
            }
        }
        Failed(act)
    }
    if (ending) {
        AlertDialog(
            onDismissRequest = { ending = false },
            title = { Text("End the teen settings?") },
            text = { Text("They become an adult in the family: they choose how they share, and no rules or guardians apply. This can't be undone.") },
            confirmButton = {
                Button(onClick = {
                    ending = false
                    act.run("ending teen settings") { Kinfold.family.teens.end(account) }
                }) { Text("End them") }
            },
            dismissButton = { TextButton(onClick = { ending = false }) { Text("Back") } },
        )
    }
}

/** A guardian changes a teen's rules (§5.5). */
@Composable
private fun RulesEditor(account: Bytes, rules: Rules, units: Units) {
    val act = rememberAct()
    val key = rules.encode().contentHashCode()
    var pauseMode by rememberSaveable(key) { mutableIntStateOf(rules.pauseMode) }
    var approxMode by rememberSaveable(key) { mutableIntStateOf(rules.approxMode) }
    var historyDays by rememberSaveable(key) { mutableIntStateOf(rules.historyDays) }
    var silenceMin by rememberSaveable(key) { mutableIntStateOf(rules.silenceAlertMin) }
    var speedKmh by rememberSaveable(key) { mutableIntStateOf(rules.speedAlertKmh) }
    var phoneUse by rememberSaveable(key) { mutableStateOf(rules.phoneUseAlerts == 1) }
    var tz by rememberSaveable(key) { mutableStateOf(rules.tzText) }
    val windows = rememberSaveable(key) { mutableStateListOf<Window>().apply { addAll(rules.schedule) } }
    var adding by rememberSaveable { mutableStateOf(false) }
    // Outlives [key]: what was saved comes back as the teen's rules, and starts the editor anew.
    var saved by rememberSaveable { mutableStateOf(false) }
    Text("Rules", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    ModeChoice("Pausing", pauseMode) { pauseMode = it }
    ModeChoice("Approximate location", approxMode) { approxMode = it }
    Choice("History kept", (1..30).toList(), historyDays, { if (it == 1) "1 day" else "$it days" }) { historyDays = it }
    Choice("If the phone goes quiet", listOf(0, 15, 30, 60, 120, 240, 480, 720, 1440), silenceMin, {
        if (it == 0) "No alert" else "Tell guardians after " + Family.minutes(it)
    }) { silenceMin = it }
    DriveAlertsChoice(units, speedKmh, { speedKmh = it }, phoneUse, { phoneUse = it })
    Text("Schedule", style = MaterialTheme.typography.titleSmall)
    Text(
        "Times when the teen may pause or share approximately without asking, if that's set to \"${TeenWords.mode(2)}\". " +
            "They're read in the zone below, whatever the phone's own clock says.",
        style = MaterialTheme.typography.bodySmall,
    )
    for ((i, w) in windows.withIndex()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(TeenWords.window(w) + ": " + (if (w.kind == TeenRules.PAUSE) "pausing" else "approximate"), Modifier.weight(1f))
            TextButton(onClick = { windows.removeAt(i) }) { Text("Remove") }
        }
    }
    if (adding) {
        WindowEditor(onDone = { ws ->
            adding = false
            if (ws != null) {
                windows.addAll(ws)
                if (tz.isEmpty()) tz = ZoneId.systemDefault().id
            }
        })
    } else if (windows.size < 32) {
        TextButton(onClick = { adding = true }) { Text("Add a time") }
    }
    if (windows.isNotEmpty() || tz.isNotEmpty()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Time zone: " + tz.ifEmpty { "none" }, Modifier.weight(1f))
            val here = ZoneId.systemDefault().id
            if (tz != here) TextButton(onClick = { tz = here }) { Text("Use $here") }
        }
    }
    val next = Rules(pauseMode, approxMode, speedKmh, if (phoneUse) 1 else 0, historyDays, silenceMin, tz.encodeToByteArray(), windows.toList())
    if (saved && next.encode().contentEquals(rules.encode())) Text("Saved. Their phone follows the new rules once it hears of them.", style = MaterialTheme.typography.bodySmall)
    Failed(act)
    Button(modifier = Modifier.fillMaxWidth(), enabled = next.isValid && !act.busy, onClick = {
        saved = false
        act.run("changing a teen's rules", FailureWords.NOT_SAVED, { saved = true }) { Kinfold.family.teens.setRules(account, next) }
    }) { Text(if (act.busy) "Saving…" else "Save the rules") }
}

/** A guardian's choice to hear how the teen drives: above a speed, and of using the phone (§8.3). */
@Composable
private fun DriveAlertsChoice(units: Units, speedKmh: Int, onSpeed: (Int) -> Unit, phoneUse: Boolean, onPhoneUse: (Boolean) -> Unit) {
    Text("Driving", style = MaterialTheme.typography.titleSmall)
    Choice(TeenWords.SPEED, TeenWords.speeds(units, speedKmh), speedKmh, { TeenWords.speed(it, units) }, onSpeed)
    Row(
        Modifier.fillMaxWidth().toggleable(value = phoneUse, role = Role.Switch, onValueChange = onPhoneUse),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(TeenWords.PHONE_USE, Modifier.weight(1f))
        Switch(checked = phoneUse, onCheckedChange = null)
    }
    Text(TeenWords.DRIVE_ALERTS_NOTE, style = MaterialTheme.typography.bodySmall)
}

/**
 * A new schedule window: its kind, its days and its times, on the half hour. With [overnight], an
 * end at or before the start runs into the next day, as two windows ([Schedules.windows]). Null if
 * cancelled.
 */
@Composable
private fun WindowEditor(overnight: Boolean = false, onDone: (List<Window>?) -> Unit) {
    var kind by rememberSaveable { mutableIntStateOf(TeenRules.PAUSE) }
    var days by rememberSaveable { mutableIntStateOf(31) }
    var start by rememberSaveable { mutableIntStateOf(15 * 60) }
    var end by rememberSaveable { mutableIntStateOf(18 * 60) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = kind == TeenRules.PAUSE, onClick = { kind = TeenRules.PAUSE }, label = { Text("Pausing") })
                FilterChip(selected = kind == TeenRules.APPROX, onClick = { kind = TeenRules.APPROX }, label = { Text("Approximate") })
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                for ((d, name) in listOf("M", "T", "W", "T", "F", "S", "S").withIndex()) {
                    FilterChip(selected = (days shr d) and 1 == 1, onClick = { days = days xor (1 shl d) }, label = { Text(name) })
                }
            }
            val halves = (0..48).map { it * 30 }
            Choice("From", halves.dropLast(1), start, { TeenWords.clock(it) }) { start = it }
            Choice("To", halves.drop(1), end, { TeenWords.clock(it) + if (overnight && it <= start) " (next day)" else "" }) { end = it }
            val ws = if (overnight) Schedules.windows(kind, days, start, end) else listOf(Window(kind, days, start, end))
            val valid = end != start && ws.all { it.isValid }
            if (!valid) Text(if (overnight) "Choose at least one day, and an end other than the start." else "Choose at least one day, and an end after the start.", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = valid, onClick = { onDone(ws) }) { Text("Add") }
                TextButton(onClick = { onDone(null) }) { Text("Cancel") }
            }
        }
    }
}

/** A guardian chooses the teen's guardians: one to eight adults in the family (§6.5 `SET_GUARDIANS`). */
@Composable
private fun GuardiansEditor(family: FamilyState, account: Bytes, current: List<Bytes>) {
    val act = rememberAct()
    val adults = family.people.filter { it.teen == null && it.accountId != account }
    val chosen = rememberSaveable(current) { mutableStateListOf<Bytes>().apply { addAll(current) } }
    var saved by rememberSaveable { mutableStateOf(false) }
    Text("Guardians", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    GuardianBoxes(adults, chosen)
    Failed(act)
    if (chosen.toSet() != current.toSet()) {
        Button(enabled = chosen.size in 1..8 && !act.busy, onClick = {
            saved = false
            act.run("changing a teen's guardians", FailureWords.NOT_SAVED, { saved = true }) { Kinfold.family.teens.setGuardians(account, chosen.toList()) }
        }) { Text(if (act.busy) "Saving…" else "Save the guardians") }
    } else if (saved) {
        Text("Saved.", style = MaterialTheme.typography.bodySmall)
    }
}

/** The family's [adults], each with a box that puts them among the [chosen] guardians. */
@Composable
private fun GuardianBoxes(adults: List<Person>, chosen: SnapshotStateList<Bytes>) {
    for (p in adults) {
        Row(
            Modifier.fillMaxWidth().toggleable(value = p.accountId in chosen, role = Role.Checkbox, onValueChange = { on ->
                if (on) chosen.add(p.accountId) else chosen.remove(p.accountId)
            }).padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Checkbox(checked = p.accountId in chosen, onCheckedChange = null)
            Text((p.name ?: "Someone") + if (p.isMe) " (you)" else "", Modifier.padding(start = 12.dp))
        }
    }
}

/**
 * What a teen invite offers: the guardians, when the teen settings end, and the rules to start
 * with (§9.1), which are the default ones and the guardian's choice of alerts about driving.
 */
@Composable
fun TeenInviteForm(family: FamilyState, busy: Boolean, onMake: (TeenTerms) -> Unit) {
    val adults = family.people.filter { it.teen == null }
    val me = family.people.firstOrNull { it.isMe }
    val chosen = rememberSaveable { mutableStateListOf<Bytes>().apply { me?.let { add(it.accountId) } } }
    val today = LocalDate.now()
    var year by rememberSaveable { mutableIntStateOf(today.year + 5) }
    var month by rememberSaveable { mutableIntStateOf(today.monthValue) }
    var day by rememberSaveable { mutableIntStateOf(1) }
    var speedKmh by rememberSaveable { mutableIntStateOf(0) }
    var phoneUse by rememberSaveable { mutableStateOf(false) }
    Text("Their guardians", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Text("Guardians allow or decline their asks to pause, and set their rules.", style = MaterialTheme.typography.bodySmall)
    GuardianBoxes(adults, chosen)
    Text("When the teen settings end", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Text("Usually the day they turn 18. From then on they can end the settings themselves.", style = MaterialTheme.typography.bodySmall)
    Choice("Year", (today.year..today.year + 18).toList(), year, { "$it" }) { year = it }
    Choice("Month", (1..12).toList(), month, { java.time.Month.of(it).getDisplayName(java.time.format.TextStyle.FULL, java.util.Locale.getDefault()) }) { month = it }
    val last = LocalDate.of(year, month, 1).lengthOfMonth()
    val d = minOf(day, last)
    Choice("Day", (1..last).toList(), d, { "$it" }) { day = it }
    val until = LocalDate.of(year, month, d).atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli()
    val rules = Rules.DEFAULT.withDriveAlerts(speedKmh, phoneUse)
    DriveAlertsChoice(family.units, speedKmh, { speedKmh = it }, phoneUse, { phoneUse = it })
    RulesCard("Their rules, to start with", rules)
    Text("You can change their rules once they've joined.", style = MaterialTheme.typography.bodySmall)
    Button(
        enabled = !busy && chosen.size in 1..8 && until > Kinfold.now().toLong(),
        modifier = Modifier.fillMaxWidth(),
        onClick = { onMake(TeenTerms(until, chosen.toList(), rules)) },
    ) { Text(if (busy) "Making the invite…" else "Make the invite") }
}

/** A mode for pausing or approximate location: never, ask each time, or ask or freely during the schedule. */
@Composable
private fun ModeChoice(label: String, mode: Int, onPick: (Int) -> Unit) {
    Text(label, style = MaterialTheme.typography.titleSmall)
    Column(Modifier.selectableGroup()) {
        for (m in 0..2) {
            Row(
                Modifier.fillMaxWidth().selectable(selected = mode == m, role = Role.RadioButton, onClick = { onPick(m) }).padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = mode == m, onClick = null)
                Text(TeenWords.mode(m), Modifier.padding(start = 12.dp))
            }
        }
    }
}

/** A label and a button that opens a list to choose from. */
@Composable
fun <T> Choice(label: String, options: List<T>, selected: T, name: (T) -> String, onPick: (T) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f))
        Box {
            OutlinedButton(onClick = { open = true }) { Text(name(selected)) }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                for (o in options) {
                    DropdownMenuItem(text = { Text(name(o)) }, onClick = {
                        open = false
                        onPick(o)
                    })
                }
            }
        }
    }
}

/** "now, for 1 hour", "from 3:00 PM, for 45 minutes", "from Sat 3:00 PM, for 2 hours". */
fun spanText(start: Long, end: Long): String {
    val now = Kinfold.now().toLong()
    val from = if (start <= now + 60_000L) "now" else "from " + dayAndTime(start)
    return "$from, for " + Family.minutes(((end - start) / 60_000L).toInt())
}

/** A time today as "3:00 PM", another day as "Sat 3:00 PM". */
fun dayAndTime(ms: Long): String {
    val zone = ZoneId.systemDefault()
    val at = Instant.ofEpochMilli(ms).atZone(zone)
    val time = Kinfold.timeOfDay(ms)
    return if (at.toLocalDate() == LocalDate.now(zone)) time else at.format(DateTimeFormatter.ofPattern("EEE")) + " " + time
}

/** A date as the phone writes it. */
fun dateText(ms: Long): String =
    Instant.ofEpochMilli(ms).atZone(ZoneId.systemDefault()).toLocalDate().format(DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG))

/**
 * An adult's own schedule (plan §5): times when this phone pauses or shares approximately by
 * itself, such as every night, read in the zone they were set in. Each change saves at once.
 */
@Composable
fun ScheduleChoice(family: FamilyState) {
    if (!family.canChoosePrecision) return
    val act = rememberAct()
    var adding by rememberSaveable { mutableStateOf(false) }
    val here = ZoneId.systemDefault().id
    val tz = family.scheduleTz.ifEmpty { here }
    fun save(windows: List<Window>, zone: String) =
        act.run("changing the schedule", FailureWords.NOT_SAVED, SharingService::show) { Kinfold.family.setSchedule(windows, zone) }
    Text("Your schedule", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Text(
        "Times when this phone pauses, or shares approximately, by itself: every night, say. Your family sees only how you share. " +
            "Choosing above while a time is on overrides it until it next comes round.",
        style = MaterialTheme.typography.bodySmall,
    )
    for (e in Schedules.entries(family.schedule)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(e.text, Modifier.weight(1f))
            TextButton(onClick = { save(Schedules.without(family.schedule, e), tz) }) { Text("Remove") }
        }
    }
    if (adding) {
        WindowEditor(overnight = true) { ws ->
            adding = false
            if (ws != null) save(family.schedule + ws, tz)
        }
    } else if (family.schedule.size <= Schedules.MAX_WINDOWS - 2) {
        TextButton(onClick = { adding = true }) { Text("Add a time") }
    }
    if (family.schedule.isNotEmpty() && family.scheduleTz != here) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Times in ${family.scheduleTz}", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = { save(family.schedule, here) }) { Text("Use $here") }
        }
    }
    Failed(act)
}
