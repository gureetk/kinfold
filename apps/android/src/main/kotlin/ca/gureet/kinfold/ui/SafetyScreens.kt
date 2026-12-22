// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.center
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.toOffset
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.Alert
import ca.gureet.kinfold.core.app.AlertKind
import ca.gureet.kinfold.core.app.AlertWords
import ca.gureet.kinfold.core.app.Battery
import ca.gureet.kinfold.core.app.Family
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.Person
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.app.SosWords
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.app.SafetyCodeWords
import ca.gureet.kinfold.core.app.WaitWords
import ca.gureet.kinfold.core.client.PostQuantum
import ca.gureet.kinfold.family.Safety
import ca.gureet.kinfold.share.Probes
import ca.gureet.kinfold.share.SharingService
import kotlinx.coroutines.delay

/** How long the SOS button is held before the SOS starts. */
private const val HOLD_SECONDS = 3

/**
 * The SOS screen (plan §17, "press-and-hold with countdown"). Before an SOS: a button held for
 * three seconds, counting down, that starts nothing if let go, and the person's emergency contacts.
 * During one: whether the family has been told, ways to reach people without the server (the
 * emergency number, and texting and calling the emergency contacts), and ending it.
 */
@Composable
fun SosScreen(family: FamilyState, onBack: () -> Unit) {
    val context = LocalContext.current
    val start = rememberAct()
    var confirmEnd by rememberSaveable { mutableStateOf(false) }
    val end = rememberAct()
    val started = family.mySos
    Page(if (started != null) "SOS is on" else "SOS", onBack) {
        if (started == null) {
            if (family.mySosEndOwed) EndOwed(family)
            Text(
                "Hold the button for $HOLD_SECONDS seconds. Everyone in your family is alerted at once with where you are, " +
                    "and sees you move until you end the SOS. Kinfold doesn't call emergency services for you.",
            )
            Box(Modifier.fillMaxWidth().padding(vertical = 16.dp), contentAlignment = Alignment.Center) {
                if (start.busy) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        CircularProgressIndicator()
                        Text("Telling your family…")
                    }
                } else {
                    HoldButton(onHeld = {
                        // Once it is on, the screen says whether the family has been told.
                        start.run("starting the SOS", "The SOS didn't start. Try again, or call someone.") {
                            Safety.startSos(context.applicationContext) || Kinfold.family.ui.value.mySos != null
                        }
                    })
                }
            }
            Failed(start)
        } else {
            Card(
                Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer),
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Started at ${Kinfold.timeOfDay(started)}", style = MaterialTheme.typography.titleMedium)
                    when {
                        family.stopped && family.mySosSent -> Text(
                            "Your family was told when it started, but this phone has stopped sending to your family, so they don't see where you are now (see the red card on the home screen). Call them.",
                            fontWeight = FontWeight.Bold,
                        )
                        family.stopped -> Text(
                            "Your family hasn't been told: this phone has stopped sending to your family (see the red card on the home screen). Call them.",
                            fontWeight = FontWeight.Bold,
                        )
                        family.postQuantum == PostQuantum.LOST -> Text(PostQuantumWords.sos(family.mySosSent), fontWeight = FontWeight.Bold)
                        family.mySosUnwoken -> Text(SosWords.UNWOKEN, fontWeight = FontWeight.Bold)
                        family.mySosSent && family.mySosNoPlace -> Text(SosWords.TOLD_NO_PLACE, fontWeight = FontWeight.Bold)
                        family.mySosSent -> Text(SosWords.TOLD)
                        else -> Text(
                            "Your family hasn't been told yet: Kinfold can't reach your server. It keeps trying with each new position.",
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }
        }
        Text("Reach people another way", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        Button(
            onClick = { startOther(context, Safety.dialIntent(context)) },
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
        ) { Text("Call ${Safety.emergencyNumber(context)}") }
        val contacts = family.emergencyContacts
        if (contacts.isNotEmpty()) {
            Button(onClick = { startOther(context, Safety.textIntent(family.myPosition, contacts.map { it.number })) }, modifier = Modifier.fillMaxWidth()) {
                Text(if (contacts.size == 1) "Text ${contacts[0].name} where you are" else "Text your emergency contacts where you are")
            }
            for (k in contacts) {
                OutlinedButton(onClick = { startOther(context, Safety.callIntent(k.number)) }, modifier = Modifier.fillMaxWidth()) { Text("Call ${k.name}") }
            }
        }
        OutlinedButton(onClick = { startOther(context, Safety.textIntent(family.myPosition)) }, modifier = Modifier.fillMaxWidth()) {
            Text(if (contacts.isEmpty()) "Text someone where you are" else "Text someone else where you are")
        }
        Text(
            "Calls open your phone's dialer with the number filled in, and texts open your messaging app with where you were last, for you to send. None of it goes through your family's server.",
            style = MaterialTheme.typography.bodySmall,
        )
        if (started != null) {
            HorizontalDivider()
            Failed(end)
            OutlinedButton(enabled = !end.busy, onClick = { confirmEnd = true }, modifier = Modifier.fillMaxWidth()) { Text(if (end.busy) "Ending the SOS…" else "End the SOS") }
        } else {
            HorizontalDivider()
            EmergencyContactsSection(family)
        }
    }
    if (confirmEnd) {
        AlertDialog(
            onDismissRequest = { confirmEnd = false },
            title = { Text("End the SOS?") },
            text = { Text("Your family is told that you ended it, and your location is shared as before.") },
            confirmButton = {
                Button(onClick = {
                    confirmEnd = false
                    // Ended here, it is over; that the family may not have heard yet shows by itself (EndOwed).
                    end.run("ending the SOS") {
                        Kinfold.family.endSos()
                        true
                    }
                }) { Text("End it") }
            },
            dismissButton = { TextButton(onClick = { confirmEnd = false }) { Text("Keep it on") } },
        )
    }
}

/** The person's SOS ended, and the family doesn't know: they can be told by a text message meanwhile. */
@Composable
private fun EndOwed(family: FamilyState) {
    val context = LocalContext.current
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(SosWords.END_OWED_TITLE, style = MaterialTheme.typography.titleMedium)
            Text(SosWords.END_OWED)
            Button(onClick = { startOther(context, Safety.okIntent(family.emergencyContacts.map { it.number })) }, modifier = Modifier.fillMaxWidth()) {
                Text("Text that you're OK")
            }
        }
    }
}

/**
 * Whether a finger at [at] still holds a round button of [size] that it pressed: up to a whole
 * radius outside the circle, since a hand that shakes, runs or sits in a car slides.
 */
internal fun holds(at: Offset, size: IntSize): Boolean = (at - size.center.toOffset()).getDistance() <= size.width

/**
 * A round button that does [onHeld] once held for [HOLD_SECONDS], counting down; letting go starts
 * again, and so does sliding off it, but not sliding a little ([holds]).
 */
@Composable
private fun HoldButton(onHeld: () -> Unit) {
    var pressed by remember { mutableStateOf(false) }
    var left by remember { mutableIntStateOf(HOLD_SECONDS) }
    val held by rememberUpdatedState(onHeld)
    LaunchedEffect(pressed) {
        left = HOLD_SECONDS
        if (!pressed) return@LaunchedEffect
        while (left > 0) {
            delay(1_000)
            left--
        }
        pressed = false
        held()
    }
    Box(
        Modifier
            .size(200.dp)
            .background(if (pressed) MaterialTheme.colorScheme.error.copy(alpha = 0.75f) else MaterialTheme.colorScheme.error, CircleShape)
            .semantics(mergeDescendants = true) {
                role = Role.Button
                // While held, TalkBack reads the count as it changes.
                if (pressed) {
                    contentDescription = "Keep holding, $left"
                    liveRegion = LiveRegionMode.Assertive
                } else {
                    contentDescription = "SOS. Press and hold for $HOLD_SECONDS seconds to alert your family."
                }
            }
            .pointerInput(Unit) {
                awaitEachGesture {
                    awaitFirstDown().consume()
                    pressed = true
                    // Every move is taken here: the page would scroll with it, and end the press.
                    do {
                        val event = awaitPointerEvent()
                        event.changes.forEach { it.consume() }
                    } while (event.changes.any { it.pressed && holds(it.position, size) })
                    pressed = false
                    // A finger that slid too far has to be lifted before it can press again.
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(if (pressed) "$left" else "SOS", color = MaterialTheme.colorScheme.onError, style = MaterialTheme.typography.displayMedium)
            Text(if (pressed) "Keep holding" else "Press and hold", color = MaterialTheme.colorScheme.onError)
        }
    }
}

/** A check-in: an optional note, then the family is told where the phone is now. */
@Composable
fun CheckInDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    var note by rememberSaveable { mutableStateOf("") }
    val act = rememberAct()
    val family by Kinfold.family.ui.collectAsState()
    AlertDialog(
        onDismissRequest = { if (!act.busy) onDismiss() },
        title = { Text("Check in") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Everyone in your family gets a notification with where you are now.")
                // A check-in has no precision (PROTOCOL.md §8.2): it carries the exact position whatever the phone shares.
                if (family.precision != Precision.EXACT) {
                    Text(
                        "You share ${if (family.precision == Precision.PAUSED) "nothing" else "approximately"} now, but a check-in shows exactly where you are.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it.take(Family.MAX_NOTE) },
                    label = { Text("Note (optional)") },
                    enabled = !act.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (act.busy) Text("Finding where you are…")
                Failed(act)
            }
        },
        confirmButton = {
            Button(enabled = !act.busy, onClick = {
                act.go {
                    var outcome = Safety.Outcome.NOT_SENT
                    attempt("checking in") {
                        outcome = Safety.checkIn(context.applicationContext, note)
                        outcome == Safety.Outcome.SENT
                    }
                    when (outcome) {
                        Safety.Outcome.SENT -> {
                            Toast.makeText(context, "Checked in", Toast.LENGTH_SHORT).show()
                            onDismiss()
                        }
                        Safety.Outcome.NO_POSITION -> act.say("Kinfold couldn't tell where you are. Check that location is on, and try again outside if you can.")
                        Safety.Outcome.NOT_SENT -> act.say(
                            when {
                                Kinfold.family.ui.value.stopped -> "Not sent: this phone has stopped sending to your family. Call them."
                                Kinfold.family.ui.value.waiting != null -> WaitWords.NOT_YET
                                Kinfold.family.ui.value.postQuantum == PostQuantum.LOST -> PostQuantumWords.NOT_SENT
                                else -> "Couldn't reach your server. Try again in a moment."
                            },
                        )
                    }
                }
            }) { Text(if (act.failed != null) "Try again" else "Check in") }
        },
        dismissButton = { TextButton(enabled = !act.busy, onClick = onDismiss) { Text("Cancel") } },
    )
}

/**
 * The person tapped a notification that opens [to], while they are at something they would lose by
 * leaving, such as a recovery kit that is shown once: says what came, and lets them choose. What
 * they are at stays under it, to come back to.
 */
@Composable
fun LeaveDialog(to: Screen, family: FamilyState, onStay: () -> Unit, onGo: () -> Unit) {
    val sos = family.people.filter { it.sos != null && !it.isMe }.map { it.name ?: "Someone" }
    AlertDialog(
        onDismissRequest = onStay,
        title = {
            Text(
                when {
                    to == Screen.Alerts && sos.isNotEmpty() -> "SOS from " + sos.joinToString()
                    to == Screen.Alerts -> "An alert about your family"
                    to == Screen.Chat -> "A message from your family"
                    to == Screen.Drives -> "News of a drive"
                    to == Screen.Walk -> "News of a safe walk"
                    else -> "Something changed in your family"
                },
            )
        },
        text = { Text("You're in the middle of something here. You can look now, and come back to it with Back.") },
        confirmButton = { Button(onClick = onGo) { Text("Look now") } },
        dismissButton = { TextButton(onClick = onStay) { Text("Stay here") } },
    )
}

/** Everyone whose SOS is on, at the top of the home screen; and this phone's own, which opens the SOS screen. */
@Composable
fun SosBanners(family: FamilyState, onMine: () -> Unit) {
    val mine = family.mySos
    if (mine != null) {
        Card(
            onClick = onMine,
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Your SOS is on", style = MaterialTheme.typography.titleMedium)
                Text(
                    when {
                        family.stopped -> "This phone has stopped sending to your family. Tap to reach someone another way."
                        family.postQuantum == PostQuantum.LOST -> PostQuantumWords.SOS_BANNER
                        family.mySosUnwoken -> SosWords.UNWOKEN_BANNER
                        family.mySosSent -> "Your family has been told. Tap to end it or to call for help."
                        else -> "Your family hasn't been told yet. Tap to reach someone another way."
                    },
                )
            }
        }
    }
    if (mine == null && family.mySosEndOwed) {
        Card(
            onClick = onMine,
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer),
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(SosWords.END_OWED_TITLE, style = MaterialTheme.typography.titleMedium)
                Text("${SosWords.END_OWED} ${SosWords.END_OWED_TAP}")
            }
        }
    }
    for (p in family.people) {
        val sos = p.sos ?: continue
        if (p.isMe) continue
        Card(
            Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer),
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("${p.name ?: "Someone"} " + if (sos.crash) "may have been in a crash" else "needs help", style = MaterialTheme.typography.titleMedium)
                Text(
                    (if (sos.crash) "Their phone started an SOS at ${Kinfold.timeOfDay(sos.startedAt)}" else "SOS since ${Kinfold.timeOfDay(sos.startedAt)}") +
                        " · " + (sos.position?.let { "last position ${age(it.ts)}, ${family.units.accuracy(it.accM)}" } ?: SosWords.NO_PLACE),
                )
                sos.note?.let { Text(it) }
            }
        }
    }
}

/**
 * The server seems to show this phone another history of the family than a member's device
 * (PROTOCOL.md §7.7): the phone has stopped sending to the family. Says whose device, what to do,
 * and lets the person send again once they have checked, asking first. Or the server serves less
 * of the family's log than it did (§6.7), and the phone sends nothing until it serves the rest.
 */
@Composable
fun ForkBanner(family: FamilyState) {
    val who = family.forkedBy
    if (who == null) {
        when {
            family.cutBack -> CutBackBanner()
            family.branched -> BranchedBanner()
            family.waiting != null -> WaitingBanner(family)
            family.postQuantum == PostQuantum.LOST -> PostQuantumLostBanner()
        }
        return
    }
    val act = rememberAct()
    var asking by rememberSaveable { mutableStateOf(false) }
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("This phone has stopped sending to your family", style = MaterialTheme.typography.titleMedium)
            Text(
                "$who knows of a change to your family that your server hasn't shown this phone, and your server may be hiding it. " +
                    "Until the server shows it, this phone sends nothing: no location, messages, check-ins or SOS, and it doesn't show what $who sends. " +
                    "Check with them in person that you both see the same people and devices in the family, and tell whoever runs your server.",
            )
            OutlinedButton(enabled = !act.busy, onClick = { asking = true }) { Text("Send again") }
            Failed(act, LocalContentColor.current)
        }
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            title = { Text("Send to your family again?") },
            text = { Text("Only if you've checked with them in person that you both see the same people and devices, and whoever runs your server has looked. If the server is hiding a change, such as someone's removal, what this phone sends may reach someone who shouldn't see it. It stops again if a later message shows another change the server hasn't shown. This phone still won't show what they send until your server shows the change.") },
            confirmButton = {
                TextButton(onClick = {
                    asking = false
                    act.run("sending again") {
                        Kinfold.family.sendAgain()
                        true
                    }
                }) { Text("Send again") }
            },
            dismissButton = { TextButton(onClick = { asking = false }) { Text("Cancel") } },
        )
    }
}

/**
 * This phone was recovered with a kit and waits for its family's phones to confirm the list of
 * people and devices the server gave it (PROTOCOL.md §10.4). The person can let it send at once,
 * after a question that says what they should have checked.
 */
@Composable
private fun WaitingBanner(family: FamilyState) {
    val act = rememberAct()
    var asking by rememberSaveable { mutableStateOf(false) }
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer, contentColor = MaterialTheme.colorScheme.onTertiaryContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(WaitWords.TITLE, style = MaterialTheme.typography.titleMedium)
            Text(WaitWords.text(family))
            OutlinedButton(enabled = !act.busy, onClick = { asking = true }) { Text(WaitWords.SEND) }
            Failed(act, LocalContentColor.current)
        }
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            title = { Text(WaitWords.ASK_TITLE) },
            text = { Text(WaitWords.ASK) },
            confirmButton = {
                TextButton(onClick = {
                    asking = false
                    act.run("sending without waiting") {
                        Kinfold.family.sendAnyway()
                        true
                    }
                }) { Text(WaitWords.SEND) }
            },
            dismissButton = { TextButton(onClick = { asking = false }) { Text("Cancel") } },
        )
    }
}

/** This phone had post-quantum keys and can no longer use them (PROTOCOL.md §4.4): it may send and get nothing until it is removed and added again. */
@Composable
private fun PostQuantumLostBanner() {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer, contentColor = MaterialTheme.colorScheme.onTertiaryContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("This phone can no longer use post-quantum encryption", style = MaterialTheme.typography.titleMedium)
            Text(PostQuantumWords.explain(PostQuantum.LOST))
        }
    }
}

/** The server serves this phone less of the family's log than it did (§6.7): nothing goes out until it serves the rest. */
@Composable
private fun CutBackBanner() {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("This phone has stopped sending to your family", style = MaterialTheme.typography.titleMedium)
            Text(
                "Your server is showing this phone less of your family's history than it showed before. It may have lost data, or be hiding a change. " +
                    "Until it shows the rest, this phone sends nothing: no location, messages, check-ins or SOS. Tell whoever runs your server, and call your family if you need them.",
            )
        }
    }
}

@Composable
private fun BranchedBanner() {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("This phone has stopped sending to your family", style = MaterialTheme.typography.titleMedium)
            Text(
                "Your server is showing a different history of your family than the one this phone checked. It may have been restored from an old backup " +
                    "and taken new changes in place of what it lost, or it may be tampering. Until it shows this phone's history again, this phone sends nothing: " +
                    "no location, messages, check-ins or SOS. Tell whoever runs your server, and call your family if you need them.",
            )
        }
    }
}

/**
 * The person's state beyond their position, for their row: SOS, how they share, and what their
 * phone said keeps their position back, such as Location turned off.
 */
fun statusLine(p: Person, precision: Precision): String? {
    val how = if (p.isMe) precision.flag else p.sharing
    val parts = listOfNotNull(
        if (p.sos != null) "SOS" else null,
        when (how) {
            "paused" -> if (p.isMe) "Your location is paused" else "Paused sharing"
            "approx" -> "Approximate location"
            else -> null
        },
    ) + p.phone
    return parts.joinToString(" · ").ifEmpty { null }
}

/** Whether [p]'s battery is low and not charging. */
fun lowBattery(p: Person): Boolean = (p.battery ?: 101) <= Family.LOW_BATTERY && p.charging != true

/** The alerts list (plan §17, Alerts): newest first. Opening it marks every alert seen. */
@Composable
fun AlertsScreen(family: FamilyState, onBack: () -> Unit, onFamily: () -> Unit) {
    LaunchedEffect(family.alerts.firstOrNull()?.id) {
        if (family.unseenAlerts > 0) Kinfold.family.alertsSeen()
    }
    var comparing by remember { mutableStateOf<Person?>(null) }
    comparing?.let { SafetyCodeDialog(it) { comparing = null } }
    Page("Alerts", onBack) {
        if (family.alerts.isEmpty()) {
            Text("Nothing yet. Check-ins, SOS, low batteries and changes in how people share show up here.")
        }
        for (a in family.alerts) {
            AlertRow(a)
            family.toCompare(a)?.let { TextButton(onClick = { comparing = it }, contentPadding = PaddingValues(start = 22.dp)) { Text(SafetyCodeWords.COMPARE) } }
            if (a.opensFamily && family.circleId != null) TextButton(onClick = onFamily, contentPadding = PaddingValues(start = 22.dp)) { Text(AlertWords.OPEN_FAMILY) }
        }
    }
}

@Composable
private fun AlertRow(a: Alert) {
    // Red for what needs someone now, as on iPhones.
    val colour = when {
        a.kind.urgent -> MaterialTheme.colorScheme.error
        a.kind == AlertKind.BATTERY -> Brand.warn
        else -> MaterialTheme.colorScheme.primary
    }
    // One stop for TalkBack: the dot's colour says nothing the title doesn't.
    Row(Modifier.semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.Top) {
        Box(Modifier.padding(top = 6.dp).size(10.dp).background(colour, CircleShape))
        Column(Modifier.padding(start = 12.dp).weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(a.title, style = MaterialTheme.typography.titleSmall)
            Text(a.text, style = MaterialTheme.typography.bodyMedium)
            Text(whenText(a.at), style = MaterialTheme.typography.bodySmall)
        }
    }
}

/**
 * How precisely the phone shares (plan §17, You): exact, approximate on a 2 km grid, or paused.
 * A teen's guardians choose theirs.
 */
@Composable
fun PrecisionChoice(family: FamilyState) {
    val context = LocalContext.current
    val act = rememberAct()
    Text("How precisely you share", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    val teen = family.teen
    if (!family.canChoosePrecision && teen == null) {
        Text("Your guardians choose how precisely you share.")
        return
    }
    if (teen != null) {
        Text("Your rules decide when you may pause or share approximately: when a guardian has allowed it, or during your schedule. You can always share exactly.")
    }
    val options = listOf(
        Precision.EXACT to ("Exact" to "Your family sees where you are."),
        Precision.APPROX to ("Approximate" to "Your family sees the area you're in, ${family.units.cellAcross}, at most every 15 minutes."),
        Precision.PAUSED to ("Paused" to "Your family sees that you paused, not where you are."),
    )
    Column(Modifier.selectableGroup()) {
        for ((p, text) in options) {
            val allowed = teen == null || p == Precision.EXACT || (p == Precision.PAUSED && teen.canPause) || (p == Precision.APPROX && teen.canApprox)
            Row(
                Modifier.fillMaxWidth().selectable(
                    selected = family.precision == p,
                    enabled = allowed,
                    role = Role.RadioButton,
                    onClick = {
                        val b = Probes.battery(context)
                        act.run("changing the precision", done = SharingService::show) {
                            // No to an adult means that they share so already; to a teen, that their rules don't allow it.
                            Kinfold.family.setPrecision(p, Battery(b.pct, b.charging)) || teen == null
                        }
                    },
                ).padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = family.precision == p, onClick = null, enabled = allowed)
                Column(Modifier.padding(start = 12.dp)) {
                    Text(text.first)
                    Text(text.second, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
    Failed(act)
    family.scheduledUntil?.let { Text("Your schedule decides this until ${dayAndTime(it)}.", style = MaterialTheme.typography.bodySmall) }
    Text("An SOS always shares your exact location, whatever you choose here.", style = MaterialTheme.typography.bodySmall)
}

/** Starts [intent] in another app; a phone without one says so instead of crashing. */
internal fun startOther(context: Context, intent: Intent) {
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, "No app on this phone can do that.", Toast.LENGTH_LONG).show()
    }
}
