// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.MyInstall
import ca.gureet.kinfold.core.app.Place
import ca.gureet.kinfold.core.app.PresenceAsk

/**
 * The family's choice about Home Assistant (PROTOCOL.md §16.7): an admin's switch, which waits
 * until everyone's devices know installs (§4.7) and the server takes them; everyone else is told
 * what the admins chose.
 */
@Composable
fun HomeAssistantSection(family: FamilyState, admin: Boolean, busy: Boolean, onAllow: (Boolean) -> Unit) {
    Text("Home Assistant", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    val waiting = family.homeAssistantWaitsFor
    if (admin) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Let people add Home Assistant", Modifier.weight(1f))
            Switch(
                checked = family.homeAssistant,
                enabled = !busy && (family.homeAssistant || (waiting.isEmpty() && family.serverTakesHomeAssistant)),
                onCheckedChange = onAllow,
            )
        }
        Text(
            "Home Assistant can turn on the lights when someone gets home. Added to someone's account, it hears only whether each person " +
                "who says yes is at one place, the one its owner chooses, and their name. It never sees where anyone is, or anything else the " +
                "family shares. Everyone is told when this changes and whenever someone adds one. Turning it off adds no more.",
            style = MaterialTheme.typography.bodySmall,
        )
        when {
            family.homeAssistant -> {}
            !family.serverTakesHomeAssistant -> Text(
                "Your server doesn't take Home Assistant yet. Whoever runs it can turn that on.",
                style = MaterialTheme.typography.bodySmall,
            )
            waiting.isNotEmpty() -> Text(
                "Waiting for ${names(waiting)} to update Kinfold on every phone, tablet and browser they use.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    } else {
        Text(
            if (family.homeAssistant) {
                "The family's admins allow Home Assistant: you can add yours in Your devices, above. It hears only whether each person who says yes is at one place."
            } else {
                "The family's admins haven't allowed Home Assistant."
            },
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

/** Which of the family's places one of this person's installs sits at (§8.2). Everyone is asked again once it changes. */
@Composable
fun InstallPlaceDialog(install: MyInstall, places: List<Place>, onDismiss: () -> Unit, onChoose: (Place) -> Unit) {
    var chosen by rememberSaveable(install) { mutableStateOf(places.firstOrNull { it.id == install.placeId }) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Where is Home Assistant?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (places.isEmpty()) {
                    Text("Add the place first, in Places. Then choose it here.")
                } else {
                    Text("It hears whether each person who says yes is at this place. Everyone in the family is asked again when you change it.")
                    for (pl in places) {
                        Row(
                            Modifier.fillMaxWidth().selectable(selected = chosen?.id == pl.id, role = Role.RadioButton, onClick = { chosen = pl }),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = chosen?.id == pl.id, onClick = null)
                            Text(pl.name)
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(enabled = chosen != null && chosen?.id != install.placeId, onClick = { chosen?.let(onChoose) }) { Text("Choose") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/**
 * Asks the person whether an install may see them at its place (§8.2): who owns it, which place,
 * and that it hears whether they are there and, if they leave it on, their name. One at a time.
 */
@Composable
fun PresenceAskDialog(ask: PresenceAsk?) {
    ask ?: return
    val act = rememberAct(ask)
    var withName by rememberSaveable(ask) { mutableStateOf(true) }
    val whose = if (ask.ownerIsMe) "Your Home Assistant" else "${ask.owner}'s Home Assistant"
    // Answered, the question goes away by itself.
    fun answer(block: suspend () -> Unit) = act.run("answering about Home Assistant") {
        block()
        true
    }
    AlertDialog(
        onDismissRequest = {},
        title = { Text("Let Home Assistant know when you're at ${ask.place}?") },
        text = {
            NoOverlays()
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("$whose would hear whether you're at ${ask.place} or away, and when that changed. It's for things like turning the lights on when you get home.")
                Text("It never sees where you are, or anything else you share. You can stop it at any time in Settings.")
                Row(
                    Modifier.fillMaxWidth().toggleable(value = withName, role = Role.Checkbox, onValueChange = { withName = it }),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = withName, onCheckedChange = null)
                    Text("Include my name")
                }
                Failed(act)
            }
        },
        confirmButton = {
            Button(enabled = !act.busy, onClick = { answer { Kinfold.family.homeAssistant.answer(ask, allow = true, withName = withName) } }) { Text("Allow") }
        },
        dismissButton = {
            Row {
                TextButton(enabled = !act.busy, onClick = { answer { Kinfold.family.homeAssistant.later(ask) } }) { Text("Not now") }
                TextButton(enabled = !act.busy, onClick = { answer { Kinfold.family.homeAssistant.answer(ask, allow = false) } }) { Text("Don't allow") }
            }
        },
    )
}

/** Settings: every install the person lets see them, each with Stop (§8.2). */
@Composable
fun HomeAssistantSettings(family: FamilyState) {
    val shares = family.presence.shares
    if (shares.isEmpty()) return
    val act = rememberAct()
    Text("Home Assistant", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Text("These hear whether you're at one place, and nothing else.", style = MaterialTheme.typography.bodySmall)
    for (s in shares) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(if (s.ownerIsMe) "Your Home Assistant" else "${s.owner}'s Home Assistant")
                Text("Whether you're at ${s.place}" + if (s.withName) ", with your name" else "", style = MaterialTheme.typography.bodySmall)
            }
            TextButton(enabled = !act.busy, onClick = {
                act.run("stopping Home Assistant") {
                    Kinfold.family.homeAssistant.stop(s.installId)
                    true
                }
            }) {
                Text("Stop", color = MaterialTheme.colorScheme.error)
            }
        }
    }
    Failed(act)
}

/** "Alex", "Alex and Sam", "Alex, Sam and Maya". */
private fun names(list: List<String>): String = when (list.size) {
    0 -> ""
    1 -> list[0]
    else -> list.dropLast(1).joinToString(", ") + " and " + list.last()
}
