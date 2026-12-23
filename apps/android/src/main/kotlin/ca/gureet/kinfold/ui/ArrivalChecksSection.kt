// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.ArrivalChecks
import ca.gureet.kinfold.core.app.FailureWords
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.TeenWords
import java.time.ZoneId

/**
 * "Not there by" checks, on the places screen: this phone alerts its person if someone isn't at
 * one of the family's places by a time, such as school by 8:45 on weekdays. The phone works it out
 * from what the family already sends it, and keeps the checks to itself.
 */
@Composable
fun ArrivalChecksSection(family: FamilyState) {
    val act = rememberAct()
    var adding by rememberSaveable { mutableStateOf(false) }
    val others = family.people.filter { !it.isMe }
    Text("Not there by", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Text(
        "Get an alert if someone isn't at a place by a time, such as school by 8:45 on weekdays. " +
            "This phone checks from their arrivals and positions, which it gets anyway, and tells nobody else about the check.",
        style = MaterialTheme.typography.bodySmall,
    )
    for (k in family.arrivalChecks) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(k.name + " at " + (k.placeName ?: "a place that was deleted"))
                Text(k.text + if (k.there) " · there now" else "", style = MaterialTheme.typography.bodySmall)
            }
            TextButton(enabled = !act.busy, onClick = {
                act.run("removing a check") {
                    Kinfold.family.arrivalChecks.remove(k.id)
                    true
                }
            }) { Text("Remove") }
        }
    }
    when {
        others.isEmpty() || family.places.isEmpty() -> Text("A check needs a place and someone else in the family.", style = MaterialTheme.typography.bodySmall)
        adding -> CheckEditor(family) { adding = false }
        family.arrivalChecks.size < ArrivalChecks.MAX_CHECKS -> TextButton(onClick = { adding = true }) { Text("Add a check") }
    }
    Failed(act)
}

/** A new check: who, where, which days and by when, on the quarter hour, in the phone's own zone. [onDone] once it is saved, or cancelled. */
@Composable
private fun CheckEditor(family: FamilyState, onDone: () -> Unit) {
    val act = rememberAct()
    val others = family.people.filter { !it.isMe }
    var who by rememberSaveable { mutableStateOf(others.first()) }
    var place by rememberSaveable { mutableStateOf(family.places.first()) }
    var days by rememberSaveable { mutableIntStateOf(31) }
    var at by rememberSaveable { mutableIntStateOf(8 * 60 + 45) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Choice("Who", others, who, { it.name ?: "Someone" }) { who = it }
            Choice("Where", family.places, place, { it.name }) { place = it }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                for ((d, name) in listOf("M", "T", "W", "T", "F", "S", "S").withIndex()) {
                    FilterChip(selected = (days shr d) and 1 == 1, onClick = { days = days xor (1 shl d) }, label = { Text(name) })
                }
            }
            Choice("By", (0 until 96).map { it * 15 }, at, { TeenWords.clock(it) }) { at = it }
            if (days == 0) Text("Choose at least one day.", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = days != 0 && !act.busy, onClick = {
                    act.run("adding a check", FailureWords.NOT_SAVED, onDone) {
                        Kinfold.family.arrivalChecks.add(who.accountId, place.id, days, at, ZoneId.systemDefault().id)
                    }
                }) { Text("Add") }
                TextButton(onClick = onDone) { Text("Cancel") }
            }
            Failed(act)
        }
    }
}
