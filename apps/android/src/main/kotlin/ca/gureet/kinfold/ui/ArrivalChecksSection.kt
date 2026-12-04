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
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.ArrivalChecks
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.TeenWords
import kotlinx.coroutines.launch
import java.time.ZoneId

/**
 * "Not there by" checks, on the places screen: this phone alerts its person if someone isn't at
 * one of the family's places by a time, such as school by 8:45 on weekdays. The phone works it out
 * from what the family already sends it, and keeps the checks to itself.
 */
@Composable
fun ArrivalChecksSection(family: FamilyState) {
    val scope = rememberCoroutineScope()
    var adding by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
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
            TextButton(onClick = { scope.launch { tryHard("removing a check") { Kinfold.family.arrivalChecks.remove(k.id) } } }) { Text("Remove") }
        }
    }
    when {
        others.isEmpty() || family.places.isEmpty() -> Text("A check needs a place and someone else in the family.", style = MaterialTheme.typography.bodySmall)
        adding -> CheckEditor(family) { ok ->
            failed = !ok
            if (ok) adding = false
        }
        family.arrivalChecks.size < ArrivalChecks.MAX_CHECKS -> TextButton(onClick = {
            failed = false
            adding = true
        }) { Text("Add a check") }
    }
    if (failed) Text("That didn't save. Try again.", color = MaterialTheme.colorScheme.error)
}

/** A new check: who, where, which days and by when, on the quarter hour, in the phone's own zone. [onDone] says whether it saved, or true for cancel. */
@Composable
private fun CheckEditor(family: FamilyState, onDone: (Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    val others = family.people.filter { !it.isMe }
    var who by remember { mutableStateOf(others.first()) }
    var place by remember { mutableStateOf(family.places.first()) }
    var days by remember { mutableIntStateOf(31) }
    var at by remember { mutableIntStateOf(8 * 60 + 45) }
    var saving by remember { mutableStateOf(false) }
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
                Button(enabled = days != 0 && !saving, onClick = {
                    saving = true
                    scope.launch {
                        var ok = false
                        tryHard("adding a check") { ok = Kinfold.family.arrivalChecks.add(who.accountId, place.id, days, at, ZoneId.systemDefault().id) }
                        saving = false
                        onDone(ok)
                    }
                }) { Text("Add") }
                TextButton(onClick = { onDone(true) }) { Text("Cancel") }
            }
        }
    }
}
