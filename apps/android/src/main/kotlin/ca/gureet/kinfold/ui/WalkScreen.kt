// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.Precision
import ca.gureet.kinfold.core.app.WalkView
import ca.gureet.kinfold.core.app.Walks
import ca.gureet.kinfold.core.wire.Bytes
import kotlinx.coroutines.launch

/** The lengths a walk can start with, in minutes. */
private val LENGTHS = intArrayOf(10, 15, 20, 30, 45, 60, 90)

/**
 * Safe walks (plan Phase 3, PROTOCOL.md §8.2): the person tells the family where they are going
 * and by when, and their phone shares exactly until they say they are there; if they don't by
 * then, it asks them, shares live, and the family's phones alert. Below, the walks of others
 * that this phone follows.
 */
@Composable
fun WalkScreen(family: FamilyState, onBack: () -> Unit, onHealth: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var minutes by remember { mutableIntStateOf(20) }
    var place by remember { mutableStateOf<Bytes?>(null) }
    var note by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    fun failed() = Toast.makeText(context, "Your family wasn't told. Check your connection and try again.", Toast.LENGTH_LONG).show()
    Page("Safe walk", onBack) {
        val mine = family.myWalk
        if (mine != null) {
            Text(
                if (mine.late) "Your walk was due to end at ${Kinfold.timeOfDay(mine.untilMs)}" else "You're on a safe walk" + (mine.placeName?.let { " to $it" } ?: ""),
                style = MaterialTheme.typography.titleLarge,
            )
            Text(
                if (mine.late) {
                    "Your family sees where you are, live, and their phones have alerted them. Say you're there, or ask for more time."
                } else {
                    "Your family's phones expect you by ${Kinfold.timeOfDay(mine.untilMs)}, and alert them if you haven't said you're there. Your phone shares exactly until then."
                },
            )
            Button(enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = {
                busy = true
                scope.launch {
                    var ok = false
                    tryHard("ending a walk") { ok = Kinfold.family.walks.end() }
                    busy = false
                    if (!ok) Toast.makeText(context, "Your walk ended here; your family will be told once the phone reaches your server.", Toast.LENGTH_LONG).show()
                }
            }) { Text("I'm there") }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (more in intArrayOf(10, 30)) {
                    OutlinedButton(enabled = !busy, modifier = Modifier.weight(1f), onClick = {
                        busy = true
                        scope.launch {
                            var ok = false
                            tryHard("giving a walk more time") { ok = Kinfold.family.walks.extend(more) }
                            busy = false
                            if (!ok) failed()
                        }
                    }) { Text("$more more minutes") }
                }
            }
        } else {
            Text(
                "Tell your family where you're going and by when. Your phone shares exactly until you say you're there. " +
                    "If you haven't by then, it asks you, and your family's phones alert them.",
            )
            Text("How long", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (m in LENGTHS) FilterChip(selected = minutes == m, onClick = { minutes = m }, label = { Text("$m min") })
            }
            if (family.places.isNotEmpty()) {
                Text("Where to", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = place == null, onClick = { place = null }, label = { Text("Not a family place") })
                    for (p in family.places) FilterChip(selected = place == p.id, onClick = { place = p.id }, label = { Text(p.name) })
                }
            }
            OutlinedTextField(
                value = note,
                onValueChange = { note = it.take(Walks.MAX_NOTE) },
                label = { Text("A note for your family (optional)") },
                modifier = Modifier.fillMaxWidth(),
            )
            if (family.precision != Precision.EXACT) {
                Text("You share ${if (family.precision == Precision.PAUSED) "nothing" else "approximately"} now. During the walk your phone shares exactly, then goes back.")
            }
            if (family.walkUnfollowed.isNotEmpty()) {
                Text(
                    family.walkUnfollowed.joinToString() + (if (family.walkUnfollowed.size == 1) "'s phone doesn't" else "'s phones don't") +
                        " follow safe walks yet, so won't alert if you're late. Updating Kinfold there fixes it.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (!Kinfold.sharing) {
                Text("Sharing is off on this phone. Turn it on first.", color = MaterialTheme.colorScheme.error)
                OutlinedButton(onClick = onHealth, modifier = Modifier.fillMaxWidth()) { Text("Sharing health") }
            }
            Button(enabled = !busy && Kinfold.sharing, modifier = Modifier.fillMaxWidth(), onClick = {
                busy = true
                scope.launch {
                    var ok = false
                    tryHard("starting a walk") { ok = Kinfold.family.walks.start(minutes, place, note.trim().ifEmpty { null }) }
                    busy = false
                    if (!ok) failed()
                }
            }) { Text("Start a $minutes-minute walk") }
        }
        if (family.walks.isNotEmpty()) {
            HorizontalDivider()
            Text("Your family's walks", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            for (w in family.walks) WalkCard(w, onClick = null)
        }
    }
}

/** On the home screen: the person's own walk, and each walk of the family's this phone follows. */
@Composable
fun WalkBanners(family: FamilyState, onWalk: () -> Unit) {
    family.myWalk?.let { WalkCard(it, onWalk) }
    for (w in family.walks) WalkCard(w, onWalk)
}

@Composable
private fun WalkCard(w: WalkView, onClick: (() -> Unit)?) {
    val colors = if (w.late) {
        CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer, contentColor = MaterialTheme.colorScheme.onErrorContainer)
    } else {
        CardDefaults.cardColors()
    }
    val to = w.placeName?.let { " to $it" } ?: ""
    val content: @Composable () -> Unit = {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                when {
                    w.mine && w.late -> "Are you there?"
                    w.mine -> "You're on a safe walk$to"
                    w.late -> "${w.name} isn't there yet"
                    else -> "${w.name} is on a safe walk$to"
                },
                style = MaterialTheme.typography.titleMedium,
            )
            Text((if (w.late) "Due at " else "Expected by ") + Kinfold.timeOfDay(w.untilMs) + (w.note?.let { " · \"$it\"" } ?: ""))
        }
    }
    if (onClick != null) Card(onClick = onClick, modifier = Modifier.fillMaxWidth(), colors = colors) { content() } else Card(Modifier.fillMaxWidth(), colors = colors) { content() }
}
