// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.DriveCard
import ca.gureet.kinfold.core.app.DriveWords
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.Units

/**
 * Drives (plan Phase 3): this person's own, found by the phone, and those the family shared with
 * them, each person's last week summed up. An adult chooses here whether their reports go to the
 * family, and with phone use or without; a teen reads who sees theirs. One of the person's own
 * drives can be marked as one they rode in, or deleted from the phone.
 */
@Composable
fun DrivesScreen(family: FamilyState, onBack: () -> Unit) {
    var open by rememberSaveable { mutableStateOf<DriveCard?>(null) }
    // This person's own first, then each other person's, by name.
    val groups = remember(family.drives) {
        family.drives.groupBy { it.account }.values.sortedWith(compareBy<List<DriveCard>>({ !it.first().mine }, { it.first().name }))
    }
    ListPage("Drives", onBack) {
        item { DriveSettings(family) }
        if (groups.isEmpty()) item { Text("No drives yet.", style = MaterialTheme.typography.titleMedium) }
        for (cards in groups) {
            val first = cards.first()
            item {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        if (first.mine) "Your drives" else "${first.name}'s drives",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    DriveWords.week(cards, first.account, Kinfold.now().toLong(), family.units)?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            }
            items(cards) { d -> DriveRow(d, family.units, onClick = if (d.mine) ({ open = d }) else null) }
        }
    }
    open?.let { d ->
        val change = rememberAct(d.startMs)
        AlertDialog(
            onDismissRequest = { open = null },
            title = { Text(d.title) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(whenText(d.startMs))
                    Text(d.summary(family.units))
                    Text(d.events)
                    Text(
                        if (d.sent) {
                            "This drive's report went to the family. Marking it sends it again, saying so; deleting it here leaves theirs."
                        } else {
                            "This drive stayed on this phone."
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Failed(change)
                }
            },
            confirmButton = {
                TextButton(enabled = !change.busy, onClick = {
                    change.run("marking a drive", done = { open = null }) { Kinfold.family.drives.setPassenger(d.startMs, !d.passenger) }
                }) { Text(if (d.passenger) "I was driving" else "I was a passenger") }
            },
            dismissButton = {
                Row {
                    TextButton(enabled = !change.busy, onClick = {
                        change.run("deleting a drive", done = { open = null }) {
                            Kinfold.family.drives.delete(d.startMs)
                            true
                        }
                    }) { Text("Delete") }
                    TextButton(onClick = { open = null }) { Text("Close") }
                }
            },
        )
    }
}

/** What drives are, who hears of this person's, and crash detection. */
@Composable
private fun DriveSettings(family: FamilyState) {
    val act = rememberAct()
    val sharing = family.driveSharing
    Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(
            "Kinfold notices a drive from how fast your phone moves, and keeps it on this phone as long as your history. " +
                "It counts the distance, the time, the top speed held for 30 seconds, hard braking and quick starts, " +
                "and how long the phone was unlocked while moving.",
        )
        if (family.driving) Text("A drive is under way.", style = MaterialTheme.typography.titleMedium)
        if (sharing.canChoose) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Share your drive reports with the family")
                    Text(
                        "Only drives you share exactly from start to end are reported. Your server sees that a report was sent, not what it says.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Switch(checked = sharing.share, onCheckedChange = { on ->
                    act.run("changing drive sharing") {
                        Kinfold.family.drives.setSharing(on, sharing.sharePhone)
                        true
                    }
                })
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Include phone use")
                    Text("How long your phone was unlocked while moving.", style = MaterialTheme.typography.bodySmall)
                }
                Switch(
                    checked = sharing.sharePhone,
                    enabled = sharing.share,
                    onCheckedChange = { on ->
                        act.run("changing drive sharing") {
                            Kinfold.family.drives.setSharing(sharing.share, on)
                            true
                        }
                    },
                )
            }
            Failed(act)
        } else {
            sharing.teenNote?.let { Text(it) }
        }
        HorizontalDivider()
        CrashDetectionChoice(family)
        HorizontalDivider()
    }
}

@Composable
private fun DriveRow(d: DriveCard, units: Units, onClick: (() -> Unit)?) {
    val modifier = if (onClick != null) Modifier.fillMaxWidth().clickable(onClickLabel = "Open the drive", onClick = onClick) else Modifier.fillMaxWidth()
    Card(modifier) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(d.title, style = MaterialTheme.typography.titleSmall)
            Text(whenText(d.startMs) + if (d.passenger) " · as a passenger" else "", style = MaterialTheme.typography.bodySmall)
            Text(d.summary(units), style = MaterialTheme.typography.bodyMedium)
            Text(d.events, style = MaterialTheme.typography.bodySmall)
            if (d.mine && d.sent) Text("Shared with the family", style = MaterialTheme.typography.labelSmall)
        }
    }
}
