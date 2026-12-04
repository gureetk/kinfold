// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.DriveCard
import ca.gureet.kinfold.core.app.DriveWords
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.Units
import kotlinx.coroutines.launch

/**
 * Drives (plan Phase 3): this person's own, found by the phone, and those the family shared with
 * them, each person's last week summed up. An adult chooses here whether their reports go to the
 * family, and with phone use or without; a teen reads who sees theirs. One of the person's own
 * drives can be marked as one they rode in, or deleted from the phone.
 */
@Composable
fun DrivesScreen(family: FamilyState, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val now by ticking()
    var open by remember { mutableStateOf<DriveCard?>(null) }
    val sharing = family.driveSharing
    Page("Drives", onBack) {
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
                    scope.launch { tryHard("changing drive sharing") { Kinfold.family.drives.setSharing(on, sharing.sharePhone) } }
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
                    onCheckedChange = { on -> scope.launch { tryHard("changing drive sharing") { Kinfold.family.drives.setSharing(sharing.share, on) } } },
                )
            }
        } else {
            sharing.teenNote?.let { Text(it) }
        }
        HorizontalDivider()
        CrashDetectionChoice(family)
        HorizontalDivider()
        if (family.drives.isEmpty()) {
            Text("No drives yet.", style = MaterialTheme.typography.titleMedium)
        }
        // This person's own first, then each other person's, by name.
        val groups = family.drives.groupBy { it.account }.values.sortedWith(compareBy<List<DriveCard>>({ !it.first().mine }, { it.first().name }))
        for (cards in groups) {
            val first = cards.first()
            Text(
                if (first.mine) "Your drives" else "${first.name}'s drives",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.primary,
            )
            DriveWords.week(cards, first.account, now, family.units)?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            for (d in cards) DriveRow(d, family.units, onClick = if (d.mine) ({ open = d }) else null)
        }
    }
    open?.let { d ->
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
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    open = null
                    scope.launch {
                        var ok = false
                        tryHard("marking a drive") { ok = Kinfold.family.drives.setPassenger(d.startMs, !d.passenger) }
                        if (!ok) Toast.makeText(context, "Couldn't change the drive.", Toast.LENGTH_LONG).show()
                    }
                }) { Text(if (d.passenger) "I was driving" else "I was a passenger") }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = {
                        open = null
                        scope.launch { tryHard("deleting a drive") { Kinfold.family.drives.delete(d.startMs) } }
                    }) { Text("Delete") }
                    TextButton(onClick = { open = null }) { Text("Close") }
                }
            },
        )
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
