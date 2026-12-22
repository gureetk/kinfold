// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.Move
import ca.gureet.kinfold.core.app.Point
import ca.gureet.kinfold.core.app.Segment
import ca.gureet.kinfold.core.app.Stay
import ca.gureet.kinfold.core.app.Timeline
import ca.gureet.kinfold.core.app.Units
import ca.gureet.kinfold.core.wire.Bytes
import ca.gureet.kinfold.map.TrailMap
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * A person's history, one day at a time (plan §5, 7 days by default): the day's trail on the map,
 * and its stays and moves, newest first. It comes from this phone alone, which keeps what it
 * received; days when the phone was off, or the person shared nothing, are missing.
 */
@Composable
fun HistoryScreen(family: FamilyState, account: Bytes, onBack: () -> Unit) {
    val person = family.people.firstOrNull { it.accountId == account }
    val name = if (person?.isMe == true) "Your" else (person?.name ?: "Someone") + "'s"
    val zone = ZoneId.systemDefault()
    val today = LocalDate.now(zone)
    var back by rememberSaveable { mutableIntStateOf(0) }
    var points by remember { mutableStateOf<List<Point>>(emptyList()) }
    var segments by remember { mutableStateOf<List<Segment>>(emptyList()) }
    var selected by remember { mutableStateOf<Segment?>(null) }
    // The day that [points] are of.
    var shown by remember { mutableStateOf<LocalDate?>(null) }
    // Again when the day changes, and when a new position arrives today.
    LaunchedEffect(account, back, if (back == 0) person?.seen?.ts else null) {
        val day = today.minusDays(back.toLong())
        val from = day.atStartOfDay(zone).toInstant().toEpochMilli()
        val to = day.plusDays(1).atStartOfDay(zone).toInstant().toEpochMilli()
        // Another day's trail doesn't stay under this one's name while it loads.
        if (shown != day) {
            points = emptyList()
            segments = emptyList()
            selected = null
        }
        val ps = Kinfold.family.history(account, from, to)
        points = ps
        segments = Timeline.of(ps)
        if (selected?.let { it.from < from || it.to >= to } != false) selected = null
        shown = day
    }
    Page("$name history", onBack) {
        // Directions to where they are now, in the person's own maps app.
        val now = person?.seen
        if (person != null && !person.isMe && now != null && person.sharing != "approx") {
            DirectionsButton(now.latE7, now.lonE7, "Directions to ${person.name ?: "them"}")
        }
        if (person != null && !person.isMe) AskToCheckIn(person)
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (i in 0 until family.historyDays) {
                FilterChip(selected = back == i, onClick = { back = i }, label = { Text(dayName(today, i)) })
            }
        }
        TrailMap(points, segments, selected, label = { "${Kinfold.timeOfDay(it.from)} – ${Kinfold.timeOfDay(it.to)}" }, modifier = Modifier.fillMaxWidth().height(300.dp))
        when {
            shown != today.minusDays(back.toLong()) -> Text("Reading the history…")
            segments.isEmpty() -> Text(
                if (points.isEmpty()) "No positions on this day." else "Not enough positions on this day to say where they stayed.",
                style = MaterialTheme.typography.bodyMedium,
            )
            else -> Card(Modifier.fillMaxWidth()) {
                Column {
                    segments.asReversed().forEachIndexed { i, s ->
                        if (i > 0) HorizontalDivider()
                        SegmentRow(s, s == selected) { selected = if (selected == s) null else s }
                    }
                }
            }
        }
        Text(
            "This phone keeps ${family.historyDays} ${if (family.historyDays == 1) "day" else "days"} of history, and nothing more: " +
                "it starts when this phone joined the family, and misses times when this phone was off or nothing was shared. " +
                "The server keeps none.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
private fun SegmentRow(s: Segment, selected: Boolean, onClick: () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .clickable(onClickLabel = if (selected) "Show the whole day" else "Show it on the map", onClick = onClick)
            .semantics { this.selected = selected }
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        val times = "${Kinfold.timeOfDay(s.from)} – ${Kinfold.timeOfDay(s.to)} · ${duration(s.to - s.from)}"
        when (s) {
            is Stay -> {
                Text(if (s.approx) "Stayed in one area (approximate)" else "Stayed in one place", style = MaterialTheme.typography.titleSmall)
                Text(times, style = MaterialTheme.typography.bodySmall)
            }
            is Move -> {
                Text("Moved ${distance(s.distanceM)}", style = MaterialTheme.typography.titleSmall)
                Text(times, style = MaterialTheme.typography.bodySmall)
            }
        }
        if (selected) Text("Shown on the map", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
    }
}

/** "Today", "Yesterday", then "Mon 30". */
private fun dayName(today: LocalDate, back: Int): String = when (back) {
    0 -> "Today"
    1 -> "Yesterday"
    else -> today.minusDays(back.toLong()).format(DateTimeFormatter.ofPattern("EEE d"))
}

/** "45 s", "18 min", "2 h 5 min". */
fun duration(ms: Long): String {
    val min = ms / 60_000
    return when {
        ms < 60_000 -> "${ms / 1_000} s"
        min < 60 -> "$min min"
        min % 60 == 0L -> "${min / 60} h"
        else -> "${min / 60} h ${min % 60} min"
    }
}

/** "450 m", "3.2 km", "120 km", or in feet and miles, as the person chose (plan §11). */
fun distance(m: Long, units: Units = Kinfold.family.ui.value.units): String = units.distance(m)

/** How many days of history this phone keeps: the person's choice, unless a teen's guardians decide. */
@Composable
fun HistoryChoice(family: FamilyState) {
    val act = rememberAct()
    Text("History", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    if (!family.canChooseHistory) {
        Text("Your guardians chose to keep ${family.historyDays} ${if (family.historyDays == 1) "day" else "days"} of history.")
        return
    }
    Text("How long this phone keeps where everyone has been. It's kept on this phone only, and older days are deleted.", style = MaterialTheme.typography.bodySmall)
    Column(Modifier.selectableGroup()) {
        for (days in listOf(1, 3, 7, 14, 30)) {
            Row(
                Modifier.fillMaxWidth().selectable(
                    selected = family.historyDays == days,
                    role = Role.RadioButton,
                    onClick = { act.run("changing the history") { Kinfold.family.setHistoryDays(days) } },
                ).padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = family.historyDays == days, onClick = null)
                Text(if (days == 1) "1 day" else "$days days", Modifier.padding(start = 12.dp))
            }
        }
    }
    Failed(act)
}

/** Metric or imperial, for every distance and speed the app shows (plan §11). */
@Composable
fun UnitsChoice(family: FamilyState) {
    val act = rememberAct()
    Text("Units", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Column(Modifier.selectableGroup()) {
        for ((units, name) in listOf(Units.METRIC to "Metric: metres and kilometres", Units.IMPERIAL to "Imperial: feet and miles")) {
            Row(
                Modifier.fillMaxWidth().selectable(
                    selected = family.units == units,
                    role = Role.RadioButton,
                    onClick = {
                        act.run("changing the units") {
                            Kinfold.family.setUnits(units)
                            true
                        }
                    },
                ).padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = family.units == units, onClick = null)
                Text(name, Modifier.padding(start = 12.dp))
            }
        }
    }
    Failed(act)
}
