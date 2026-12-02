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
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.Place
import ca.gureet.kinfold.core.app.Places
import kotlinx.coroutines.launch

/** The radii the place dialog steps through, in metres; the core takes any from 50 m to 5 km. */
private val RADII = longArrayOf(50, 75, 100, 150, 200, 250, 300, 400, 500, 750, 1_000)

/**
 * The family's places (plan §8): each with its radius, whether this phone is there, and whether
 * this phone tells its person of arrivals and departures. A place is made here at the phone's own
 * position, or anywhere by a long press on the map. What the family is told of this person's own
 * arrivals is chosen at the bottom: an adult's choice; a teen's phone always tells.
 */
@Composable
fun PlacesScreen(family: FamilyState, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var editing by remember { mutableStateOf<Place?>(null) }
    var adding by remember { mutableStateOf<Pair<Long, Long>?>(null) }
    val me = family.people.firstOrNull { it.isMe }
    Page("Places", onBack) {
        Text(
            "Places are circles on the map, such as home or school. The family's phones say when someone arrives or leaves. " +
                "Each phone works this out for itself, so your server never learns where your places are.",
        )
        if (family.places.isEmpty()) {
            Text("No places yet.", style = MaterialTheme.typography.titleMedium)
        }
        for (place in family.places) {
            Card(Modifier.fillMaxWidth().clickable { editing = place }) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(place.name, style = MaterialTheme.typography.titleMedium)
                        Text(
                            radiusText(place.radiusM) + if (place.here == true) " · you're here" else "",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Switch(checked = place.alerts, onCheckedChange = { on ->
                            scope.launch { tryHard("changing a place's alerts") { Kinfold.family.places.setAlerts(place, on) } }
                        })
                        Text("Alerts", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
        val seen = me?.seen
        Button(
            enabled = seen != null,
            modifier = Modifier.fillMaxWidth(),
            onClick = { seen?.let { adding = it.latE7 to it.lonE7 } },
        ) { Text("Add a place where you are") }
        Text("Or press and hold the map where the place is.", style = MaterialTheme.typography.bodySmall)
        HorizontalDivider()
        Text("Your arrivals", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        if (family.canChoosePlaceArrivals) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Tell the family when you arrive or leave")
                    Text("Each family member chooses which places they hear about.", style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = family.placeArrivals, onCheckedChange = { on ->
                    scope.launch { tryHard("changing place sharing") { Kinfold.family.places.setSharing(on, family.placeArrivalsWhileApprox) } }
                })
            }
        } else {
            Text("As a teen, your family is told when you arrive at a place or leave it.")
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Also while sharing approximately")
                Text(
                    "Arriving at a place says more about where you are than the area does, so this is off unless you turn it on.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(
                checked = family.placeArrivalsWhileApprox,
                enabled = family.placeArrivals,
                onCheckedChange = { on ->
                    scope.launch { tryHard("changing place sharing") { Kinfold.family.places.setSharing(family.placeArrivals, on) } }
                },
            )
        }
    }
    adding?.let { (lat, lon) ->
        PlaceDialog(null, lat, lon, onDismiss = { adding = null }, onDone = { ok ->
            adding = null
            if (!ok) Toast.makeText(context, "Couldn't save the place. Check your connection and try again.", Toast.LENGTH_LONG).show()
        })
    }
    editing?.let { place ->
        PlaceDialog(place, place.latE7, place.lonE7, onDismiss = { editing = null }, onDone = { ok ->
            editing = null
            if (!ok) Toast.makeText(context, "Couldn't save the change. Check your connection and try again.", Toast.LENGTH_LONG).show()
        })
    }
}

/**
 * Makes a place at [latE7], [lonE7], or changes or deletes [place]. A teen sees someone else's
 * place without the means to change it (§8.2).
 */
@Composable
fun PlaceDialog(place: Place?, latE7: Long, lonE7: Long, onDismiss: () -> Unit, onDone: (Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(place?.name ?: "") }
    var radius by remember { mutableLongStateOf(place?.radiusM ?: Places.DEFAULT_RADIUS_M) }
    var busy by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    val canChange = place?.canChange ?: true
    // Someone else's place, which this person may only look at.
    val readOnly = place?.takeIf { !it.canChange }
    if (deleting && place != null) {
        AlertDialog(
            onDismissRequest = { deleting = false },
            title = { Text("Delete ${place.name}?") },
            text = { Text("It goes from every phone in the family, and nobody hears of arrivals there any more.") },
            confirmButton = {
                Button(onClick = {
                    busy = true
                    scope.launch {
                        var ok = false
                        tryHard("deleting a place") { ok = Kinfold.family.places.delete(place) }
                        onDone(ok)
                    }
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { deleting = false }) { Text("Keep it") } },
        )
        return
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (place == null) "Add a place" else if (canChange) "Change ${place.name}" else place.name) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (readOnly == null) {
                    OutlinedTextField(name, { name = it.take(Places.MAX_NAME) }, label = { Text("Name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    // A radius set elsewhere, between two steps, stays as it is until changed.
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Radius: ${radiusText(radius)}", Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                        OutlinedButton(enabled = RADII.first() < radius, onClick = { radius = RADII.last { it < radius } }) { Text("Smaller") }
                        OutlinedButton(enabled = radius < RADII.last(), onClick = { radius = RADII.first { it > radius } }) { Text("Larger") }
                    }
                } else {
                    Text("${radiusText(readOnly.radiusM)}. Only an adult, or the teen who made it, can change it.")
                }
            }
        },
        confirmButton = {
            if (canChange) {
                Button(enabled = !busy && name.isNotBlank(), onClick = {
                    busy = true
                    scope.launch {
                        var ok = false
                        tryHard("saving a place") {
                            ok = if (place == null) {
                                Kinfold.family.places.add(name, latE7, lonE7, radius) != null
                            } else {
                                Kinfold.family.places.change(place, name, latE7, lonE7, radius) != null
                            }
                        }
                        onDone(ok)
                    }
                }) { Text(if (busy) "Saving…" else "Save") }
            } else {
                TextButton(onClick = onDismiss) { Text("Close") }
            }
        },
        dismissButton = {
            if (canChange) {
                Row {
                    if (place != null) OutlinedButton(enabled = !busy, onClick = { deleting = true }) { Text("Delete") }
                    TextButton(onClick = onDismiss) { Text("Cancel") }
                }
            }
        },
    )
}

/** A radius in metres, as the screens show it. */
fun radiusText(m: Long): String = if (m >= 1_000) "${m / 1_000}.${m % 1_000 / 100} km" else "$m m"
