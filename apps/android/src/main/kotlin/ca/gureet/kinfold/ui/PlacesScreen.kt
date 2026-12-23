// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FailureWords
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.app.FoundAddress
import ca.gureet.kinfold.core.app.Place
import ca.gureet.kinfold.core.app.Places
import ca.gureet.kinfold.core.app.SearchAnswer
import ca.gureet.kinfold.core.app.Units
import kotlinx.coroutines.launch
import java.util.Locale

/** The radii the place dialog steps through, in metres; the core takes any from 50 m to 5 km. */
private val RADII = longArrayOf(50, 75, 100, 150, 200, 250, 300, 400, 500, 750, 1_000)

/**
 * The family's places (plan §8): each with its radius, whether this phone is there, and whether
 * this phone tells its person of arrivals and departures. A place is made here at the phone's own
 * position, or anywhere by a long press on the map. What the family is told of this person's own
 * arrivals is chosen at the bottom: an adult's choice; a teen's phone always tells. In between,
 * "not there by" checks ([ArrivalChecksSection]).
 */
@Composable
fun PlacesScreen(family: FamilyState, onBack: () -> Unit) {
    val alerts = rememberAct()
    val arrivals = rememberAct()
    var editing by rememberSaveable { mutableStateOf<Place?>(null) }
    var adding by rememberSaveable { mutableStateOf<NewPlace?>(null) }
    var searching by rememberSaveable { mutableStateOf(false) }
    Page("Places", onBack) {
        Text(
            "Places are circles on the map, such as home or school. The family's phones say when someone arrives or leaves. " +
                "Each phone works this out for itself, so your server never learns where your places are.",
        )
        if (family.places.isEmpty()) {
            Text("No places yet.", style = MaterialTheme.typography.titleMedium)
        }
        for (place in family.places) {
            Card(Modifier.fillMaxWidth().clickable(onClickLabel = "Change or delete the place") { editing = place }) {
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
                            alerts.run("changing a place's alerts") {
                                Kinfold.family.places.setAlerts(place, on)
                                true
                            }
                        })
                        Text("Alerts", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
        Failed(alerts)
        val seen = family.myPosition
        Button(
            enabled = seen != null,
            modifier = Modifier.fillMaxWidth(),
            onClick = { seen?.let { adding = NewPlace(it.latE7, it.lonE7) } },
        ) { Text("Add a place where you are") }
        if (family.canSearch) {
            OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { searching = true }) { Text("Find an address") }
        }
        Text("Or press and hold the map where the place is.", style = MaterialTheme.typography.bodySmall)
        HorizontalDivider()
        ArrivalChecksSection(family)
        HorizontalDivider()
        Text("Your arrivals", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        if (family.canChoosePlaceArrivals) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Tell the family when you arrive or leave")
                    Text("Each family member chooses which places they hear about.", style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = family.placeArrivals, onCheckedChange = { on ->
                    arrivals.run("changing place sharing") {
                        Kinfold.family.places.setSharing(on, family.placeArrivalsWhileApprox)
                        true
                    }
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
                    arrivals.run("changing place sharing") {
                        Kinfold.family.places.setSharing(family.placeArrivals, on)
                        true
                    }
                },
            )
        }
        Failed(arrivals)
    }
    if (searching) {
        AddressSearchDialog(onDismiss = { searching = false }, onPick = { found ->
            searching = false
            adding = NewPlace(found.latE7, found.lonE7, found.name.take(Places.MAX_NAME))
        })
    }
    adding?.let { new ->
        PlaceDialog(null, new.latE7, new.lonE7, startName = new.name, onDone = { adding = null })
    }
    editing?.let { place ->
        PlaceDialog(place, place.latE7, place.lonE7, onDone = { editing = null })
    }
}

/**
 * Makes a place at [latE7], [lonE7], or changes or deletes [place], and stays until that is done
 * or the person closes it. A teen sees someone else's
 * place without the means to change it (§8.2).
 */
@Composable
fun PlaceDialog(place: Place?, latE7: Long, lonE7: Long, startName: String = "", onDone: () -> Unit) {
    val act = rememberAct()
    var name by rememberSaveable { mutableStateOf(place?.name ?: startName) }
    var radius by rememberSaveable { mutableLongStateOf(place?.radiusM ?: Places.DEFAULT_RADIUS_M) }
    var deleting by rememberSaveable { mutableStateOf(false) }
    val canChange = place?.canChange ?: true
    // Someone else's place, which this person may only look at.
    val readOnly = place?.takeIf { !it.canChange }
    if (deleting && place != null) {
        AlertDialog(
            onDismissRequest = { if (!act.busy) deleting = false },
            title = { Text("Delete ${place.name}?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("It goes from every phone in the family, and nobody hears of arrivals there any more.")
                    Failed(act)
                }
            },
            confirmButton = {
                Button(enabled = !act.busy, onClick = { act.run("deleting a place", done = onDone) { Kinfold.family.places.delete(place) } }) {
                    Text(if (act.busy) "Deleting…" else "Delete")
                }
            },
            dismissButton = {
                TextButton(enabled = !act.busy, onClick = {
                    deleting = false
                    act.say(null)
                }) { Text("Keep it") }
            },
        )
        return
    }
    AlertDialog(
        onDismissRequest = { if (!act.busy) onDone() },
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
                if (place != null) DirectionsButton(place.latE7, place.lonE7, "Directions to ${place.name}")
                Failed(act)
            }
        },
        confirmButton = {
            if (canChange) {
                Button(enabled = !act.busy && name.isNotBlank(), onClick = {
                    act.run("saving a place", FailureWords.NOT_SAVED, onDone) {
                        if (place == null) {
                            Kinfold.family.places.add(name, latE7, lonE7, radius) != null
                        } else {
                            Kinfold.family.places.change(place, name, latE7, lonE7, radius) != null
                        }
                    }
                }) { Text(if (act.busy) "Saving…" else "Save") }
            } else {
                TextButton(onClick = onDone) { Text("Close") }
            }
        },
        dismissButton = {
            if (canChange) {
                Row {
                    if (place != null) {
                        OutlinedButton(enabled = !act.busy, onClick = {
                            act.say(null)
                            deleting = true
                        }) { Text("Delete") }
                    }
                    TextButton(enabled = !act.busy, onClick = onDone) { Text("Cancel") }
                }
            }
        },
    )
}

/** A place about to be made: where, and the name to start from. */
private data class NewPlace(val latE7: Long, val lonE7: Long, val name: String = "")

/**
 * Finds an address with the server's search add-on (API.md §13) and hands back the one picked.
 * The words go to the family's server, which the dialog says; the phone's position doesn't.
 */
@Composable
fun AddressSearchDialog(onDismiss: () -> Unit, onPick: (FoundAddress) -> Unit) {
    val scope = rememberCoroutineScope()
    var text by rememberSaveable { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var answer by rememberSaveable { mutableStateOf<SearchAnswer?>(null) }
    fun search() {
        if (busy || text.isBlank()) return
        busy = true
        scope.launch {
            answer = Kinfold.family.addresses.find(text, Locale.getDefault().language, Kinfold.regionId)
            busy = false
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Find an address") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    text,
                    { text = it.take(MAX_SEARCH) },
                    label = { Text("Street address or place") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                    keyboardActions = KeyboardActions(onSearch = { search() }),
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    "Your family's server sees what you search for. It doesn't learn where you are.",
                    style = MaterialTheme.typography.bodySmall,
                )
                if (busy) Text("Searching…")
                answer?.message?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                Column(Modifier.heightIn(max = 320.dp).verticalScroll(rememberScrollState())) {
                    for (found in answer?.results ?: emptyList()) {
                        Column(
                            Modifier.fillMaxWidth().clickable(onClickLabel = "Choose this") { onPick(found) }.padding(vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(found.name, style = MaterialTheme.typography.titleSmall)
                            if (found.address.isNotEmpty()) Text(found.address, style = MaterialTheme.typography.bodySmall)
                        }
                        HorizontalDivider()
                    }
                }
            }
        },
        confirmButton = { Button(enabled = !busy && text.isNotBlank(), onClick = { search() }) { Text("Search") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** The most characters typed into the search: the server takes 256 bytes, and the core cuts to fit. */
private const val MAX_SEARCH = 120

/** A radius in metres, as the screens show it. */
fun radiusText(m: Long, units: Units = Kinfold.family.ui.value.units): String = units.distance(m)
