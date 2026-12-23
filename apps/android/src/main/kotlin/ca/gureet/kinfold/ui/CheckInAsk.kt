// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.AskOutcome
import ca.gureet.kinfold.core.app.Person
import ca.gureet.kinfold.core.app.PostQuantumWords
import ca.gureet.kinfold.core.app.WaitWords
import ca.gureet.kinfold.core.client.PostQuantum
import kotlinx.coroutines.async
import kotlinx.coroutines.launch

/**
 * On someone's page: asking them to check in (PROTOCOL.md §8.2 `checkin_req`), and muting their
 * asks of you for a day. Their phone shows the ask, and only they answer it, by checking in.
 */
@Composable
fun AskToCheckIn(person: Person) {
    val ask = person.checkIn
    val name = person.name ?: "them"
    val scope = rememberCoroutineScope()
    val muting = rememberAct()
    var busy by remember { mutableStateOf(false) }
    var said by remember { mutableStateOf<String?>(null) }
    fun mute(on: Boolean) = muting.run("muting asks to check in") {
        Kinfold.family.checkInAsks.mute(person.accountId, on)
        true
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (ask.canAsk) {
            val next = ask.nextAt
            OutlinedButton(
                enabled = !busy && next == null,
                onClick = {
                    busy = true
                    said = null
                    scope.launch {
                        // In the app's scope, so that leaving the page doesn't stop it.
                        val outcome = Kinfold.scope.async { Kinfold.family.checkInAsks.ask(person.accountId) }.await()
                        busy = false
                        said = when (outcome) {
                            AskOutcome.SENT -> "Asked. Their phone shows it; they check in if they want to."
                            AskOutcome.TOO_SOON -> null
                            AskOutcome.CANT -> "Their phone can't show an ask yet."
                            AskOutcome.NOT_SENT -> when {
                                Kinfold.family.ui.value.stopped -> "Not sent: this phone has stopped sending to your family."
                                Kinfold.family.ui.value.waiting != null -> WaitWords.NOT_YET
                                Kinfold.family.ui.value.postQuantum == PostQuantum.LOST -> PostQuantumWords.NOT_SENT
                                else -> "Couldn't reach your server. Try again in a moment."
                            }
                        }
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Ask ${person.name ?: "them"} to check in") }
            val asked = ask.askedAt
            when {
                said != null -> Text(said ?: "", style = MaterialTheme.typography.bodySmall)
                next != null && asked != null -> Text(
                    "You asked at ${Kinfold.timeOfDay(asked)}. You can ask again at ${Kinfold.timeOfDay(next)}.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        val muted = ask.mutedUntil
        val askedMe = ask.askedMeAt
        when {
            muted != null -> {
                Text("You muted $name's asks to check in until ${Kinfold.timeOfDay(muted)}.", style = MaterialTheme.typography.bodySmall)
                TextButton(enabled = !muting.busy, onClick = { mute(false) }) { Text("Hear their asks again") }
            }
            askedMe != null -> {
                Text("$name asked you to check in at ${Kinfold.timeOfDay(askedMe)}.", style = MaterialTheme.typography.bodySmall)
                TextButton(enabled = !muting.busy, onClick = { mute(true) }) { Text("Mute their asks for a day") }
            }
        }
        Failed(muting)
    }
}
