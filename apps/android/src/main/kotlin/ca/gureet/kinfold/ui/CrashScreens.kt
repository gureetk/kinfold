// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.window.DialogProperties
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Crash detection's switch, on the drives screen: the person's own choice, off by default
 * (PROTOCOL.md §8.2, *Crash detection*), and plainly marked as untried.
 */
@Composable
fun CrashDetectionChoice(family: FamilyState) {
    val scope = rememberCoroutineScope()
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Crash detection")
            Text(
                "During a drive, if your phone feels a hard impact and the car then stops, it asks whether you're OK, loudly. " +
                    "Unless you answer within 30 seconds, your family gets an SOS saying you may have been in a crash. " +
                    "It's new and hasn't been tried in a car yet, so it may miss a crash or ask after a bump. It never calls emergency services.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Switch(checked = family.crashDetection, onCheckedChange = { on ->
            scope.launch { tryHard("changing crash detection") { Kinfold.family.crashes.setEnabled(on) } }
        })
    }
}

/**
 * The countdown after a possible crash, over whatever screen is showing: "I'm OK" stops it, and
 * "Get help now" starts the SOS at once. It can't be dismissed any other way.
 */
@Composable
fun CrashCountdown(untilMs: Long) {
    val scope = rememberCoroutineScope()
    var left by remember { mutableLongStateOf(secondsLeft(untilMs)) }
    LaunchedEffect(untilMs) {
        while (true) {
            left = secondsLeft(untilMs)
            delay(250)
        }
    }
    AlertDialog(
        onDismissRequest = {},
        properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false),
        title = { Text("Did you crash?") },
        text = {
            Text(
                if (left > 0) "Your phone felt a hard impact, and the car stopped. Your family gets an SOS in $left seconds unless you say you're OK."
                else "Sending your family an SOS…",
                // TalkBack reads the countdown every 10 seconds and each of the last 5, not every second.
                Modifier.semantics {
                    contentDescription = spoken(left)
                    liveRegion = LiveRegionMode.Assertive
                },
                style = MaterialTheme.typography.titleMedium,
            )
        },
        confirmButton = {
            Button(onClick = { scope.launch { tryHard("calling off the crash SOS") { Kinfold.family.crashes.ok() } } }) { Text("I'm OK") }
        },
        dismissButton = {
            TextButton(
                onClick = { scope.launch { tryHard("starting the crash SOS") { Kinfold.family.crashes.helpNow() } } },
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
            ) { Text("Get help now") }
        },
    )
}

/** The countdown as a screen reader says it: in steps of 10 seconds, then each of the last 5. */
internal fun spoken(left: Long): String = when {
    left <= 0 -> "Sending your family an SOS."
    left <= 5 -> "SOS in $left. Tap I'm OK to stop it."
    else -> "Did you crash? Your family gets an SOS in about ${(left + 9) / 10 * 10} seconds unless you tap I'm OK."
}

private fun secondsLeft(untilMs: Long): Long = ((untilMs - Kinfold.now().toLong() + 999) / 1000).coerceAtLeast(0)
