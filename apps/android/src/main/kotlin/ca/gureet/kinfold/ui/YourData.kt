// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.Context
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.platform.LocalContext
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.FamilyState
import ca.gureet.kinfold.core.client.TransportException
import ca.gureet.kinfold.share.SharingService
import ca.gureet.kinfold.store.Erase
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The person's data, at the end of Settings: saving everything this phone keeps as a file
 * (Family.export), and deleting their account (API.md §5), after which the phone erases what
 * Kinfold keeps ([Erase]). A teen's guardians remove them from the family first, as for leaving
 * (PROTOCOL.md §6.4), and the only admin hands that on first.
 */
@Composable
fun YourDataSection(family: FamilyState, onSave: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var asking by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf<String?>(null) }
    val inFamily = family.circleId != null

    suspend fun delete() {
        // Someone else holding the unlocked phone shouldn't be able to do this.
        if (Guard.check(context, "Delete your account", "To be sure it's you") == Guard.Result.CANCELLED) return
        busy = true
        failed = null
        var error: String? = null
        // In the app's scope, so that it finishes even if the screen goes.
        Kinfold.scope.launch { error = deleteAccount(context) }.join()
        failed = error
        busy = false
    }

    Text("Your data", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Text(
        "Save what Kinfold keeps on this phone as a file: your family, places, the positions it keeps, drives, chat and settings. " +
            "Your family's server keeps nothing it can read, so that's everything. The file shows where everyone has been: keep it somewhere safe.",
    )
    OutlinedButton(
        onClick = {
            // The file shows where everyone has been: someone else holding the unlocked phone shouldn't be able to take it.
            scope.launch { if (Guard.check(context, "Save your data", "To be sure it's you") != Guard.Result.CANCELLED) onSave() }
        },
        modifier = Modifier.fillMaxWidth(),
    ) { Text("Save your data") }
    when {
        inFamily && family.teen != null -> Text("To delete your account, ask your guardians to remove you from the family first.")
        inFamily && !family.canLeave -> Text("You're the only admin. Make someone else an admin before you delete your account.")
        else -> OutlinedButton(
            enabled = !busy,
            onClick = { asking = true },
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
            modifier = Modifier.fillMaxWidth(),
        ) { Text(if (busy) "Deleting your account…" else "Delete your account") }
    }
    failed?.let { Text(it, color = MaterialTheme.colorScheme.error) }

    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            title = { Text("Delete your account?") },
            text = { Text(deleteText(inFamily)) },
            confirmButton = {
                Button(
                    onClick = {
                        asking = false
                        scope.launch { delete() }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError),
                ) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { asking = false }) { Text("Cancel") } },
        )
    }
}

/**
 * Deletes the person's account as Settings does: sharing stops, the core deletes the account
 * (Home.deleteAccount), and the phone erases everything ([Erase]), which closes the app. If it
 * couldn't, what went wrong, for the screen, with sharing back on if it was.
 */
suspend fun deleteAccount(context: Context): String? {
    val wasSharing = Kinfold.sharing
    try {
        withContext(Dispatchers.Main) { SharingService.turnOff(context) }
        Kinfold.home.deleteAccount()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Kinfold.log.write("failed", "what" to "deleting the account", "error" to Kinfold.describe(e))
        if (wasSharing && Kinfold.family.ui.value.circleId != null) withContext(Dispatchers.Main) { SharingService.turnOn(context) }
        return if (e is TransportException) {
            "Couldn't reach your family's server. Check that the phone is online and try again."
        } else {
            "Couldn't delete your account: ${Kinfold.describe(e)}"
        }
    }
    Kinfold.log.write("account", "state" to "erasing")
    Erase.everything(context.applicationContext)
    return null
}

/** What deleting does, said before the person confirms. */
internal fun deleteText(inFamily: Boolean): String =
    (if (inFamily) "You leave the family, and your family's server deletes your account" else "Your family's server deletes your account") +
        " with every device on it: this phone, your other phones and tablets, and any browser. Your recovery kit stops working. " +
        "Then this phone erases everything Kinfold keeps on it, and Kinfold closes.\n\n" +
        "This can't be undone. To keep a copy of your data, save it first."
