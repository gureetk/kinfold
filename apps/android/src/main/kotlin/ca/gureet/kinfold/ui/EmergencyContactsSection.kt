// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.ContactsContract
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.input.KeyboardType
import ca.gureet.kinfold.Kinfold
import ca.gureet.kinfold.core.app.EmergencyContacts
import ca.gureet.kinfold.core.app.FamilyState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The person's emergency contacts ([EmergencyContacts]), on the SOS screen: people outside the
 * family whom an SOS offers to text where they are, all at once, and to call. Picked from the
 * phone's contacts, which needs no permission (the contacts app hands over the one number picked),
 * or typed in.
 */
@Composable
fun EmergencyContactsSection(family: FamilyState) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var typing by remember { mutableStateOf(false) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val uri = result.data?.data ?: return@rememberLauncherForActivityResult
        scope.launch {
            val picked = withContext(Dispatchers.IO) { picked(context, uri) }
            var ok = false
            if (picked != null) tryHard("adding an emergency contact") { ok = Kinfold.family.contacts.add(picked.first, picked.second) }
            if (!ok) Toast.makeText(context, "That contact can't be added: it may have no usable number, or be on the list already.", Toast.LENGTH_LONG).show()
        }
    }
    Text("Emergency contacts", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    Text(
        "People outside your family, such as a neighbour. During an SOS this screen offers to text them all where you are, and to call each. " +
            "Kinfold never sends them anything itself, and the list stays on this phone.",
        style = MaterialTheme.typography.bodySmall,
    )
    for (k in family.emergencyContacts) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(k.name)
                Text(k.number, style = MaterialTheme.typography.bodySmall)
            }
            TextButton(onClick = { scope.launch { tryHard("removing an emergency contact") { Kinfold.family.contacts.remove(k) } } }) { Text("Remove") }
        }
    }
    if (family.emergencyContacts.size < EmergencyContacts.MAX) {
        OutlinedButton(
            onClick = {
                try {
                    pick.launch(Intent(Intent.ACTION_PICK, ContactsContract.CommonDataKinds.Phone.CONTENT_URI))
                } catch (_: android.content.ActivityNotFoundException) {
                    typing = true
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Add from your contacts") }
        TextButton(onClick = { typing = true }) { Text("Type a name and number") }
    } else {
        Text("That's the most this phone keeps: ${EmergencyContacts.MAX}.", style = MaterialTheme.typography.bodySmall)
    }
    if (typing) {
        ContactDialog(onDismiss = { typing = false })
    }
}

@Composable
private fun ContactDialog(onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf("") }
    var number by remember { mutableStateOf("") }
    var failed by remember { mutableStateOf(false) }
    val valid = EmergencyContacts.cleanName(name) != null && EmergencyContacts.cleanNumber(number) != null
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("An emergency contact") },
        text = {
            Column {
                OutlinedTextField(name, { name = it.take(EmergencyContacts.MAX_NAME) }, label = { Text("Name") }, singleLine = true)
                OutlinedTextField(
                    number,
                    { number = it.take(32) },
                    label = { Text("Phone number") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                )
                if (failed) Text("That number is on the list already.", color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            Button(enabled = valid, onClick = {
                scope.launch {
                    var ok = false
                    tryHard("adding an emergency contact") { ok = Kinfold.family.contacts.add(name, number) }
                    if (ok) onDismiss() else failed = true
                }
            }) { Text("Add") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/** The name and number of the phone number the person picked; the contacts app lets this app read that one row. */
private fun picked(context: Context, uri: Uri): Pair<String, String>? = try {
    context.contentResolver.query(
        uri,
        arrayOf(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME, ContactsContract.CommonDataKinds.Phone.NUMBER),
        null,
        null,
        null,
    )?.use { c ->
        if (!c.moveToFirst()) return@use null
        val number = c.getString(1) ?: return@use null
        (c.getString(0)?.takeIf { it.isNotBlank() } ?: number) to number
    }
} catch (_: SecurityException) {
    null
}
