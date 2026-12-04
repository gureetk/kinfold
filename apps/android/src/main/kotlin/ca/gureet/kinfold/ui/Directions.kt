// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import java.util.Locale

/**
 * Directions to a position in the maps app the person chooses (plan Phase 5, directions
 * hand-off). The other app gets the position and nothing else: no name, no label. Android's
 * `geo:` link opens whichever maps app is installed, Google's, OsmAnd or Organic Maps alike.
 */
object Directions {
    /** `geo:LAT,LON?q=LAT,LON`, in degrees to six places (about 10 cm). */
    fun uri(latE7: Long, lonE7: Long): String {
        val lat = String.format(Locale.ROOT, "%.6f", latE7 / 1e7)
        val lon = String.format(Locale.ROOT, "%.6f", lonE7 / 1e7)
        return "geo:$lat,$lon?q=$lat,$lon"
    }

    /** Opens it; false when no app on the phone takes a `geo:` link. */
    fun open(context: Context, latE7: Long, lonE7: Long): Boolean = try {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri(latE7, lonE7))).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        true
    } catch (_: ActivityNotFoundException) {
        false
    }
}

/** A button for directions to [latE7], [lonE7], saying what the maps app learns. */
@Composable
fun DirectionsButton(latE7: Long, lonE7: Long, label: String = "Directions in your maps app") {
    val context = LocalContext.current
    var none by remember { mutableStateOf(false) }
    OutlinedButton(onClick = { none = !Directions.open(context, latE7, lonE7) }, modifier = Modifier.fillMaxWidth()) { Text(label) }
    Text(
        if (none) "No maps app on this phone opens a position. Install one, such as Organic Maps or OsmAnd, and try again."
        else "Your maps app gets this position, and nothing else from Kinfold.",
        style = MaterialTheme.typography.bodySmall,
        color = if (none) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
    )
}
