// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import android.content.Intent

/** A test build takes steps from the intent that starts it (src/testbuild). In this one a person takes them all. */
@Suppress("UNUSED_PARAMETER")
object TestDriver {
    fun run(activity: MainActivity, intent: Intent?) {}
}
