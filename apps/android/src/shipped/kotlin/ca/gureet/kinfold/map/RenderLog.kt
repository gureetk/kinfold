// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.map

import org.maplibre.android.maps.MapLibreMap
import org.maplibre.android.maps.MapView

/** A test build logs how the map draws (src/testbuild). This one doesn't. */
@Suppress("UNUSED_PARAMETER")
internal class RenderLog {
    fun styled(region: Boolean, started: Long) {}

    fun watch(view: MapView, m: MapLibreMap) {}
}
