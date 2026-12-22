// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.map

import android.graphics.RectF
import android.os.SystemClock
import ca.gureet.kinfold.Kinfold
import org.maplibre.android.maps.MapLibreMap
import org.maplibre.android.maps.MapView

/**
 * Logs how the map draws, as counts only, so the log shows that the files were read and drawn
 * without saying where the map was: when a style first draws in full, and then when the map comes
 * to rest after moving to another whole zoom level or after half a minute, ten times a style at
 * most, how many features it drew from the world map and from the region. In a test build only
 * (emulator-test.sh reads it): it searches all that is drawn.
 *
 * MapLibre doesn't always report a finished map after the style changes, once the view has drawn
 * one in full. So a style has also drawn in full when the map first comes to rest after it loaded:
 * the map rests only once everything it shows is loaded and drawn.
 */
internal class RenderLog {
    private var region = false
    private var started = 0L
    private var count = 0
    private var lastAt = 0L
    private var lastZoom = -1
    private var first = false

    fun styled(region: Boolean, started: Long) {
        this.region = region
        this.started = started
        count = 0
        first = true
    }

    fun watch(view: MapView, m: MapLibreMap) {
        view.addOnDidFinishRenderingMapListener { fully -> if (fully && first) log(view, m, "rendered") }
        view.addOnDidBecomeIdleListener {
            val now = SystemClock.elapsedRealtime()
            val zoom = m.cameraPosition.zoom.toInt()
            if (first) {
                log(view, m, "rendered")
            } else if (count in 1 until 10 && (zoom != lastZoom || now - lastAt >= 30_000)) {
                log(view, m, "idle")
            }
        }
    }

    private fun log(view: MapView, m: MapLibreMap, state: String) {
        first = false
        count++
        lastAt = SystemClock.elapsedRealtime()
        lastZoom = m.cameraPosition.zoom.toInt()
        val rect = RectF(0f, 0f, view.width.toFloat(), view.height.toFloat())
        val layers = m.style?.layers?.map { it.id } ?: emptyList()
        fun features(prefix: String): Int {
            val ids = layers.filter { it.startsWith(prefix) }.toTypedArray()
            return if (ids.isEmpty()) 0 else m.queryRenderedFeatures(rect, *ids).size
        }
        Kinfold.log.write(
            "map",
            "state" to state,
            "region" to region,
            "took_ms" to lastAt - started,
            "world_features" to features("world_"),
            "region_features" to features("region_"),
            "zoom" to m.cameraPosition.zoom.toInt(),
        )
    }
}
