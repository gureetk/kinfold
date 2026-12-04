// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.map

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import ca.gureet.kinfold.core.app.Move
import ca.gureet.kinfold.core.app.Point
import ca.gureet.kinfold.core.app.Segment
import ca.gureet.kinfold.core.app.Stay
import org.json.JSONArray
import org.json.JSONObject
import org.maplibre.android.camera.CameraUpdateFactory
import org.maplibre.android.geometry.LatLng
import org.maplibre.android.geometry.LatLngBounds
import org.maplibre.android.maps.MapLibreMap
import org.maplibre.android.maps.Style
import org.maplibre.android.style.expressions.Expression.get
import org.maplibre.android.style.layers.CircleLayer
import org.maplibre.android.style.layers.LineLayer
import org.maplibre.android.style.layers.Property
import org.maplibre.android.style.layers.PropertyFactory
import org.maplibre.android.style.layers.SymbolLayer
import org.maplibre.android.style.sources.GeoJsonSource

/**
 * A day of someone's history on the map: the trail through their points, and a dot at each stay
 * with its times. Drawn from the same files on the phone as the family map; the day's points never
 * leave the phone. [selected] moves the map to one stay or move.
 */
@Composable
fun TrailMap(points: List<Point>, segments: List<Segment>, selected: Segment?, label: (Stay) -> String, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val regionVersion by Maps.changed.collectAsState()
    val view = rememberMapView()
    var map by remember { mutableStateOf<MapLibreMap?>(null) }
    var style by remember { mutableStateOf<Style?>(null) }
    LaunchedEffect(view) {
        view.getMapAsync {
            setUp(it)
            map = it
        }
    }
    val dark = isSystemInDarkTheme()
    LaunchedEffect(map, regionVersion, dark) {
        val m = map ?: return@LaunchedEffect
        style = null
        m.setStyle(Style.Builder().fromJson(styleJson(context, Maps.file(), dark))) {
            addTrail(it)
            style = it
        }
    }
    LaunchedEffect(style, points, segments) {
        val s = style ?: return@LaunchedEffect
        s.getSourceAs<GeoJsonSource>(TRAIL)?.setGeoJson(line(points))
        s.getSourceAs<GeoJsonSource>(STAYS)?.setGeoJson(stays(segments.filterIsInstance<Stay>(), label))
        map?.let { fit(it, points.map { p -> LatLng(p.latE7 / 1e7, p.lonE7 / 1e7) }) }
    }
    LaunchedEffect(map, selected) {
        val m = map ?: return@LaunchedEffect
        when (selected) {
            is Stay -> m.animateCamera(CameraUpdateFactory.newLatLngZoom(LatLng(selected.latE7 / 1e7, selected.lonE7 / 1e7), 15.0))
            is Move -> fit(m, selected.points.map { LatLng(it.latE7 / 1e7, it.lonE7 / 1e7) }, animate = true)
            null -> {}
        }
    }
    Box(modifier) {
        AndroidView(factory = { view.apply { contentDescription = "Map of the trail. Each stay and move is also listed below the map." } })
        MapCredit()
    }
}

private fun addTrail(s: Style) {
    s.addSource(GeoJsonSource(TRAIL, EMPTY))
    s.addSource(GeoJsonSource(STAYS, EMPTY))
    s.addLayer(
        LineLayer("trail_line", TRAIL).withProperties(
            PropertyFactory.lineColor("#E8701F"),
            PropertyFactory.lineWidth(4f),
            PropertyFactory.lineJoin(Property.LINE_JOIN_ROUND),
            PropertyFactory.lineCap(Property.LINE_CAP_ROUND),
        ),
    )
    s.addLayer(
        CircleLayer("trail_stay", STAYS).withProperties(
            PropertyFactory.circleRadius(8f),
            PropertyFactory.circleColor("#1E2130"),
            PropertyFactory.circleStrokeColor("#FFFFFF"),
            PropertyFactory.circleStrokeWidth(3f),
        ),
    )
    s.addLayer(
        SymbolLayer("trail_stay_label", STAYS).withProperties(
            PropertyFactory.textField(get("label")),
            PropertyFactory.textFont(arrayOf("Noto Sans Medium")),
            PropertyFactory.textSize(12f),
            PropertyFactory.textColor("#1E2130"),
            PropertyFactory.textHaloColor("#FFFFFF"),
            PropertyFactory.textHaloWidth(2f),
            PropertyFactory.textOffset(arrayOf(0f, 1.6f)),
        ),
    )
}

private fun line(points: List<Point>): String {
    if (points.size < 2) return EMPTY
    val coords = JSONArray()
    for (p in points) coords.put(JSONArray().put(p.lonE7 / 1e7).put(p.latE7 / 1e7))
    val feature = JSONObject().put("type", "Feature").put("properties", JSONObject())
        .put("geometry", JSONObject().put("type", "LineString").put("coordinates", coords))
    return JSONObject().put("type", "FeatureCollection").put("features", JSONArray().put(feature)).toString()
}

private fun stays(stays: List<Stay>, label: (Stay) -> String): String {
    val features = JSONArray()
    for (s in stays) {
        features.put(
            JSONObject()
                .put("type", "Feature")
                .put("geometry", JSONObject().put("type", "Point").put("coordinates", JSONArray().put(s.lonE7 / 1e7).put(s.latE7 / 1e7)))
                .put("properties", JSONObject().put("label", label(s))),
        )
    }
    return JSONObject().put("type", "FeatureCollection").put("features", features).toString()
}

private fun fit(m: MapLibreMap, points: List<LatLng>, animate: Boolean = false) {
    val update = when {
        points.isEmpty() -> return
        points.size == 1 || points.distinct().size == 1 -> CameraUpdateFactory.newLatLngZoom(points[0], 15.0)
        else -> CameraUpdateFactory.newLatLngBounds(LatLngBounds.Builder().includes(points).build(), 80)
    }
    if (animate) m.animateCamera(update) else m.moveCamera(update)
}

private const val TRAIL = "trail"
private const val STAYS = "stays"
private const val EMPTY = """{"type":"FeatureCollection","features":[]}"""
