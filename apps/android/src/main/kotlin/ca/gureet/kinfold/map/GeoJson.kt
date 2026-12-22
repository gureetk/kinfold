// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.map

import org.json.JSONArray
import org.json.JSONObject

/** What one of the map's layers draws, as the GeoJSON MapLibre takes. For the map only: positions never go to the log. */
internal class GeoJson {
    private val features = JSONArray()

    fun point(latE7: Long, lonE7: Long, vararg properties: Pair<String, Any>) = add("Point", at(latE7 / 1e7, lonE7 / 1e7), properties)

    /** A line through [points], each its latitude and longitude. A single point makes none. */
    fun line(points: List<Pair<Long, Long>>) {
        if (points.size < 2) return
        add("LineString", JSONArray().also { for ((lat, lon) in points) it.put(at(lat / 1e7, lon / 1e7)) })
    }

    /** The area inside [ring], whose last point is its first again, each its latitude and longitude in degrees. */
    fun area(ring: List<Pair<Double, Double>>) = add("Polygon", JSONArray().put(JSONArray().also { for ((lat, lon) in ring) it.put(at(lat, lon)) }))

    private fun at(lat: Double, lon: Double) = JSONArray().put(lon).put(lat)

    private fun add(type: String, coordinates: JSONArray, properties: Array<out Pair<String, Any>> = emptyArray()) {
        features.put(
            JSONObject()
                .put("type", "Feature")
                .put("geometry", JSONObject().put("type", type).put("coordinates", coordinates))
                .put("properties", JSONObject().also { for ((k, v) in properties) it.put(k, v) }),
        )
    }

    override fun toString(): String = JSONObject().put("type", "FeatureCollection").put("features", features).toString()

    companion object {
        /** Nothing to draw. */
        val EMPTY: String get() = GeoJson().toString()
    }
}
