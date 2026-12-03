// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core

import ca.gureet.kinfold.core.client.ClientException
import ca.gureet.kinfold.core.client.SearchResults
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/** Address search (API.md §13): what a phone sends, and what it believes of the answer. */
class SearchTest {
    @Test
    fun theTextIsOneLineAndFitsTheLimit() {
        assertEquals("12 Oak Avenue, Surrey", SearchResults.cleanText("  12 Oak\tAvenue,\n Surrey  "))
        assertNull(SearchResults.cleanText(" \u0007\n "))
        assertEquals(256, SearchResults.cleanText("a".repeat(300))!!.length)
        // Gurmukhi is three bytes a letter, an emoji four, in two chars: neither is ever split.
        val gurmukhi = SearchResults.cleanText("ਸ".repeat(100))!!
        assertEquals(85, gurmukhi.length)
        assertEquals(255, gurmukhi.encodeToByteArray().size)
        val emoji = SearchResults.cleanText("a" + "🏠".repeat(70))!!
        assertEquals(1 + 63 * 2, emoji.length)
        assertEquals(253, emoji.encodeToByteArray().size)
    }

    @Test
    fun theRequestCarriesTheTextAndAtMostARegionsCentre() {
        assertEquals(
            """{"q":"Oak Avenue","lang":"pa","limit":5,"near":[49.19,-122.85]}""",
            SearchResults.request("Oak Avenue", "pa", 49.18657 to -122.84901).write(),
        )
        assertEquals("""{"q":"Oak","limit":10,"near":[0,-123]}""", SearchResults.request("Oak", "pan", 0.001 to -123.0, limit = 50).write())
        assertEquals("""{"q":"Oak","lang":"en","limit":1}""", SearchResults.request("Oak", "EN", 91.0 to 0.0, limit = 0).write())
    }

    @Test
    fun theAnswerIsReadWithCare() {
        val answer = """{"results": [
            {"name": "CN Tower", "address": "290 Bremner Boulevard, Toronto, Ontario, Canada", "lat": 43.6426, "lon": -79.3871},
            {"name": "  Home\u0007 Depot ", "address": "${"x".repeat(300)}", "lat": 43, "lon": -79},
            {"name": "", "address": "nowhere", "lat": 1, "lon": 1},
            {"name": "Too far north", "lat": 91, "lon": 1},
            {"name": "No position"},
            "not a result",
            {"name": "No address", "lat": -33.9, "lon": 151.2}
        ]}"""
        val found = SearchResults.parse(answer.encodeToByteArray())
        assertEquals(listOf("CN Tower", "Home  Depot", "No address"), found.map { it.name })
        assertEquals(43.6426, found[0].lat)
        assertEquals(-79.3871, found[0].lon)
        assertEquals(SearchResults.MAX_FIELD, found[1].address.length)
        assertEquals("", found[2].address)
        val many = (1..20).joinToString(",") { """{"name": "P$it", "lat": 1, "lon": 1}""" }
        assertEquals(SearchResults.MAX_RESULTS, SearchResults.parse("""{"results": [$many]}""".encodeToByteArray()).size)
        assertFailsWith<ClientException> { SearchResults.parse("""{"results": 3}""".encodeToByteArray()) }
        assertFailsWith<ClientException> { SearchResults.parse("[]".encodeToByteArray()) }
    }
}
