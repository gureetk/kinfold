// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.client

import ca.gureet.kinfold.core.payload.Json
import ca.gureet.kinfold.core.payload.PlainText
import kotlin.math.abs
import kotlin.math.round

/** An address search result (API.md §13): a name, the address, and where it is, in degrees. */
class Found(val name: String, val address: String, val lat: Double, val lon: Double)

/**
 * Address search (API.md §13): the request, and the answer read with care, since a server or its
 * add-on could send anything. The server sees the text of a search, so the apps say so where a
 * search is typed; it never sees the phone's position, since [request] takes only a region's centre.
 */
object SearchResults {
    /** The most bytes of text a search takes. */
    const val MAX_TEXT = 256

    /** The most results asked for, and the most read. */
    const val MAX_RESULTS = 10

    /** A name or address longer than this many characters is cut. */
    const val MAX_FIELD = 200

    private val LANG = Regex("[a-z]{2}")

    /**
     * The text as a search sends it: control characters as spaces, runs of spaces as one, trimmed,
     * and cut to [MAX_TEXT] bytes of UTF-8 without splitting a character. Null if nothing is left.
     */
    fun cleanText(text: String): String? {
        val one = text.map { if (it.isISOControl()) ' ' else it }.joinToString("").split(' ').filter { it.isNotEmpty() }.joinToString(" ")
        val out = StringBuilder()
        var bytes = 0
        var i = 0
        while (i < one.length) {
            // A surrogate pair is one character: both go, or neither.
            val n = if (one[i].isHighSurrogate() && i + 1 < one.length && one[i + 1].isLowSurrogate()) 2 else 1
            val piece = one.substring(i, i + n)
            val size = piece.encodeToByteArray().size
            if (bytes + size > MAX_TEXT) break
            out.append(piece)
            bytes += size
            i += n
        }
        return out.toString().trim().takeIf { it.isNotEmpty() }
    }

    /**
     * The body of `POST /v1/search` for [text], already [cleanText]ed. [lang] is sent only as a
     * two-letter code; [near] is a region's centre, rounded to a hundredth of a degree, since
     * nothing finer helps the search.
     */
    fun request(text: String, lang: String?, near: Pair<Double, Double>?, limit: Int = 5): Json.Obj {
        val fields = LinkedHashMap<String, Json>()
        fields["q"] = Json.Str(text)
        lang?.lowercase()?.takeIf { LANG.matches(it) }?.let { fields["lang"] = Json.Str(it) }
        fields["limit"] = Json.Num(limit.coerceIn(1, MAX_RESULTS).toLong())
        if (near != null && abs(near.first) <= 90 && abs(near.second) <= 180) {
            fields["near"] = Json.Arr(listOf(degrees(near.first), degrees(near.second)))
        }
        return Json.Obj(fields)
    }

    /**
     * The server's answer. A result without a name, or with a position out of range, is left out;
     * names and addresses lose control characters and are cut to [MAX_FIELD] characters; at most
     * [MAX_RESULTS] are read.
     */
    fun parse(body: ByteArray): List<Found> {
        val o = Json.parseObject(body, Json.Limits.DEGREES) ?: throw ClientException("the server's answer (search) is malformed")
        val list = (o["results"] as? Json.Arr)?.items ?: throw ClientException("the server's answer (search) is malformed")
        return list.asSequence().mapNotNull { item ->
            val r = item as? Json.Obj ?: return@mapNotNull null
            val lat = r.double("lat")?.takeIf { abs(it) <= 90 } ?: return@mapNotNull null
            val lon = r.double("lon")?.takeIf { abs(it) <= 180 } ?: return@mapNotNull null
            val name = plain(r.string("name")) ?: return@mapNotNull null
            Found(name, plain(r.string("address")) ?: "", lat, lon)
        }.take(MAX_RESULTS).toList()
    }

    private fun plain(s: String?): String? =
        PlainText.line(s?.map { if (it.isISOControl()) ' ' else it }?.joinToString(""), MAX_FIELD)

    private fun degrees(d: Double): Json {
        val r = round(d * 100) / 100
        return if (r == round(r)) Json.Num(r.toLong()) else Json.Dec(r)
    }
}

/**
 * Searches for [text] (API.md §13) near [near], a region's centre, in [lang]: the results, best
 * first. Throws [ApiException] 404 where the server has no search add-on, 503 where the add-on
 * isn't answering, and 429 after too many searches.
 */
suspend fun Client.search(text: String, lang: String?, near: Pair<Double, Double>?, limit: Int = 5): List<Found> {
    val clean = SearchResults.cleanText(text) ?: return emptyList()
    return authed { SearchResults.parse(api.search(SearchResults.request(clean, lang, near, limit))) }
}
