// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.client.ApiException
import ca.gureet.kinfold.core.client.SearchResults
import ca.gureet.kinfold.core.client.regions
import ca.gureet.kinfold.core.client.search
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.math.roundToLong

/** How an address search went. */
enum class SearchOutcome {
    FOUND,

    /** The search worked and found nothing. */
    NOTHING,

    /** The family's server has no search add-on (API.md §13). */
    NOT_OFFERED,

    /** Too many searches in the last minute. */
    BUSY,

    /** The server's search add-on isn't answering. */
    UNAVAILABLE,

    /** No answer from the server, or one that made no sense. */
    FAILED,
}

/** An address the search found: its name, its address, and its position in 1e-7 degrees, as places keep it. */
data class FoundAddress(val name: String, val address: String, val latE7: Long, val lonE7: Long)

/** What a search came back with, and what to tell the person when it found nothing. */
class SearchAnswer(val outcome: SearchOutcome, val results: List<FoundAddress> = emptyList()) {
    val message: String?
        get() = when (outcome) {
            SearchOutcome.FOUND -> null
            SearchOutcome.NOTHING -> "Nothing found. Try the street and the town, such as \"12 Oak Avenue, Surrey\"."
            SearchOutcome.NOT_OFFERED -> "Your family's server doesn't offer address search. Press and hold the map where the place is instead."
            SearchOutcome.BUSY -> "That's a lot of searches. Wait a minute and try again."
            SearchOutcome.UNAVAILABLE -> "The server's address search isn't answering. Try again later, or press and hold the map where the place is."
            SearchOutcome.FAILED -> "Couldn't reach your server. Check your connection and try again."
        }
}

/**
 * Address search (plan §8, API.md §13), for making a place where someone is going. The words go to
 * the family's server, which looks them up in its search add-on: the apps say so beside the field.
 * The phone's own position never goes with them; the centre of the map region on the phone does,
 * so that a street name finds the one nearby.
 */
class AddressSearch internal constructor(private val f: Family) {
    private val lock = Mutex()

    /** The centre of each region the server has listed, by its ID, learned once per run of the app. */
    private val centres = HashMap<String, Pair<Double, Double>>()

    /**
     * Searches for [text] in [lang], a two-letter language code, near the centre of the region
     * [regionId] that the phone holds, if any. Never throws.
     */
    suspend fun find(text: String, lang: String?, regionId: String?): SearchAnswer {
        val clean = SearchResults.cleanText(text) ?: return SearchAnswer(SearchOutcome.NOTHING)
        val answer = try {
            val c = f.client() ?: return SearchAnswer(SearchOutcome.FAILED)
            val near = regionId?.let { centre(it) }
            val found = c.search(clean, lang, near).map {
                FoundAddress(it.name, it.address, (it.lat * 1e7).roundToLong(), (it.lon * 1e7).roundToLong())
            }
            SearchAnswer(if (found.isEmpty()) SearchOutcome.NOTHING else SearchOutcome.FOUND, found)
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiException) {
            SearchAnswer(
                when (e.status) {
                    404 -> SearchOutcome.NOT_OFFERED
                    429 -> SearchOutcome.BUSY
                    503 -> SearchOutcome.UNAVAILABLE
                    else -> SearchOutcome.FAILED
                },
            )
        } catch (e: Exception) {
            f.log("search", "state" to "failed", "error" to describe(e))
            SearchAnswer(SearchOutcome.FAILED)
        }
        // How it went and how many: never the words, and never a result.
        f.log("search", "outcome" to answer.outcome.name.lowercase(), "results" to answer.results.size)
        return answer
    }

    /** The centre of region [id], from the server's list; null if the list can't be had or lacks it. */
    private suspend fun centre(id: String): Pair<Double, Double>? {
        lock.withLock { centres[id] }?.let { return it }
        val c = f.client() ?: return null
        val listed = try {
            c.regions().regions
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return null
        }
        return lock.withLock {
            for (r in listed) centres[r.id] = (r.south + r.north) / 2 to (r.west + r.east) / 2
            centres[id]
        }
    }
}
