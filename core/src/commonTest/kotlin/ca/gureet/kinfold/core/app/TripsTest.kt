// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.core.app

import ca.gureet.kinfold.core.wire.Bytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Drive detection and measurement (plan Phase 3, PROTOCOL.md §8.2 *Driving*), from made-up fixes. */
class TripsTest {
    /** A phone driving north from (49.0, -123.0): every fix 10 seconds apart, at [cms]. */
    private class Road(val trips: Trips = Trips()) {
        var t = 1_800_000_000_000L
        var lat = 490_000_000L
        val news = ArrayList<TripNews>()
        val lon = -1_230_000_000L

        /** One fix [s] seconds after the last, having gone at [cms] since; [fast] is the engine's driving mode. */
        fun go(cms: Long, s: Long = 10, fast: Boolean = cms >= Motion.DRIVING_CMS, exact: Boolean = true, acc: Long = 8, spd: Long? = cms) {
            t += s * 1000
            // About 89.9 units of 1e-7 degree of latitude to the metre.
            lat += cms * s / 100 * 899 / 10
            news += trips.fix(t, lat, lon, acc, spd, fast, exact)
        }

        fun drive(cms: Long, minutes: Int) = repeat(minutes * 6) { go(cms) }

        fun stop(minutes: Int) = repeat(minutes * 6) { go(0, fast = false) }

        inline fun <reified T : TripNews> all(): List<T> = news.filterIsInstance<T>()
    }

    @Test
    fun aDriveStartsWhereThePhoneWasAndEndsWhereItStopped() {
        val r = Road()
        r.go(0, fast = false)
        val parkedAt = r.t
        val parkedLat = r.lat
        r.drive(1500, 10)
        val stoppedLat = r.lat
        r.stop(6)
        val started = r.all<TripNews.Started>().single()
        assertEquals(parkedAt, started.atMs)
        val d = r.all<TripNews.Ended>().single().drive
        assertEquals(parkedAt, d.startMs)
        assertEquals(parkedLat, d.fromLatE7)
        assertEquals(stoppedLat, d.toLatE7, "it ends at the first fix that was slow")
        // 10 minutes at 54 km/h is 9 km, give or take the metres of rounding.
        assertTrue(d.distM in 8_900..9_100, "${d.distM} m")
        assertEquals(1500, d.topCms)
        assertEquals(r.t - 6 * 60_000 + 10_000, d.endMs)
        assertTrue(d.exact)
        assertFalse(r.trips.driving)
    }

    @Test
    fun aShortHopIsNoDrive() {
        val r = Road()
        r.drive(800, 1)
        r.stop(6)
        assertEquals(TripNews.Dropped, r.news.last())
        assertTrue(r.all<TripNews.Ended>().isEmpty())
    }

    @Test
    fun aLightOrAJamDoesNotEndIt() {
        val r = Road()
        r.drive(1500, 5)
        r.stop(3)
        r.drive(1500, 5)
        r.stop(6)
        assertEquals(1, r.all<TripNews.Ended>().size)
        assertEquals(1, r.all<TripNews.Started>().size)
    }

    @Test
    fun topSpeedIsHeldForThirtySecondsSoOneGlitchDoesNotCount() {
        val r = Road()
        r.drive(1500, 3)
        r.go(5000, spd = 5000)
        r.drive(1500, 3)
        r.go(2000)
        r.go(2000)
        r.go(2000)
        r.go(2000)
        r.drive(1500, 1)
        r.stop(6)
        assertEquals(2000, r.all<TripNews.Ended>().single().drive.topCms)
    }

    @Test
    fun inaccurateFixesAndImpossibleJumpsAddNoDistance() {
        val r = Road()
        r.drive(1500, 3)
        val before = r.lat
        r.go(1500, acc = 500)
        r.lat = before + 9_000_000 // a kilometre a second
        r.go(1500)
        r.lat = before + 2 * 13_485
        r.go(1500)
        r.drive(1500, 3)
        r.stop(6)
        // About 6 minutes and 20 seconds at 15 m/s.
        assertTrue(r.all<TripNews.Ended>().single().drive.distM in 5_500..5_900, "${r.all<TripNews.Ended>().single().drive.distM} m")
    }

    @Test
    fun speedingIsToldOnceItEndsAndAtMostEveryTenMinutes() {
        val r = Road(Trips().apply { limitCms = Trips.cms(100) })
        r.drive(2500, 2)
        assertTrue(r.all<TripNews.Speeding>().isEmpty())
        r.drive(3200, 2)
        assertTrue(r.all<TripNews.Speeding>().isEmpty(), "told when it ends")
        r.drive(2500, 1)
        assertEquals(3200, r.all<TripNews.Speeding>().single().topCms)
        r.drive(3300, 2)
        r.drive(2500, 1)
        assertEquals(1, r.all<TripNews.Speeding>().size, "not twice in ten minutes")
        r.drive(2500, 8)
        r.drive(3000, 2)
        r.drive(2500, 1)
        assertEquals(listOf(3200L, 3000L), r.all<TripNews.Speeding>().map { it.topCms })
    }

    @Test
    fun aLongStretchOverTheLimitIsToldWithoutWaiting() {
        val r = Road(Trips().apply { limitCms = Trips.cms(100) })
        r.drive(3200, 7)
        assertEquals(1, r.all<TripNews.Speeding>().size)
    }

    @Test
    fun noLimitNoAlert() {
        val r = Road()
        r.drive(5000, 3)
        r.stop(6)
        assertTrue(r.all<TripNews.Speeding>().isEmpty())
        assertEquals(5000, r.all<TripNews.Ended>().single().drive.topCms)
    }

    @Test
    fun phoneUseCountsOnlyWhileMoving() {
        val r = Road(Trips().apply { phoneAlerts = true })
        r.drive(1500, 2)
        r.news += r.trips.screen(r.t + 1_000, true)
        r.go(1500)
        r.go(1500)
        r.go(1500)
        r.news += r.trips.screen(r.t + 1_000, false)
        val use = r.all<TripNews.PhoneUse>().single()
        assertEquals(30, use.durS)
        // Unlocked at a standstill: not phone use.
        r.go(0)
        r.news += r.trips.screen(r.t + 1_000, true)
        r.go(0)
        r.go(0)
        r.news += r.trips.screen(r.t + 1_000, false)
        r.drive(1500, 1)
        r.stop(6)
        assertEquals(30, r.all<TripNews.Ended>().single().drive.phoneS)
        assertEquals(1, r.all<TripNews.PhoneUse>().size)
    }

    @Test
    fun aGlanceIsNotToldButCountsInTheReport() {
        val r = Road(Trips().apply { phoneAlerts = true })
        r.drive(1500, 2)
        r.news += r.trips.screen(r.t + 1_000, true)
        r.news += r.trips.screen(r.t + 6_000, false)
        r.drive(1500, 1)
        r.stop(6)
        assertTrue(r.all<TripNews.PhoneUse>().isEmpty())
        assertEquals(5, r.all<TripNews.Ended>().single().drive.phoneS)
    }

    @Test
    fun longPhoneUseIsToldWithoutWaiting() {
        val r = Road(Trips().apply { phoneAlerts = true })
        r.drive(1500, 2)
        r.news += r.trips.screen(r.t, true)
        r.drive(1500, 2)
        assertEquals(60, r.all<TripNews.PhoneUse>().single().durS)
        r.news += r.trips.screen(r.t, false)
        assertEquals(1, r.all<TripNews.PhoneUse>().size, "the same stretch isn't told twice")
    }

    @Test
    fun aJoltCountsOnlyWhenTheSpeedFollows() {
        val r = Road()
        r.drive(1500, 2)
        jolt(r, 600)
        r.go(400)
        r.drive(1500, 1)
        jolt(r, 600)
        r.go(1500)
        jolt(r, 200)
        r.go(400)
        r.drive(800, 1)
        jolt(r, 600)
        r.go(1500)
        r.drive(1500, 1)
        r.stop(6)
        val d = r.all<TripNews.Ended>().single().drive
        assertEquals(1, d.brakes, "the second jolt kept its speed, the third was too short")
        assertEquals(1, d.accels)
    }

    private fun jolt(r: Road, ms: Long) {
        val sensor = JoltDetector()
        val at = r.t + 2_000
        for (i in 0..ms / 40) assertFalse(sensor.sample(at + i * 40, 500))
        if (sensor.sample(at + ms + 40, 50)) r.trips.jolt(at + ms)
    }

    @Test
    fun aJoltIsAcrossGravityWhicheverWayThePhoneLies() {
        // Flat on the seat: gravity along z; braking along y.
        assertEquals(400, JoltDetector.horizontalMg(0.0, -3.92, 0.0, 0.0, 0.0, 9.8))
        // Upright in a holder: gravity along y; the same braking is along z now.
        assertEquals(400, JoltDetector.horizontalMg(0.0, 0.0, 3.92, 0.0, 9.8, 0.0))
        // A bump in the road is along gravity, and isn't counted.
        assertEquals(0, JoltDetector.horizontalMg(0.0, 0.0, 3.0, 0.0, 0.0, 9.8))
        // iOS gives both in g.
        assertEquals(500, JoltDetector.horizontalMg(0.3, 0.4, 0.0, 0.0, 0.0, -1.0))
    }

    @Test
    fun theClockEndsADriveWhenTheFixesStop() {
        val r = Road()
        r.drive(1500, 5)
        assertTrue(r.trips.tick(r.t + 60_000).isEmpty())
        val ended = r.trips.tick(r.t + Trips.END_AFTER_MS + Trips.TICK_GRACE_MS)
        assertIs<TripNews.Ended>(ended.single())
        assertFalse(r.trips.driving)
    }

    @Test
    fun aDriveSharedApproximatelyForAMomentIsNotExact() {
        val r = Road()
        r.drive(1500, 2)
        r.go(1500, exact = false)
        r.drive(1500, 2)
        r.stop(6)
        assertFalse(r.all<TripNews.Ended>().single().drive.exact)
    }

    @Test
    fun aDriveUnderWaySurvivesARestart() {
        val r = Road()
        r.drive(1500, 4)
        val kept = r.trips.save()!!
        val again = Road(Trips())
        again.t = r.t
        again.lat = r.lat
        assertTrue(again.trips.restore(kept, r.t + 5_000).isEmpty())
        assertTrue(again.trips.driving)
        again.drive(1500, 4)
        again.stop(6)
        val d = again.all<TripNews.Ended>().single().drive
        assertTrue(d.distM in 7_000..7_400, "${d.distM} m")
        assertTrue(again.all<TripNews.Started>().isEmpty())
        // Kept long ago, it ends as soon as the app takes it up.
        val late = Trips()
        assertIs<TripNews.Ended>(late.restore(kept, r.t + 60 * 60_000).single())
        assertNull(late.save())
    }

    @Test
    fun theWeekCountsOnlyDrivesDrivenInIt() {
        val me = Bytes.of(ByteArray(16) { 1 })
        val them = Bytes.of(ByteArray(16) { 2 })
        val now = 1_800_000_000_000L
        fun card(who: Bytes, daysAgo: Int, distM: Long, min: Long, passenger: Boolean = false): DriveCard {
            val start = now - daysAgo * 86_400_000L
            return DriveCard(who, "", who == me, start, start + min * 60_000, distM, 2_500, 0, 0, null, passenger, null, null, true)
        }
        val cards = listOf(
            card(me, 1, 12_000, 20),
            card(me, 3, 50_000, 80),
            card(me, 2, 9_000, 15, passenger = true),
            card(me, 8, 30_000, 30),
            card(them, 1, 4_000, 10),
        )
        assertEquals("Last 7 days: 2 drives, 62.0 km, 1 h 40 min", DriveWords.week(cards, me, now, Units.METRIC))
        assertEquals("Last 7 days: 1 drive, 4.0 km, 10 min", DriveWords.week(cards, them, now, Units.METRIC))
        assertNull(DriveWords.week(cards.take(1), them, now, Units.METRIC))
        assertEquals("no hard brakes · 1 rapid start · 45 s on the phone", cards[0].copy(accels = 1, phoneS = 45).events)
        assertEquals("phone not used", cards[0].copy(phoneS = 0).events.substringAfterLast(" · "))
    }
}
