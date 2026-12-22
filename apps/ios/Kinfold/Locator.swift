// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The location engine's iOS side: Core Location's own updates, in the background too. The core's
// engine (Motion) decides what goes up.

import CoreLocation
import Foundation

/**
 * Fixes from `CLLocationUpdate.liveUpdates`, kept coming in the background by a
 * `CLBackgroundActivitySession`, with significant-change monitoring as the safety net that starts
 * the app again if iOS ended it, and a watch on the family's places that does so on time there
 * (`PlaceWatch`). A live-view request adds a fix every 5 seconds for its time, even when the phone
 * is still and live updates pause.
 */
final class Locator: NSObject, CLLocationManagerDelegate {
    var onFix: ((CLLocation) -> Void)?
    var onAuthorization: ((CLAuthorizationStatus) -> Void)?
    /** The phone crossed the edge of a watched place: true going in. For the log; a fix is on its way. */
    var onCrossing: ((Bool) -> Void)?
    /** How many places iOS now watches. For the log. */
    var onWatching: ((Int) -> Void)?

    private let manager = CLLocationManager()
    private let places = PlaceWatch()
    /** iOS ended the updates by itself, and they start again after so many seconds. For the log. */
    var onEnded: ((Int) -> Void)?

    private var updates: Task<Void, Never>?
    /** Whether location should be on: from [start] until [stop], also while iOS has ended the updates. */
    private var wanted = false
    /** Counts the runs of updates, so that the end of an earlier one isn't taken for the end of this one. */
    private var run = 0
    private var pause = Locator.firstPause
    private static let firstPause: TimeInterval = 5
    private static let longestPause: TimeInterval = 300
    private var session: CLBackgroundActivitySession?
    private var liveTimer: Timer?
    private var liveUntil = Date.distantPast

    override init() {
        super.init()
        manager.delegate = self
        places.onCrossing = { [weak self] inside in
            guard let self else { return }
            self.onCrossing?(inside)
            // The core decides from the fix whether the person arrived or left. None while
            // location is off: a crossing iOS reports before the app removes its watch.
            if self.wanted { self.manager.requestLocation() }
        }
        places.onWatching = { [weak self] count in self?.onWatching?(count) }
    }

    /** The family's places, from the core: those to watch while location is on. */
    func watch(places spots: [PlaceWatch.Spot]) {
        places.set(spots)
    }

    /** Asks for "Always": iOS asks for "While using" first, and offers "Always" later. */
    func requestPermission() {
        switch manager.authorizationStatus {
        case .notDetermined: manager.requestWhenInUseAuthorization()
        case .authorizedWhenInUse: manager.requestAlwaysAuthorization()
        default: break
        }
    }

    var status: CLAuthorizationStatus { manager.authorizationStatus }

    /** Whether [start] was called, and [stop] not since. */
    var on: Bool { wanted }

    func start() {
        wanted = true
        guard updates == nil else { return }
        if session == nil { session = CLBackgroundActivitySession() }
        manager.startMonitoringSignificantLocationChanges()
        places.start()
        run += 1
        let mine = run
        updates = Task { [weak self] in
            do {
                for try await update in CLLocationUpdate.liveUpdates() {
                    if Task.isCancelled { break }
                    guard let location = update.location else { continue }
                    DispatchQueue.main.async {
                        guard let self, self.run == mine else { return }
                        self.pause = Self.firstPause
                        self.places.moved(location)
                        self.onFix?(location)
                    }
                }
            } catch {
                // They ended with an error, which says no more than that they did.
            }
            DispatchQueue.main.async { self?.ended(mine) }
        }
    }

    /** The updates of run [mine] ended. Unless [stop] ended them, new ones start after a pause, longer each time none came. */
    private func ended(_ mine: Int) {
        guard mine == run, wanted else { return }
        updates = nil
        let wait = pause
        pause = min(pause * 2, Self.longestPause)
        onEnded?(Int(wait))
        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { [weak self] in
            guard let self, self.wanted, self.run == mine else { return }
            self.start()
        }
    }

    func stop() {
        wanted = false
        run += 1
        pause = Self.firstPause
        updates?.cancel()
        updates = nil
        session?.invalidate()
        session = nil
        manager.stopMonitoringSignificantLocationChanges()
        places.stop()
        liveTimer?.invalidate()
        liveTimer = nil
    }

    /** A fix every 5 seconds for [forMs], each one uploaded: the answer to a live-view request. */
    func live(forMs: Int64) {
        liveUntil = max(liveUntil, Date().addingTimeInterval(Double(forMs) / 1000))
        manager.requestLocation()
        guard liveTimer == nil else { return }
        liveTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] timer in
            guard let self else { return timer.invalidate() }
            if Date() >= self.liveUntil {
                timer.invalidate()
                self.liveTimer = nil
                return
            }
            self.manager.requestLocation()
        }
    }

    /** Ends live updates now: the SOS ended. */
    func endLive() {
        liveUntil = .distantPast
        liveTimer?.invalidate()
        liveTimer = nil
    }

    /** The last fix the phone has, however old; nil if it has none, or the app may not have it. */
    var known: CLLocation? { manager.location.flatMap { $0.horizontalAccuracy >= 0 ? $0 : nil } }

    /**
     * Where the phone is now, for a check-in or an SOS: the fix Core Location already has if it is
     * recent and accurate, otherwise the first new one within [timeout] seconds, otherwise the one
     * it has if no older than [maxAge] seconds. Nil without permission or a fix. On the main thread.
     */
    func here(timeout: TimeInterval, maxAge: TimeInterval, done: @escaping (CLLocation?) -> Void) {
        let known = manager.location
        if let known, -known.timestamp.timeIntervalSinceNow <= 60, known.horizontalAccuracy >= 0, known.horizontalAccuracy <= 50 {
            return done(known)
        }
        guard manager.authorizationStatus == .authorizedAlways || manager.authorizationStatus == .authorizedWhenInUse else {
            return done(nil)
        }
        var answered = false
        let finish: (CLLocation?) -> Void = { location in
            if answered { return }
            answered = true
            done(location ?? known.flatMap { -$0.timestamp.timeIntervalSinceNow <= maxAge ? $0 : nil })
        }
        let task = Task {
            do {
                for try await update in CLLocationUpdate.liveUpdates() {
                    if Task.isCancelled { break }
                    guard let location = update.location, location.horizontalAccuracy >= 0 else { continue }
                    await MainActor.run { finish(location) }
                    break
                }
            } catch {
                // No fix; the timeout answers.
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
            task.cancel()
            finish(nil)
        }
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let location = locations.last else { return }
        places.moved(location)
        onFix?(location)
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        // A one-shot request that found nothing; the next one may.
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        onAuthorization?(manager.authorizationStatus)
    }

    /** Whether the person turned Precise Location off for Kinfold. */
    var reducedAccuracy: Bool { manager.accuracyAuthorization == .reducedAccuracy }
}

/**
 * Core Location's watch on the family's places (`CLMonitor`): when the phone crosses the edge of
 * one, iOS starts the app again if it had ended it, and the app asks for a fix. The core still
 * decides from the fixes whether the person arrived or left; a crossing only makes sure a fix comes
 * on time. Without it, an app that iOS ended waits for the next significant change, which can come
 * hundreds of metres late.
 *
 * Each place is watched out to the distance at which the core counts the phone as having left
 * (`Place.leaveRadiusM`), so the app wakes a little before an arrival and just as a departure
 * counts. iOS watches at most 20 circles for an app: with more places, the 20 nearest, picked again
 * once the phone is a kilometre from where they were picked. The watch is on while location is
 * (sharing, or an SOS), and iOS keeps it across launches, so nothing is touched until the app knows
 * both. On the main thread, but for the work with the monitor.
 */
final class PlaceWatch {
    /** One place to watch; [key] changes when the place moves or changes size. */
    struct Spot: Equatable {
        let key: String
        let latE7: Int64
        let lonE7: Int64
        let radiusM: Int64

        var location: CLLocation { CLLocation(latitude: Double(latE7) / 1e7, longitude: Double(lonE7) / 1e7) }
    }

    /** The most circles iOS watches for one app. */
    static let limit = 20
    /** How far the phone goes from where the nearest places were picked before they are picked again. */
    static let repickM: CLLocationDistance = 1_000
    /** iOS doesn't promise a crossing of a smaller circle. */
    static let minRadiusM: CLLocationDistance = 100

    var onCrossing: ((Bool) -> Void)?
    var onWatching: ((Int) -> Void)?

    private var monitor: CLMonitor?
    private var spots: [Spot]?
    private var on: Bool?
    private var near: CLLocation?
    private var pickedNear: CLLocation?
    private var watched: Set<String>?
    private var work: Task<Void, Never>?

    init() {
        // Opened at launch, so that the crossing that started the app comes through.
        Task { [weak self] in
            let monitor = await CLMonitor("places")
            DispatchQueue.main.async {
                self?.monitor = monitor
                self?.sync()
            }
            do {
                for try await event in await monitor.events {
                    let inside: Bool
                    if event.state == .satisfied {
                        inside = true
                    } else if event.state == .unsatisfied {
                        inside = false
                    } else {
                        continue
                    }
                    DispatchQueue.main.async { self?.onCrossing?(inside) }
                }
            } catch {
                // The events ended; the next launch opens them again.
            }
        }
    }

    func set(_ spots: [Spot]) {
        guard spots != self.spots else { return }
        self.spots = spots
        sync()
    }

    func start() {
        guard on != true else { return }
        on = true
        sync()
    }

    func stop() {
        guard on != false else { return }
        on = false
        sync()
    }

    /** A fix: with more places than iOS watches, the nearest are picked again once the phone is far enough. */
    func moved(_ location: CLLocation) {
        near = location
        guard let spots, spots.count > Self.limit else { return }
        if let pickedNear, location.distance(from: pickedNear) < Self.repickM { return }
        sync()
    }

    /** The [limit] of [spots] nearest to [near], or any of them while it isn't known where the phone is. */
    static func nearest(_ spots: [Spot], to near: CLLocation?) -> [Spot] {
        guard spots.count > limit else { return spots }
        guard let near else { return Array(spots.prefix(limit)) }
        return Array(spots.sorted { $0.location.distance(from: near) < $1.location.distance(from: near) }.prefix(limit))
    }

    private func sync() {
        guard let monitor, let on else { return }
        var want: [Spot] = []
        if on {
            guard let spots else { return }
            want = Self.nearest(spots, to: near)
            if spots.count > Self.limit { pickedNear = near }
        }
        let chosen = want
        let keys = Set(chosen.map(\.key))
        if keys == watched { return }
        watched = keys
        onWatching?(chosen.count)
        let before = work
        work = Task {
            await before?.value
            let have = Set(await monitor.identifiers)
            for key in have where !keys.contains(key) {
                await monitor.remove(key)
            }
            for spot in chosen where !have.contains(spot.key) {
                let condition = CLMonitor.CircularGeographicCondition(
                    center: CLLocationCoordinate2D(latitude: Double(spot.latE7) / 1e7, longitude: Double(spot.lonE7) / 1e7),
                    radius: max(Double(spot.radiusM), PlaceWatch.minRadiusM)
                )
                await monitor.add(condition, identifier: spot.key, assuming: .unsatisfied)
            }
        }
    }
}
