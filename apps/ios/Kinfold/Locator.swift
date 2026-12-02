// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The location engine's iOS side: Core Location's own updates, in the background too. The core's
// engine (Motion) decides what goes up.

import CoreLocation
import Foundation

/**
 * Fixes from `CLLocationUpdate.liveUpdates`, kept coming in the background by a
 * `CLBackgroundActivitySession`, with significant-change monitoring as the safety net that starts
 * the app again if iOS ended it. A live-view request adds a fix every 5 seconds for its time, even
 * when the phone is still and live updates pause.
 */
final class Locator: NSObject, CLLocationManagerDelegate {
    var onFix: ((CLLocation) -> Void)?
    var onAuthorization: ((CLAuthorizationStatus) -> Void)?

    private let manager = CLLocationManager()
    private var updates: Task<Void, Never>?
    private var session: CLBackgroundActivitySession?
    private var liveTimer: Timer?
    private var liveUntil = Date.distantPast

    override init() {
        super.init()
        manager.delegate = self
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

    func start() {
        guard updates == nil else { return }
        session = CLBackgroundActivitySession()
        manager.startMonitoringSignificantLocationChanges()
        updates = Task { [weak self] in
            do {
                for try await update in CLLocationUpdate.liveUpdates() {
                    if Task.isCancelled { break }
                    guard let location = update.location else { continue }
                    DispatchQueue.main.async { self?.onFix?(location) }
                }
            } catch {
                // The updates ended; start() makes new ones.
            }
        }
    }

    func stop() {
        updates?.cancel()
        updates = nil
        session?.invalidate()
        session = nil
        manager.stopMonitoringSignificantLocationChanges()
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
        onFix?(location)
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        // A one-shot request that found nothing; the next one may.
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        onAuthorization?(manager.authorizationStatus)
    }
}
