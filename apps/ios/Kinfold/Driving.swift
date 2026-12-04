// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What drive detection needs from the phone besides its fixes (the core's Drives): whether the
// phone is unlocked, all the time the app runs, since a phone already unlocked when a drive starts
// is in use; and, only while a drive is under way, Core Motion's readings, for hard braking and
// quick starts. Between drives Core Motion is off. The core ends a drive itself once the fixes stop.

import CoreMotion
import KinfoldCore
import UIKit

final class Driving {
    private let motion = CMMotionManager()
    private let queue: OperationQueue = {
        let q = OperationQueue()
        q.maxConcurrentOperationCount = 1
        q.name = "ca.gureet.kinfold.jolts"
        return q
    }()

    private var feeling = false
    private var observers: [NSObjectProtocol] = []

    /**
     * Listens for the phone being unlocked and locked. iOS says so only on a phone with a passcode,
     * when the data it protects becomes available or not; a phone without one never counts as in use.
     */
    func start(_ app: IosApp) {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil, queue: .main) { _ in
            app.screen(unlocked: true)
        })
        observers.append(center.addObserver(forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: .main) { _ in
            app.screen(unlocked: false)
        })
    }

    /** Stops listening, as when the account is deleted: [start] begins again with a new core. */
    func stop() {
        observers.forEach { NotificationCenter.default.removeObserver($0) }
        observers = []
        if feeling {
            motion.stopDeviceMotionUpdates()
            feeling = false
        }
    }

    /** As the family's state changes: Core Motion runs only while a drive is under way. */
    func driving(_ on: Bool, _ app: IosApp) {
        if on == feeling { return }
        feeling = on
        if on {
            guard motion.isDeviceMotionAvailable else { return }
            // 20 readings a second: a jolt the core counts lasts at least 400 ms. With crash
            // detection on, 50, since an impact lasts a tenth of a second or so.
            motion.deviceMotionUpdateInterval = app.family.crashes.enabled ? 0.02 : 0.05
            motion.startDeviceMotionUpdates(to: queue) { reading, _ in
                guard let r = reading else { return }
                app.motionReading(
                    atMs: Int64(r.timestamp * 1000),
                    ax: r.userAcceleration.x, ay: r.userAcceleration.y, az: r.userAcceleration.z,
                    gx: r.gravity.x, gy: r.gravity.y, gz: r.gravity.z
                )
            }
            app.log(event: "drive", keys: ["sensor"], values: ["on"])
        } else {
            motion.stopDeviceMotionUpdates()
            app.log(event: "drive", keys: ["sensor"], values: ["off"])
        }
    }
}
