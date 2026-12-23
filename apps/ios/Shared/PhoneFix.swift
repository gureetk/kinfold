// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// A position from Core Location in the core's units, for the app and the location-push extension.

import CoreLocation
import Foundation

struct PhoneFix {
    /** On the phone's clock, which the core puts right. */
    let atMs: Int64
    let latE7: Int64
    let lonE7: Int64
    let accM: Int64
    /** -1 when unknown, as is the heading. */
    let spdCms: Int64
    let headingDeg: Int64
    let mock: Bool

    init(_ location: CLLocation) {
        atMs = Int64(location.timestamp.timeIntervalSince1970 * 1000)
        latE7 = Self.e7(location.coordinate.latitude)
        lonE7 = Self.e7(location.coordinate.longitude)
        accM = max(1, Int64(location.horizontalAccuracy.rounded()))
        spdCms = location.speed >= 0 ? Int64((location.speed * 100).rounded()) : -1
        headingDeg = location.course >= 0 ? Int64(location.course.rounded()) : -1
        mock = location.sourceInformation?.isSimulatedBySoftware ?? false
    }

    private static func e7(_ degrees: Double) -> Int64 { Int64((degrees * 1e7).rounded()) }
}
