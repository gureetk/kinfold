// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The cards for a permission the app doesn't have. iOS asks once; after a "no" only the person can
// change it, in Settings, so each card says what to choose there and goes there.

import CoreLocation
import SwiftUI
import UIKit
import UserNotifications

/** Opens Kinfold's page in the Settings app, or [page] of it. */
struct SettingsButton: View {
    var page = UIApplication.openSettingsURLString

    var body: some View {
        Button("Open Settings") {
            if let url = URL(string: page) { UIApplication.shared.open(url) }
        }
    }
}

/** Until notifications are allowed: what they are for, and the way to allow them. */
struct NotificationsCard: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        if model.notifications == .notDetermined {
            Card {
                Text("Let Kinfold notify you").font(.headline)
                Text("An SOS, someone who isn't there in time, a phone gone quiet or a message: this phone tells you only if you allow notifications.")
                    .font(.subheadline)
                Button("Allow notifications") { model.askForNotifications() }
                    .prominentButton()
            }
        } else if model.notifications == .denied {
            Card {
                Text("Notifications are off").font(.headline)
                Text("This phone won't tell you of anything, not even an SOS. Turn on Allow Notifications for Kinfold in Settings.")
                    .font(.subheadline)
                SettingsButton(page: UIApplication.openNotificationSettingsURLString)
            }
        }
    }
}

/** While the person shares, but iOS gives the app no location, or only while it is open. */
struct LocationCard: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        switch model.authorization {
        case .authorizedAlways:
            EmptyView()
        case .authorizedWhenInUse:
            Card {
                Text("Sharing can stop without you noticing").font(.headline)
                Text("Kinfold may use your location only while you use it. If iOS closes it, or the phone restarts, your family stops seeing you until you open it again. In Settings, choose Location, then Always.")
                    .font(.subheadline)
                SettingsButton()
            }
        case .notDetermined:
            Card {
                Text("Your family can't see you yet").font(.headline)
                Text("iOS hasn't asked you whether Kinfold may use your location.").font(.subheadline)
                Button("Allow my location") { model.askForLocation() }
                    .prominentButton()
            }
        default:
            Card {
                Text("Your family can't see you").font(.headline)
                Text("Kinfold may not use this \(thisDeviceWord)'s location. In Settings, choose Location, then Always. If Location isn't there, turn on Location Services first, in Settings › Privacy & Security.")
                    .font(.subheadline)
                SettingsButton()
            }
        }
    }
}
