// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The iOS app, ca.gureet.kinfold: the walking skeleton, kept minimal. The core (KinfoldCore.xcframework)
// holds every rule; this app gives it storage, the location, the map and the screens.

import SwiftUI
import UIKit
import UserNotifications

@main
struct KinfoldApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var phase
    @StateObject private var model = Model.shared

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .environmentObject(model.maps)
        }
        .onChange(of: phase) { _, now in
            model.phaseChanged(now)
        }
    }
}

/**
 * Started by the system too, without a screen: after a location update or a significant change
 * when the app wasn't running, or for a background push. The model then picks sharing up where
 * it was. Apple's alert token comes here as well.
 */
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        let model = Model.shared
        model.launched(byLocation: options?[.location] != nil)
        return true
    }

    /** An alert that comes while the app is in front shows too: an SOS mustn't wait for the person to look. */
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification, withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list, .sound])
    }

    /**
     * Tapping a notification about the family opens the alerts list; one of a message, the chat;
     * one about driving, the drives; an ask to check in, the check-in sheet, which sends nothing
     * until the person checks in (PROTOCOL.md §8.2).
     */
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler completionHandler: @escaping () -> Void) {
        let request = response.notification.request
        let thread = request.content.threadIdentifier
        if thread.hasPrefix("chat:") {
            Model.shared.showChat = true
        } else if thread.hasPrefix("checkin_ask:") {
            Model.shared.showCheckIn = true
        } else if ["speed:", "phone_use:", "drive_told:"].contains(where: { thread.hasPrefix($0) }) {
            Model.shared.showDrives = true
        } else if thread.hasPrefix("walk:") || request.identifier.hasPrefix("deadline-walk-") {
            Model.shared.showWalk = true
        } else if request.identifier != "join-request" {
            Model.shared.showAlerts = true
        }
        completionHandler()
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Model.shared.gotNotifyToken(deviceToken)
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        Model.shared.notifyTokenFailed()
    }

    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any], fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void) {
        Model.shared.backgroundPush(userInfo, completion: completionHandler)
    }
}

/** The screen for where the phone is: not set up, set up but in no circle, or in the family. */
struct RootView: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Group {
            if let state = model.family, state.setUp, state.circleId != nil, !model.gettingIn {
                HomeView(state: state)
            } else if let state = model.family, state.setUp, !model.gettingIn, model.flow == nil {
                CreateCircleView()
            } else {
                StartView()
            }
        }
        .tint(Brand.tangerine)
        .onOpenURL { model.opened($0) }
        // A possible crash's countdown shows over everything.
        .fullScreenCover(isPresented: Binding(get: { model.family?.crashUntil != nil }, set: { _ in })) {
            if let until = model.family?.crashUntil?.int64Value {
                CrashCountdownView(until: until)
            }
        }
    }
}

/** The brand's colours (plan §16). */
enum Brand {
    static let night = Color(red: 0x1E / 255, green: 0x21 / 255, blue: 0x30 / 255)
    static let tangerine = Color(red: 0xE8 / 255, green: 0x70 / 255, blue: 0x1F / 255)
    static let cream = Color(red: 0xFF / 255, green: 0xF6 / 255, blue: 0xEC / 255)
}
