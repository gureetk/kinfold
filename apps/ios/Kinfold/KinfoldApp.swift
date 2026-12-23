// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The iOS app, ca.gureet.kinfold: the walking skeleton, kept minimal. The core (KinfoldCore.xcframework)
// holds every rule; this app gives it storage, the location, the map and the screens.

import KinfoldCore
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
     * one about driving, the drives; one about the person's own devices, Your family; an ask to check in, the check-in sheet, which sends nothing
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
        } else if thread.hasPrefix("my_device:") {
            Model.shared.showFamily = true
        } else if thread != JoinWords.shared.GROUP {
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
        .tint(Brand.accent)
        .onOpenURL { model.opened($0) }
        // A possible crash's countdown shows over everything.
        .fullScreenCover(isPresented: Binding(get: { model.family?.crashUntil != nil }, set: { _ in })) {
            if let until = model.family?.crashUntil?.int64Value {
                CrashCountdownView(until: until)
            }
        }
    }
}

/**
 * The brand's colours (plan §16). Text in a colour keeps a contrast of at least 4.5:1 with what it
 * sits on (WCAG 2.2 AA) in both modes, so tinted text and filled buttons use [accent] and
 * [onAccent], not tangerine itself, which is too light for text on white or under white text.
 */
enum Brand {
    static let night = Color(red: 0x1E / 255, green: 0x21 / 255, blue: 0x30 / 255)
    static let tangerine = Color(red: 0xE8 / 255, green: 0x70 / 255, blue: 0x1F / 255)
    static let cream = Color(red: 0xFF / 255, green: 0xF6 / 255, blue: 0xEC / 255)
    /** Burnt orange dark enough for text on white (5.5:1) and for white text on it. */
    static let ember = Color(red: 0xB0 / 255, green: 0x4A / 255, blue: 0x0A / 255)
    /** Tinted text and filled buttons: ember in light mode, tangerine in dark. */
    static let accent = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(Brand.tangerine) : UIColor(Brand.ember) })
    /** The person's own chat bubbles: cream in light mode, a dark brown in dark, under the primary text colour. */
    static let ownBubble = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(red: 0x4A / 255, green: 0x2A / 255, blue: 0x14 / 255, alpha: 1) : UIColor(Brand.cream) })
    /** Text on [accent]: white in light mode, a dark brown in dark (5.5:1 on tangerine). */
    static let onAccent = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(red: 0x33 / 255, green: 0x12 / 255, blue: 0, alpha: 1) : .white })
}

extension View {
    /** A filled button in the accent colour whose label keeps its contrast in both modes. */
    func prominentButton() -> some View {
        buttonStyle(.borderedProminent).foregroundStyle(Brand.onAccent)
    }
}
