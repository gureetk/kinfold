// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The question after a possible crash, over everything the app shows.

import KinfoldCore
import SwiftUI
import UIKit

/**
 * A window of its own for the countdown after a possible crash (`CrashCountdownView`). A cover on
 * the app's own window would wait behind any sheet open there, such as the chat's or a place's, and
 * the SOS would go off without the person having seen the question.
 */
final class CrashWindow {
    private var window: UIWindow?
    private weak var before: UIWindow?

    /** Whether the question is in front of everything, taking the taps. */
    var inFront: Bool { window?.isKeyWindow == true }

    /** Shows the question while the countdown runs, [until] being its end, and takes it away after. Without a screen to show it on, it waits for the next call. */
    func show(until: Int64?, _ model: Model) {
        guard let until else { return hide() }
        guard window == nil else { return }
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        guard let scene = scenes.first(where: { $0.activationState == .foregroundActive }) ?? scenes.first else { return }
        before = scene.windows.first { $0.isKeyWindow }
        // A keyboard would stay over the buttons.
        before?.endEditing(true)
        let over = UIWindow(windowScene: scene)
        over.windowLevel = .alert + 1
        over.rootViewController = UIHostingController(rootView: CrashQuestion(until: until).environmentObject(model))
        over.makeKeyAndVisible()
        window = over
    }

    private func hide() {
        guard let window else { return }
        window.isHidden = true
        window.rootViewController = nil
        self.window = nil
        before?.makeKey()
    }
}

private struct CrashQuestion: View {
    let until: Int64

    var body: some View {
        ZStack {
            Color(.systemBackground).ignoresSafeArea()
            CrashCountdownView(until: until)
        }
        .tint(Brand.accent)
    }
}

/**
 * On what a sheet shows: closes the sheet when the person taps a notification, whose screen would
 * open behind it. The recovery kit stays: once closed, it can't be shown again.
 */
private struct ClosesForNotification: ViewModifier {
    let isCheckIn: Bool
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss

    func body(content: Content) -> some View {
        content.onChange(of: model.tapped) { _, now in
            if !(isCheckIn && now.checkIn) { dismiss() }
        }
    }
}

extension View {
    /** Closes this sheet for the screen a tapped notification opens; [isCheckIn] for the check-in's own, which an ask to check in opens. */
    func closesForNotification(isCheckIn: Bool = false) -> some View {
        modifier(ClosesForNotification(isCheckIn: isCheckIn))
    }
}
