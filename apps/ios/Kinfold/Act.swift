// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What the screens share: something the person does, which may fail, and how long ago something was.

import KinfoldCore
import SwiftUI

/**
 * Something the person does on a screen that may fail, such as one that needs the server: whether
 * it is at work, for the button to wait, and what to tell them when it didn't work (`Failed`).
 * One at a time: a tap while it is at work does nothing. Everything on the main thread.
 */
final class Act: ObservableObject {
    @Published private(set) var busy = false
    @Published private(set) var failed: String?

    /** Runs [start], whose answer is nil once it worked or what went wrong in words, and then [then] if it worked. */
    func run(_ start: (@escaping (String?) -> Void) -> Void, then: @escaping () -> Void = {}) {
        if busy { return }
        busy = true
        failed = nil
        start { words in
            self.busy = false
            // Empty: the person cancelled the check for their account's key. Nothing happened, and there is nothing to say.
            self.failed = words?.isEmpty == true ? nil : words
            if words == nil { then() }
        }
    }
}

/** What went wrong in the last [act], if anything. */
struct Failed: View {
    @ObservedObject var act: Act

    var body: some View {
        if let words = act.failed {
            Text(words).font(.footnote).foregroundStyle(.red)
        }
    }
}

/**
 * What says how long ago something was: drawn again as the minutes pass while it shows, with the
 * trusted time ("just now" would otherwise stay until something else changes). The phone's own
 * clock may be wrong; the times it compares with are the server's.
 */
struct Ticking<Content: View>: View {
    @EnvironmentObject private var model: Model
    @ViewBuilder let content: (Int64) -> Content

    var body: some View {
        TimelineView(.periodic(from: .now, by: 30)) { _ in
            content(model.app.now())
        }
    }
}
