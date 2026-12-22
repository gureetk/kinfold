// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The simulator test's first steps (simulator-test.sh), taken from launch arguments instead of
// taps. Only in Debug builds, and only when launched with them: Xcode, simctl or devicectl can
// pass launch arguments, and nothing else can.

#if DEBUG
    import Foundation
    import KinfoldCore
    import UIKit

    /**
     * Launch arguments, read through UserDefaults' argument domain:
     *
     * - `-KinfoldTestName NAME`: the person's name; without it, nothing happens;
     * - `-KinfoldTestSetup CODE` and `-KinfoldTestCircle NAME`: set up from the setup code and found the circle;
     * - `-KinfoldTestInvite CODE`: join with the invite instead;
     * - `-KinfoldTestAdmit YES`: once in, make an invite, write it to Documents/test-invite.txt, and let in the first person who asks;
     * - `-KinfoldTestWatch YES`: agree to a silence watch;
     * - `-KinfoldTestShare YES`: share the location;
     * - `-KinfoldTestRegion YES`: download the first map region the server offers;
     * - `-KinfoldTestExtension YES`: once the test writes Documents/run-extension, run the
     *   extensions' core (IosExtension) inside the app, on the app's files, as an extension would:
     *   a push that isn't one, then a fix. The simulator starts no extension for a push it didn't
     *   get from Apple, so this is as close as CI comes;
     * - `-KinfoldTestSafety YES`: once the test writes Documents/run-safety, check in, keep an SOS on
     *   for 40 seconds, end it, then share approximately and, 10 seconds later, exactly again;
     * - `-KinfoldTestLink YES`: once the test writes Documents/run-link, make a share link lasting an
     *   hour and write its address to Documents/test-link.txt; once it writes Documents/run-endlinks,
     *   end every open link;
     * - `-KinfoldTestHistory YES`: once the test writes Documents/run-history, read the phone's own
     *   history of the last hour and log how many points and segments it holds;
     * - `-KinfoldTestWidget YES`: once the test writes Documents/run-widget, read the widget's file
     *   as the widget does and log how many people it shows and whether it offers Check in;
     * - `-KinfoldTestOldKey YES`: before the app asks for the key of its files, leave one where the
     *   versions before kept it, then log whether the app moved it and uses it;
     * - `-KinfoldTestSheets YES`: once the test writes Documents/run-sheets, open the check-in sheet,
     *   show the question after a possible crash and take it away, then act as a tapped notification
     *   does, and log whether the question was in front of the sheet and whether the tap closed it;
     * - `-KinfoldTestLostKey YES`, on a phone set up before: take the key of its files away before the
     *   app asks for it, then start again as the screen that says so does;
     * - `-KinfoldTestDelete YES`: once the test writes Documents/run-delete, make the export Settings
     *   saves and log its size, then delete the account as Settings does, which erases what the app
     *   keeps; the log after it is a new one.
     *
     * Once in, the home screen shows, as for a person, so the map is drawn.
     */
    enum TestDriver {
        private static let d = UserDefaults.standard

        static var active: Bool { d.string(forKey: "KinfoldTestName") != nil }

        private static var oldKey: Data?

        /** Before the app opens its files. */
        static func beforeKeys() {
            if active, d.bool(forKey: "KinfoldTestOldKey") { oldKey = KeychainSealer.leaveOldKey() }
            if active, d.bool(forKey: "KinfoldTestLostKey") { KeychainSealer.leaveNoKey() }
        }

        static func run(_ model: Model) {
            guard let name = d.string(forKey: "KinfoldTestName") else { return }
            model.app.log(event: "test", keys: ["state"], values: ["start"])
            if let oldKey {
                model.app.log(event: "test", keys: ["state", "moved"], values: ["old_key", KotlinBoolean(value: KeychainSealer.hasMoved(oldKey))])
            }
            if d.bool(forKey: "KinfoldTestLostKey") {
                return model.keysGone ? model.startAgain() : failed(model, "the key isn't gone")
            }
            if d.bool(forKey: "KinfoldTestWatch") { model.app.setWatchConsent(on: true) { _ in } }
            if let code = d.string(forKey: "KinfoldTestSetup") {
                let circle = d.string(forKey: "KinfoldTestCircle") ?? "Test-family"
                model.app.setUp(code: code, myName: name, circleName: circle, progress: { _ in }, done: { error in
                    if let error { return failed(model, error) }
                    afterIn(model)
                })
            } else if let code = d.string(forKey: "KinfoldTestInvite") {
                model.join(code: code, myName: name)
                waitUntilIn(model)
            }
        }

        private static func waitUntilIn(_ model: Model) {
            Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { timer in
                if model.family?.circleId != nil && !model.joining {
                    timer.invalidate()
                    afterIn(model)
                } else if let error = model.flowError {
                    timer.invalidate()
                    failed(model, error)
                }
            }
        }

        private static func afterIn(_ model: Model) {
            model.app.log(event: "test", keys: ["state"], values: ["in"])
            if d.bool(forKey: "KinfoldTestShare") { model.startSharing(why: "test") }
            if d.bool(forKey: "KinfoldTestAdmit") { admit(model) }
            if d.bool(forKey: "KinfoldTestRegion") { region(model, attempt: 1) }
            if d.bool(forKey: "KinfoldTestExtension") { waitFor("run-extension") { runExtension(model) } }
            if d.bool(forKey: "KinfoldTestSafety") { waitFor("run-safety") { runSafety(model) } }
            if d.bool(forKey: "KinfoldTestLink") {
                waitFor("run-link") { makeLink(model) }
                waitFor("run-endlinks") { endLinks(model) }
            }
            if d.bool(forKey: "KinfoldTestHistory") { waitFor("run-history") { history(model) } }
            if d.bool(forKey: "KinfoldTestWidget") { waitFor("run-widget") { widget(model) } }
            if d.bool(forKey: "KinfoldTestSheets") { waitFor("run-sheets") { sheets(model) } }
            if d.bool(forKey: "KinfoldTestDelete") { waitFor("run-delete") { delete(model) } }
        }

        /** The export Settings saves, then the account deleted as Settings does it. */
        private static func delete(_ model: Model) {
            model.exportData { text in
                model.app.log(event: "test", keys: ["state", "chars"], values: ["export", KotlinInt(value: Int32(text?.count ?? -1))])
                model.deleteAccount { error in
                    model.app.log(event: "test", keys: ["state", "error"], values: ["deleted", error ?? ""])
                }
            }
        }

        /** What must come before an open sheet: the question after a crash, and the screen of a tapped notification. */
        private static func sheets(_ model: Model) {
            let window = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first?.windows.first
            func open() -> KotlinBoolean { KotlinBoolean(value: window?.rootViewController?.presentedViewController != nil) }
            model.showCheckIn = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                let before = open()
                model.crashWindow.show(until: model.app.now() + 30_000, model)
                let over = KotlinBoolean(value: model.crashWindow.inFront)
                model.crashWindow.show(until: nil, model)
                let back = KotlinBoolean(value: window?.isKeyWindow == true)
                model.openTapped(\.showAlerts)
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                    model.app.log(event: "test", keys: ["state", "sheet", "question_over", "window_back", "sheet_after"], values: ["sheets", before, over, back, open()])
                    model.showAlerts = false
                }
            }
        }

        private static var documents: URL { FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0] }

        /** Runs [then] once the test has written Documents/[name]. */
        private static func waitFor(_ name: String, then: @escaping () -> Void) {
            let file = documents.appendingPathComponent(name)
            Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { timer in
                guard FileManager.default.fileExists(atPath: file.path) else { return }
                timer.invalidate()
                try? FileManager.default.removeItem(at: file)
                then()
            }
        }

        /** Phase 2 as the screens start it: a check-in, an SOS and its end, approximate sharing and back. */
        private static func runSafety(_ model: Model) {
            model.checkIn(note: "Test check-in") { outcome in
                model.app.log(event: "test", keys: ["state", "outcome"], values: ["checkin", "\(outcome)"])
                model.startSos { sent in
                    model.app.log(event: "test", keys: ["state", "outcome"], values: ["sos", sent ? "sent" : "notSent"])
                    DispatchQueue.main.asyncAfter(deadline: .now() + 40) {
                        model.endSos { told in
                            model.app.log(event: "test", keys: ["state", "told"], values: ["sos_ended", KotlinBoolean(value: told)])
                            model.setPrecision("approx") { _ in }
                            DispatchQueue.main.asyncAfter(deadline: .now() + 10) { model.setPrecision("exact") { _ in } }
                        }
                    }
                }
            }
        }

        /** A share link as the screen makes it, its address where the test finds it. */
        private static func makeLink(_ model: Model) {
            model.createLink(hours: 1) { link in
                guard let link else { return failed(model, "no share link") }
                try? link.url.write(to: documents.appendingPathComponent("test-link.txt"), atomically: true, encoding: .utf8)
                model.app.log(event: "test", keys: ["state"], values: ["link_made"])
            }
        }

        /** The phone's own walk, as the history screen reads it: counts only. */
        private static func history(_ model: Model) {
            guard let me = model.family?.people.first(where: { $0.isMe }) else { return failed(model, "no person for this phone") }
            let now = model.app.now()
            model.app.history(account: me.accountId, fromMs: now - 3_600_000, toMs: now + 60_000) { points in
                let segments = Timeline.shared.of(points: points)
                model.app.log(event: "test", keys: ["state", "points", "segments"], values: ["history", KotlinInt(value: Int32(points.count)), KotlinInt(value: Int32(segments.count))])
            }
        }

        /** The widget's file, read back as the widget reads it: counts only. */
        private static func widget(_ model: Model) {
            guard let shown = WidgetFile.read() else { return failed(model, "no widget file") }
            model.app.log(event: "test", keys: ["state", "rows", "in_family"], values: ["widget", KotlinInt(value: Int32(shown.lines.count)), KotlinBoolean(value: shown.inFamily)])
        }

        private static func endLinks(_ model: Model) {
            for link in model.family?.links ?? [] {
                model.endLink(link) { end in
                    model.app.log(event: "test", keys: ["state", "ended"], values: ["link_ended", KotlinBoolean(value: end == .ended)])
                }
            }
        }

        private static func runExtension(_ model: Model) {
            let core = Shared.extensionCore(route: "test")
            // Ten bytes that aren't a push: dropped, and only the log hears of it (PROTOCOL.md §14.2).
            core.pushed(payload: "bm90LWEtcHVzaA") { outcome in
                model.app.log(event: "test", keys: ["state", "kind"], values: ["extension_push", outcome.kind])
                // Where the test put the simulator, as a location push would find it.
                let now = Int64(Date().timeIntervalSince1970 * 1000)
                core.fix(atMs: now, latE7: 492_827_000, lonE7: -1_231_207_000, accM: 10, spdCms: -1, headingDeg: -1, batPct: -1, charging: false, mock: true) { sent in
                    model.app.log(event: "test", keys: ["state", "sent"], values: ["extension_fix", sent])
                }
            }
        }

        private static func admit(_ model: Model) {
            model.app.invite(teen: nil) { pending in
                guard let pending else { return failed(model, "no invite") }
                let file = documents.appendingPathComponent("test-invite.txt")
                try? pending.code.write(to: file, atomically: true, encoding: .utf8)
                Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { timer in
                    if let ask = model.family?.asks.first {
                        timer.invalidate()
                        model.app.allow(ask: ask, allowOlder: ask.older != nil) { error in
                            if let error { failed(model, error) }
                        }
                    } else {
                        model.app.pollAsks()
                    }
                }
            }
        }

        private static func region(_ model: Model, attempt: Int) {
            model.maps.list()
            Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { timer in
                switch model.maps.state {
                case let .offer(offers, _):
                    timer.invalidate()
                    if let first = offers.first { model.maps.download(first) } else { failed(model, "no region on offer") }
                case .failed:
                    timer.invalidate()
                    if attempt < 5 {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { region(model, attempt: attempt + 1) }
                    }
                default:
                    break
                }
            }
        }

        private static func failed(_ model: Model, _ error: String) {
            model.app.log(event: "test", keys: ["state", "error"], values: ["failed", error])
        }
    }
#endif
