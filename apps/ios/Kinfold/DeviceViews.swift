// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// A person's own devices: adding a phone or tablet to their account from one already in the family
// (PROTOCOL.md §10, direction 1), and recovery kits (§10.4). Codes that add a device come only from
// the app's own scanner, never typed, pasted or opened from a link (§10.1).

import KinfoldCore
import LocalAuthentication
import SwiftUI
import UIKit

/** The phone's passcode, Face ID or Touch ID, before a step that moves the account's keys. */
enum Presence {
    enum Result { case passed, cancelled, noLock }

    static func check(_ reason: String, done: @escaping (Result) -> Void) {
        let context = LAContext()
        var error: NSError?
        // Without a passcode there is nothing to check against.
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            done(.noLock)
            return
        }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
            DispatchQueue.main.async { done(ok ? .passed : .cancelled) }
        }
    }

    static let noLockText = "Set a passcode on this phone first, in Settings › Face ID & Passcode. Then try again."

    /**
     * Whether the phone has a passcode. A step that uses the account's key needs one: the key's
     * vault asks for it then, with its own prompt (PROTOCOL.md §4.1).
     */
    static func hasLock() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    }

    /**
     * Whether this phone may set up, join, be added or recover: each needs a passcode, which keeps
     * the account's key (PROTOCOL.md §4.1). The simulator has no Secure Enclave to keep it in
     * ([EnclaveVault.forThisDevice]), so the rule can't apply there.
     */
    static func canStart() -> Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return hasLock()
        #endif
    }
}

/** Why a new identity key, wherever it is offered (PROTOCOL.md §4.1 and §10.4), and who gets it, or why it has to wait; [hasKit] if the account has a recovery kit. */
func newKeyText(_ family: FamilyState?, hasKit: Bool) -> String {
    guard let family else { return "" }
    return KeyWords.shared.waits(f: family) ?? KeyWords.shared.why(f: family, hasKit: hasKit)
}

/** How the app names a device of a kind, by its DeviceKind name, in a sentence. */
func deviceWord(_ kind: String) -> String {
    switch kind {
    case "PHONE": return "phone"
    case "TABLET": return "tablet"
    case "WEB": return "web browser"
    case "HOME_ASSISTANT": return "Home Assistant hub"
    case "RECOVERY": return "recovery kit"
    default: return "device"
    }
}

/** What this device is to the family. */
var thisDeviceWord: String { UIDevice.current.userInterfaceIdiom == .pad ? "tablet" : "phone" }

/** Six digits as two groups of three, large enough to compare across two screens. */
struct DigitsText: View {
    let digits: String

    var body: some View {
        Text(digits.count == 6 ? "\(digits.prefix(3)) \(digits.suffix(3))" : digits)
            .font(.system(.largeTitle, design: .monospaced).weight(.medium))
            .padding()
            .frame(maxWidth: .infinity)
            .background(Brand.cream, in: RoundedRectangle(cornerRadius: 12))
    }
}

/** A code as a QR code, black on white whatever the theme. */
struct QRImage: View {
    let code: String

    var body: some View {
        if let image = QR.image(code) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .padding(12)
                .background(.white)
                .frame(maxWidth: 320)
                .frame(maxWidth: .infinity)
        }
    }
}

/**
 * Covers a screen that shows or scans a code while the app isn't in front, so the app switcher's
 * picture doesn't hold it, and while the screen is recorded, mirrored or cast.
 */
struct HiddenInSwitcher: ViewModifier {
    @Environment(\.scenePhase) private var phase
    @State private var captured = HiddenInSwitcher.capturing()

    func body(content: Content) -> some View {
        content.overlay {
            if phase != .active || captured {
                Color(.systemBackground).ignoresSafeArea()
                    .overlay {
                        if captured {
                            Text("Hidden while the screen is recorded or shared.")
                                .foregroundStyle(.secondary)
                                .padding()
                        }
                    }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            captured = HiddenInSwitcher.capturing()
        }
    }

    private static func capturing() -> Bool {
        UIApplication.shared.connectedScenes.contains { ($0 as? UIWindowScene)?.screen.isCaptured == true }
    }
}

/**
 * The camera alone, for a code that starts with [prefix]; another kind of code says so and scans
 * again. The preview shows the code, so it is hidden from the app switcher and from recordings.
 */
struct ScanOnly: View {
    let prefix: String
    let found: (String) -> Void
    @State private var attempt = 0
    @State private var wrong = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Scanner { text in
                let code = text.trimmed
                if code.hasPrefix(prefix) {
                    wrong = false
                    found(code)
                } else {
                    wrong = true
                    attempt += 1
                }
            }
            .id(attempt)
            .frame(height: 300)
            .clipShape(RoundedRectangle(cornerRadius: 16))
            if wrong {
                Text("That isn't the right kind of code: it should begin with \(prefix).").foregroundStyle(.red)
            }
            Text("For your safety, this code can only be scanned with the camera, not typed or pasted.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .modifier(HiddenInSwitcher())
    }
}

/**
 * On the phone being added: scan the code the person's other phone shows, then compare the six
 * digits while that phone confirms.
 */
struct LinkThisPhoneView: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        Form {
            if let digits = model.linkDigits {
                Section {
                    DigitsText(digits: digits)
                    HStack {
                        ProgressView()
                        Text("Waiting for your other phone")
                    }
                } header: {
                    Text("Check that your other phone shows these six digits")
                } footer: {
                    Text("If they're the same, confirm on your other phone. If they differ, don't: cancel on both, and show a new code.")
                }
                Button("Cancel", role: .cancel) { model.cancelFlow() }
            } else if let flow = model.flow, model.linking {
                HStack {
                    ProgressView()
                    Text(flow)
                }
            } else {
                Section {
                    ScanOnly(prefix: "KFL0") { model.linkThisPhone(code: $0) }
                } footer: {
                    Text("On the phone or tablet you already use, open Kinfold, then Your family, and choose Add a phone or tablet. Scan the code it shows.")
                }
            }
            if let error = model.flowError {
                Text(error).foregroundStyle(.red)
            }
        }
        .navigationTitle("Add this \(thisDeviceWord)")
    }
}

/**
 * On a new phone: scan a recovery kit, then see each family it opens as the server shows it
 * (PROTOCOL.md §10.4), with the person's name and whether their old phones and tablets are lost,
 * before anything is written. The kit stays in memory only, for as long as this screen.
 */
struct RecoverView: View {
    @EnvironmentObject private var model: Model
    @State private var kit: String?
    @State private var name = ""
    @State private var lost: Bool?
    /** The families the person leaves out, by their place in the list; none to begin with. */
    @State private var out: Set<Int> = []

    var body: some View {
        Form {
            if model.recoverNote != nil || model.offerNewKey {
                if let note = model.recoverNote {
                    Text(note)
                }
                if model.offerNewKey {
                    NewKeyOffer { model.recoverNoteRead() }
                } else {
                    Button("Continue") { model.recoverNoteRead() }
                }
            } else if kit == nil {
                Section {
                    ScanOnly(prefix: "KFR0") {
                        kit = $0
                        model.lookIntoKit($0)
                    }
                } footer: {
                    Text("Scan the code on the recovery kit you printed.")
                }
            } else if let kit, model.kitLook == nil {
                Section {
                    if let flow = model.flow {
                        HStack {
                            ProgressView()
                            Text(flow)
                        }
                    } else {
                        if let error = model.flowError {
                            Text(error).foregroundStyle(.red)
                        }
                        Button("Try Again") { model.lookIntoKit(kit) }
                    }
                }
            } else if let kit, let look = model.kitLook {
                if look.families.isEmpty {
                    Section { Text(KitWords.shared.NONE) }
                }
                ForEach(Array(look.families.enumerated()), id: \.offset) { i, f in
                    Section {
                        Text(KitWords.shared.people(f: f, date: Self.day))
                        Text(KitWords.shared.devices(f: f, date: Self.day))
                        if let warning = KitWords.shared.warning(f: f, nowMs: Int64(Date().timeIntervalSince1970 * 1000), date: Self.day) {
                            Text(warning).foregroundStyle(.red)
                        }
                        if look.families.count > 1 {
                            Toggle("Join this family", isOn: Binding(get: { !out.contains(i) }, set: { on in out = on ? out.subtracting([i]) : out.union([i]) }))
                        }
                    } header: {
                        Text(KitWords.shared.title(index: Int32(i), count: Int32(look.families.count)))
                    } footer: {
                        if i == look.families.count - 1 {
                            Text(KitWords.shared.INTRO + (look.families.count > 1 ? " " + KitWords.shared.LEAVE_OUT : ""))
                        }
                    }
                }
                Section {
                    TextField("Your name", text: $name)
                } footer: {
                    if !look.families.isEmpty {
                        Text("This \(thisDeviceWord) becomes yours, in your family. Everyone in the family is told that your recovery kit was used.")
                    }
                }
                Section("Are your old phones and tablets lost?") {
                    Picker("Your old phones and tablets", selection: $lost) {
                        Text("Yes, take them out of the family").tag(Bool?.some(true))
                        Text("No, I still have them").tag(Bool?.some(false))
                    }
                    .pickerStyle(.inline)
                    .labelsHidden()
                    if lost == true {
                        Text("They stop seeing where everyone is at once, and the family gets a new key they never get.")
                            .font(.footnote).foregroundStyle(.secondary)
                    } else if lost == false {
                        Text("They stay. You can take one out later in Your family.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Section {
                    if let flow = model.flow, model.recovering {
                        HStack {
                            ProgressView()
                            Text(flow)
                        }
                    } else {
                        Button("Recover") {
                            if let lost {
                                model.recover(
                                    kit: kit, look: look, myName: name.trimmed, othersLost: lost,
                                    only: look.families.enumerated().filter { !out.contains($0.offset) }.map { $0.element.circleId }
                                )
                            }
                        }
                        .disabled(name.trimmed.isEmpty || lost == nil)
                    }
                    if let error = model.flowError {
                        Text(error).foregroundStyle(.red)
                    }
                }
            }
        }
        // What it opens may be other families when it is read again.
        .onChange(of: model.kitLook == nil) { out = [] }
        .onDisappear { model.forgetKit() }
        .navigationTitle("Recover your account")
        // Once it has started, recovering finishes: stopping half way would leave the account half changed.
        .navigationBarBackButtonHidden(model.recovering)
    }

    /** A date as the phone writes it. */
    private static func day(_ ms: KotlinLong) -> String {
        Date(timeIntervalSince1970: Double(ms.int64Value) / 1000).formatted(date: .long, time: .omitted)
    }
}

/**
 * After a recovery, the offer §10.4 asks for: the kit and any lost phone still know the account's
 * identity key, so the person can replace it here, after the passcode, Face ID or Touch ID, and then
 * make a new kit. While this phone waits for its family's phones to confirm it, or a lost phone is
 * still in the family and would get the new key, it says so instead.
 */
private struct NewKeyOffer: View {
    @EnvironmentObject private var model: Model
    let done: () -> Void
    @State private var busy = false
    @State private var failed: String?
    @State private var replaced = false

    var body: some View {
        Section {
            if replaced {
                Text("Your account has a new key. Make a new recovery kit from Your family, in the menu, and destroy the old paper.")
                Button("Continue", action: done)
            } else {
                Text(newKeyText(model.family, hasKit: true))
                if let failed {
                    Text(failed).foregroundStyle(.red)
                }
                if busy {
                    ProgressView()
                } else if model.family.flatMap({ KeyWords.shared.waits(f: $0) }) != nil {
                    Button("Continue", action: done)
                } else {
                    Button("Replace the key") { replace() }
                    Button("Not now", action: done)
                }
            }
        } header: {
            Text("Replace your account's key")
        }
    }

    private func replace() {
        // The key's vault asks for the passcode, Face ID or Touch ID.
        guard Presence.hasLock() else {
            failed = Presence.noLockText
            return
        }
        busy = true
        failed = nil
        model.app.rotateIdentity { error in
            DispatchQueue.main.async {
                busy = false
                // Empty: the check was cancelled, and nothing happened.
                failed = error?.isEmpty == true ? nil : error
                if error == nil { replaced = true }
            }
        }
    }
}

/**
 * On the person's phone, adding another phone or tablet to their account: a QR code on this screen
 * only, for under two minutes; then what is asking, the six digits to compare, and the passcode,
 * Face ID or Touch ID that the identity key's vault asks for before the key goes to it.
 */
struct AddDeviceView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var step: Step = .starting
    @State private var started = false
    @State private var now = Date()
    private let tick = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    enum Step {
        case starting
        case showing(LinkShown)
        case asked(DeviceAsk)
        case confirming
        case added
        case stopped(String)
    }

    var body: some View {
        let _ = now
        Form {
            switch step {
            case .starting:
                HStack {
                    ProgressView()
                    Text("Getting a code from your server")
                }
            case let .showing(shown):
                Section {
                    QRImage(code: shown.qr)
                } header: {
                    Text("On the new phone or tablet, install Kinfold, choose Add this phone to my account, and scan this code.")
                        .textCase(nil)
                } footer: {
                    Text("It works for \(left(shown.endsAtMs)) more. Show it only to your own new device.")
                }
            case let .asked(ask):
                Section {
                    Text("A \(deviceWord(ask.kind)) is asking to be added to your account").font(.headline)
                    Text("It calls itself “\(ask.name.isEmpty ? "No name" : ask.name)”.")
                    Text("Once added, it sees where everyone in your family is, and can do anything this phone can.")
                }
                Section("Check that it shows the same six digits") {
                    DigitsText(digits: ask.digits)
                }
                OlderDeviceSection(older: ask.older)
                Section {
                    if ask.older?.canAllow ?? true {
                        Button(ask.older == nil ? "They match: add it" : "They match: \(PostQuantumWords.shared.OLDER_ALLOW.lowercased())") { confirm(ask) }
                    }
                    Button("They don't match", role: .cancel) { dismiss() }
                } footer: {
                    Text("If they differ, someone else may have scanned the code. Nothing is added unless you confirm, within \(left(ask.confirmByMs)).")
                }
            case .confirming:
                HStack {
                    ProgressView()
                    Text("Adding it to your family")
                }
            case .added:
                Section {
                    Text("Added.").font(.headline)
                    Text("It's one of your devices now, and your family is told. You can take it out at any time in Your family.")
                    Button("Done") { dismiss() }
                }
            case let .stopped(message):
                Text(message).foregroundStyle(.red)
                Button("Show a new code") { start() }
            }
        }
        .navigationTitle("Add a phone or tablet")
        .onAppear {
            if !started {
                started = true
                start()
            }
        }
        .onDisappear { model.app.stopOffer() }
        .onReceive(tick) { now = $0 }
        .modifier(HiddenInSwitcher())
    }

    private func start() {
        step = .starting
        model.app.offerLink(shown: { step = .showing($0) }, asked: { step = .asked($0) }, failed: { step = .stopped($0) })
    }

    private func confirm(_ ask: DeviceAsk) {
        // The key's vault asks for the passcode, Face ID or Touch ID before the key goes to it.
        guard Presence.hasLock() else {
            step = .stopped(Presence.noLockText)
            return
        }
        step = .confirming
        model.app.confirmLink(allowOlder: ask.older != nil) { error in
            DispatchQueue.main.async {
                switch error {
                case nil: step = .added
                case "": step = .asked(ask) // the check was cancelled: the request stands
                case let error?: step = .stopped(error)
                }
            }
        }
    }

    /** The time left until [ms], in trusted time, as minutes and seconds. */
    private func left(_ ms: Int64) -> String {
        let s = max(0, (ms - model.app.now()) / 1000)
        let r = s % 60
        return "\(s / 60):" + (r < 10 ? "0\(r)" : "\(r)")
    }
}

/**
 * On the person's phone, adding a web browser or, with [homeAssistant], a Home Assistant install to
 * their account from the code it shows (§10, direction 2), the person having chosen which before
 * scanning: what that means first, since a browser will see where everyone is and an install only
 * whether each person who says yes is at one place; then the camera, the request with the six
 * digits to compare, and the passcode, Face ID or Touch ID before the identity key signs for it.
 */
struct AddWebView: View {
    var homeAssistant = false
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var step: Step = .explaining
    @State private var now = Date()
    private let tick = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    enum Step {
        case explaining
        case scanning
        case waiting
        case asked(DeviceAsk)
        case confirming
        case added
        case stopped(String)
    }

    var body: some View {
        let _ = now
        Form {
            switch step {
            case .explaining:
                if homeAssistant {
                    Section {
                        Text("Adding Home Assistant to your account").font(.headline)
                        Text("Once added, it hears whether each person who says yes is at the place you choose for it, such as Home, and their name.")
                        Text("It never sees where anyone is, the family's messages or anything else. It can't change the family. Everyone in the family is told it was added.")
                        Text("Add it only if it's your own Home Assistant. In Home Assistant, add the Kinfold integration, then scan the code it shows.")
                    }
                } else {
                    Section {
                        Text("Adding a web browser to your account").font(.headline)
                        Text("Once added, it sees where everyone in your family is, with their places and drives, until you remove it.")
                        Text("It can't invite or remove anyone or change the family's settings. Everyone in the family is told it was added.")
                        Text("Add it only if it's your own computer. In its browser, open your family's web map and choose Add this browser, then scan the code it shows.")
                    }
                }
                Section {
                    Button(homeAssistant ? "Scan Home Assistant's code" : "Scan the browser's code") { step = .scanning }
                    Button("Cancel", role: .cancel) { dismiss() }
                }
            case .scanning:
                Section {
                    ScanOnly(prefix: "KFL0") { code in
                        step = .waiting
                        model.app.scanWebLink(code: code, homeAssistant: homeAssistant, asked: { ask in
                            DispatchQueue.main.async { step = .asked(ask) }
                        }, failed: { message in
                            DispatchQueue.main.async { step = .stopped(message) }
                        })
                    }
                }
            case .waiting:
                HStack {
                    ProgressView()
                    Text(homeAssistant ? "Waiting for Home Assistant" : "Waiting for the browser")
                }
            case let .asked(ask):
                Section {
                    Text("A \(deviceWord(ask.kind)) is asking to be added to your account").font(.headline)
                    Text("It calls itself “\(ask.name.isEmpty ? "No name" : ask.name)”.")
                }
                Section(homeAssistant ? "Check that Home Assistant shows the same six digits" : "Check that the browser shows the same six digits") {
                    DigitsText(digits: ask.digits)
                }
                OlderDeviceSection(older: ask.older)
                Section {
                    if ask.older?.canAllow ?? true {
                        Button(ask.older == nil ? "They match: add it" : "They match: \(PostQuantumWords.shared.OLDER_ALLOW.lowercased())") { confirm(ask) }
                    }
                    Button("They don't match", role: .cancel) { dismiss() }
                } footer: {
                    Text("If they differ, someone else may be answering the code. Nothing is added unless you confirm, within \(left(ask.confirmByMs)).")
                }
            case .confirming:
                HStack {
                    ProgressView()
                    Text("Adding it to your family")
                }
            case .added:
                Section {
                    Text("Added.").font(.headline)
                    Text(homeAssistant
                        ? "Your family is told. Now choose where it is, in Your family, so that everyone can be asked whether it may hear when they're there."
                        : "The browser shows the family's map now, and your family is told. You can remove it at any time in Your family.")
                    Button("Done") { dismiss() }
                }
            case let .stopped(message):
                Text(message).foregroundStyle(.red)
                Button("Back") { dismiss() }
            }
        }
        .navigationTitle(homeAssistant ? "Add Home Assistant" : "Add a web browser")
        .onDisappear { model.app.stopOffer() }
        .onReceive(tick) { now = $0 }
        .modifier(HiddenInSwitcher())
    }

    private func confirm(_ ask: DeviceAsk) {
        guard Presence.hasLock() else {
            step = .stopped(Presence.noLockText)
            return
        }
        step = .confirming
        model.app.confirmLink(allowOlder: ask.older != nil) { error in
            DispatchQueue.main.async {
                switch error {
                case nil: step = .added
                case "": step = .asked(ask)
                case let error?: step = .stopped(error)
                }
            }
        }
    }

    private func left(_ ms: Int64) -> String {
        let s = max(0, (ms - model.app.now()) / 1000)
        let r = s % 60
        return "\(s / 60):" + (r < 10 ? "0\(r)" : "\(r)")
    }
}

/** A recovery kit just made, shown this once, to print. Closing it forgets the kit. */
struct RecoveryKitView: View {
    let kit: String
    /// What the kit can't do where the family requires post-quantum encryption, and a warning to an only admin (§16.7); nil if neither applies.
    let note: String?
    let done: () -> Void
    @State private var warning = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    QRImage(code: kit)
                } header: {
                    Text("Print this and keep it somewhere safe, as you would a passport. If you lose your phones, it lets a new phone into your account.")
                        .textCase(nil)
                } footer: {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Anyone who has it can add a phone to your account, and your family would be told. Print it on paper: don't save it as a PDF or photograph it.")
                        if let note { Text(note) }
                    }
                }
                Section {
                    Button("Print") { warning = true }
                } footer: {
                    Text("Tap Done once you have it. This kit isn't shown again. If you lose it, make a new one: this one then stops working.")
                }
            }
            .navigationTitle("Your recovery kit")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done", action: done) }
            }
        }
        // The print screen can save a PDF or share the page to Files and other apps, and an app
        // can't take that away, so the person hears first why a kit goes only to a printer
        // (PROTOCOL.md §10.4).
        .alert("Print on paper only", isPresented: $warning) {
            Button("Choose a printer") { KitPrinter.printKit(kit) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The next screen can also save the page as a PDF, or share it to Files, iCloud Drive or another app. Don't choose those: anyone who gets into that phone, computer or account could use a saved copy to add a phone to yours. Choose a printer.")
        }
        .interactiveDismissDisabled()
        .modifier(HiddenInSwitcher())
    }
}

/** A recovery kit on paper: a page made in memory, given to the print dialog and kept nowhere. */
enum KitPrinter {
    static func printKit(_ kit: String) {
        guard let qr = QR.image(kit) else { return }
        let page = CGRect(x: 0, y: 0, width: 612, height: 792)
        let margin: CGFloat = 54
        let made = Date().formatted(date: .long, time: .omitted)
        let data = UIGraphicsPDFRenderer(bounds: page).pdfData { ctx in
            ctx.beginPage()
            var y = margin
            func draw(_ text: String, _ font: UIFont) {
                let s = NSAttributedString(string: text, attributes: [.font: font, .foregroundColor: UIColor.black])
                let box = CGSize(width: page.width - 2 * margin, height: .greatestFiniteMagnitude)
                let h = ceil(s.boundingRect(with: box, options: [.usesLineFragmentOrigin], context: nil).height)
                s.draw(with: CGRect(x: margin, y: y, width: box.width, height: h), options: [.usesLineFragmentOrigin], context: nil)
                y += h + 12
            }
            draw("Kinfold recovery kit", .boldSystemFont(ofSize: 22))
            draw("Made on \(made).", .systemFont(ofSize: 12))
            ctx.cgContext.interpolationQuality = .none
            qr.draw(in: CGRect(x: margin, y: y, width: 300, height: 300))
            y += 318
            draw("If you lose your phone, install Kinfold on a new one, choose Use a recovery kit and scan this code.", .systemFont(ofSize: 12))
            draw("Keep this paper somewhere safe, as you would a passport. Anyone who has it can add a phone to your account, and your family would be told. Don't photograph it or keep a copy on a phone or online.", .systemFont(ofSize: 12))
            draw("Making a new kit, or removing this one in Kinfold, makes this paper stop working.", .systemFont(ofSize: 12))
        }
        let info = UIPrintInfo.printInfo()
        info.jobName = "Kinfold recovery kit"
        info.outputType = .grayscale
        let controller = UIPrintInteractionController.shared
        controller.printInfo = info
        controller.printingItem = data
        controller.present(animated: true, completionHandler: nil)
    }
}

/**
 * A device that can't use post-quantum encryption, asking to be added where the family requires
 * it (PROTOCOL.md §16.7): for an admin, what letting it in means, which they read before adding it;
 * for anyone else, why it can't be added.
 */
struct OlderDeviceSection: View {
    let older: OlderDevice?

    var body: some View {
        if let older {
            Section {
                Text(older.text)
            } header: {
                Text(PostQuantumWords.shared.OLDER_TITLE).textCase(nil)
            }
        }
    }
}
