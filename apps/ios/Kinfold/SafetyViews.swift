// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// Check-in, SOS, the alerts list and how precisely the phone shares (plan §17, Phase 2).

import KinfoldCore
import MessageUI
import SwiftUI
import UIKit

/** How long the SOS button is held before the SOS starts. */
private let holdSeconds = 3

/**
 * The SOS screen ("press-and-hold with countdown"). Before an SOS: a button held for three
 * seconds, counting down, that starts nothing if let go, and the person's emergency contacts.
 * During one: whether the family has been told, ways to reach people without the server (the
 * emergency number, and texting and calling the emergency contacts), and ending it.
 */
struct SosView: View {
    @EnvironmentObject private var model: Model
    @State private var starting = false
    @State private var notStarted = false
    @StateObject private var removing = Act()
    @State private var confirmEnd = false
    @State private var composing: Draft?
    @State private var addingContact = false

    /** A text message for the person to send: to whom, or to nobody yet, and what it says. */
    private struct Draft {
        let numbers: [String]
        let body: String
    }

    var body: some View {
        let state = model.family
        let started = state?.mySos?.int64Value
        List {
            if let started {
                Section {
                    Text("Started at \(Shared.timeOfDay(started))").font(.headline)
                    if state?.stopped == true {
                        Text(state?.mySosSent == true
                            ? "Your family was told when it started, but this phone has stopped sending to your family, so they don't see where you are now (see the red card on the home screen). Call them."
                            : "Your family hasn't been told: this phone has stopped sending to your family (see the red card on the home screen). Call them.").bold()
                    } else if state?.postQuantum == PostQuantum.lost {
                        Text(PostQuantumWords.shared.sos(sent: state?.mySosSent == true)).bold()
                    } else if state?.mySosUnwoken == true {
                        Text(SosWords.shared.UNWOKEN).bold()
                    } else if state?.mySosSent == true {
                        if state?.mySosNoPlace == true { Text(SosWords.shared.TOLD_NO_PLACE).bold() } else { Text(SosWords.shared.TOLD) }
                    } else {
                        Text("Your family hasn't been told yet: Kinfold can't reach your server. It keeps trying with each new position.").bold()
                    }
                }
                .listRowBackground(Color.red.opacity(0.15))
            } else {
                if state?.mySosEndOwed == true {
                    Section {
                        Text(SosWords.shared.END_OWED_TITLE).font(.headline)
                        Text(SosWords.shared.END_OWED)
                        Button("Text That You're OK") { text(state?.emergencyContacts.map { $0.number } ?? [], SosWords.shared.OK_TEXT) }
                    }
                    .listRowBackground(Color.red.opacity(0.15))
                }
                Section {
                    Text("Hold the button for \(holdSeconds) seconds. Everyone in your family is alerted at once with where you are, and sees you move until you end the SOS. Kinfold doesn't call emergency services for you.")
                    HStack {
                        Spacer()
                        if starting {
                            VStack(spacing: 12) {
                                ProgressView()
                                Text("Telling your family…")
                            }
                            .padding(.vertical, 40)
                        } else {
                            HoldButton {
                                starting = true
                                notStarted = false
                                model.startSos { told in
                                    starting = false
                                    // Started, but the family not told yet, is what the screen says once it is on.
                                    notStarted = !told
                                }
                            }
                            .padding(.vertical, 16)
                        }
                        Spacer()
                    }
                    if notStarted {
                        Text("The SOS didn't start. Try again, or call someone.").foregroundStyle(.red)
                    }
                }
            }
            let contacts = state?.emergencyContacts ?? []
            Section {
                Button(role: .destructive) {
                    open(Safety.dialUrl())
                } label: {
                    Label("Call \(Safety.emergencyNumber())", systemImage: "phone.fill")
                }
                if !contacts.isEmpty {
                    Button {
                        text(contacts.map { $0.number })
                    } label: {
                        Label(contacts.count == 1 ? "Text \(contacts[0].name) Where You Are" : "Text Your Emergency Contacts Where You Are", systemImage: "message.fill")
                    }
                    ForEach(contacts, id: \.number) { k in
                        Button {
                            open(Safety.callUrl(k.number))
                        } label: {
                            Label("Call \(k.name)", systemImage: "phone")
                        }
                    }
                }
                Button {
                    text([])
                } label: {
                    Label(contacts.isEmpty ? "Text Someone Where You Are" : "Text Someone Else Where You Are", systemImage: "message")
                }
            } header: {
                Text("Reach People Another Way")
            } footer: {
                Text("Calls open the Phone app with the number filled in, and texts open Messages with where you were last, for you to send. None of it goes through your family's server.")
            }
            if started != nil {
                Section {
                    Button("End the SOS", role: .destructive) { confirmEnd = true }
                }
            } else {
                Section {
                    ForEach(contacts, id: \.number) { k in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(k.name)
                                Text(k.number).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Remove", role: .destructive) { removing.run { model.app.removeEmergencyContact(contact: k, done: $0) } }
                                .buttonStyle(.borderless)
                                .disabled(removing.busy)
                        }
                    }
                    Failed(act: removing)
                    if contacts.count < Safety.maxContacts {
                        Button("Add a Contact") { addingContact = true }
                    } else {
                        Text("That's the most this phone keeps: \(Safety.maxContacts).").font(.footnote).foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Emergency Contacts")
                } footer: {
                    Text("People outside your family, such as a neighbour. During an SOS this screen offers to text them all where you are, and to call each. Kinfold never sends them anything itself, and the list stays on this phone.")
                }
            }
        }
        .sheet(isPresented: Binding(get: { composing != nil }, set: { if !$0 { composing = nil } })) {
            MessageComposer(recipients: composing?.numbers ?? [], body: composing?.body ?? "") { composing = nil }
                .ignoresSafeArea()
                .closesForNotification()
        }
        .sheet(isPresented: $addingContact) { ContactSheet().closesForNotification() }
        .navigationTitle(started != nil ? "SOS Is On" : "SOS")
        .confirmationDialog("End the SOS?", isPresented: $confirmEnd, titleVisibility: .visible) {
            // Ended here at once; while the family hasn't been told, the screen says so.
            Button("End It", role: .destructive) { model.endSos { _ in } }
            Button("Keep It On", role: .cancel) {}
        } message: {
            Text("Your family is told that you ended it, and your location is shared as before.")
        }
    }

    private func open(_ url: URL?) {
        guard let url else { return }
        UIApplication.shared.open(url)
    }

    /**
     * A text to [numbers] with [body], or with where the phone was last: Messages' compose sheet
     * where the phone can send texts, otherwise Messages itself, choosing recipients there.
     */
    private func text(_ numbers: [String], _ body: String? = nil) {
        let body = body ?? Safety.textBody(model.family?.myPosition, units: model.family?.units ?? Units.metric)
        if MFMessageComposeViewController.canSendText() {
            composing = Draft(numbers: numbers, body: body)
        } else {
            open(Safety.textUrl(body))
        }
    }
}

/**
 * The countdown after a possible crash (CrashDetection): "I'm OK" stops it, and "Get help now"
 * starts the SOS at once. It goes when the core says the countdown is over.
 */
struct CrashCountdownView: View {
    /** On the trusted clock, like the core's own countdown. */
    let until: Int64
    @EnvironmentObject private var model: Model
    private let tick = Timer.publish(every: 0.25, on: .main, in: .common).autoconnect()
    @StateObject private var act = Act()
    @State private var now: Int64?

    var body: some View {
        let left = max(0, (until - (now ?? model.app.now()) + 999) / 1000)
        VStack(spacing: 24) {
            Spacer()
            Text("Did you crash?").font(.largeTitle.bold())
            Text(left > 0 ? "Your phone felt a hard impact, and the car stopped. Your family gets an SOS in \(left) seconds unless you say you're OK." : "Sending your family an SOS…")
                .font(.title3)
                .multilineTextAlignment(.center)
            Button {
                act.run { model.app.crashOk(done: $0) }
            } label: {
                Text("I'm OK").font(.title2.bold()).frame(maxWidth: .infinity).padding()
            }
            .prominentButton()
            Button(role: .destructive) {
                act.run { model.app.crashHelpNow(done: $0) }
            } label: {
                Text("Get help now").frame(maxWidth: .infinity).padding()
            }
            .buttonStyle(.bordered)
            Failed(act: act)
            Spacer()
        }
        .padding(24)
        .onReceive(tick) { _ in now = model.app.now() }
        .onChange(of: Self.step(left), initial: true) { _, step in
            UIAccessibility.post(notification: .announcement, argument: Self.spoken(step))
        }
    }

    /** Where the countdown is, as VoiceOver hears it: in steps of 10 seconds, then each of the last 5. */
    static func step(_ left: Int64) -> Int64 { left <= 5 ? max(0, left) : (left + 9) / 10 * 10 }

    static func spoken(_ step: Int64) -> String {
        if step <= 0 { return "Sending your family an SOS." }
        if step <= 5 { return "SOS in \(step). Tap I'm OK to stop it." }
        return "Did you crash? Your family gets an SOS in about \(step) seconds unless you tap I'm OK."
    }
}

/** Messages' compose sheet, addressed and filled in, for the person to send or cancel. */
struct MessageComposer: UIViewControllerRepresentable {
    let recipients: [String]
    let body: String
    let done: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(done: done) }

    func makeUIViewController(context: Context) -> MFMessageComposeViewController {
        let vc = MFMessageComposeViewController()
        vc.recipients = recipients
        vc.body = body
        vc.messageComposeDelegate = context.coordinator
        return vc
    }

    func updateUIViewController(_ controller: MFMessageComposeViewController, context: Context) {}

    final class Coordinator: NSObject, MFMessageComposeViewControllerDelegate {
        let done: () -> Void

        init(done: @escaping () -> Void) { self.done = done }

        func messageComposeViewController(_ controller: MFMessageComposeViewController, didFinishWith result: MessageComposeResult) {
            done()
        }
    }
}

/** A new emergency contact, typed in: a name and a phone number, which iOS can suggest from the person's contacts. */
private struct ContactSheet: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var number = ""
    @State private var failed = false
    @State private var saving = false

    var body: some View {
        NavigationStack {
            Form {
                TextField("Name", text: $name)
                    .textContentType(.name)
                TextField("Phone number", text: $number)
                    .textContentType(.telephoneNumber)
                    .keyboardType(.phonePad)
                if failed {
                    Text("That number is on the list already.").foregroundStyle(.red)
                }
            }
            .navigationTitle("Emergency Contact")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        saving = true
                        model.app.addEmergencyContact(name: name, number: number) { ok in
                            saving = false
                            if ok.boolValue { dismiss() } else { failed = true }
                        }
                    }
                    .disabled(saving || !model.app.emergencyContactValid(name: name, number: number))
                }
            }
        }
    }
}

/** A round button that runs [onHeld] once held for [holdSeconds], counting down; letting go starts again. */
private struct HoldButton: View {
    let onHeld: () -> Void
    @State private var pressed = false
    @State private var left = holdSeconds
    @State private var timer: Timer?

    var body: some View {
        ZStack {
            Circle()
                .fill(Color.red.opacity(pressed ? 0.75 : 1))
                .frame(width: 200, height: 200)
            VStack {
                Text(pressed ? "\(left)" : "SOS").font(.system(size: 56, weight: .bold))
                Text(pressed ? "Keep Holding" : "Press and Hold")
            }
            .foregroundStyle(.white)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("SOS")
        .accessibilityHint("Press and hold for \(holdSeconds) seconds to alert your family.")
        .onLongPressGesture(minimumDuration: Double(holdSeconds), maximumDistance: 60) {
            stop()
            onHeld()
        } onPressingChanged: { down in
            if down { start() } else { stop() }
        }
    }

    private func start() {
        pressed = true
        left = holdSeconds
        timer?.invalidate()
        UIAccessibility.post(notification: .announcement, argument: "Keep holding, \(left)")
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
            if left > 1 {
                left -= 1
                UIAccessibility.post(notification: .announcement, argument: "\(left)")
            }
        }
    }

    private func stop() {
        pressed = false
        left = holdSeconds
        timer?.invalidate()
        timer = nil
    }
}

/** A check-in: an optional note, then the family is told where the phone is now. */
struct CheckInView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var note = ""
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Note (Optional)", text: $note, axis: .vertical)
                        .lineLimit(1...4)
                        .onChange(of: note) { _, now in
                            if now.count > Safety.maxNote { note = String(now.prefix(Safety.maxNote)) }
                        }
                } footer: {
                    // A check-in has no precision (PROTOCOL.md §8.2): it carries the exact position whatever the phone shares.
                    if let state = model.family, state.precision != Precision.exact {
                        Text("Everyone in your family gets a notification with where you are now. You share \(state.precision == Precision.paused ? "nothing" : "approximately") now, but a check-in shows exactly where you are.")
                    } else {
                        Text("Everyone in your family gets a notification with where you are now.")
                    }
                }
                if busy {
                    HStack {
                        ProgressView()
                        Text("Finding where you are…")
                    }
                }
                if let problem {
                    Text(problem).foregroundStyle(.red)
                }
            }
            .navigationTitle("Check In")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.disabled(busy)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(problem != nil ? "Try Again" : "Check In") {
                        busy = true
                        problem = nil
                        model.checkIn(note: note) { outcome in
                            busy = false
                            switch outcome {
                            case .sent: dismiss()
                            case .noPosition: problem = "Kinfold couldn't tell where you are. Check that Location Services are on, and try again outside if you can."
                            case .notSent:
                                if model.family?.stopped == true {
                                    problem = "Not sent: this phone has stopped sending to your family. Call them."
                                } else if model.family?.waiting != nil {
                                    problem = WaitWords.shared.NOT_YET
                                } else if model.family?.postQuantum == PostQuantum.lost {
                                    problem = PostQuantumWords.shared.NOT_SENT
                                } else {
                                    problem = "Couldn't reach your server. Try again in a moment."
                                }
                            }
                        }
                    }
                    .disabled(busy)
                }
            }
        }
        .presentationDetents([.medium])
    }
}

/**
 * The server seems to show this phone another history of the family than a member's device
 * (PROTOCOL.md §7.7): the phone has stopped sending to the family. Says whose device, what to do,
 * and lets the person send again once they have checked, asking first. Or the server serves less
 * of the family's log than it did (§6.7), and the phone sends nothing until it serves the rest.
 */
struct ForkBanner: View {
    @EnvironmentObject private var model: Model
    let state: FamilyState
    @State private var asking = false
    @StateObject private var act = Act()

    var body: some View {
        if let who = state.forkedBy {
            VStack(alignment: .leading, spacing: 8) {
                Text("This Phone Has Stopped Sending to Your Family").font(.headline)
                Text("\(who) knows of a change to your family that your server hasn't shown this phone, and your server may be hiding it. Until the server shows it, this phone sends nothing: no location, messages, check-ins or SOS, and it doesn't show what \(who) sends. Check with them in person that you both see the same people and devices in the family, and tell whoever runs your server.")
                    .font(.subheadline)
                Button("Send Again") { asking = true }
                    .buttonStyle(.bordered)
                    .tint(.white)
                    .disabled(act.busy)
                if let failed = act.failed { Text(failed).font(.subheadline.weight(.semibold)) }
            }
            .foregroundStyle(.white)
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red, in: RoundedRectangle(cornerRadius: 12))
            .confirmationDialog("Send to your family again?", isPresented: $asking, titleVisibility: .visible) {
                Button("Send Again", role: .destructive) { act.run { model.app.sendAgain(done: $0) } }
            } message: {
                Text("Only if you've checked with them in person that you both see the same people and devices, and whoever runs your server has looked. If the server is hiding a change, such as someone's removal, what this phone sends may reach someone who shouldn't see it. It stops again if a later message shows another change the server hasn't shown. This phone still won't show what they send until your server shows the change.")
            }
        } else if state.cutBack {
            VStack(alignment: .leading, spacing: 8) {
                Text("This Phone Has Stopped Sending to Your Family").font(.headline)
                Text("Your server is showing this phone less of your family's history than it showed before. It may have lost data, or be hiding a change. Until it shows the rest, this phone sends nothing: no location, messages, check-ins or SOS. Tell whoever runs your server, and call your family if you need them.")
                    .font(.subheadline)
            }
            .foregroundStyle(.white)
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red, in: RoundedRectangle(cornerRadius: 12))
        } else if state.branched {
            VStack(alignment: .leading, spacing: 8) {
                Text("This Phone Has Stopped Sending to Your Family").font(.headline)
                Text("Your server is showing a different history of your family than the one this phone checked. It may have been restored from an old backup and taken new changes in place of what it lost, or it may be tampering. Until it shows this phone's history again, this phone sends nothing: no location, messages, check-ins or SOS. Tell whoever runs your server, and call your family if you need them.")
                    .font(.subheadline)
            }
            .foregroundStyle(.white)
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red, in: RoundedRectangle(cornerRadius: 12))
        } else if state.waiting != nil {
            // §10.4: a phone recovered with a kit waits for its family's phones to confirm the list of people and devices the server gave it.
            VStack(alignment: .leading, spacing: 8) {
                Text(WaitWords.shared.TITLE).font(.headline)
                Text(WaitWords.shared.text(f: state))
                    .font(.subheadline)
                Button(WaitWords.shared.SEND) { asking = true }
                    .buttonStyle(.bordered)
                    .tint(.white)
                    .disabled(act.busy)
                if let failed = act.failed { Text(failed).font(.subheadline.weight(.semibold)) }
            }
            .foregroundStyle(.white)
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.orange, in: RoundedRectangle(cornerRadius: 12))
            .confirmationDialog(WaitWords.shared.ASK_TITLE, isPresented: $asking, titleVisibility: .visible) {
                Button(WaitWords.shared.SEND, role: .destructive) { act.run { model.app.sendAnyway(done: $0) } }
            } message: {
                Text(WaitWords.shared.ASK)
            }
        } else if state.postQuantum == PostQuantum.lost {
            // §4.4: a phone that had post-quantum keys and lost them may send and get nothing until it is removed and added again.
            VStack(alignment: .leading, spacing: 8) {
                Text("This Phone Can No Longer Use Post-Quantum Encryption").font(.headline)
                Text(PostQuantumWords.shared.explain(pq: PostQuantum.lost))
                    .font(.subheadline)
            }
            .foregroundStyle(.white)
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.orange, in: RoundedRectangle(cornerRadius: 12))
        }
    }
}

/** Everyone whose SOS is on, at the top of the home screen; and this phone's own, which opens the SOS screen. */
struct SosBanners: View {
    let state: FamilyState
    let onMine: () -> Void

    var body: some View {
        if let started = state.mySos?.int64Value {
            Button(action: onMine) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Your SOS Is On").font(.headline)
                    Text(state.stopped ? "Started at \(Shared.timeOfDay(started)). This phone has stopped sending to your family. Tap to reach someone another way."
                        : state.postQuantum == PostQuantum.lost ? "Started at \(Shared.timeOfDay(started)). \(PostQuantumWords.shared.SOS_BANNER)"
                        : state.mySosUnwoken ? "Started at \(Shared.timeOfDay(started)). \(SosWords.shared.UNWOKEN_BANNER)"
                        : state.mySosSent ? "Started at \(Shared.timeOfDay(started)). Your family has been told. Tap to end it or to call for help." : "Your family hasn't been told yet. Tap to reach someone another way.")
                        .font(.subheadline)
                }
                .foregroundStyle(.white)
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red, in: RoundedRectangle(cornerRadius: 12))
            }
            .buttonStyle(.plain)
        }
        if state.mySos == nil && state.mySosEndOwed {
            Button(action: onMine) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(SosWords.shared.END_OWED_TITLE).font(.headline)
                    Text("\(SosWords.shared.END_OWED) \(SosWords.shared.END_OWED_TAP)").font(.subheadline)
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
            }
            .buttonStyle(.plain)
        }
        ForEach(state.people.filter { !$0.isMe && $0.sos != nil }, id: \.self) { p in
            if let sos = p.sos {
                Ticking { now in Self.row(p, sos, state.units, now) }
            }
        }
    }

    private static func row(_ p: Person, _ sos: Sos, _ units: Units, _ now: Int64) -> some View {
        let place = sos.position.map { "last position \(Safety.ago($0.ts, now: now)), \(units.accuracy(m: $0.accM))" } ?? SosWords.shared.NO_PLACE
        return VStack(alignment: .leading, spacing: 4) {
            Text("\(p.name ?? "Someone") " + (sos.crash ? "may have been in a crash" : "needs help")).font(.headline)
            Text((sos.crash ? "Their phone started an SOS at \(Shared.timeOfDay(sos.startedAt))" : "SOS since \(Shared.timeOfDay(sos.startedAt))") + " · " + place)
                .font(.subheadline)
            if let note = sos.note { Text(note).font(.subheadline) }
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
    }
}

/** The alerts list (plan §17, Alerts): newest first. Opening it marks every alert seen. */
struct AlertsView: View {
    @EnvironmentObject private var model: Model
    @State private var comparing: Comparing?

    var body: some View {
        let alerts = model.family?.alerts ?? []
        List {
            if alerts.isEmpty {
                Text("Nothing yet. Check-ins, SOS, low batteries and changes in how people share show up here.")
                    .foregroundStyle(.secondary)
            }
            ForEach(alerts, id: \.id) { a in
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .top, spacing: 12) {
                        Circle().fill(Self.colour(a.kind)).frame(width: 10, height: 10).padding(.top, 6)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(a.title).font(.headline)
                            Text(a.text).font(.subheadline)
                            Text(SettingsView.when(a.at)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityElement(children: .combine)
                    if let person = model.family?.toCompare(alert: a) {
                        Button(SafetyCodeWords.shared.COMPARE) { comparing = Comparing(person: person) }
                            .buttonStyle(.borderless)
                            .padding(.leading, 22)
                    }
                    if a.opensFamily && model.family?.circleId != nil {
                        NavigationLink(AlertWords.shared.OPEN_FAMILY) { FamilyView() }
                            .padding(.leading, 22)
                    }
                }
            }
        }
        .sheet(item: $comparing) { SafetyCodeSheet(person: $0.person).closesForNotification() }
        .navigationTitle("Alerts")
        .onAppear { model.app.alertsSeen() }
        .onChange(of: alerts.first?.id) { _, _ in model.app.alertsSeen() }
    }

    /** Red for what needs someone now (an SOS, a quiet phone, a teen's phone not sharing as it says). */
    private static func colour(_ kind: AlertKind) -> Color {
        if kind.urgent { return .red }
        return kind.wire == "battery" ? .orange : Brand.tangerine
    }
}

/** Whose safety code shows, over Your family or the alerts. */
struct Comparing: Identifiable {
    let id = UUID()
    let person: Person
}

/** The safety code with someone in the family (PROTOCOL.md §11), to compare with the one their phone shows. */
struct SafetyCodeSheet: View {
    let person: Person
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var code: String?
    @State private var gone = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if gone {
                        Text(SafetyCodeWords.shared.GONE)
                    } else {
                        if let code {
                            Text(code)
                                .font(.system(.title3, design: .monospaced).weight(.medium))
                                .padding()
                                .frame(maxWidth: .infinity)
                                .background(Brand.card, in: RoundedRectangle(cornerRadius: 12))
                        } else {
                            ProgressView()
                        }
                        Text(SafetyCodeWords.shared.how(name: person.name))
                        Text(SafetyCodeWords.shared.DIFFER).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                .padding()
            }
            .navigationTitle(SafetyCodeWords.shared.title(name: person.name))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
        .onAppear {
            model.app.safetyCode(account: person.accountId) { found in
                code = found
                gone = found == nil
            }
        }
    }
}

/** How precisely the phone shares (plan §17, You): exact, approximate on a 2 km grid, or paused. A teen's guardians choose theirs. */
struct PrecisionSection: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @StateObject private var act = Act()

    var body: some View {
        Section {
            if let teen = state.teen {
                // A teen's rules decide what they may choose now; exact is always open to them.
                Text("Your rules decide when you may pause or share approximately: when a guardian has allowed it, or during your schedule. You can always share exactly.")
                    .font(.subheadline)
                ForEach(Self.choices, id: \.wire) { c in
                    let allowed = c.wire == "exact" || (c.wire == "paused" && teen.canPause) || (c.wire == "approx" && teen.canApprox)
                    Button {
                        act.run { model.setPrecision(c.wire, done: $0) }
                    } label: {
                        HStack {
                            Text(c.label)
                            Spacer()
                            if state.precision.wire == c.wire { Image(systemName: "checkmark") }
                        }
                    }
                    .disabled(!allowed || act.busy)
                    .accessibilityAddTraits(state.precision.wire == c.wire ? .isSelected : [])
                }
            } else if state.canChoosePrecision {
                Picker("How Precisely You Share", selection: Binding(
                    get: { state.precision.wire },
                    set: { wire in act.run { model.setPrecision(wire, done: $0) } }
                )) {
                    Text("Exact").tag("exact")
                    Text("Approximate").tag("approx")
                    Text("Paused").tag("paused")
                }
                .pickerStyle(.inline)
                .labelsHidden()
                .disabled(act.busy)
                if let until = state.scheduledUntil {
                    Text("Your schedule decides this until \(Teen.dayAndTime(until.int64Value)).").font(.footnote)
                }
            } else {
                Text("Your guardians choose how precisely you share.")
            }
            Failed(act: act)
        } header: {
            Text("How Precisely You Share")
        } footer: {
            Text("Exact: your family sees where you are. Approximate: the area you're in, \(state.units.cellAcross), at most every 15 minutes. Paused: that you paused, not where you are. An SOS always shares your exact location.")
        }
    }

    private struct Choice {
        let wire: String
        let label: String
    }

    private static let choices = [Choice(wire: "exact", label: "Exact"), Choice(wire: "approx", label: "Approximate"), Choice(wire: "paused", label: "Paused")]
}

/** What the screens need besides the core: the emergency number, the text message, and how long ago. */
enum Safety {
    /** The longest note a check-in carries. */
    static let maxNote = Int(Family.companion.MAX_NOTE)

    /** A battery at or below this, not charging, is low. */
    static let lowBattery = Family.companion.LOW_BATTERY

    /**
     * 911 in Canada and the United States, 112 elsewhere. Phones treat both as emergency numbers
     * wherever they are (3GPP TS 22.101), so the familiar one is shown and neither fails abroad.
     */
    static func emergencyNumber() -> String {
        let region = (Locale.current.region?.identifier ?? "").uppercased()
        return ["CA", "US", "PR", "VI", "GU", "AS", "MP"].contains(region) ? "911" : "112"
    }

    static func dialUrl() -> URL? { URL(string: "tel:" + emergencyNumber()) }

    /** The most emergency contacts a phone keeps. */
    static let maxContacts = Int(EmergencyContacts.companion.MAX)

    /** A text saying where the phone was last, as of when, with a map link. */
    static func textBody(_ seen: Seen?, units: Units) -> String {
        guard let seen else { return "I need help. (Sent from Kinfold, which couldn't tell where I am.)" }
        let lat = String(format: "%.5f", locale: Locale(identifier: "en_US_POSIX"), Double(seen.latE7) / 1e7)
        let lon = String(format: "%.5f", locale: Locale(identifier: "en_US_POSIX"), Double(seen.lonE7) / 1e7)
        return "I need help. I'm near \(lat), \(lon) (within \(units.distance(m: seen.accM))) as of \(Shared.timeOfDay(seen.ts)): https://www.openstreetmap.org/#map=17/\(lat)/\(lon)"
    }

    /** The Phone app with [number] filled in; numbers are only `+` and digits (EmergencyContacts.cleanNumber). */
    static func callUrl(_ number: String) -> URL? { URL(string: "tel:" + number) }

    /** Messages with [body] to choose recipients for. Nothing is sent until the person sends it. */
    static func textUrl(_ body: String) -> URL? {
        var c = URLComponents()
        c.scheme = "sms"
        c.path = ""
        c.queryItems = [URLQueryItem(name: "body", value: body)]
        // Messages reads "sms:&body=…" as a message without recipients.
        return c.url.flatMap { URL(string: $0.absoluteString.replacingOccurrences(of: "sms:?", with: "sms:&")) }
    }

    /** "just now", "5 min ago", "3 h ago"; a time ahead is never worded as one gone by. */
    static func ago(_ ms: Int64, now: Int64) -> String {
        let a = FamilyMap.Coordinator.ago(now - ms)
        if a == FamilyMap.Coordinator.unclear { return a }
        return a == "now" ? "just now" : a + " ago"
    }
}

/**
 * On someone's page: asking them to check in (PROTOCOL.md §8.2 `checkin_req`), and muting their
 * asks of you for a day. Their phone shows the ask, and only they answer it, by checking in.
 */
struct AskToCheckInSection: View {
    let person: Person
    @EnvironmentObject private var model: Model
    @State private var busy = false
    @StateObject private var muting = Act()
    @State private var said: String?

    var body: some View {
        let ask = person.checkIn
        let name = person.name ?? "them"
        if ask.canAsk || ask.mutedUntil != nil || ask.askedMeAt != nil {
            Section {
                if ask.canAsk {
                    Button("Ask \(name) to check in") {
                        busy = true
                        said = nil
                        model.app.askToCheckIn(account: person.accountId) { outcome in
                            busy = false
                            if outcome == AskOutcome.sent {
                                said = "Asked. Their phone shows it; they check in if they want to."
                            } else if outcome == AskOutcome.cant {
                                said = "Their phone can't show an ask yet."
                            } else if outcome == AskOutcome.notSent {
                                if model.family?.stopped == true {
                                    said = "Not sent: this phone has stopped sending to your family."
                                } else if model.family?.waiting != nil {
                                    said = WaitWords.shared.NOT_YET
                                } else if model.family?.postQuantum == PostQuantum.lost {
                                    said = PostQuantumWords.shared.NOT_SENT
                                } else {
                                    said = "Couldn't reach your server. Try again in a moment."
                                }
                            }
                        }
                    }
                    .disabled(busy || ask.nextAt != nil)
                }
                if ask.mutedUntil != nil {
                    Button("Hear \(name)'s asks again") { muting.run { model.app.muteAsks(account: person.accountId, on: false, done: $0) } }
                        .disabled(muting.busy)
                } else if ask.askedMeAt != nil {
                    Button("Mute \(name)'s asks for a day") { muting.run { model.app.muteAsks(account: person.accountId, on: true, done: $0) } }
                        .disabled(muting.busy)
                }
                Failed(act: muting)
            } footer: {
                Text(footer(ask, name))
            }
        }
    }

    private func footer(_ ask: CheckInAsk, _ name: String) -> String {
        var lines: [String] = []
        if let said {
            lines.append(said)
        } else if let next = ask.nextAt?.int64Value, let asked = ask.askedAt?.int64Value {
            lines.append("You asked at \(Shared.timeOfDay(asked)). You can ask again at \(Shared.timeOfDay(next)).")
        }
        if let muted = ask.mutedUntil?.int64Value {
            lines.append("You muted \(name)'s asks to check in until \(Shared.timeOfDay(muted)).")
        } else if let at = ask.askedMeAt?.int64Value {
            lines.append("\(name) asked you to check in at \(Shared.timeOfDay(at)).")
        }
        return lines.joined(separator: " ")
    }
}
