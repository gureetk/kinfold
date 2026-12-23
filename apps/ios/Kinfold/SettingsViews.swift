// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What the person chooses, what notifications show, who asked for live updates, the log to send when sharing misbehaves,
// the family's server: whether this phone reaches it, and its health for the server's operators; and the person's data,
// saved as a file, and their account, deleted.

import KinfoldCore
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct SettingsView: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @State private var name = ""
    @StateObject private var naming = Act()
    @StateObject private var units = Act()
    @StateObject private var watching = Act()
    @StateObject private var hiding = Act()
    @StateObject private var stopping = Act()

    private var current: FamilyState { model.family ?? state }

    var body: some View {
        Form {
            Section("Your name") {
                TextField("Your name", text: $name)
                Button("Save") { naming.run { model.app.setMyName(name: name.trimmed, done: $0) } }
                    .disabled(naming.busy || name.trimmed.isEmpty || name.trimmed == current.myName)
                Failed(act: naming)
            }
            PrecisionSection(state: current)
            ScheduleSection(state: current)
            HistorySection(state: current)
            Section("Units") {
                Picker("Units", selection: Binding(
                    get: { current.units.wire },
                    set: { wire in units.run { model.app.setUnits(wire: wire, done: $0) } }
                )) {
                    Text("Metric: metres and kilometres").tag("metric")
                    Text("Imperial: feet and miles").tag("imperial")
                }
                .pickerStyle(.inline)
                .labelsHidden()
                .disabled(units.busy)
                Failed(act: units)
            }
            Section {
                Toggle("Share my location", isOn: Binding(
                    get: { model.sharing() },
                    set: { $0 ? model.startSharing(why: "turned on in settings") : model.stopSharing() }
                ))
                Toggle("Tell the family if my phone goes quiet", isOn: Binding(
                    get: { model.watchConsent() == 1 },
                    set: { on in watching.run { model.app.setWatchConsent(on: on, done: $0) } }
                ))
                .disabled(watching.busy)
                Failed(act: watching)
            } footer: {
                Text("Turning sharing off tells your family that you did. After an hour without an update, your server tells the other adults. Turning that off ends every watch on this phone at once.")
            }
            Section {
                Toggle("Hide names and places in notifications", isOn: Binding(
                    get: { current.hideNames },
                    set: { on in hiding.run { model.app.setHideNames(on: on, done: $0) } }
                ))
                .disabled(hiding.busy)
                Failed(act: hiding)
            } footer: {
                Text("Notifications then say only what happened, such as \"SOS from your family\", on the lock screen, a watch or CarPlay. Open Kinfold to see who and where. The alerts list keeps everything. Without it, iOS still hides notification previews while the phone is locked, unless Settings › Notifications says to show them always.")
            }
            // §8.2: every install the person lets see them, each with a way to stop.
            if !current.presence.shares.isEmpty {
                Section {
                    ForEach(Array(current.presence.shares.enumerated()), id: \.offset) { _, share in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(share.ownerIsMe ? "Your Home Assistant" : "\(share.owner)'s Home Assistant")
                                Text("Whether you're at \(share.place)" + (share.withName ? ", with your name" : ""))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Stop", role: .destructive) { stopping.run { model.app.stopPresence(installId: share.installId, done: $0) } }
                                .buttonStyle(.borderless)
                                .disabled(stopping.busy)
                        }
                    }
                    Failed(act: stopping)
                } header: {
                    Text("Home Assistant")
                } footer: {
                    Text("These hear whether you're at one place, and nothing else.")
                }
            }
            Section("Who asked for live updates") {
                let asks = current.liveAsks
                if asks.isEmpty {
                    Text("Nobody yet.").foregroundStyle(.secondary)
                }
                ForEach(Array(asks.prefix(50).enumerated()), id: \.offset) { _, ask in
                    VStack(alignment: .leading) {
                        Text(nameOf(ask.from) ?? "A former member")
                        Text(Self.when(ask.at) + (ask.honored ? "" : " · not answered"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                ShareLink(items: model.log.files()) {
                    Label("Export the log", systemImage: "square.and.arrow.up")
                }
            } footer: {
                Text("The log holds times, delays, distances and states, for finding out why sharing misbehaved. It never holds where anyone was, a name, a key or an address.")
            }
            Section("This phone") {
                NavigationLink("Your server") { ServerView() }
                LabeledContent("Server connection", value: model.streamUp ? "Open" : "Closed")
                LabeledContent("Location", value: Model.words(model.authorization))
                LabeledContent("Sharing mode", value: model.app.mode)
                LabeledContent("Kinfold", value: "\(Model.version), build \(Model.build)")
            }
            YourDataSection(state: current)
        }
        .navigationTitle("Settings")
        .onAppear { name = current.myName ?? "" }
    }

    private func nameOf(_ account: Bytes) -> String? {
        current.people.first { $0.accountId == account }?.name
    }

    static func when(_ ms: Int64) -> String {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f.string(from: Date(timeIntervalSince1970: Double(ms) / 1000))
    }
}

/**
 * The person's data: saving everything this phone keeps as a file (the core's `Export`), and
 * deleting their account (API.md §5), after which the phone erases what Kinfold keeps and starts
 * again as a phone never set up. A teen's guardians remove them from the family first, as for
 * leaving (PROTOCOL.md §6.4), and the only admin hands that on first.
 */
private struct YourDataSection: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @State private var file: ExportFile?
    @State private var saving = false
    @State private var asking = false
    @State private var busy = false
    @State private var failed: String?

    var body: some View {
        let inFamily = state.circleId != nil
        Section {
            Button("Save your data") {
                failed = nil
                // The file holds the family's positions, places, drives and chat: someone else
                // holding the unlocked phone shouldn't be able to take it.
                Presence.check("Save your data") { result in
                    if result == .cancelled { return }
                    model.exportData { text in
                        guard let text else { return failed = "Couldn't read what the phone keeps. Try again." }
                        file = ExportFile(text: text)
                        saving = true
                    }
                }
            }
            if inFamily && state.teen != nil {
                Text("To delete your account, ask your guardians to remove you from the family first.")
            } else if inFamily && !state.canLeave {
                Text("You're the only admin. Make someone else an admin before you delete your account.")
            } else {
                Button(busy ? "Deleting your account…" : "Delete your account", role: .destructive) { asking = true }
                    .disabled(busy)
            }
            if let failed {
                Text(failed).foregroundStyle(.red)
            }
        } header: {
            Text("Your data")
        } footer: {
            Text("Save what Kinfold keeps on this phone as a file: your family, places, the positions it keeps, drives, chat and settings. Your family's server keeps nothing it can read, so that's everything. The file shows where everyone has been: keep it somewhere safe.")
        }
        .fileExporter(isPresented: $saving, document: file, contentType: .json, defaultFilename: "kinfold-data-\(Self.today()).json") { result in
            if case .failure = result { failed = "Couldn't save the file." }
            file = nil
        }
        .alert("Delete your account?", isPresented: $asking) {
            Button("Delete", role: .destructive) { delete() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(Self.deleteText(inFamily: inFamily))
        }
    }

    /** Someone else holding the unlocked phone shouldn't be able to do this. */
    private func delete() {
        Presence.check("Delete your account") { result in
            if result == .cancelled { return }
            busy = true
            failed = nil
            model.deleteAccount { error in
                busy = false
                failed = error
            }
        }
    }

    /** What deleting does, said before the person confirms. */
    static func deleteText(inFamily: Bool) -> String {
        (inFamily ? "You leave the family, and your family's server deletes your account" : "Your family's server deletes your account")
            + " with every device on it: this phone, your other phones and tablets, and any browser. Your recovery kit stops working. "
            + "Then this phone erases everything Kinfold keeps on it, and Kinfold starts again as if new.\n\n"
            + "This can't be undone. To keep a copy of your data, save it first."
    }

    private static func today() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date())
    }
}

/** The person's data as a file, for the save sheet. */
struct ExportFile: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    let text: String

    init(text: String) {
        self.text = text
    }

    init(configuration: ReadConfiguration) throws {
        text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self)
    }

    func fileWrapper(configuration _: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

/** The warning at the top of the home screen while the phone can't reach its server (the core's `Reach`). */
struct ReachBanner: View {
    let onTap: () -> Void
    @EnvironmentObject private var model: Model

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { _ in
            if let warning = model.app.reachWarning() {
                Button(action: onTap) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(warning.title).font(.headline)
                        Text(warning.text).font(.subheadline)
                    }
                    .padding()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
                }
                .buttonStyle(.plain)
            }
        }
    }
}

/**
 * Your server: where it is, whether this phone reaches it, and its health (API.md §4) in the core's
 * words (`ServerHealth`) for the server's operators. Anyone else sees how the person who runs the
 * server makes them one.
 */
struct ServerView: View {
    @EnvironmentObject private var model: Model
    @State private var lines: [ServerHealth.Line]?
    @State private var problem: String?
    @State private var asking = false
    @State private var copied = false

    var body: some View {
        Form {
            Section {
                TimelineView(.periodic(from: .now, by: 15)) { _ in
                    if let warning = model.app.reachWarning() {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(warning.title).font(.headline)
                            Text(warning.text).font(.subheadline)
                        }
                        .foregroundStyle(.red)
                    } else if model.streamUp {
                        Text("Connected: updates go to your family as they happen.")
                    } else {
                        Text(model.app.notConnectedText())
                    }
                }
            } header: {
                Text(model.app.serverUrl() ?? "Your server")
            } footer: {
                Text("Your family's phones reach each other through it.")
            }
            Section {
                if asking {
                    Text("Asking your server…").foregroundStyle(.secondary)
                } else if let problem {
                    Text("Couldn't ask your server: \(problem)").foregroundStyle(.red)
                } else if let lines, !lines.isEmpty {
                    ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                        LabeledContent(line.label) {
                            Text(line.value).foregroundStyle(line.warn ? .red : .secondary)
                        }
                    }
                } else if lines != nil {
                    Text("Your server shows its health to its operators only. If you run it, make this phone's account one of them with this command on the server:")
                    if let command = model.app.operatorCommand() {
                        Text(command).font(.footnote.monospaced()).textSelection(.enabled)
                        Button(copied ? "Copied" : "Copy the command") {
                            UIPasteboard.general.string = command
                            copied = true
                        }
                    }
                }
                Button("Ask again") { ask() }.disabled(asking)
            } header: {
                Text("Health")
            } footer: {
                if let lines, !lines.isEmpty {
                    Text("The kinfold status command on the server tells more.")
                }
            }
        }
        .navigationTitle("Your server")
        .onAppear { ask() }
    }

    private func ask() {
        asking = true
        problem = nil
        model.app.serverHealth { found, error in
            asking = false
            lines = found
            problem = found == nil ? (error ?? "no answer.") : nil
        }
    }
}

/** A step that takes someone or something out of the family, shown for a yes first. */
private struct FamilyConfirm {
    let title: String
    let text: String
    let action: String
    /** The reason the passcode check gives, for a step that needs one. */
    var check: String? = nil
    /** What follows once it has worked. */
    var afterwards: (() -> Void)? = nil
    let run: (@escaping (String?) -> Void) -> Void
}

/**
 * Who is in the family (PROTOCOL.md §6.4): everyone with their role, and for admins, making someone
 * an admin or not and removing them; this person's devices, with a lost one to remove; and leaving.
 * Every removal hands the family a new key the removed device never gets.
 */
struct FamilyView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var confirm: FamilyConfirm?
    @State private var busy = false
    @State private var failed: String?
    @State private var kit: String?
    @State private var offerNewKey = false
    @State private var placing: MyInstall?
    @State private var comparing: Comparing?

    var body: some View {
        let state = model.family
        let people = state?.people ?? []
        let installs = state?.presence.mine ?? []
        let admin = people.first { $0.isMe }?.admin == true
        let devices = state?.myDevices ?? []
        let spare = devices.contains { !$0.thisPhone && !$0.leaving && ($0.kind.isPhoneOrTablet || $0.kind.name == "RECOVERY") }
        let hasKit = devices.contains { $0.kind.name == "RECOVERY" }
        let kitLeft = state?.kitLeft
        let kitText = kitLeft.map { KitWords.shared.left(kit: $0) } ?? (state?.kitOld == true ? KitWords.shared.OLD : hasKit
            ? "You have a recovery kit. If you've lost the paper, make a new one: the old one then stops working."
            : "A printed kit gets you back into your account on a new phone if you lose all of yours. Anyone who has it can add a phone to your account, and the family would be told.")
        // §10.4, §16.7: where the family requires post-quantum encryption, or every device in it uses it, a kit can add only a phone that can.
        let kitRule = state.flatMap { PostQuantumWords.shared.kitRule(f: $0) }.map { " " + $0 } ?? ""
        Form {
            if let failed {
                Section { Text(failed).foregroundStyle(.red) }
            }
            // §6.4: a family whose only admin has one phone and no recovery kit can be locked out for good.
            if admin && people.count > 1 && people.filter({ $0.admin }).count == 1 && !spare {
                Section {
                    Text("You're the family's only admin, on this one phone. If you lose it, nobody can remove it, invite anyone or make another admin. Make another adult an admin, add a second phone or tablet, or make a recovery kit.")
                        .foregroundStyle(.red)
                }
            }
            // §10.4, §16.7: where the family requires post-quantum encryption, or every device in it uses it, a recovery kit can't add a phone that can't.
            if let state, let warning = PostQuantumWords.shared.lockout(f: state) {
                Section {
                    Text(warning)
                        .foregroundStyle(.red)
                }
            }
            Section {
                ForEach(Array(people.enumerated()), id: \.offset) { _, p in
                    VStack(alignment: .leading, spacing: 6) {
                        Text((p.name ?? "Someone") + (p.isMe ? " (you)" : "")).font(.headline)
                        Text(Self.roles(p)).font(.caption).foregroundStyle(.secondary)
                        if !p.isMe {
                            Button(SafetyCodeWords.shared.SHOW) { comparing = Comparing(person: p) }
                                .buttonStyle(.borderless)
                        }
                        if admin && !p.isMe {
                            HStack(spacing: 16) {
                                // Apps offer admin only for adults (§6.4); a teen's guardians manage them in Rules.
                                if p.teen == nil {
                                    Button(p.admin ? "Not an admin" : "Make admin") {
                                        go { model.app.setAdmin(account: p.accountId, admin: !p.admin, done: $0) }
                                    }
                                }
                                Button("Remove", role: .destructive) {
                                    let name = p.name ?? "Someone"
                                    confirm = FamilyConfirm(
                                        title: "Remove \(name)?",
                                        text: "\(name)'s devices leave the family at once. They stop seeing where everyone is, and the family stops seeing them. Everyone else gets a new family key that their devices never get. To come back, they need a new invite.",
                                        action: "Remove",
                                        run: { model.app.removePerson(account: p.accountId, done: $0) }
                                    )
                                }
                            }
                            .buttonStyle(.borderless)
                            .disabled(busy)
                        }
                    }
                }
            } header: {
                Text("People")
            } footer: {
                if !admin { Text("Only admins can make someone an admin or remove them.") }
            }
            Section {
                ForEach(Array(devices.enumerated()), id: \.offset) { _, d in
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text((d.label ?? Self.deviceName(d.kind.name)) + (d.thisPhone ? " · this one" : ""))
                            if let leaving = KeyWords.shared.leaving(d: d) {
                                Text(leaving)
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                            // A Home Assistant install: the place it hears about (§8.2).
                            if let install = installs.first(where: { $0.installId == d.id }) {
                                Text(install.keyRanOut
                                    ? "Its key ran out over a month ago, so it has stopped. Remove it, then add it again."
                                    : install.place.map { "At \($0)" } ?? "Choose where it is, so the family can be asked")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if !install.keyRanOut {
                                    Button(install.place == nil ? "Choose where it is" : "Change where it is") { placing = install }
                                        .buttonStyle(.borderless)
                                        .disabled(busy)
                                }
                            }
                        }
                        Spacer()
                        if !d.thisPhone {
                            Button("Remove", role: .destructive) {
                                if d.kind.name == "HOME_ASSISTANT" {
                                    confirm = FamilyConfirm(
                                        title: "Remove Home Assistant?",
                                        text: "It stops hearing whether anyone is home, at once. It never had the family's key, so nothing else changes. To use it again, add it from here.",
                                        action: "Remove",
                                        run: { model.app.removeDevice(deviceId: d.id, done: $0) }
                                    )
                                } else if d.kind.name == "RECOVERY" {
                                    confirm = FamilyConfirm(
                                        title: "Remove your recovery kit?",
                                        text: "The kit you printed stops working. You can make a new one at any time.",
                                        action: "Remove",
                                        check: "Remove your recovery kit",
                                        run: { model.app.removeRecoveryKit(done: $0) }
                                    )
                                } else {
                                    // §4.1: after a phone or tablet is removed as lost, the person is offered a new identity key.
                                    confirm = FamilyConfirm(
                                        title: "Remove \(d.label ?? Self.deviceName(d.kind.name).lowercased())?",
                                        text: "It stops seeing the family at once, and the family gets a new key it never gets. Do this for a phone you've lost or given away. To use it again later, reinstall Kinfold on it and add it from here.",
                                        action: "Remove",
                                        afterwards: d.kind.isPhoneOrTablet ? { offerNewKey = true } : nil,
                                        run: { model.app.removeDevice(deviceId: d.id, done: $0) }
                                    )
                                }
                            }
                            .buttonStyle(.borderless)
                            .disabled(busy)
                        }
                    }
                }
                NavigationLink("Add a phone or tablet") { AddDeviceView() }
                    .disabled(busy)
                if state?.webDevices == true {
                    NavigationLink("Add a web browser") { AddWebView() }
                        .disabled(busy)
                }
                if state?.homeAssistant == true && state?.serverTakesHomeAssistant == true {
                    NavigationLink("Add Home Assistant") { AddWebView(homeAssistant: true) }
                        .disabled(busy)
                }
                Button("Replace your account's key") { offerNewKey = true }
                    .disabled(busy)
            } header: {
                Text("Your devices")
            } footer: {
                Text("Lost a phone? Remove it here from another of your devices, so it can no longer see the family. Then replace your account's key, which the lost phone still knows.")
            }
            Section {
                if admin {
                    Toggle("Let people add a web browser as one of their devices", isOn: Binding(
                        get: { state?.webDevices == true },
                        set: { on in go { model.app.allowWebDevices(allow: on, done: $0) } }
                    ))
                    .disabled(busy)
                } else {
                    Text(state?.webDevices == true
                        ? "The family's admins allow web browsers: you can add one in Your devices, above."
                        : "The family's admins haven't allowed web browsers.")
                }
            } header: {
                Text("Web browsers")
            } footer: {
                if admin {
                    Text("A browser added to someone's account sees the family's map, places and drives on a computer, through your server's web companion. It can't change the family. Everyone is told when this changes and whenever someone adds a browser. Turning it off adds no more, and leaves those already added.")
                }
            }
            Section {
                if admin {
                    Toggle("Let people add Home Assistant", isOn: Binding(
                        get: { state?.homeAssistant == true },
                        set: { on in go { model.app.allowHomeAssistant(allow: on, done: $0) } }
                    ))
                    // §4.7: not until everyone's devices know installs, and the server takes them.
                    .disabled(busy || (state?.homeAssistant != true && (!(state?.homeAssistantWaitsFor ?? []).isEmpty || state?.serverTakesHomeAssistant != true)))
                    if state?.homeAssistant != true {
                        if state?.serverTakesHomeAssistant != true {
                            Text("Your server doesn't take Home Assistant yet. Whoever runs it can turn that on.")
                                .font(.caption)
                        } else if let waiting = state?.homeAssistantWaitsFor, !waiting.isEmpty {
                            Text("Waiting for \(Self.names(waiting)) to update Kinfold on every phone, tablet and browser they use.")
                                .font(.caption)
                        }
                    }
                } else {
                    Text(state?.homeAssistant == true
                        ? "The family's admins allow Home Assistant: you can add yours in Your devices, above. It hears only whether each person who says yes is at one place."
                        : "The family's admins haven't allowed Home Assistant.")
                }
            } header: {
                Text("Home Assistant")
            } footer: {
                if admin {
                    Text("Home Assistant can turn on the lights when someone gets home. Added to someone's account, it hears only whether each person who says yes is at one place, the one its owner chooses, and their name. It never sees where anyone is, or anything else the family shares. Everyone is told when this changes and whenever someone adds one. Turning it off adds no more.")
                }
            }
            // §4.4 and §16.7: where this phone and the family stand. Nothing to choose: it is on wherever it can be.
            Section {
                if let pq = state?.postQuantum {
                    LabeledContent("This phone", value: PostQuantumWords.shared.status(pq: pq))
                    Text(PostQuantumWords.shared.explain(pq: pq))
                        .font(.caption)
                        .foregroundStyle(pq == PostQuantum.lost ? Color.red : Color.secondary)
                }
                if let state {
                    Text(PostQuantumWords.shared.family(
                        f: state,
                        openUntil: state.olderDevicesUntil.map { LinksView.until($0.int64Value) }
                    ))
                        .font(.caption)
                }
                // §16.7: so that someone who isn't an admin can add a device that can't use it.
                if admin && state?.requiresPostQuantum == true {
                    Button(PostQuantumWords.shared.LET_IN) {
                        confirm = FamilyConfirm(
                            title: PostQuantumWords.shared.LET_IN_TITLE,
                            text: PostQuantumWords.shared.LET_IN_TEXT,
                            action: PostQuantumWords.shared.LET_IN_ACTION,
                            run: { model.app.letOlderDevicesIn(done: $0) }
                        )
                    }
                    .disabled(busy)
                }
                // §16.7: an admin may end that day early, once every device can use it again.
                if state?.canRequireNow == true {
                    Button(PostQuantumWords.shared.REQUIRE_NOW) {
                        go { model.app.requirePostQuantumNow(done: $0) }
                    }
                    .disabled(busy)
                }
            } header: {
                Text(PostQuantumWords.shared.TITLE)
            }
            Section {
                if kitLeft == .unseen {
                    Button(KitWords.shared.HAVE_IT) { model.app.kitDone() }
                        .disabled(busy)
                }
                Button(hasKit ? "Make a new recovery kit" : "Make a recovery kit") { makeKit() }
                    .disabled(busy)
            } header: {
                Text("Recovery kit")
            } footer: {
                Text(kitText + kitRule)
            }
            Section("Leaving") {
                if state?.teen != nil {
                    Text("To leave the family, talk to your guardians.")
                } else if state?.canLeave == false {
                    Text("You're the only admin. Make someone else an admin before you leave.")
                } else {
                    Button("Leave the family", role: .destructive) {
                        confirm = FamilyConfirm(
                            title: "Leave the family?",
                            text: "This phone forgets the family, and so do your other devices. To come back, you need a new invite.",
                            action: "Leave",
                            run: { model.app.leaveFamily(done: $0) }
                        )
                    }
                    .disabled(busy)
                }
            }
        }
        .navigationTitle("Your family")
        // Left, or removed from elsewhere: nothing more to show here.
        .onChange(of: model.family?.circleId == nil) { _, gone in
            if gone { dismiss() }
        }
        .sheet(item: $comparing) { SafetyCodeSheet(person: $0.person).closesForNotification() }
        // Not closed by a tapped notification: the kit can't be shown again.
        .sheet(isPresented: Binding(get: { kit != nil }, set: { if !$0 { kit = nil } })) {
            if let kit {
                RecoveryKitView(kit: kit, note: model.family.flatMap { PostQuantumWords.shared.kitNote(f: $0) }) {
                    model.app.kitDone()
                    self.kit = nil
                }
            }
        }
        .alert(
            confirm?.title ?? "",
            isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }),
            presenting: confirm
        ) { c in
            Button(c.action, role: .destructive) {
                if let check = c.check {
                    passed(check) { go(c.run, then: c.afterwards) }
                } else {
                    go(c.run, then: c.afterwards)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { c in
            Text(c.text)
        }
        .confirmationDialog(
            "Where is Home Assistant?",
            isPresented: Binding(get: { placing != nil }, set: { if !$0 { placing = nil } }),
            titleVisibility: .visible,
            presenting: placing
        ) { install in
            ForEach(Array((state?.places ?? []).enumerated()), id: \.offset) { _, place in
                Button(place.name) {
                    go { model.app.setInstallPlace(installId: install.installId, placeId: place.id, done: $0) }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text((state?.places ?? []).isEmpty
                ? "Add the place first, in Places. Then choose it here."
                : "It hears whether each person who says yes is at this place. Everyone in the family is asked again when you change it.")
        }
        .alert("Replace your account's key?", isPresented: $offerNewKey) {
            // A device on its way out that is still in the family would get the new key.
            if state.flatMap({ KeyWords.shared.waits(f: $0) }) == nil {
                Button("Replace the key") {
                    // The key's vault asks for the passcode, Face ID or Touch ID itself.
                    if hasLock() { go { model.app.rotateIdentity(done: $0) } }
                }
                Button("Not now", role: .cancel) {}
            } else {
                Button("Close", role: .cancel) {}
            }
        } message: {
            Text(newKeyText(state, hasKit: hasKit))
        }
    }

    /** The phone's passcode, Face ID or Touch ID, for a step that touches the account's keys (§10.4); then [then]. */
    private func passed(_ reason: String, then: @escaping () -> Void) {
        Presence.check(reason) { result in
            switch result {
            case .passed: then()
            case .cancelled: break
            case .noLock: failed = Presence.noLockText
            }
        }
    }

    /** Whether the phone has a passcode, which a step with the account's key needs; says so if not. */
    private func hasLock() -> Bool {
        if Presence.hasLock() { return true }
        failed = Presence.noLockText
        return false
    }

    private func makeKit() {
        // The key's vault asks for the passcode, Face ID or Touch ID itself.
        guard hasLock() else { return }
        busy = true
        failed = nil
        model.app.makeRecoveryKit { code, error in
            DispatchQueue.main.async {
                busy = false
                // Empty: the check was cancelled, and nothing happened.
                failed = error?.isEmpty == true ? nil : error
                kit = code
            }
        }
    }

    /** Runs [call], which reports null or why it didn't work, and shows the outcome; [then] follows if it worked. */
    private func go(_ call: (@escaping (String?) -> Void) -> Void, then: (() -> Void)? = nil) {
        busy = true
        failed = nil
        call { error in
            DispatchQueue.main.async {
                busy = false
                // Empty: the check for the account's key was cancelled, and nothing happened.
                failed = error?.isEmpty == true ? nil : error
                if error == nil { then?() }
            }
        }
    }

    /** "Alex", "Alex and Sam", "Alex, Sam and Maya". */
    private static func names(_ list: [String]) -> String {
        guard let last = list.last else { return "" }
        return list.count == 1 ? last : list.dropLast().joined(separator: ", ") + " and " + last
    }

    private static func roles(_ p: Person) -> String {
        var parts: [String] = []
        if p.admin { parts.append("Admin") }
        if p.teen != nil { parts.append("Teen") }
        parts.append(p.devices == 1 ? "1 device" : "\(p.devices) devices")
        return parts.joined(separator: " · ")
    }

    private static func deviceName(_ kind: String) -> String {
        switch kind {
        case "PHONE": return "A phone"
        case "TABLET": return "A tablet"
        case "WEB": return "A web browser"
        case "HOME_ASSISTANT": return "Home Assistant"
        case "RECOVERY": return "A recovery kit"
        default: return "A device"
        }
    }
}
