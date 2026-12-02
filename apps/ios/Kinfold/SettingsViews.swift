// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What the person chooses, who asked for live updates, the log to send when sharing misbehaves, and
// the family's server: whether this phone reaches it, and its health for the server's operators.

import KinfoldCore
import SwiftUI
import UIKit

struct SettingsView: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @State private var name = ""

    private var current: FamilyState { model.family ?? state }

    var body: some View {
        Form {
            Section("Your name") {
                TextField("Your name", text: $name)
                Button("Save") { model.app.setMyName(name: name.trimmed) }
                    .disabled(name.trimmed.isEmpty || name.trimmed == current.myName)
            }
            PrecisionSection(state: current)
            HistorySection(state: current)
            Section {
                Toggle("Share my location", isOn: Binding(
                    get: { model.sharing() },
                    set: { $0 ? model.startSharing(why: "turned on in settings") : model.stopSharing() }
                ))
                Toggle("Tell the family if my phone goes quiet", isOn: Binding(
                    get: { model.watchConsent() == 1 },
                    set: { model.app.setWatchConsent(on: $0) }
                ))
            } footer: {
                Text("After an hour without an update, your server tells the other adults. Turning it off ends every watch on this phone at once.")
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
                LabeledContent("Location", value: Model.describe(model.authorization))
                LabeledContent("Sharing mode", value: model.app.mode)
            }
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
