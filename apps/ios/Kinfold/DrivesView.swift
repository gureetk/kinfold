// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// Drives (plan Phase 3): this person's own, found by the phone, and those the family shared with
// them, each person's last week summed up. An adult chooses here whether their reports go to the
// family, and with phone use or without; a teen reads who sees theirs. One of the person's own
// drives can be marked as one they rode in, or deleted from the phone.

import KinfoldCore
import SwiftUI

struct DrivesView: View {
    @EnvironmentObject private var model: Model
    @State private var open: DriveCard?
    @StateObject private var change = Act()
    /** An alert: the list is long, and the drive may be far from its top. */
    @State private var notChanged = false
    @StateObject private var sharingAct = Act()
    @StateObject private var crash = Act()

    var body: some View {
        Form {
            if let state = model.family {
                let sharing = state.driveSharing
                Section {
                    if state.driving {
                        Text("A drive is under way.").font(.headline)
                    }
                    if sharing.canChoose {
                        Toggle(isOn: Binding(
                            get: { sharing.share },
                            set: { on in sharingAct.run { model.app.setDriveSharing(share: on, phone: sharing.sharePhone, done: $0) } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Share your drive reports with the family")
                                Text("Only drives you share exactly from start to end are reported. Your server sees that a report was sent, not what it says.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .disabled(sharingAct.busy)
                        Toggle(isOn: Binding(
                            get: { sharing.sharePhone },
                            set: { on in sharingAct.run { model.app.setDriveSharing(share: sharing.share, phone: on, done: $0) } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Include phone use")
                                Text("How long your phone was unlocked while moving. iPhones say so only when they have a passcode.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .disabled(!sharing.share || sharingAct.busy)
                        Failed(act: sharingAct)
                    } else if let note = sharing.teenNote {
                        Text(note)
                    }
                } footer: {
                    Text("Kinfold notices a drive from how fast your phone moves, and keeps it on this phone as long as your history. It counts the distance, the time, the top speed held for 30 seconds, hard braking and quick starts, and how long the phone was unlocked while moving.")
                }
                Section {
                    Toggle("Crash detection", isOn: Binding(
                        get: { state.crashDetection },
                        set: { on in crash.run { model.app.setCrashDetection(on: on, done: $0) } }
                    ))
                    .disabled(crash.busy)
                    Failed(act: crash)
                } footer: {
                    Text("During a drive, if your phone feels a hard impact and the car then stops, it asks whether you're OK. Unless you answer within 30 seconds, your family gets an SOS saying you may have been in a crash. It's new and hasn't been tried in a car yet, so it may miss a crash or ask after a bump. It never calls emergency services.")
                }
                if state.drives.isEmpty {
                    Section {
                        Text("No drives yet.").foregroundStyle(.secondary)
                    }
                }
                ForEach(Self.groups(state.drives), id: \.self) { cards in
                    let first = cards[0]
                    Section {
                        ForEach(cards, id: \.self) { d in
                            if d.mine {
                                Button {
                                    open = d
                                } label: {
                                    DriveRow(card: d, units: state.units)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            } else {
                                DriveRow(card: d, units: state.units)
                            }
                        }
                    } header: {
                        Text(first.mine ? "Your drives" : "\(first.name)'s drives")
                    } footer: {
                        if let week = model.app.driveWeek(cards: cards, account: first.account) {
                            Text(week)
                        }
                    }
                }
            }
        }
        .navigationTitle("Drives")
        .confirmationDialog(
            open?.title ?? "",
            isPresented: Binding(get: { open != nil }, set: { if !$0 { open = nil } }),
            titleVisibility: .visible,
            presenting: open
        ) { d in
            Button(d.passenger ? "I was driving" : "I was a passenger") {
                change.run { model.app.setPassenger(startMs: d.startMs, passenger: !d.passenger, done: $0) }
            }
            Button("Delete from this phone", role: .destructive) {
                change.run { model.app.deleteDrive(startMs: d.startMs, done: $0) }
            }
        } message: { d in
            Text(d.sent
                ? "This drive's report went to the family. Marking it sends it again, saying so; deleting it here leaves theirs."
                : "This drive stayed on this phone.")
        }
        .alert("Couldn't change the drive", isPresented: $notChanged) {
            Button("OK") {}
        } message: {
            Text(change.failed ?? "")
        }
        .onChange(of: change.failed) { _, words in notChanged = words != nil }
    }

    /** Each person's drives together: this person's own first, then the others' by name. */
    private static func groups(_ drives: [DriveCard]) -> [[DriveCard]] {
        var order: [Bytes] = []
        var by: [Bytes: [DriveCard]] = [:]
        for d in drives {
            if by[d.account] == nil { order.append(d.account) }
            by[d.account, default: []].append(d)
        }
        return order.compactMap { by[$0] }.sorted { a, b in
            if a[0].mine != b[0].mine { return a[0].mine }
            return a[0].name < b[0].name
        }
    }
}

private struct DriveRow: View {
    let card: DriveCard
    let units: Units

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(card.title).font(.subheadline.weight(.semibold))
            Text(SettingsView.when(card.startMs) + (card.passenger ? " · as a passenger" : ""))
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(card.summary(units: units))
            Text(card.events).font(.caption).foregroundStyle(.secondary)
            if card.mine && card.sent {
                Text("Shared with the family").font(.caption2).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
