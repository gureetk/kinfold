// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// Safe walks (plan Phase 3, PROTOCOL.md §8.2): the person tells the family where they are going
// and by when, and their phone shares exactly until they say they are there; if they don't by
// then, it asks them, shares live, and the family's phones alert. Below, the walks of others that
// this phone follows. (The core's own WalkView is the data; this is the screen.)

import KinfoldCore
import SwiftUI

struct SafeWalkView: View {
    @EnvironmentObject private var model: Model
    @State private var minutes: Int32 = 20
    @State private var place: Place?
    @State private var note = ""
    @State private var busy = false
    @State private var failed: String?

    private static let lengths: [Int32] = [10, 15, 20, 30, 45, 60, 90]

    /** The core's Walks.MAX_NOTE. */
    private static let maxNote = 140

    var body: some View {
        Form {
            if let state = model.family {
                if let mine = state.myWalk {
                    Section {
                        Text(mine.late ? "Your walk was due to end at \(Shared.timeOfDay(mine.untilMs))" : "You're on a safe walk" + (mine.placeName.map { " to \($0)" } ?? ""))
                            .font(.headline)
                        Text(mine.late
                            ? "Your family sees where you are, live, and their phones have alerted them. Say you're there, or ask for more time."
                            : "Your family's phones expect you by \(Shared.timeOfDay(mine.untilMs)), and alert them if you haven't said you're there. Your phone shares exactly until then.")
                        Button("I'm there") {
                            busy = true
                            model.app.endWalk { ok in
                                busy = false
                                if !ok.boolValue { failed = "Your walk ended here; your family will be told once the phone reaches your server." }
                            }
                        }
                        .disabled(busy)
                        Button("10 more minutes") { extend(10) }.disabled(busy)
                        Button("30 more minutes") { extend(30) }.disabled(busy)
                    }
                } else {
                    Section {
                        Picker("How long", selection: $minutes) {
                            ForEach(Self.lengths, id: \.self) { Text("\($0) min").tag($0) }
                        }
                        if !state.places.isEmpty {
                            Picker("Where to", selection: $place) {
                                Text("Not a family place").tag(Place?.none)
                                ForEach(state.places, id: \.id) { p in Text(p.name).tag(Optional(p)) }
                            }
                        }
                        TextField("A note for your family (optional)", text: $note)
                            .onChange(of: note) { _, new in
                                if new.count > Self.maxNote { note = String(new.prefix(Self.maxNote)) }
                            }
                    } footer: {
                        Text("Tell your family where you're going and by when. Your phone shares exactly until you say you're there. If you haven't by then, it asks you, and your family's phones alert them.")
                    }
                    Section {
                        if state.precision != Precision.exact {
                            Text("You share \(state.precision == Precision.paused ? "nothing" : "approximately") now. During the walk your phone shares exactly, then goes back.")
                        }
                        if !state.walkUnfollowed.isEmpty {
                            Text(state.walkUnfollowed.joined(separator: ", ") + (state.walkUnfollowed.count == 1 ? "'s phone doesn't" : "'s phones don't") + " follow safe walks yet, so won't alert if you're late. Updating Kinfold there fixes it.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if !model.sharingOn {
                            Text("Sharing is off on this phone. Turn it on first.").foregroundStyle(.red)
                        }
                        Button("Start a \(minutes)-minute walk") { start() }
                            .disabled(busy || !model.sharingOn)
                    }
                }
                if !state.walks.isEmpty {
                    Section("Your family's walks") {
                        ForEach(state.walks, id: \.self) { WalkRow(walk: $0) }
                    }
                }
            }
        }
        .navigationTitle("Safe walk")
        .alert(failed ?? "", isPresented: Binding(get: { failed != nil }, set: { if !$0 { failed = nil } })) {
            Button("OK") {}
        }
    }

    private func start() {
        busy = true
        let trimmed = note.trimmingCharacters(in: .whitespacesAndNewlines)
        model.app.startWalk(forMin: minutes, place: place?.id, note: trimmed.isEmpty ? nil : trimmed) { ok in
            busy = false
            if !ok.boolValue { failed = "Your family wasn't told. Check your connection and try again." }
        }
    }

    private func extend(_ more: Int32) {
        busy = true
        model.app.extendWalk(byMin: more) { ok in
            busy = false
            if !ok.boolValue { failed = "Your family wasn't told. Check your connection and try again." }
        }
    }
}

/** On the home screen: the person's own walk, and each walk of the family's this phone follows. */
struct WalkBanners: View {
    let state: FamilyState
    let onTap: () -> Void

    var body: some View {
        if let mine = state.myWalk {
            Button(action: onTap) { WalkRow(walk: mine) }.buttonStyle(.plain)
        }
        ForEach(state.walks, id: \.self) { w in
            Button(action: onTap) { WalkRow(walk: w) }.buttonStyle(.plain)
        }
    }
}

private struct WalkRow: View {
    let walk: WalkView

    var body: some View {
        let to = walk.placeName.map { " to \($0)" } ?? ""
        VStack(alignment: .leading, spacing: 4) {
            Text(walk.mine ? (walk.late ? "Are you there?" : "You're on a safe walk\(to)") : (walk.late ? "\(walk.name) isn't there yet" : "\(walk.name) is on a safe walk\(to)"))
                .font(.headline)
            Text((walk.late ? "Due at " : "Expected by ") + Shared.timeOfDay(walk.untilMs) + (walk.note.map { " · \"\($0)\"" } ?? ""))
                .font(.subheadline)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(walk.late ? Color.red.opacity(0.15) : Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 12))
    }
}
