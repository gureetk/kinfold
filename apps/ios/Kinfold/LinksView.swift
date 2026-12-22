// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// Share links (PROTOCOL.md §12, API.md §11): a link for someone without Kinfold, who sees where the person
// is on a web page until it ends.

import KinfoldCore
import SwiftUI
import UIKit

/**
 * Making a share link, and the open ones with how often each was opened. The screen says what a
 * link trusts before one is made, as the spec requires.
 */
struct LinksView: View {
    @EnvironmentObject private var model: Model
    @State private var hours = 1
    @State private var busy = false
    @State private var problem: String?
    @State private var shareUrl: URL?
    @State private var ending: SharedLink?

    /** The most links a phone has open at once (API.md §11, the core's Shares.MAX_OPEN). */
    static let maxOpen = 5

    var body: some View {
        // A link that ran out goes from the list by itself.
        Ticking { now in list(now) }
            .navigationTitle("Share by Link")
            .onAppear { model.refreshLinks() }
            .sheet(isPresented: Binding(get: { shareUrl != nil }, set: { if !$0 { shareUrl = nil } })) {
                if let shareUrl {
                    ActivitySheet(items: [shareUrl])
                        .presentationDetents([.medium, .large])
                        .closesForNotification()
                }
            }
            .confirmationDialog(
                "End this link?",
                isPresented: Binding(get: { ending != nil }, set: { if !$0 { ending = nil } }),
                titleVisibility: .visible
            ) {
                Button("End It", role: .destructive) {
                    if let link = ending {
                        model.endLink(link) { end in problem = LinkWords.shared.ended(end: end) }
                    }
                    ending = nil
                }
                Button("Keep It", role: .cancel) { ending = nil }
            } message: {
                Text("Whoever has it sees that it has ended, and no longer sees where you are.")
            }
    }

    private func list(_ now: Int64) -> some View {
        let state = model.family
        let links = LinksView.open(state, now: now)
        return List {
            Section {
                Text("Send a link to someone without Kinfold, such as a friend who is picking you up. They see where you are on a web page until the link ends, or until you end it.")
                Text("The link shows what your family sees: your exact location, or only the area you're in while you share approximately. While you've paused, or while Kinfold isn't sharing, it shows where you were last.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Section {
                Text("Everywhere else, Kinfold keeps your location from your family's server. A link is the one exception: the page that shows it comes from the server, so whoever runs the server could change the page to read your location, and the map on it tells the server roughly where you are. Make links only if you trust the people who run it.")
                    .font(.subheadline)
            } header: {
                Text("A Link Trusts Your Server")
            }
            if let notes = state?.linkNotes, !notes.isEmpty {
                Section {
                    ForEach(notes, id: \.self) { Text($0).foregroundStyle(.red) }
                }
            }
            Section {
                Picker("How Long It Lasts", selection: $hours) {
                    Text("1 Hour").tag(1)
                    Text("4 Hours").tag(4)
                    Text("8 Hours").tag(8)
                    Text("24 Hours").tag(24)
                }
                .pickerStyle(.inline)
                .labelsHidden()
                .disabled(busy)
                Button {
                    make()
                } label: {
                    Text(busy ? "Making a Link…" : "Make a Link and Share It")
                }
                .disabled(busy || links.count >= Self.maxOpen)
                if links.count >= Self.maxOpen {
                    Text("You have \(Self.maxOpen) links open. End one to make another.").font(.footnote)
                }
                if let problem {
                    Text(problem).foregroundStyle(.red)
                }
                if state?.precision.wire == "paused" {
                    Text("You've paused sharing, so a new link won't show where you are until you share again.").foregroundStyle(.red)
                } else if !model.sharingOn {
                    Text("Kinfold isn't sharing your location, so a link would show where you are now and not where you go.").foregroundStyle(.red)
                }
            } header: {
                Text("How Long It Lasts")
            }
            if !links.isEmpty {
                Section {
                    ForEach(Array(links.reversed()), id: \.url) { link in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Until \(LinksView.until(link.expiresAt))").font(.headline)
                            Text(LinksView.views(link, now)).font(.subheadline)
                            Text("Made at \(Shared.timeOfDay(link.createdAt))").font(.caption).foregroundStyle(.secondary)
                            HStack {
                                Button {
                                    shareUrl = URL(string: link.url)
                                } label: {
                                    Label("Share Again", systemImage: "square.and.arrow.up")
                                }
                                Spacer()
                                Button("End", role: .destructive) { ending = link }
                            }
                            .buttonStyle(.borderless)
                            .padding(.top, 4)
                        }
                    }
                } header: {
                    Text("Open Links")
                }
            }
        }
    }

    private func make() {
        busy = true
        problem = nil
        model.createLink(hours: hours) { link in
            busy = false
            if let link {
                shareUrl = URL(string: link.url)
            } else {
                problem = "Couldn't make a link. Check your connection and try again."
            }
        }
    }

    /** The links that haven't ended by [now], trusted time like the links' own, oldest first. */
    static func open(_ state: FamilyState?, now: Int64) -> [SharedLink] {
        (state?.links ?? []).filter { $0.expiresAt > now }
    }

    /**
     * "6:30 PM" today, "tomorrow, 6:30 PM" tomorrow, and for a later day its date as the phone
     * writes it, such as "Dec 9, 2026, 6:30 PM": "tomorrow" only for tomorrow. Also for the end of
     * the day that older devices are let in (§16.7), which is a day away, or more if the clocks differ.
     */
    static func until(_ ms: Int64) -> String {
        let date = Date(timeIntervalSince1970: Double(ms) / 1000)
        let time = Shared.timeOfDay(ms)
        if Calendar.current.isDateInToday(date) { return time }
        if Calendar.current.isDateInTomorrow(date) { return "tomorrow, " + time }
        return date.formatted(date: .abbreviated, time: .omitted) + ", " + time
    }

    private static func views(_ link: SharedLink, _ now: Int64) -> String {
        let last = link.lastViewAt > 0 ? Safety.ago(link.lastViewAt, now: now) : nil
        switch link.views {
        case 0: return "Not opened yet"
        case 1: return "Opened once" + (last.map { ", \($0)" } ?? "")
        default: return "Opened \(link.views) times" + (last.map { ", last \($0)" } ?? "")
        }
    }
}

/** A line about the open links on the home screen, which opens the links screen. */
struct LinksBanner: View {
    @EnvironmentObject private var model: Model
    let state: FamilyState
    let onTap: () -> Void

    var body: some View {
        Ticking { now in banner(LinksView.open(state, now: now)) }
    }

    @ViewBuilder private func banner(_ links: [SharedLink]) -> some View {
        if let last = links.map(\.expiresAt).max() {
            Button(action: onTap) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(links.count == 1 ? "Your location is shared by a link" : "Your location is shared by \(links.count) links").font(.headline)
                    Text("Until \(LinksView.until(last)). Tap to see who opened it, or to end it.").font(.subheadline)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(Brand.tangerine.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
            }
            .buttonStyle(.plain)
        }
    }
}

/** The system's share sheet, for a link's address. */
struct ActivitySheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
