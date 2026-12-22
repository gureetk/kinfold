// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The family: the map, each person, inviting someone, and the map of the area.

import Combine
import KinfoldCore
import SwiftUI

struct HomeView: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var maps: Maps
    @State private var inviting = false
    @State private var showMaps = false
    @State private var showSettings = false
    @State private var showSos = false
    @State private var showLinks = false
    @State private var historyOf: Person?
    @State private var checkingIn = false
    @State private var showServer = false
    @State private var askingPause = false
    @State private var rulesOf: Person?
    @State private var showPlaces = false
    @State private var placing: PlaceEdit?
    @State private var presenceWithName = true
    @StateObject private var presence = Act()
    @StateObject private var watching = Act()

    /** The family as it is now; [state] only until the model has one. */
    private var current: FamilyState { model.family ?? state }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                ZStack(alignment: .bottomTrailing) {
                    Ticking { now in
                        FamilyMap(
                            people: current.people,
                            region: maps.file,
                            version: maps.version,
                            now: now,
                            places: current.places,
                            onLongPress: current.circleId == nil ? nil : { lat, lon in placing = PlaceEdit(place: nil, latE7: lat, lonE7: lon) },
                            log: { event, keys, values in model.app.log(event: event, keys: keys, values: values) }
                        )
                    }
                    VStack(alignment: .trailing, spacing: 8) {
                        // Plan §17: small rounded Check In and SOS buttons on the map.
                        HStack(spacing: 8) {
                            Button("Check In") { checkingIn = true }
                                .tint(Brand.accent)
                            Button("SOS") { showSos = true }
                                .tint(.red)
                        }
                        .prominentButton()
                        .buttonBorderShape(.capsule)
                        .fontWeight(.semibold)
                        .padding(.horizontal, 12)
                        Text(maps.file == nil ? "Made with Natural Earth" : "© OpenStreetMap contributors · Natural Earth")
                            .font(.caption2)
                            .padding(4)
                            .background(.white.opacity(0.7))
                    }
                }
                .frame(maxHeight: .infinity)
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        ForkBanner(state: current)
                        SosBanners(state: current) { showSos = true }
                        WalkBanners(state: current) { model.showWalk = true }
                        ReachBanner { showServer = true }
                        PauseAsksCards(state: current)
                        TeenCard(state: current, onAsk: { askingPause = true }, onRules: { rulesOf = current.people.first { $0.isMe } })
                        LinksBanner(state: current) { showLinks = true }
                        if let left = current.kitLeft {
                            Card {
                                Text(KitWords.shared.LEFT_TITLE).font(.headline)
                                Text(KitWords.shared.left(kit: left)).font(.subheadline)
                                Button(AlertWords.shared.OPEN_FAMILY) { model.showFamily = true }
                            }
                        }
                        cards
                        ForEach(current.people, id: \.accountId) { p in
                            PersonRow(person: p) { rulesOf = p }
                                .contentShape(Rectangle())
                                .onTapGesture { historyOf = p }
                                .accessibilityAddTraits(.isButton)
                                .accessibilityHint("Shows their history.")
                                .accessibilityAction(named: "Show the history") { historyOf = p }
                        }
                    }
                    .padding()
                }
                .frame(maxHeight: 360)
            }
            .navigationTitle(current.circleName ?? "Family")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        inviting = true
                    } label: {
                        Label("Invite", systemImage: "person.badge.plus")
                    }
                }
                if current.circleId != nil {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            model.showChat = true
                        } label: {
                            Image(systemName: current.chatUnread > 0 ? "bubble.left.and.bubble.right.fill" : "bubble.left.and.bubble.right")
                        }
                        .accessibilityLabel(current.chatUnread > 0 ? "Chat, \(current.chatUnread) unread" : "Chat")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        model.showAlerts = true
                    } label: {
                        Image(systemName: current.unseenAlerts > 0 ? "bell.badge.fill" : "bell")
                    }
                    .accessibilityLabel(current.unseenAlerts > 0 ? "Alerts, \(current.unseenAlerts) new" : "Alerts")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        if current.circleId != nil {
                            Button("Share by link") { showLinks = true }
                            Button("Your family") { model.showFamily = true }
                            Button("Safe walk") { model.showWalk = true }
                            Button("Places") { showPlaces = true }
                            Button("Drives") { model.showDrives = true }
                        }
                        Button("Map of your area") { showMaps = true }
                        Button("Settings") { showSettings = true }
                    } label: {
                        Label("More", systemImage: "ellipsis.circle")
                    }
                }
            }
            .navigationDestination(isPresented: $showMaps) { MapsView() }
            .navigationDestination(isPresented: $showSettings) { SettingsView(state: current) }
            .navigationDestination(isPresented: $showSos) { SosView() }
            .navigationDestination(isPresented: $showLinks) { LinksView() }
            .navigationDestination(isPresented: $model.showFamily) { FamilyView() }
            .navigationDestination(isPresented: $showPlaces) { PlacesView() }
            .navigationDestination(isPresented: $showServer) { ServerView() }
            .navigationDestination(item: $historyOf) { HistoryView(person: $0) }
            .navigationDestination(isPresented: $askingPause) { AskPauseView() }
            .navigationDestination(item: $rulesOf) { TeenRulesView(account: $0.accountId) }
            .navigationDestination(isPresented: $model.showAlerts) { AlertsView() }
            .navigationDestination(isPresented: $model.showChat) { ChatView() }
            .navigationDestination(isPresented: $model.showDrives) { DrivesView() }
            .navigationDestination(isPresented: $model.showWalk) { SafeWalkView() }
            .sheet(isPresented: $inviting) {
                InviteView().closesForNotification()
            }
            .sheet(isPresented: $checkingIn) {
                CheckInView().closesForNotification(isCheckIn: true)
            }
            // Check in on the widget.
            .onAppear { checkInFromWidget() }
            .onChange(of: model.showCheckIn) { checkInFromWidget() }
            .sheet(item: $placing) { PlaceSheet(edit: $0).closesForNotification() }
        }
    }

    private func checkInFromWidget() {
        guard model.showCheckIn else { return }
        model.showCheckIn = false
        checkingIn = true
    }

    @ViewBuilder private var cards: some View {
        if let ask = current.asks.first {
            Card {
                Text("\(ask.ask.name) asks to join").font(.headline)
                Button("Compare the safety code") { inviting = true }
                    .prominentButton()
            }
        }
        NotificationsCard()
        if !model.sharing() {
            Card {
                Text("You aren't sharing your location").font(.headline)
                Text("Your family sees you only while Kinfold shares. Choose \"Allow While Using\", then \"Change to Always Allow\" when iOS asks, so it shares in the background too.")
                    .font(.subheadline)
                // Sharing is what keeps the app running; without it only Apple's notifications wake it.
                if model.app.wakeable == false {
                    Text("\(HearingWords.shared.ONLY_OPEN) \(HearingWords.shared.NO_PUSH)").font(.subheadline)
                }
                Button("Share my location") { model.startSharing(why: "turned on in the app") }
                    .prominentButton()
            }
        } else {
            LocationCard()
        }
        // A Home Assistant install whose owner chose a place (§8.2): each person decides, a teen too.
        if let ask = current.presence.ask {
            Card {
                Text("Let Home Assistant know when you're at \(ask.place)?").font(.headline)
                Text("\(ask.ownerIsMe ? "Your Home Assistant" : "\(ask.owner)'s Home Assistant") would hear whether you're at \(ask.place) or away, and when that changed. It's for things like turning the lights on when you get home. It never sees where you are, or anything else you share. You can stop it at any time in Settings.")
                    .font(.subheadline)
                Toggle("Include my name", isOn: $presenceWithName)
                HStack {
                    Button("Allow") { presence.run { model.app.answerPresence(ask: ask, allow: true, withName: presenceWithName, done: $0) } }
                        .prominentButton()
                    Button("Don't allow") { presence.run { model.app.answerPresence(ask: ask, allow: false, withName: false, done: $0) } }
                        .buttonStyle(.bordered)
                    Button("Not now") { presence.run { model.app.presenceLater(ask: ask, done: $0) } }
                        .buttonStyle(.borderless)
                }
                .disabled(presence.busy)
                Failed(act: presence)
            }
        }
        // A teen's phone lets their guardians know without asking (§14.1); the question is an adult's.
        if model.watchConsent() < 0 && current.teen == nil {
            Card {
                Text("Tell the family if your phone goes quiet?").font(.headline)
                Text("After an hour without an update from this phone, your server tells the family's other adults, so someone checks. Your server learns only that the phone went quiet.")
                    .font(.subheadline)
                HStack {
                    Button("Yes") { watching.run { model.app.setWatchConsent(on: true, done: $0) } }.prominentButton()
                    Button("No") { watching.run { model.app.setWatchConsent(on: false, done: $0) } }.buttonStyle(.bordered)
                }
                .disabled(watching.busy)
                Failed(act: watching)
            }
        }
        if maps.file == nil {
            Card {
                Text("Download the map of your area").font(.headline)
                Text("Streets and places come from your server once, and the map is drawn on this phone from then on.")
                    .font(.subheadline)
                Button("See the maps") { showMaps = true }
            }
        }
    }
}

struct Card<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) { content }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Brand.card, in: RoundedRectangle(cornerRadius: 12))
    }
}

struct PersonRow: View {
    let person: Person
    /** Opens a teen's rules, for their guardians. */
    var onRules: () -> Void = {}
    @EnvironmentObject private var model: Model
    @StateObject private var live = Act()

    var body: some View {
        Ticking { now in row(now) }
    }

    private func row(_ now: Int64) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text(FamilyMap.Coordinator.initials(person.name))
                .font(.headline)
                .foregroundStyle(.white)
                .frame(width: 40, height: 40)
                .background(person.isMe ? Brand.night : Brand.ember, in: Circle())
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text((person.name ?? "Someone") + (person.isMe ? " (you)" : "")).font(.headline)
                Text(detail(now)).font(.subheadline).foregroundStyle(.secondary)
                // Someone with several phones or tablets: each one, and what it last sent (plan §5).
                if person.byDevice.count > 1 {
                    ForEach(Array(person.byDevice.enumerated()), id: \.offset) { _, d in
                        Text(Self.deviceLine(d, now)).font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let pct = person.battery?.int32Value {
                    let low = pct <= Safety.lowBattery && person.charging?.boolValue != true
                    Text("\(pct)% battery" + (person.charging?.boolValue == true ? ", charging" : "") + (low ? ", low" : ""))
                        .font(.caption)
                        .foregroundStyle(low ? Color.red : Color.secondary)
                }
                if let status {
                    Text(status).font(.caption).foregroundStyle(person.sos != nil ? Color.red : Brand.accent)
                }
                Failed(act: live)
                if person.watchedByMe {
                    Text("You'll hear if their phone goes quiet.").font(.caption)
                }
                if let teen = person.teen {
                    Text(teen.guardedByMe ? "Teen · you're a guardian" : "Teen").font(.caption)
                }
            }
            Spacer()
            if person.teen?.guardedByMe == true {
                Button("Rules", action: onRules)
                    .buttonStyle(.bordered)
            }
            // A live view needs the person to share exactly (§8.2); otherwise their phone won't answer.
            if !person.isMe && person.sharing != "paused" && person.sharing != "approx" {
                Button("Refresh") { live.run { model.app.askForLive(account: person.accountId, done: $0) } }
                    .buttonStyle(.bordered)
                    .disabled(live.busy)
            }
        }
    }

    private func detail(_ now: Int64) -> String {
        guard let s = person.seen else {
            if let heard = person.heardAt {
                return "No position yet · heard from " + Safety.ago(heard.int64Value, now: now)
            }
            return "No position yet"
        }
        var parts = [Safety.ago(s.ts, now: now), (model.family?.units ?? Units.metric).accuracy(m: s.accM)]
        if person.byDevice.count > 1, let from = person.seenFrom { parts.append("from " + from.label) }
        return parts.joined(separator: " · ")
    }

    /** One of a person's devices: its name, when it last sent a position or was heard from, and its battery. */
    private static func deviceLine(_ d: PersonDevice, _ now: Int64) -> String {
        func ago(_ ms: Int64) -> String { Safety.ago(ms, now: now) }
        var parts = [d.label + (d.thisPhone ? " (this one)" : "")]
        let heard = d.heardAt?.int64Value
        if let seen = d.seen {
            if let heard, heard > seen.ts {
                parts.append("position \(ago(seen.ts)), heard from \(ago(heard))")
            } else {
                parts.append("position \(ago(seen.ts))")
            }
        } else if let heard {
            parts.append("no position, heard from \(ago(heard))")
        } else {
            parts.append("nothing yet")
        }
        if let pct = d.battery?.int32Value { parts.append("\(pct)%" + (d.charging?.boolValue == true ? " charging" : "")) }
        return parts.joined(separator: " · ")
    }

    /** An SOS, how the person shares if not exactly, and what their phone said keeps their position back, such as Location turned off. */
    private var status: String? {
        let how = person.isMe ? model.family?.precision.flag : person.sharing
        var parts: [String] = []
        if person.sos != nil { parts.append("SOS") }
        switch how {
        case "paused": parts.append(person.isMe ? "Your location is paused" : "Paused sharing")
        case "approx": parts.append("Approximate location")
        default: break
        }
        parts.append(contentsOf: person.phone)
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}

/**
 * An invite as a QR code for another phone to scan (§9.1), for an adult or, with the terms chosen
 * here, a teen; and the people asking to join with it, each with the safety code to compare
 * before letting them in.
 */
struct InviteView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var pending: PendingInvite?
    /** What a yes or no to the person with this safety code didn't get done, and whether one is at work. */
    @State private var answerFailed: (code: String, words: String)?
    @State private var answering = false
    @StateObject private var ending = Act()
    @State private var failed = false
    @State private var making = false
    /** Who the invite is for, once the person has chosen. */
    @State private var who: Who?
    private let poll = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    private enum Who { case adult, teen }

    var body: some View {
        NavigationStack {
            Group {
                if who == .teen && pending == nil && !making && !failed, let state = model.family {
                    TeenInviteForm(state: state) { terms in make(terms) }
                } else {
                    ScrollView {
                        VStack(spacing: 16) {
                            asks
                            invite
                        }
                        .padding()
                    }
                }
            }
            .navigationTitle("Invite")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        model.app.closeInvite()
                        dismiss()
                    }
                }
            }
        }
        .onAppear {
            // An invite still showing from before, until it is ended or Done is tapped.
            if pending == nil, let open = model.family?.invite { pending = open }
        }
        .onReceive(poll) { _ in model.app.pollAsks() }
    }

    @ViewBuilder private var asks: some View {
        ForEach(model.family?.asks ?? [], id: \.self) { ask in
            Card {
                Text("\(ask.ask.name) asks to join").font(.headline)
                Text("Check that their phone shows this safety code:")
                Text(ask.safetyCode).font(.system(.title3, design: .monospaced).weight(.medium))
                // §16.7: a phone without post-quantum encryption, where the family requires it, is
                // let in only by an admin who has read what that means.
                if let older = ask.older {
                    Text(PostQuantumWords.shared.OLDER_TITLE).font(.subheadline.weight(.semibold))
                    Text(older.text).font(.subheadline).foregroundStyle(.secondary)
                }
                HStack {
                    if ask.older?.canAllow ?? true {
                        Button(ask.older == nil ? "Allow" : PostQuantumWords.shared.OLDER_ALLOW) {
                            beginAnswer()
                            model.app.allow(ask: ask, allowOlder: ask.older != nil) { error in
                                answered(ask, error, AdmitWords.shared.ALLOW_FAILED)
                            }
                        }
                        .prominentButton()
                    }
                    Button("Decline", role: .destructive) {
                        beginAnswer()
                        model.app.decline(ask: ask) { error in answered(ask, error, AdmitWords.shared.DECLINE_FAILED) }
                    }
                    .buttonStyle(.bordered)
                }
                .disabled(answering)
                if let answerFailed, answerFailed.code == ask.safetyCode {
                    Text(answerFailed.words).font(.subheadline).foregroundStyle(.red)
                }
            }
        }
    }

    private func beginAnswer() {
        answering = true
        answerFailed = nil
    }

    /** After a failure the buttons work again: each goes on from where the last try stopped. */
    private func answered(_ ask: Ask, _ error: String?, _ notDone: String) {
        answering = false
        if error == nil { dismiss() } else { answerFailed = (ask.safetyCode, notDone) }
    }

    @ViewBuilder private var invite: some View {
        if let pending {
            if let image = QR.image(pending.code) {
                // It carries the invite's secret, and a registration token where the server mints one.
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 280)
                    .modifier(HiddenInSwitcher())
            }
            Text("Scan this with Kinfold on the other phone, from \"Join your family with an invite\". It works for a day.")
                .multilineTextAlignment(.center)
            if !pending.canRegister {
                // The server minted no registration token with it, so a new phone can't register.
                Text(model.family?.serverMintsTokens == true
                    ? "This invite works only on a phone that is already on your server: you've made all the invites for new phones your server allows today. For a new phone, end this invite and make a new one tomorrow."
                    : "This invite won't work on a new phone yet: your server doesn't let new phones register with an invite. Ask whoever runs it to run \"kinfold settings --member-tokens on\", then end this invite and make a new one.")
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
            }
            Button("End this invite", role: .destructive) {
                ending.run { model.app.endInvite(pending: pending, done: $0) } then: { dismiss() }
            }
            .disabled(ending.busy)
            Failed(act: ending)
        } else if failed {
            Text(who == .teen ? "The invite couldn't be made. Check the guardians, the date and the connection, and try again." : "The invite couldn't be made. Check the connection and try again.")
                .foregroundStyle(.red)
            Button("Try again") {
                failed = false
                who = nil
            }
        } else if making {
            ProgressView()
        } else {
            VStack(alignment: .leading, spacing: 12) {
                Text("Who are you inviting?").font(.headline)
                Button {
                    who = .adult
                    make(nil)
                } label: {
                    Text("An adult").frame(maxWidth: .infinity)
                }
                .prominentButton()
                Text("Adults choose how they share, and see everyone.").font(.footnote).foregroundStyle(.secondary)
                Button {
                    who = .teen
                } label: {
                    Text("A teen").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                Text("A teen shares with the family under rules their guardians set: they ask before they pause.").font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private func make(_ terms: TeenTerms?) {
        making = true
        model.app.invite(teen: terms) { p in
            making = false
            pending = p
            failed = p == nil
        }
    }
}

struct MapsView: View {
    @EnvironmentObject private var maps: Maps

    var body: some View {
        List {
            if let name = maps.regionName, maps.file != nil {
                Section("On this phone") {
                    Text(name)
                    Button("Remove", role: .destructive) { maps.remove() }
                }
            }
            Section {
                switch maps.state {
                case .idle:
                    Button("See the maps your server offers") { maps.list() }
                case .listing:
                    ProgressView()
                case let .offer(offers, credit):
                    if offers.isEmpty {
                        Text("Your server offers no map of an area yet. Its operator adds one with `kinfold region add`.")
                    }
                    ForEach(offers, id: \.self) { offer in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(offer.name)
                                Text(Self.size(offer.size)).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Download") { maps.download(offer) }
                        }
                    }
                    if !credit.isEmpty { Text(credit).font(.caption) }
                case let .starting(offer):
                    HStack {
                        ProgressView()
                        Text(offer.name)
                    }
                case let .downloading(offer, have, total):
                    Text(offer.name)
                    ProgressView(value: Double(have), total: Double(max(total, 1)))
                    Text("\(Self.size(have)) of \(Self.size(total))").font(.caption)
                    Button("Pause") { maps.pause() }
                case let .failed(message):
                    Text(message).foregroundStyle(.red)
                    Button("Try again") { maps.list() }
                }
            } footer: {
                Text("A map comes from your server once, whole, and is checked before it's kept. It is drawn on this phone from then on: nobody learns where you look.")
            }
        }
        .navigationTitle("Map of your area")
    }

    static func size(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }
}
