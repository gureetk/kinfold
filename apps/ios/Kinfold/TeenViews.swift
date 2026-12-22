// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// Teens and guardians (PROTOCOL.md §5.5, §8.4, §9), as on Android: what a teen agrees to when they
// join, how they share and ask, and what a guardian answers and sets. The core decides; these
// screens show what it decided and pass on what the person chose.

import KinfoldCore
import SwiftUI

/**
 * An adult's own schedule (plan §5): times when this phone pauses or shares approximately by
 * itself, such as every night, read in the zone they were set in. Each change saves at once.
 */
struct ScheduleSection: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @State private var adding = false
    @State private var failed = false

    var body: some View {
        if state.canChoosePrecision {
            let here = TimeZone.current.identifier
            let tz = state.scheduleTz.isEmpty ? here : state.scheduleTz
            Section {
                ForEach(Array(model.app.scheduleEntries(windows: state.schedule).enumerated()), id: \.offset) { _, e in
                    HStack {
                        Text(e.text)
                        Spacer()
                        Button("Remove", role: .destructive) { save(model.app.scheduleWithout(windows: state.schedule, entry: e), tz) }
                            .buttonStyle(.borderless)
                    }
                }
                if adding {
                    WindowEditor(overnight: true) { ws in
                        adding = false
                        if let ws { save(state.schedule + ws, tz) }
                    }
                } else if state.schedule.count <= 30 {
                    Button("Add a time") { adding = true }
                }
                if !state.schedule.isEmpty && state.scheduleTz != here {
                    HStack {
                        Text("Times in " + state.scheduleTz)
                        Spacer()
                        Button("Use \(here)") { save(state.schedule, here) }.buttonStyle(.borderless)
                    }
                }
                if failed { Text("That didn't save. Try again.").foregroundStyle(.red) }
            } header: {
                Text("Your Schedule")
            } footer: {
                Text("Times when this phone pauses, or shares approximately, by itself: every night, say. Your family sees only how you share. Choosing above while a time is on overrides it until it next comes round.")
            }
        }
    }

    private func save(_ windows: [KinfoldCore.Window], _ tz: String) {
        model.app.setSchedule(windows: windows, tz: tz) { ok in failed = !ok.boolValue }
    }
}

/** What the screens need for teens besides the core: the kinds of pause, and times in words. */
enum Teen {
    /** A pause of sharing, and approximate location: the core's TeenRules.PAUSE and APPROX (§5.5). */
    static let pause: Int32 = 1
    static let approx: Int32 = 2

    /** A time today as "3:00 PM", another day as "Sat 3:00 PM". */
    static func dayAndTime(_ ms: Int64) -> String {
        let date = Date(timeIntervalSince1970: Double(ms) / 1000)
        let time = Shared.timeOfDay(ms)
        return Calendar.current.isDateInToday(date) ? time : date.formatted(.dateTime.weekday(.abbreviated)) + " " + time
    }

    /** "now, for 1 hour", "from 3:00 PM, for 45 minutes", "from Sat 3:00 PM, for 2 hours". */
    static func span(_ start: Int64, _ end: Int64, _ app: IosApp) -> String {
        let from = start <= app.now() + 60_000 ? "now" : "from " + dayAndTime(start)
        return from + ", for " + app.minutes(n: Int32((end - start) / 60_000))
    }

    /** A date as the phone writes it. */
    static func date(_ ms: Int64) -> String {
        Date(timeIntervalSince1970: Double(ms) / 1000).formatted(date: .long, time: .omitted)
    }

    static func upperFirst(_ s: String) -> String { s.prefix(1).uppercased() + s.dropFirst() }

    static func lowerFirst(_ s: String) -> String { s.prefix(1).lowercased() + s.dropFirst() }
}

/**
 * A teen invite's terms, which the join screen shows before the teen agrees (§9): that they join
 * as a teen, their guardians, when the teen settings end, and the rules.
 */
struct TeenTermsSections: View {
    let teen: TeenInvite

    var body: some View {
        Section {
            Text("You'll join as a teen.").font(.headline)
            Text("Your family sees where you are, and you see where they are. Your guardians decide when you may pause or share an approximate location, and they can change these rules after you join. You'll always be able to see them.")
            Labeled(label: "Your guardians", value: teen.guardians)
            Labeled(label: "Teen settings end", value: Teen.date(teen.until))
        } footer: {
            Text("From then on you can end them yourself, and choose how you share like any adult.")
        }
        RulesSection(title: "Your rules", rules: teen.rules)
    }
}

/** A label over its value, for values that may run to several lines. */
struct Labeled: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.subheadline.weight(.semibold))
            Text(value)
        }
    }
}

/** A teen's rules as every member's phone shows them. */
struct RulesSection: View {
    let title: String
    let rules: Rules
    var footer: String?
    @EnvironmentObject private var model: Model

    var body: some View {
        Section {
            ForEach(Array(model.app.ruleLines(rules: rules).enumerated()), id: \.offset) { _, line in
                LabeledContent(line.label, value: line.value)
            }
        } header: {
            Text(title)
        } footer: {
            if let footer { Text(footer) }
        }
    }
}

/** On a teen's home screen: how they share now, what they may do without asking, and their asks. */
struct TeenCard: View {
    let state: FamilyState
    let onAsk: () -> Void
    let onRules: () -> Void
    @EnvironmentObject private var model: Model
    @StateObject private var act = Act()

    var body: some View {
        if let teen = state.teen {
            let now = state.precision.wire
            Card {
                Text(now == "paused" ? "Your sharing is paused" : now == "approx" ? "You share an approximate location" : "You share your exact location")
                    .font(.headline)
                if let until = teen.sharesUntil?.int64Value {
                    Text("Until \(Teen.dayAndTime(until)).")
                }
                if teen.zoneUnknown {
                    Text("This phone doesn't know your rules' time zone, so your schedule can't start. Tell a guardian.").foregroundStyle(.red)
                }
                if teen.lockedOut {
                    Text("This phone is catching up with your family. Until it has, you can't ask to pause.").foregroundStyle(.red)
                }
                HStack {
                    if now != "exact" {
                        Button("Share exactly") { choose("exact") }.prominentButton()
                    }
                    if teen.canPause && now != "paused" {
                        Button("Pause") { choose("paused") }.buttonStyle(.bordered)
                    }
                    if teen.canApprox && now != "approx" {
                        Button("Approximate") { choose("approx") }.buttonStyle(.bordered)
                    }
                }
                .disabled(act.busy)
                Failed(act: act)
                ForEach(Array(teen.asks.prefix(3)), id: \.self) { a in
                    Ticking { _ in
                        Text("\(TeenWords.shared.ask(kind: a.kind)), \(Teen.span(a.start, a.end, model.app)): \(TeenWords.shared.answer(a: a.answer))")
                            .font(.caption)
                    }
                }
                HStack {
                    if teen.mayAskPause || teen.mayAskApprox {
                        Button("Ask your guardians", action: onAsk)
                    }
                    Button("Your rules", action: onRules)
                }
            }
        }
    }

    private func choose(_ wire: String) { act.run { model.setPrecision(wire, done: $0) } }
}

/** On a guardian's home screen: each teen's ask waiting for an answer, to allow, or decline with a note. */
struct PauseAsksCards: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @State private var declining: PauseAsk?
    @State private var note = ""
    @StateObject private var act = Act()

    var body: some View {
        if !state.pauseAsks.isEmpty || declining != nil {
            asks
        }
    }

    private var asks: some View {
        VStack(spacing: 12) {
            ForEach(state.pauseAsks, id: \.self) { ask in
                Card {
                    Text("\(name(ask)) asks to \(Teen.lowerFirst(TeenWords.shared.ask(kind: ask.kind)))").font(.headline)
                    Ticking { _ in Text(Teen.upperFirst(Teen.span(ask.start, ask.end, model.app)) + ".") }
                    if let n = ask.note {
                        Text("“\(n)”")
                    }
                    HStack {
                        Button("Allow") { act.run { model.app.allowPause(ask: ask, done: $0) } }
                        .prominentButton()
                        Button("Decline") {
                            note = ""
                            declining = ask
                        }
                        .buttonStyle(.bordered)
                    }
                    .disabled(act.busy)
                }
            }
            Failed(act: act)
        }
        .alert("Decline", isPresented: Binding(get: { declining != nil }, set: { if !$0 { declining = nil } }), presenting: declining) { ask in
            TextField("A note for them (optional)", text: $note)
            Button("Decline", role: .destructive) {
                act.run { model.app.declinePause(ask: ask, note: String(note.prefix(Safety.maxNote)), done: $0) }
            }
            Button("Back", role: .cancel) {}
        }
    }

    private func name(_ ask: PauseAsk) -> String {
        state.people.first { $0.accountId == ask.teen }?.name ?? "A teen"
    }
}

/** A teen asks their guardians to pause, or to share approximately, for a while (§8.4). */
struct AskPauseView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var kind = Teen.pause
    @State private var startIn: Int32 = 0
    @State private var forMin: Int32 = 60
    @State private var note = ""
    @StateObject private var act = Act()

    private static let starts: [Int32] = [0, 15, 30, 60, 120, 180, 240, 480, 720]
    private static let lengths: [Int32] = [15, 30, 60, 90, 120, 180, 240, 360, 480, 720, 1440]

    var body: some View {
        Form {
            if let teen = model.family?.teen, teen.mayAskPause || teen.mayAskApprox {
                Section {
                    Picker("Ask to", selection: $kind) {
                        if teen.mayAskPause { Text(TeenWords.shared.ask(kind: Teen.pause)).tag(Teen.pause) }
                        if teen.mayAskApprox { Text(TeenWords.shared.ask(kind: Teen.approx)).tag(Teen.approx) }
                    }
                    .pickerStyle(.inline)
                    .labelsHidden()
                } footer: {
                    Text(kind == Teen.pause ? "Your family sees that you paused, not where you are." : "Your family sees the area you're in, \((model.family?.units ?? Units.metric).cellAcross).")
                }
                Section {
                    Picker("Starting", selection: $startIn) {
                        ForEach(Self.starts, id: \.self) { m in
                            Text(m == 0 ? "Now" : "In " + model.app.minutes(n: m)).tag(m)
                        }
                    }
                    Picker("For", selection: $forMin) {
                        ForEach(Self.lengths, id: \.self) { m in
                            Text(model.app.minutes(n: m)).tag(m)
                        }
                    }
                    TextField("A note for them (optional)", text: $note, axis: .vertical)
                        .onChange(of: note) { _, new in
                            if new.count > Safety.maxNote { note = String(new.prefix(Safety.maxNote)) }
                        }
                } footer: {
                    Text("Until a guardian answers, you share as you do now. If they allow it, your phone \(kind == Teen.pause ? "pauses" : "shares approximately") by itself from the start.")
                }
                Section {
                    Button("Ask") {
                        act.run { model.app.askToPause(kind: kind, startInMin: startIn, forMin: forMin, note: note, done: $0) } then: { dismiss() }
                    }
                    .disabled(act.busy)
                    Failed(act: act)
                }
                .onAppear {
                    if !teen.mayAskPause { kind = Teen.approx }
                }
            } else {
                Text("Your rules don't let you ask now.")
            }
        }
        .navigationTitle("Ask your guardians")
    }
}

/**
 * A teen's rules: what they and every member see, and what a guardian changes. A guardian also
 * sees the pauses granted, ending one early; chooses the guardians; and can end the teen settings,
 * as the teen can once their date has come.
 */
struct TeenRulesView: View {
    let account: Bytes
    @EnvironmentObject private var model: Model
    @State private var ending = false
    /** Kept here: the editors start again from what they saved once it is in the family's log. */
    @State private var savedRules = false
    @State private var savedGuardians = false
    @StateObject private var revoking = Act()
    @StateObject private var act = Act()

    var body: some View {
        let state = model.family
        let person = state?.people.first { $0.accountId == account }
        Form {
            if let state, let person, let info = person.teen {
                Section {
                    Labeled(label: "Guardians", value: guardians(info, state))
                    Labeled(label: "Teen settings end", value: Teen.date(info.until))
                }
                if !info.pauses.isEmpty {
                    Section("Granted") {
                        ForEach(info.pauses, id: \.self) { p in
                            HStack {
                                Text("\(TeenWords.shared.ask(kind: p.kind)), \(Teen.span(p.start, p.end, model.app))")
                                Spacer()
                                if info.guardedByMe {
                                    Button("End it") { revoking.run { model.app.revokePause(teen: account, pauseId: p.id, done: $0) } }
                                        .buttonStyle(.borderless)
                                        .disabled(revoking.busy)
                                }
                            }
                        }
                        Failed(act: revoking)
                    }
                }
                if info.guardedByMe {
                    // Rules changed elsewhere start the editor again from them.
                    RulesEditor(account: account, rules: info.rules, saved: $savedRules)
                        .id(model.app.ruleLines(rules: info.rules).map { $0.label + "=" + $0.value }.joined(separator: "\n"))
                    GuardiansEditor(state: state, account: account, current: info.guardians, saved: $savedGuardians)
                        .id(info.guardians.map { $0.hex }.joined(separator: ","))
                } else {
                    RulesSection(title: "Rules", rules: info.rules, footer: person.isMe ? nil : "Only their guardians can change these.")
                }
                if info.guardedByMe || (person.isMe && state.teen?.canEnd == true) {
                    Section {
                        Button(person.isMe ? "End my teen settings" : "End their teen settings", role: .destructive) { ending = true }
                            .disabled(act.busy)
                        Failed(act: act)
                    }
                }
            } else {
                Text(person?.isMe == true ? "You're not a teen in the family." : "They're not a teen in the family.")
            }
        }
        .navigationTitle(person?.isMe == true ? "Your rules" : (person?.name ?? "Teen") + "'s rules")
        .confirmationDialog("End the teen settings?", isPresented: $ending, titleVisibility: .visible) {
            Button("End them", role: .destructive) { act.run { model.app.endTeen(teen: account, done: $0) } }
            Button("Back", role: .cancel) {}
        } message: {
            Text("They become an adult in the family: they choose how they share, and no rules or guardians apply. This can't be undone.")
        }
    }

    private func guardians(_ info: TeenInfo, _ state: FamilyState) -> String {
        info.guardians.map { g in
            guard let p = state.people.first(where: { $0.accountId == g }) else { return "Someone" }
            return p.isMe ? "You" : (p.name ?? "Someone")
        }
        .joined(separator: ", ")
    }
}

/** A guardian changes a teen's rules (§5.5). */
struct RulesEditor: View {
    let account: Bytes
    @EnvironmentObject private var model: Model
    @State private var pauseMode: Int32
    @State private var approxMode: Int32
    @State private var historyDays: Int32
    @State private var silenceMin: Int32
    @State private var speedKmh: Int32
    @State private var phoneUse: Bool
    @State private var tz: String
    @State private var windows: [KinfoldCore.Window]
    @State private var adding = false
    @Binding private var saved: Bool
    @StateObject private var act = Act()

    private static let silences: [Int32] = [0, 15, 30, 60, 120, 240, 480, 720, 1440]

    init(account: Bytes, rules: Rules, saved: Binding<Bool>) {
        self.account = account
        _saved = saved
        _pauseMode = State(initialValue: rules.pauseMode)
        _approxMode = State(initialValue: rules.approxMode)
        _historyDays = State(initialValue: rules.historyDays)
        _silenceMin = State(initialValue: rules.silenceAlertMin)
        _speedKmh = State(initialValue: rules.speedAlertKmh)
        _phoneUse = State(initialValue: rules.phoneUseAlerts == 1)
        _tz = State(initialValue: rules.tzText)
        _windows = State(initialValue: rules.schedule)
    }

    var body: some View {
        Section("Rules") {
            modePicker("Pausing", $pauseMode)
            modePicker("Approximate location", $approxMode)
            Picker("History kept", selection: $historyDays) {
                ForEach(Array(Int32(1)...30), id: \.self) { d in
                    Text(d == 1 ? "1 day" : "\(d) days").tag(d)
                }
            }
            Picker("If the phone goes quiet", selection: $silenceMin) {
                ForEach(Self.silences, id: \.self) { m in
                    Text(m == 0 ? "No alert" : "Tell guardians after " + model.app.minutes(n: m)).tag(m)
                }
            }
        }
        DriveAlertsSection(speedKmh: $speedKmh, phoneUse: $phoneUse)
        Section {
            ForEach(Array(windows.enumerated()), id: \.offset) { i, w in
                HStack {
                    Text(TeenWords.shared.window(w: w) + ": " + (w.kind == Teen.pause ? "pausing" : "approximate"))
                    Spacer()
                    Button("Remove", role: .destructive) { windows.remove(at: i) }
                        .buttonStyle(.borderless)
                }
            }
            if adding {
                WindowEditor { ws in
                    adding = false
                    if let ws {
                        windows.append(contentsOf: ws)
                        if tz.isEmpty { tz = TimeZone.current.identifier }
                    }
                }
            } else if windows.count < 32 {
                Button("Add a time") { adding = true }
            }
            if !windows.isEmpty || !tz.isEmpty {
                HStack {
                    Text("Time zone: " + (tz.isEmpty ? "none" : tz))
                    Spacer()
                    let here = TimeZone.current.identifier
                    if tz != here {
                        Button("Use \(here)") { tz = here }.buttonStyle(.borderless)
                    }
                }
            }
        } header: {
            Text("Schedule")
        } footer: {
            Text("Times when the teen may pause or share approximately without asking, if that's set to \"\(TeenWords.shared.mode(mode: 2))\". They're read in the zone shown, whatever the phone's own clock says.")
        }
        Section {
            let next = model.app.rules(pauseMode: pauseMode, approxMode: approxMode, historyDays: historyDays, silenceMin: silenceMin, speedKmh: speedKmh, phoneUse: phoneUse, tz: tz, schedule: windows)
            Button(act.busy ? "Saving…" : "Save the rules") {
                saved = false
                act.run { model.app.setTeenRules(teen: account, rules: next, done: $0) } then: { saved = true }
            }
            .disabled(!next.isValid || act.busy)
            if saved { Text("Saved. Their phone follows the new rules once it hears of them.").font(.footnote) }
            Failed(act: act)
        }
    }

    private func modePicker(_ label: String, _ mode: Binding<Int32>) -> some View {
        Picker(label, selection: mode) {
            ForEach([Int32(0), 1, 2], id: \.self) { m in
                Text(TeenWords.shared.mode(mode: m)).tag(m)
            }
        }
    }
}

/** A guardian's choice to hear how the teen drives: above a speed, and of using the phone (§8.3). */
private struct DriveAlertsSection: View {
    @Binding var speedKmh: Int32
    @Binding var phoneUse: Bool
    @EnvironmentObject private var model: Model

    var body: some View {
        Section {
            Picker(TeenWords.shared.SPEED, selection: $speedKmh) {
                ForEach(model.app.teenSpeeds(now: speedKmh).map { $0.int32Value }, id: \.self) { kmh in
                    Text(model.app.teenSpeed(kmh: kmh)).tag(kmh)
                }
            }
            Toggle(TeenWords.shared.PHONE_USE, isOn: $phoneUse)
        } header: {
            Text("Driving")
        } footer: {
            Text(TeenWords.shared.DRIVE_ALERTS_NOTE)
        }
    }
}

/**
 * A new schedule window: its kind, its days and its times, on the half hour. With `overnight`, an
 * end at or before the start runs into the next day, as two windows. Nil if cancelled.
 */
struct WindowEditor: View {
    var overnight = false
    let onDone: ([KinfoldCore.Window]?) -> Void
    @EnvironmentObject private var model: Model
    @State private var kind = Teen.pause
    @State private var days: Int32 = 31
    @State private var start: Int32 = 15 * 60
    @State private var end: Int32 = 18 * 60

    private static let letters = ["M", "T", "W", "T", "F", "S", "S"]
    private static let names = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    private static let halves: [Int32] = (0...48).map { Int32($0 * 30) }

    var body: some View {
        Picker("Allows", selection: $kind) {
            Text("Pausing").tag(Teen.pause)
            Text("Approximate").tag(Teen.approx)
        }
        .pickerStyle(.segmented)
        HStack {
            ForEach(0..<7, id: \.self) { d in
                let on = (days >> d) & 1 == 1
                Button {
                    days ^= Int32(1) << d
                } label: {
                    Text(Self.letters[d])
                        .frame(width: 32, height: 32)
                        .foregroundStyle(on ? Color.white : Color.primary)
                        .background(on ? Brand.ember : Color.secondary.opacity(0.15), in: Circle())
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Self.names[d])
                .accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        Picker("From", selection: $start) {
            ForEach(Self.halves.dropLast(), id: \.self) { m in
                Text(TeenWords.shared.clock(min: m)).tag(m)
            }
        }
        Picker("To", selection: $end) {
            ForEach(Self.halves.dropFirst(), id: \.self) { m in
                Text(TeenWords.shared.clock(min: m) + (overnight && m <= start ? " next day" : "")).tag(m)
            }
        }
        let ws = overnight
            ? model.app.scheduleWindows(kind: kind, days: days, startMin: start, endMin: end)
            : [KinfoldCore.Window(kind: kind, days: days, startMin: start, endMin: end)]
        let valid = end != start && ws.allSatisfy { $0.isValid }
        if !valid {
            Text(overnight ? "Choose at least one day, and an end other than the start." : "Choose at least one day, and an end after the start.").font(.footnote)
        }
        HStack {
            Button("Add") { onDone(ws) }
                .disabled(!valid)
                .buttonStyle(.borderless)
            Spacer()
            Button("Cancel") { onDone(nil) }
                .buttonStyle(.borderless)
        }
    }
}

/** A guardian chooses the teen's guardians: one to eight adults in the family (§6.5 `SET_GUARDIANS`). */
struct GuardiansEditor: View {
    let state: FamilyState
    let account: Bytes
    let current: [Bytes]
    @EnvironmentObject private var model: Model
    @State private var chosen: [Bytes]
    @Binding private var saved: Bool
    @StateObject private var act = Act()

    init(state: FamilyState, account: Bytes, current: [Bytes], saved: Binding<Bool>) {
        _saved = saved
        self.state = state
        self.account = account
        self.current = current
        _chosen = State(initialValue: current)
    }

    var body: some View {
        Section("Guardians") {
            ForEach(state.people.filter { $0.teen == nil && $0.accountId != account }, id: \.self) { p in
                Toggle((p.name ?? "Someone") + (p.isMe ? " (you)" : ""), isOn: Binding(
                    get: { chosen.contains(p.accountId) },
                    set: { on in
                        if on { chosen.append(p.accountId) } else { chosen.removeAll { $0 == p.accountId } }
                    }
                ))
            }
            if Set(chosen) != Set(current) {
                Button(act.busy ? "Saving…" : "Save the guardians") {
                    saved = false
                    act.run { model.app.setGuardians(teen: account, guardians: chosen, done: $0) } then: { saved = true }
                }
                .disabled(act.busy || !(1...8).contains(chosen.count))
            }
            if saved { Text("Saved.").font(.footnote) }
            Failed(act: act)
        }
    }
}

/** What a teen invite offers: the guardians, when the teen settings end, and the rules to start with (§9.1). */
struct TeenInviteForm: View {
    let state: FamilyState
    let onMake: (TeenTerms) -> Void
    @EnvironmentObject private var model: Model
    @State private var chosen: [Bytes] = []
    @State private var until = Calendar.current.date(byAdding: .year, value: 5, to: Date()) ?? Date()
    @State private var speedKmh: Int32 = 0
    @State private var phoneUse = false

    var body: some View {
        Form {
            Section {
                ForEach(state.people.filter { $0.teen == nil }, id: \.self) { p in
                    Toggle((p.name ?? "Someone") + (p.isMe ? " (you)" : ""), isOn: Binding(
                        get: { chosen.contains(p.accountId) },
                        set: { on in
                            if on { chosen.append(p.accountId) } else { chosen.removeAll { $0 == p.accountId } }
                        }
                    ))
                }
            } header: {
                Text("Their guardians")
            } footer: {
                Text("Guardians allow or decline their asks to pause, and set their rules.")
            }
            Section {
                DatePicker("Teen settings end", selection: $until, in: Self.first...Self.last, displayedComponents: .date)
            } header: {
                Text("When the teen settings end")
            } footer: {
                Text("Usually the day they turn 18. From then on they can end the settings themselves.")
            }
            DriveAlertsSection(speedKmh: $speedKmh, phoneUse: $phoneUse)
            RulesSection(title: "Their rules, to start with", rules: rules, footer: "You can change their rules once they've joined.")
            Section {
                Button("Make the invite") {
                    let start = Calendar.current.startOfDay(for: until)
                    onMake(TeenTerms(until: Int64(start.timeIntervalSince1970 * 1000), guardians: chosen, rules: rules))
                }
                .disabled(!(1...8).contains(chosen.count))
            }
        }
        .onAppear {
            if chosen.isEmpty, let me = state.people.first(where: { $0.isMe }) { chosen = [me.accountId] }
        }
    }

    private var rules: Rules { model.app.startingRules(speedKmh: speedKmh, phoneUse: phoneUse) }

    private static var first: Date { Calendar.current.date(byAdding: .day, value: 1, to: Calendar.current.startOfDay(for: Date())) ?? Date() }
    private static var last: Date { Calendar.current.date(byAdding: .year, value: 19, to: Date()) ?? Date() }
}
