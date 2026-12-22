// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The family's places (plan §8): the list, making, changing and deleting one, and what the family
// is told of this person's own arrivals.

import KinfoldCore
import SwiftUI

/** What the screens need for places besides the core: the radii and the name's length, and a radius in words. */
enum PlaceLimits {
    static let minRadius = Double(Places.companion.MIN_RADIUS_M)
    /** What the screen offers, though the core takes up to 5 km. */
    static let maxRadius = 1_000.0
    static let defaultRadius = Places.companion.DEFAULT_RADIUS_M
    static let maxName = Int(Places.companion.MAX_NAME)

    /** "150 m", "1.2 km", or "490 ft", "0.7 mi" (plan §11). */
    static func radius(_ m: Int64, _ units: Units) -> String { units.distance(m: m) }

    static let maxChecks = Int(ArrivalChecks.companion.MAX_CHECKS)
}

/** A place being made at a point, or one being changed. */
struct PlaceEdit: Identifiable {
    let id = UUID()
    let place: Place?
    let latE7: Int64
    let lonE7: Int64
    /** The name a new place starts with: an address search's result's. */
    var name: String = ""
}

/**
 * The family's places, each with its radius, whether this phone is there, and whether this phone
 * tells its person of arrivals and departures. A place is made here at the phone's own position, or
 * anywhere by a long press on the map. What the family is told of this person's own arrivals is
 * chosen at the bottom: an adult's choice; a teen's phone always tells.
 */
struct PlacesView: View {
    @EnvironmentObject private var model: Model
    @State private var editing: PlaceEdit?
    @State private var searching = false
    /** The address picked in the search, made into a place once the search sheet has gone. */
    @State private var picked: PlaceEdit?
    @StateObject private var alerts = Act()
    @StateObject private var arrivals = Act()

    var body: some View {
        Form {
            if let state = model.family {
                Section {
                    if state.places.isEmpty {
                        Text("No places yet.").foregroundStyle(.secondary)
                    }
                    ForEach(state.places, id: \.id) { place in
                        HStack {
                            Button {
                                editing = PlaceEdit(place: place, latE7: place.latE7, lonE7: place.lonE7)
                            } label: {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(place.name)
                                    Text(PlaceLimits.radius(place.radiusM, state.units) + (place.here?.boolValue == true ? " · you're here" : ""))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            Toggle("Alerts", isOn: Binding(
                                get: { place.alerts },
                                set: { on in alerts.run { model.app.setPlaceAlerts(place: place, on: on, done: $0) } }
                            ))
                            .labelsHidden()
                            .disabled(alerts.busy)
                            .accessibilityLabel("Alerts for \(place.name)")
                        }
                    }
                    Failed(act: alerts)
                    let seen = state.myPosition
                    Button("Add a place where you are") {
                        if let seen { editing = PlaceEdit(place: nil, latE7: seen.latE7, lonE7: seen.lonE7) }
                    }
                    .disabled(seen == nil)
                    if state.canSearch {
                        Button("Find an address") { searching = true }
                    }
                } footer: {
                    Text("Places are circles on the map, such as home or school. The family's phones say when someone arrives or leaves. Each phone works this out for itself, so your server never learns where your places are. You can also press and hold the map where a place is.")
                }
                ArrivalChecksSection(state: state)
                Section {
                    if state.canChoosePlaceArrivals {
                        Toggle(isOn: Binding(
                            get: { state.placeArrivals },
                            set: { on in arrivals.run { model.app.setPlaceSharing(arrivals: on, whileApprox: state.placeArrivalsWhileApprox, done: $0) } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Tell the family when you arrive or leave")
                                Text("Each family member chooses which places they hear about.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .disabled(arrivals.busy)
                    } else {
                        Text("As a teen, your family is told when you arrive at a place or leave it.")
                    }
                    Toggle(isOn: Binding(
                        get: { state.placeArrivalsWhileApprox },
                        set: { on in arrivals.run { model.app.setPlaceSharing(arrivals: state.placeArrivals, whileApprox: on, done: $0) } }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Also while sharing approximately")
                            Text("Arriving at a place says more about where you are than the area does, so this is off unless you turn it on.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(!state.placeArrivals || arrivals.busy)
                    Failed(act: arrivals)
                } header: {
                    Text("Your arrivals")
                }
            }
        }
        .navigationTitle("Places")
        .sheet(item: $editing) { PlaceSheet(edit: $0).closesForNotification() }
        .sheet(isPresented: $searching, onDismiss: {
            if let picked { editing = picked }
            picked = nil
        }) {
            AddressSearchSheet { found in
                picked = PlaceEdit(place: nil, latE7: found.latE7, lonE7: found.lonE7, name: String(found.name.prefix(PlaceLimits.maxName)))
                searching = false
            }
            .closesForNotification()
        }
    }
}

/**
 * "Not there by" checks, as on Android: this phone alerts its person if someone isn't at one of the
 * family's places by a time, such as school by 8:45 on weekdays. The phone works it out from what
 * the family already sends it, and keeps the checks to itself.
 */
struct ArrivalChecksSection: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @State private var adding = false
    @State private var failed = false
    @StateObject private var removing = Act()

    var body: some View {
        let others = state.people.filter { !$0.isMe }
        Section {
            ForEach(state.arrivalChecks, id: \.id) { k in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(k.name + " at " + (k.placeName ?? "a place that was deleted"))
                        Text(k.text + (k.there ? " · there now" : ""))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Remove", role: .destructive) { removing.run { model.app.removeArrivalCheck(id: k.id, done: $0) } }
                        .buttonStyle(.borderless)
                        .disabled(removing.busy)
                }
            }
            Failed(act: removing)
            if others.isEmpty || state.places.isEmpty {
                Text("A check needs a place and someone else in the family.").font(.footnote).foregroundStyle(.secondary)
            } else if adding {
                CheckEditor(people: others, places: state.places) { saved in
                    failed = !saved
                    if saved { adding = false }
                }
            } else if state.arrivalChecks.count < PlaceLimits.maxChecks {
                Button("Add a check") {
                    failed = false
                    adding = true
                }
            }
            if failed { Text("That didn't save. Try again.").foregroundStyle(.red) }
        } header: {
            Text("Not there by")
        } footer: {
            Text("Get an alert if someone isn't at a place by a time, such as school by 8:45 on weekdays. This phone checks from their arrivals and positions, which it gets anyway, and tells nobody else about the check.")
        }
    }
}

/** A new check: who, where, which days and by when, on the quarter hour, in the phone's own zone. [onDone] says whether it saved, or true for cancel. */
private struct CheckEditor: View {
    let people: [Person]
    let places: [Place]
    let onDone: (Bool) -> Void
    @EnvironmentObject private var model: Model
    @State private var who: Person?
    @State private var place: Place?
    @State private var days: Int32 = 31
    @State private var at: Int32 = 8 * 60 + 45
    @State private var saving = false

    private static let letters = ["M", "T", "W", "T", "F", "S", "S"]
    private static let names = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    private static let quarters: [Int32] = (0..<96).map { Int32($0 * 15) }

    var body: some View {
        Picker("Who", selection: $who) {
            ForEach(people, id: \.accountId) { p in Text(p.name ?? "Someone").tag(Optional(p)) }
        }
        Picker("Where", selection: $place) {
            ForEach(places, id: \.id) { p in Text(p.name).tag(Optional(p)) }
        }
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
        Picker("By", selection: $at) {
            ForEach(Self.quarters, id: \.self) { m in Text(TeenWords.shared.clock(min: m)).tag(m) }
        }
        if days == 0 { Text("Choose at least one day.").font(.footnote) }
        HStack {
            Button("Add") { save() }
                .buttonStyle(.borderless)
                .disabled(days == 0 || saving)
            Spacer()
            Button("Cancel") { onDone(true) }.buttonStyle(.borderless)
        }
        .onAppear {
            if who == nil { who = people.first }
            if place == nil { place = places.first }
        }
    }

    private func save() {
        guard let who, let place else { return }
        saving = true
        model.app.addArrivalCheck(account: who.accountId, place: place.id, days: days, atMin: at, tz: TimeZone.current.identifier) { ok in
            saving = false
            onDone(ok.boolValue)
        }
    }
}

/**
 * Makes a place at a point, or changes or deletes one. A teen sees someone else's place without
 * the means to change it (§8.2).
 */
struct PlaceSheet: View {
    let edit: PlaceEdit
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var radius: Double
    /** Whether the person moved the slider: a place made elsewhere may be larger than the slider goes, or between its steps, and keeps its radius otherwise. */
    @State private var moved = false
    @State private var busy = false
    @State private var failed = false
    @State private var deleting = false

    init(edit: PlaceEdit) {
        self.edit = edit
        _name = State(initialValue: edit.place?.name ?? edit.name)
        _radius = State(initialValue: min(Double(edit.place?.radiusM ?? PlaceLimits.defaultRadius), PlaceLimits.maxRadius))
    }

    private var canChange: Bool { edit.place?.canChange ?? true }

    /** The radius to save: the slider's, in steps of 25 m, or the place's own until the slider is moved. */
    private var metres: Int64 {
        if let own = edit.place?.radiusM, !moved { return own }
        return Int64((radius / 25).rounded()) * 25
    }

    private var units: Units { model.family?.units ?? Units.metric }

    var body: some View {
        NavigationStack {
            Form {
                if canChange {
                    Section {
                        TextField("Name", text: $name)
                            .onChange(of: name) { _, new in
                                if new.count > PlaceLimits.maxName { name = String(new.prefix(PlaceLimits.maxName)) }
                            }
                    }
                    Section {
                        Text("Radius: " + PlaceLimits.radius(metres, units))
                        Slider(value: Binding(get: { radius }, set: { new in
                            if new != radius { moved = true }
                            radius = new
                        }), in: PlaceLimits.minRadius ... PlaceLimits.maxRadius, step: 25)
                            .accessibilityValue(PlaceLimits.radius(metres, units))
                    } footer: {
                        Text("Someone is at the place while their phone is inside this circle.")
                    }
                    if failed {
                        Text("That didn't go through. Check that you're connected, and try again.").foregroundStyle(.red)
                    }
                    if edit.place != nil {
                        Section {
                            Button("Delete this place", role: .destructive) { deleting = true }
                                .disabled(busy)
                        }
                    }
                } else {
                    Text(PlaceLimits.radius(edit.place?.radiusM ?? 0, units) + ". Only an adult, or the teen who made it, can change it.")
                }
                if let place = edit.place {
                    Section {
                        DirectionsButton(latE7: place.latE7, lonE7: place.lonE7, label: "Directions to \(place.name)")
                    } footer: {
                        Text("Apple Maps gets this position, and nothing else from Kinfold.")
                    }
                }
            }
            .navigationTitle(edit.place == nil ? "Add a place" : edit.place!.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(canChange ? "Cancel" : "Close") { dismiss() }
                }
                if canChange {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(busy ? "Saving…" : "Save") { save() }
                            .disabled(busy || name.trimmed.isEmpty)
                    }
                }
            }
            .confirmationDialog("Delete \(edit.place?.name ?? "this place")?", isPresented: $deleting, titleVisibility: .visible) {
                Button("Delete", role: .destructive) { delete() }
                Button("Keep it", role: .cancel) {}
            } message: {
                Text("It goes from every phone in the family, and nobody hears of arrivals there any more.")
            }
        }
    }

    private func save() {
        busy = true
        failed = false
        let done: (Place?) -> Void = { place in
            busy = false
            if place != nil { dismiss() } else { failed = true }
        }
        if let place = edit.place {
            model.app.changePlace(place: place, name: name.trimmed, latE7: edit.latE7, lonE7: edit.lonE7, radiusM: metres, done: done)
        } else {
            model.app.addPlace(name: name.trimmed, latE7: edit.latE7, lonE7: edit.lonE7, radiusM: metres, done: done)
        }
    }

    private func delete() {
        guard let place = edit.place else { return }
        busy = true
        failed = false
        model.app.deletePlace(place: place) { ok in
            busy = false
            if ok.boolValue { dismiss() } else { failed = true }
        }
    }
}

/**
 * Finds an address with the server's search add-on (API.md §13) and hands back the one picked.
 * The words go to the family's server, which the sheet says; the phone's position doesn't.
 */
struct AddressSearchSheet: View {
    let onPick: (FoundAddress) -> Void
    @EnvironmentObject private var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var busy = false
    @State private var answer: SearchAnswer?
    @FocusState private var focused: Bool

    /** The most characters typed: the server takes 256 bytes, and the core cuts to fit. */
    private static let maxText = 120

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Street address or place", text: $text)
                        .focused($focused)
                        .submitLabel(.search)
                        .autocorrectionDisabled()
                        .onSubmit(search)
                        .onChange(of: text) { _, new in
                            if new.count > Self.maxText { text = String(new.prefix(Self.maxText)) }
                        }
                } footer: {
                    Text("Your family's server sees what you search for. It doesn't learn where you are.")
                }
                if busy {
                    Section { ProgressView("Searching…") }
                } else if let answer {
                    if let message = answer.message {
                        Section { Text(message).foregroundStyle(.secondary) }
                    }
                    if !answer.results.isEmpty {
                        Section {
                            ForEach(Array(answer.results.enumerated()), id: \.offset) { _, found in
                                Button { onPick(found) } label: {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(found.name).foregroundStyle(.primary)
                                        if !found.address.isEmpty {
                                            Text(found.address).font(.caption).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Find an address")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Search", action: search)
                        .disabled(busy || text.trimmed.isEmpty)
                }
            }
            .onAppear { focused = true }
        }
    }

    private func search() {
        guard !busy, !text.trimmed.isEmpty else { return }
        busy = true
        let lang = Locale.current.language.languageCode?.identifier
        model.app.searchAddress(text: text, lang: lang, regionId: model.maps.regionId) { found in
            answer = found
            busy = false
        }
    }
}
