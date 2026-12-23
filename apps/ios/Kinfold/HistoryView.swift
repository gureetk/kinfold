// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// A person's history, a day at a time: the trail and its stays on the map, and the stays and moves
// in a list. It comes from this phone alone, which keeps what it received for the days chosen.

import KinfoldCore
import MapLibre
import SwiftUI
import UIKit

struct HistoryView: View {
    let person: Person
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var maps: Maps
    @State private var back = 0
    @State private var points: [Point] = []
    @State private var segments: [Segment] = []
    @State private var selected: Segment?
    @State private var loaded = false
    /** The start of the day last asked for: an answer for another comes too late, and is dropped. */
    @State private var asked: Int64 = 0

    var body: some View {
        let days = Int(model.family?.historyDays ?? 7)
        // Read again when the day changes, and when a new position arrives today.
        let latest = model.family?.people.first { $0.accountId == person.accountId }?.seen?.ts ?? 0
        let current = model.family?.people.first { $0.accountId == person.accountId }
        List {
            // Directions to where they are now, in Maps.
            if let p = current, !p.isMe, p.sharing != "approx", let seen = p.seen {
                Section {
                    DirectionsButton(latE7: seen.latE7, lonE7: seen.lonE7, label: "Directions to \(p.name ?? "them")")
                } footer: {
                    Text("Apple Maps gets this position, and nothing else from Kinfold.")
                }
            }
            if let p = current, !p.isMe {
                AskToCheckInSection(person: p)
            }
            Section {
                Picker("Day", selection: $back) {
                    ForEach(0 ..< max(days, 1), id: \.self) { i in
                        Text(Self.dayName(i)).tag(i)
                    }
                }
                TrailMap(points: points, segments: segments, selected: selected, region: maps.file, version: maps.version)
                    .frame(height: 300)
                    .listRowInsets(EdgeInsets())
            }
            Section {
                if !loaded {
                    Text("Reading the history…").foregroundStyle(.secondary)
                } else if segments.isEmpty {
                    Text(points.isEmpty ? "No positions on this day." : "Not enough positions on this day to say where they stayed.")
                        .foregroundStyle(.secondary)
                }
                ForEach(Array(segments.reversed().enumerated()), id: \.offset) { _, s in
                    Button {
                        selected = selected == s ? nil : s
                    } label: {
                        SegmentRow(segment: s, selected: selected == s)
                    }
                    .buttonStyle(.plain)
                }
            } footer: {
                Text("This phone keeps \(days) \(days == 1 ? "day" : "days") of history, and nothing more: it starts when this phone joined the family, and misses times when this phone was off or nothing was shared. The server keeps none.")
            }
        }
        .navigationTitle(person.isMe ? "Your History" : "\(person.name ?? "Someone")'s History")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: "\(back)-\(back == 0 ? latest : 0)") { load() }
        // Midnight, or another time zone: "Today" is another day now.
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.significantTimeChangeNotification)) { _ in load() }
    }

    private func load() {
        let calendar = Calendar.current
        let today = calendar.startOfDay(for: Date())
        guard let day = calendar.date(byAdding: .day, value: -back, to: today),
              let next = calendar.date(byAdding: .day, value: 1, to: day) else { return }
        let from = Int64(day.timeIntervalSince1970 * 1000)
        let to = Int64(next.timeIntervalSince1970 * 1000)
        if from != asked {
            // Another day's trail mustn't stand under this day's name while this one is read.
            asked = from
            points = []
            segments = []
            loaded = false
        }
        model.app.history(account: person.accountId, fromMs: from, toMs: to) { ps in
            guard from == asked else { return }
            points = ps
            segments = Timeline.shared.of(points: ps)
            if let s = selected, s.from < from || s.to >= to { selected = nil }
            loaded = true
        }
    }

    /** "Today", "Yesterday", then "Mon 30". */
    static func dayName(_ back: Int) -> String {
        switch back {
        case 0: return "Today"
        case 1: return "Yesterday"
        default:
            let day = Calendar.current.date(byAdding: .day, value: -back, to: Date()) ?? Date()
            return day.formatted(.dateTime.weekday(.abbreviated).day())
        }
    }

    /** "45 s", "18 min", "2 h 5 min". */
    static func duration(_ ms: Int64) -> String {
        let min = ms / 60_000
        if ms < 60_000 { return "\(ms / 1_000) s" }
        if min < 60 { return "\(min) min" }
        return min % 60 == 0 ? "\(min / 60) h" : "\(min / 60) h \(min % 60) min"
    }

    /** "450 m", "3.2 km", "120 km", or in feet and miles, as the person chose (plan §11). */
    static func distance(_ m: Int64, _ units: Units) -> String { units.distance(m: m) }
}

private struct SegmentRow: View {
    let segment: Segment
    let selected: Bool
    @EnvironmentObject private var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            if let stay = segment as? Stay {
                Text(stay.approx ? "Stayed in one area (approximate)" : "Stayed in one place").font(.headline)
            } else if let move = segment as? Move {
                Text("Moved \(HistoryView.distance(move.distanceM, model.family?.units ?? Units.metric))").font(.headline)
            }
            Text("\(Shared.timeOfDay(segment.from)) – \(Shared.timeOfDay(segment.to)) · \(HistoryView.duration(segment.to - segment.from))")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if selected {
                Text("Shown on the map").font(.caption).foregroundStyle(Brand.accent)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
    }
}

/** How many days of history this phone keeps: the person's choice, unless a teen's guardians decide. */
struct HistorySection: View {
    let state: FamilyState
    @EnvironmentObject private var model: Model
    @StateObject private var act = Act()

    var body: some View {
        Section {
            if state.canChooseHistory {
                Picker("Keep History For", selection: Binding(
                    get: { Int(state.historyDays) },
                    set: { days in act.run { model.app.setHistoryDays(days: Int32(days), done: $0) } }
                )) {
                    ForEach([1, 3, 7, 14, 30], id: \.self) { days in
                        Text(days == 1 ? "1 day" : "\(days) days").tag(days)
                    }
                }
                .disabled(act.busy)
                Failed(act: act)
            } else {
                Text("Your guardians chose to keep \(state.historyDays) \(state.historyDays == 1 ? "day" : "days") of history.")
            }
        } header: {
            Text("History")
        } footer: {
            Text("How long this phone keeps where everyone has been. It's kept on this phone only, and older days are deleted.")
        }
    }
}

/**
 * A day of someone's history on the map: the trail through their points, and a dot at each stay.
 * Drawn from the same files on the phone as the family map; the points never leave the phone.
 */
struct TrailMap: UIViewRepresentable {
    let points: [Point]
    let segments: [Segment]
    let selected: Segment?
    let region: URL?
    let version: Int

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIView(context: Context) -> MLNMapView {
        let dark = context.environment.colorScheme == .dark
        let view = MLNMapView(frame: .zero, styleURL: FamilyMap.styleURL(region: region, version: version, dark: dark))
        view.delegate = context.coordinator
        view.isAccessibilityElement = true
        view.accessibilityLabel = "Map of the trail. Each stay and move is also listed below the map."
        view.logoView.isHidden = true
        view.attributionButton.isHidden = true
        view.compassView.isHidden = true
        view.isRotateEnabled = false
        view.isPitchEnabled = false
        context.coordinator.version = version
        context.coordinator.dark = dark
        return view
    }

    func updateUIView(_ view: MLNMapView, context: Context) {
        let c = context.coordinator
        let changed = c.points != points
        c.points = points
        c.stays = segments.compactMap { $0 as? Stay }
        let dark = context.environment.colorScheme == .dark
        if c.version != version || c.dark != dark {
            c.version = version
            c.dark = dark
            view.styleURL = FamilyMap.styleURL(region: region, version: version, dark: dark)
            return
        }
        if changed { c.show(view) }
        if c.selected != selected {
            c.selected = selected
            c.focus(view)
        }
    }

    final class Coordinator: NSObject, MLNMapViewDelegate {
        var points: [Point] = []
        var stays: [Stay] = []
        var selected: Segment?
        var version = 0
        var dark = false
        private var styled = false

        func mapView(_ mapView: MLNMapView, didFinishLoading style: MLNStyle) {
            let trail = MLNShapeSource(identifier: "trail", shape: nil, options: nil)
            style.addSource(trail)
            let stays = MLNShapeSource(identifier: "stays", shape: nil, options: nil)
            style.addSource(stays)

            let line = MLNLineStyleLayer(identifier: "trail_line", source: trail)
            line.lineColor = NSExpression(forConstantValue: UIColor(red: 0xE8 / 255, green: 0x70 / 255, blue: 0x1F / 255, alpha: 1))
            line.lineWidth = NSExpression(forConstantValue: 4)
            line.lineJoin = NSExpression(forConstantValue: "round")
            line.lineCap = NSExpression(forConstantValue: "round")
            style.addLayer(line)

            let dot = MLNCircleStyleLayer(identifier: "trail_stay", source: stays)
            dot.circleRadius = NSExpression(forConstantValue: 8)
            dot.circleColor = NSExpression(forConstantValue: UIColor(red: 0x1E / 255, green: 0x21 / 255, blue: 0x30 / 255, alpha: 1))
            dot.circleStrokeColor = NSExpression(forConstantValue: UIColor.white)
            dot.circleStrokeWidth = NSExpression(forConstantValue: 3)
            style.addLayer(dot)

            let label = MLNSymbolStyleLayer(identifier: "trail_stay_label", source: stays)
            label.text = NSExpression(forKeyPath: "label")
            label.textFontNames = NSExpression(forConstantValue: ["Noto Sans Medium"])
            label.textFontSize = NSExpression(forConstantValue: 12)
            label.textColor = NSExpression(forConstantValue: UIColor(red: 0x1E / 255, green: 0x21 / 255, blue: 0x30 / 255, alpha: 1))
            label.textHaloColor = NSExpression(forConstantValue: UIColor.white)
            label.textHaloWidth = NSExpression(forConstantValue: 1.5)
            label.textAnchor = NSExpression(forConstantValue: "top")
            label.textOffset = NSExpression(forConstantValue: NSValue(cgVector: CGVector(dx: 0, dy: 1.2)))
            style.addLayer(label)

            styled = true
            show(mapView)
        }

        /** Puts the trail and the stays on the map, and fits the camera to the day. */
        func show(_ mapView: MLNMapView) {
            guard styled,
                  let trail = mapView.style?.source(withIdentifier: "trail") as? MLNShapeSource,
                  let staySource = mapView.style?.source(withIdentifier: "stays") as? MLNShapeSource else { return }
            var coordinates = points.map { CLLocationCoordinate2D(latitude: Double($0.latE7) / 1e7, longitude: Double($0.lonE7) / 1e7) }
            trail.shape = coordinates.count > 1 ? MLNPolylineFeature(coordinates: &coordinates, count: UInt(coordinates.count)) : nil
            var features: [MLNShape & MLNFeature] = []
            for s in stays {
                let f = MLNPointFeature()
                f.coordinate = CLLocationCoordinate2D(latitude: Double(s.latE7) / 1e7, longitude: Double(s.lonE7) / 1e7)
                f.attributes = ["label": Shared.timeOfDay(s.from) + " – " + Shared.timeOfDay(s.to)]
                features.append(f)
            }
            staySource.shape = MLNShapeCollectionFeature(shapes: features)
            fit(mapView, coordinates, animated: false)
        }

        /** Moves the map to the selected stay or move. */
        func focus(_ mapView: MLNMapView) {
            guard styled else { return }
            if let stay = selected as? Stay {
                mapView.setCenter(CLLocationCoordinate2D(latitude: Double(stay.latE7) / 1e7, longitude: Double(stay.lonE7) / 1e7), zoomLevel: 15, animated: true)
            } else if let move = selected as? Move {
                fit(mapView, move.points.map { CLLocationCoordinate2D(latitude: Double($0.latE7) / 1e7, longitude: Double($0.lonE7) / 1e7) }, animated: true)
            }
        }

        private func fit(_ mapView: MLNMapView, _ coordinates: [CLLocationCoordinate2D], animated: Bool) {
            guard let first = coordinates.first else { return }
            var sw = first
            var ne = first
            for c in coordinates {
                sw.latitude = min(sw.latitude, c.latitude)
                sw.longitude = min(sw.longitude, c.longitude)
                ne.latitude = max(ne.latitude, c.latitude)
                ne.longitude = max(ne.longitude, c.longitude)
            }
            if sw.latitude == ne.latitude && sw.longitude == ne.longitude {
                mapView.setCenter(first, zoomLevel: 15, animated: animated)
                return
            }
            mapView.setVisibleCoordinateBounds(MLNCoordinateBounds(sw: sw, ne: ne), edgePadding: UIEdgeInsets(top: 40, left: 40, bottom: 40, right: 40), animated: animated, completionHandler: nil)
            if mapView.zoomLevel > 16 { mapView.setZoomLevel(16, animated: animated) }
        }
    }
}

/**
 * Directions to a position in Apple Maps (plan Phase 5, directions hand-off). Maps gets the
 * position and nothing else: no name, no label.
 */
enum Directions {
    /** `https://maps.apple.com/?daddr=LAT,LON`, in degrees to six places (about 10 cm). */
    static func url(latE7: Int64, lonE7: Int64) -> URL? {
        let posix = Locale(identifier: "en_US_POSIX")
        let lat = String(format: "%.6f", locale: posix, Double(latE7) / 1e7)
        let lon = String(format: "%.6f", locale: posix, Double(lonE7) / 1e7)
        return URL(string: "https://maps.apple.com/?daddr=\(lat),\(lon)")
    }
}

/** A button for directions to a position, for a Section whose footer says what Maps learns. */
struct DirectionsButton: View {
    let latE7: Int64
    let lonE7: Int64
    let label: String
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button {
            if let url = Directions.url(latE7: latE7, lonE7: lonE7) { openURL(url) }
        } label: {
            Label(label, systemImage: "arrow.triangle.turn.up.right.diamond")
        }
    }
}
