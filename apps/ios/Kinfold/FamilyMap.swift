// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The family on a map: MapLibre Native, drawing from files on the phone and nothing else.

import KinfoldCore
import MapLibre
import SwiftUI
import UIKit

/**
 * Each person's latest position as a dot with their initials, with their name and how long ago
 * beside it, over the family's places as shaded circles with their names. A long press anywhere
 * hands its position to [onLongPress], for making a place there. The style is apps/maps' (inside the app, under assets/), with its world map at every
 * zoom and the family's region on top of it from zoom 7 when one is on the phone. No style, tile
 * or font is fetched from anywhere while the map is drawn.
 */
struct FamilyMap: UIViewRepresentable {
    let people: [Person]
    let region: URL?
    let version: Int
    /** The trusted time, for how long ago each position was. */
    let now: Int64
    var places: [Place] = []
    /** A long press on the map, with where it was: latitude and longitude in 1e-7 degrees. */
    var onLongPress: ((Int64, Int64) -> Void)? = nil
    let log: (String, [String], [Any]) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(log: log)
    }

    func makeUIView(context: Context) -> MLNMapView {
        MLNLoggingConfiguration.shared.loggingLevel = .error
        let dark = context.environment.colorScheme == .dark
        let view = MLNMapView(frame: .zero, styleURL: Self.styleURL(region: region, version: version, dark: dark))
        view.delegate = context.coordinator
        view.logoView.isHidden = true
        view.attributionButton.isHidden = true
        view.compassView.isHidden = true
        view.isRotateEnabled = false
        view.isPitchEnabled = false
        // VoiceOver can't read the map's dots, so the map is one element that says where the same is in words.
        view.isAccessibilityElement = true
        view.accessibilityLabel = "Map of your family. Everyone on it is also listed below the map."
        let press = UILongPressGestureRecognizer(target: context.coordinator, action: #selector(Coordinator.pressed(_:)))
        view.addGestureRecognizer(press)
        context.coordinator.region = region != nil
        context.coordinator.started = Date()
        context.coordinator.version = version
        context.coordinator.dark = dark
        context.coordinator.log("map", ["state"], ["ready"])
        return view
    }

    func updateUIView(_ view: MLNMapView, context: Context) {
        let c = context.coordinator
        c.people = people
        c.places = places
        c.now = now
        c.onLongPress = onLongPress
        // The style again whenever the region on the phone changes, or dark mode does.
        let dark = context.environment.colorScheme == .dark
        if c.version != version || c.dark != dark {
            c.version = version
            c.dark = dark
            c.restyling(region: region != nil)
            view.styleURL = Self.styleURL(region: region, version: version, dark: dark)
        } else {
            c.show(view)
        }
    }

    /**
     * The style, or in dark mode the dark one, with its placeholders filled in (apps/maps/README.md),
     * written where the map can read it.
     */
    static func styleURL(region: URL?, version: Int, dark: Bool) -> URL? {
        guard let assets = Bundle.main.url(forResource: "assets", withExtension: nil),
              let raw = try? String(contentsOf: assets.appendingPathComponent(dark ? "style-dark.json" : "style.json"), encoding: .utf8) else { return nil }
        func file(_ url: URL) -> String {
            var s = URL(fileURLWithPath: url.path).absoluteString
            while s.hasSuffix("/") { s.removeLast() }
            return s
        }
        var text = raw
            .replacingOccurrences(of: "pmtiles://KINFOLD_WORLD", with: "pmtiles://" + file(assets.appendingPathComponent("world.pmtiles")))
            .replacingOccurrences(of: "KINFOLD_GLYPHS", with: file(assets.appendingPathComponent("glyphs")))
        if let region {
            text = text.replacingOccurrences(of: "pmtiles://KINFOLD_REGION", with: "pmtiles://" + file(region))
        } else if let data = text.data(using: .utf8),
                  var style = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            // Without a region, its source and the layers that use it go.
            if var sources = style["sources"] as? [String: Any] {
                sources.removeValue(forKey: "region")
                style["sources"] = sources
            }
            if let layers = style["layers"] as? [[String: Any]] {
                style["layers"] = layers.filter { ($0["source"] as? String) != "region" }
            }
            if let out = try? JSONSerialization.data(withJSONObject: style), let s = String(data: out, encoding: .utf8) {
                text = s
            }
        }
        let out = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("style-\(version)-\(region == nil ? 0 : 1)\(dark ? "-dark" : "").json")
        do {
            try text.write(to: out, atomically: true, encoding: .utf8)
        } catch {
            return nil
        }
        return out
    }

    final class Coordinator: NSObject, MLNMapViewDelegate {
        let log: (String, [String], [Any]) -> Void
        var people: [Person] = []
        var places: [Place] = []
        var now: Int64 = 0
        var onLongPress: ((Int64, Int64) -> Void)?
        var region = false
        var version = 0
        var dark = false
        var started = Date()
        private var styled = false
        private var first = false
        private var count = 0
        private var lastAt = Date.distantPast
        private var lastZoom = -1
        private var fitted = false

        init(log: @escaping (String, [String], [Any]) -> Void) {
            self.log = log
        }

        func mapView(_ mapView: MLNMapView, didFinishLoading style: MLNStyle) {
            // The places go under the family, so a person at a place is drawn over it.
            let areas = MLNShapeSource(identifier: "places", features: [], options: nil)
            style.addSource(areas)
            let area = MLNFillStyleLayer(identifier: "place_area", source: areas)
            area.fillColor = NSExpression(forConstantValue: Self.tangerine)
            area.fillOpacity = NSExpression(forConstantValue: 0.15)
            style.addLayer(area)
            let edge = MLNLineStyleLayer(identifier: "place_edge", source: areas)
            edge.lineColor = NSExpression(forConstantValue: Self.tangerine)
            edge.lineWidth = NSExpression(forConstantValue: 2)
            style.addLayer(edge)
            let names = MLNShapeSource(identifier: "place_names", features: [], options: nil)
            style.addSource(names)
            let name = MLNSymbolStyleLayer(identifier: "place_name", source: names)
            name.text = NSExpression(forKeyPath: "name")
            name.textFontNames = NSExpression(forConstantValue: ["Noto Sans Medium"])
            name.textFontSize = NSExpression(forConstantValue: 12)
            name.textColor = NSExpression(forConstantValue: UIColor(red: 0x9A / 255, green: 0x4A / 255, blue: 0x10 / 255, alpha: 1))
            name.textHaloColor = NSExpression(forConstantValue: UIColor.white)
            name.textHaloWidth = NSExpression(forConstantValue: 2)
            style.addLayer(name)

            let source = MLNShapeSource(identifier: "family", features: [], options: nil)
            style.addSource(source)

            let dot = MLNCircleStyleLayer(identifier: "family_dot", source: source)
            dot.circleRadius = NSExpression(forConstantValue: 14)
            dot.circleColor = NSExpression(forConstantValue: Self.tangerine)
            dot.circleStrokeColor = NSExpression(forConstantValue: UIColor.white)
            dot.circleStrokeWidth = NSExpression(forConstantValue: 2)
            style.addLayer(dot)

            let initials = MLNSymbolStyleLayer(identifier: "family_initials", source: source)
            initials.text = NSExpression(forKeyPath: "initials")
            initials.textFontNames = NSExpression(forConstantValue: ["Noto Sans Medium"])
            initials.textFontSize = NSExpression(forConstantValue: 12)
            initials.textColor = NSExpression(forConstantValue: UIColor.white)
            initials.textAllowsOverlap = NSExpression(forConstantValue: true)
            initials.textIgnoresPlacement = NSExpression(forConstantValue: true)
            style.addLayer(initials)

            let label = MLNSymbolStyleLayer(identifier: "family_label", source: source)
            label.text = NSExpression(forKeyPath: "label")
            label.textFontNames = NSExpression(forConstantValue: ["Noto Sans Medium"])
            label.textFontSize = NSExpression(forConstantValue: 12)
            label.textColor = NSExpression(forConstantValue: UIColor(red: 0x1E / 255, green: 0x21 / 255, blue: 0x30 / 255, alpha: 1))
            label.textHaloColor = NSExpression(forConstantValue: UIColor.white)
            label.textHaloWidth = NSExpression(forConstantValue: 1.5)
            label.textAnchor = NSExpression(forConstantValue: "top")
            label.textOffset = NSExpression(forConstantValue: NSValue(cgVector: CGVector(dx: 0, dy: 1.4)))
            style.addLayer(label)

            styled = true
            first = true
            count = 0
            log("map", ["state", "region", "took_ms"], ["style_loaded", KotlinBoolean(value: region), KotlinLong(value: Int64(Date().timeIntervalSince(started) * 1000))])
            show(mapView)
        }

        /**
         * A new style is on its way: what the old one draws until the new one loads isn't logged as
         * the new one's.
         */
        func restyling(region: Bool) {
            self.region = region
            started = Date()
            styled = false
            first = false
        }

        /** Puts the family and the places on the map, and fits the camera to the family once. */
        func show(_ mapView: MLNMapView) {
            guard styled, let source = mapView.style?.source(withIdentifier: "family") as? MLNShapeSource else { return }
            var areas: [MLNShape & MLNFeature] = []
            var names: [MLNShape & MLNFeature] = []
            for p in places {
                areas.append(Self.area(p))
                let f = MLNPointFeature()
                f.coordinate = CLLocationCoordinate2D(latitude: Double(p.latE7) / 1e7, longitude: Double(p.lonE7) / 1e7)
                f.attributes = ["name": p.name]
                names.append(f)
            }
            (mapView.style?.source(withIdentifier: "places") as? MLNShapeSource)?.shape = MLNShapeCollectionFeature(shapes: areas)
            (mapView.style?.source(withIdentifier: "place_names") as? MLNShapeSource)?.shape = MLNShapeCollectionFeature(shapes: names)
            var coordinates: [CLLocationCoordinate2D] = []
            var features: [MLNShape & MLNFeature] = []
            // A dot for each person, naming the device it came from when they have several; a
            // teen's devices each have a dot of their own (plan §5).
            for p in people {
                for pin in p.pins {
                    let s = pin.seen
                    let c = CLLocationCoordinate2D(latitude: Double(s.latE7) / 1e7, longitude: Double(s.lonE7) / 1e7)
                    let f = MLNPointFeature()
                    f.coordinate = c
                    let label = [p.name ?? "Someone", pin.device?.label, Self.ago(now - s.ts)].compactMap { $0 }
                    f.attributes = ["initials": Self.initials(p.name), "label": label.joined(separator: " · ")]
                    features.append(f)
                    coordinates.append(c)
                }
            }
            source.shape = MLNShapeCollectionFeature(shapes: features)
            guard !fitted, let firstCoordinate = coordinates.first else { return }
            fitted = true
            if coordinates.count == 1 {
                mapView.setCenter(firstCoordinate, zoomLevel: 14, animated: false)
                return
            }
            var sw = firstCoordinate
            var ne = firstCoordinate
            for c in coordinates {
                sw.latitude = min(sw.latitude, c.latitude)
                sw.longitude = min(sw.longitude, c.longitude)
                ne.latitude = max(ne.latitude, c.latitude)
                ne.longitude = max(ne.longitude, c.longitude)
            }
            mapView.setVisibleCoordinateBounds(MLNCoordinateBounds(sw: sw, ne: ne), edgePadding: UIEdgeInsets(top: 60, left: 60, bottom: 60, right: 60), animated: false, completionHandler: nil)
            if mapView.zoomLevel > 15 { mapView.setZoomLevel(15, animated: false) }
        }

        // The log gets counts only, so it shows that the files were read and drawn without saying
        // where the map was: when a style first draws in full, then when the map comes to rest at
        // another whole zoom level or after half a minute, ten times a style at most.
        //
        // MapLibre doesn't always report a finished map after the style changes, once the view has
        // drawn one in full. So a style has also drawn in full when the map first comes to rest
        // after it loaded: the map rests only once everything it shows is loaded and drawn.

        func mapViewDidFinishRenderingMap(_ mapView: MLNMapView, fullyRendered: Bool) {
            if fullyRendered && first { record(mapView, "rendered") }
        }

        func mapViewDidBecomeIdle(_ mapView: MLNMapView) {
            guard styled else { return }
            if first {
                record(mapView, "rendered")
                return
            }
            let zoom = Int(mapView.zoomLevel)
            if count >= 1 && count < 10 && (zoom != lastZoom || Date().timeIntervalSince(lastAt) >= 30) {
                record(mapView, "idle")
            }
        }

        func mapViewDidFailLoadingMap(_ mapView: MLNMapView, withError error: Error) {
            // The reason is left out: it can name a tile, and a tile says where the map was.
            log("map", ["state"], ["failed"])
        }

        private func record(_ mapView: MLNMapView, _ state: String) {
            first = false
            count += 1
            lastAt = Date()
            lastZoom = Int(mapView.zoomLevel)
            let ids = (mapView.style?.layers ?? []).map(\.identifier)
            func features(_ prefix: String) -> Int64 {
                let layers = Set(ids.filter { $0.hasPrefix(prefix) })
                return layers.isEmpty ? 0 : Int64(mapView.visibleFeatures(in: mapView.bounds, styleLayerIdentifiers: layers).count)
            }
            log("map", ["state", "region", "took_ms", "world_features", "region_features", "zoom"], [
                state,
                KotlinBoolean(value: region),
                KotlinLong(value: Int64(Date().timeIntervalSince(started) * 1000)),
                KotlinLong(value: features("world_")),
                KotlinLong(value: features("region_")),
                KotlinLong(value: Int64(lastZoom)),
            ])
        }

        @objc func pressed(_ press: UILongPressGestureRecognizer) {
            guard press.state == .began, let onLongPress, let view = press.view as? MLNMapView else { return }
            let c = view.convert(press.location(in: view), toCoordinateFrom: view)
            onLongPress(Int64((c.latitude * 1e7).rounded()), Int64((c.longitude * 1e7).rounded()))
        }

        /** The brand's tangerine (plan §11). */
        static let tangerine = UIColor(red: 0xE8 / 255, green: 0x70 / 255, blue: 0x1F / 255, alpha: 1)

        /** A place as a circle of 64 sides: near enough at the sizes a place has. */
        static func area(_ p: Place) -> MLNPolygonFeature {
            let lat = Double(p.latE7) / 1e7
            let lon = Double(p.lonE7) / 1e7
            let metresPerDegree = 111_320.0
            let r = Double(p.radiusM)
            var ring: [CLLocationCoordinate2D] = []
            for i in 0 ... 64 {
                let a = 2 * Double.pi * Double(i) / 64
                let dLat = r * cos(a) / metresPerDegree
                let dLon = r * sin(a) / (metresPerDegree * max(cos(lat * .pi / 180), 0.01))
                ring.append(CLLocationCoordinate2D(latitude: lat + dLat, longitude: lon + dLon))
            }
            return MLNPolygonFeature(coordinates: ring, count: UInt(ring.count))
        }

        static func initials(_ name: String?) -> String {
            let words = (name ?? "").split(separator: " ").prefix(2)
            let s = words.compactMap { $0.first.map(String.init) }.joined().uppercased()
            return s.isEmpty ? "?" : s
        }

        /** What stands for how long ago a time was when it is more than a minute ahead. */
        static let unclear = "at an unclear time"

        static func ago(_ ms: Int64) -> String {
            if ms < -60_000 { return unclear }
            let minutes = ms / 60_000
            if minutes < 1 { return "now" }
            if minutes < 60 { return "\(minutes) min" }
            let hours = minutes / 60
            if hours < 24 { return "\(hours) h" }
            return "\(hours / 24) d"
        }
    }
}
