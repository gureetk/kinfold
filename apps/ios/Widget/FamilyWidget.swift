// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The home-screen widget's extension: the family at a glance, and Check in, as the app last wrote
// them (WidgetFile). It never loads the core and never goes to the server: the app has it read the
// file again whenever what it shows changes.

import SwiftUI
import UIKit
import WidgetKit

@main
struct FamilyWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: WidgetFile.kind, provider: FamilyProvider()) { entry in
            FamilyWidgetView(snapshot: entry.snapshot)
        }
        .configurationDisplayName("Family")
        .description("Where your family is, at a glance, and Check in.")
        .supportedFamilies([.systemMedium])
    }
}

struct FamilyEntry: TimelineEntry {
    let date: Date
    let snapshot: WidgetSnapshot
}

/** One entry, from the file, until the app says it changed: times are times of day, so nothing goes stale on its own. */
struct FamilyProvider: TimelineProvider {
    func placeholder(in context: Context) -> FamilyEntry {
        FamilyEntry(date: Date(), snapshot: .placeholder)
    }

    func getSnapshot(in context: Context, completion: @escaping (FamilyEntry) -> Void) {
        completion(FamilyEntry(date: Date(), snapshot: WidgetFile.read() ?? (context.isPreview ? .placeholder : .notSetUp)))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<FamilyEntry>) -> Void) {
        completion(Timeline(entries: [FamilyEntry(date: Date(), snapshot: WidgetFile.read() ?? .notSetUp)], policy: .never))
    }
}

extension WidgetSnapshot {
    /** What the gallery and a loading widget show, with no one's name. */
    static let placeholder = WidgetSnapshot(lines: [], note: "Your family at a glance.", more: 0, inFamily: true)
}

struct FamilyWidgetView: View {
    let snapshot: WidgetSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Kinfold").font(.headline)
                Spacer()
                if snapshot.inFamily {
                    Link(destination: WidgetFile.checkInURL) {
                        Text("Check in")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(Capsule().fill(WidgetColors.tangerine))
                    }
                }
            }
            if let note = snapshot.note {
                Text(note).font(.subheadline).foregroundStyle(.secondary)
            }
            ForEach(snapshot.lines) { line in
                LineView(line: line)
            }
            if snapshot.more > 0 {
                Text(snapshot.more == 1 ? "and 1 more" : "and \(snapshot.more) more").font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .widgetURL(WidgetFile.openURL)
        .containerBackground(WidgetColors.background, for: .widget)
    }
}

struct LineView: View {
    let line: WidgetSnapshot.Line

    var body: some View {
        HStack(spacing: 8) {
            Text(line.initials)
                .font(.caption.weight(.bold))
                .foregroundStyle(.white)
                .frame(width: 24, height: 24)
                .background(Circle().fill(line.sos ? WidgetColors.sos : WidgetColors.tangerine))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text(line.name).font(.caption.weight(.semibold)).lineLimit(1)
                Text(line.place).font(.caption2).foregroundStyle(line.sos ? WidgetColors.sos : .secondary).lineLimit(1)
            }
            Spacer(minLength: 4)
            if let time = time {
                Text(time).font(.caption2).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel([line.name, line.place, time.map { "as of \($0)" }].compactMap { $0 }.joined(separator: ", "))
        // Hidden while the phone is locked, wherever iOS shows the widget then.
        .privacySensitive()
    }

    /** The time of day of their latest position, or the date when it wasn't today. */
    private var time: String? {
        guard let at = line.at else { return nil }
        let date = Date(timeIntervalSince1970: Double(at) / 1000)
        return Calendar.current.isDateInToday(date)
            ? date.formatted(date: .omitted, time: .shortened)
            : date.formatted(date: .abbreviated, time: .omitted)
    }
}

/** The brand's colours (plan §16), in light and dark. */
enum WidgetColors {
    static let tangerine = Color(red: 0xE8 / 255, green: 0x70 / 255, blue: 0x1F / 255)
    static let sos = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(red: 0xEF / 255, green: 0x53 / 255, blue: 0x50 / 255, alpha: 1) : UIColor(red: 0xC6 / 255, green: 0x28 / 255, blue: 0x28 / 255, alpha: 1) })
    static let background = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(red: 0x22 / 255, green: 0x1C / 255, blue: 0x17 / 255, alpha: 1) : UIColor(red: 0xFF / 255, green: 0xF6 / 255, blue: 0xEC / 255, alpha: 1) })
}
