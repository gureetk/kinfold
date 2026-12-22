// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The core's deadlines, such as a safe walk due to end, as notifications iOS shows by itself.

import Foundation
import KinfoldCore
import UserNotifications

/**
 * The core's deadlines (Deadline) as notifications a little after each: iOS may have suspended the
 * app by then, so that it can't check itself. One whose deadline is gone, as when the walk ended,
 * is taken back.
 */
enum Deadlines {
    /** How long after a deadline its notification shows: the app, if it runs then, checks first and takes it back. */
    static let graceMs: Int64 = 120_000

    /** What to change of the notifications iOS has planned. */
    struct Plan: Equatable {
        /** Planned for a deadline that is gone or has moved. */
        var stale: [String]
        /** To plan, by identifier, with how many seconds from now each shows. */
        var new: [String: TimeInterval]
    }

    /** [now] is the trusted time, as the deadlines are; iOS counts the seconds from there itself, whatever the phone's clock says. */
    static func plan(_ deadlines: [Deadline], planned: [String], now: Int64) -> Plan {
        var new: [String: TimeInterval] = [:]
        for d in deadlines { new[id(d)] = max(1, Double(d.atMs + graceMs - now) / 1000) }
        let stale = planned.filter { $0.hasPrefix("deadline-") && new[$0] == nil }
        for id in planned { new[id] = nil }
        return Plan(stale: stale, new: new)
    }

    /** The time is in the identifier, so a deadline that moved replaces its notification. */
    private static func id(_ d: Deadline) -> String { "deadline-\(d.id)-\(d.atMs)" }

    /** One change after another: each reads what iOS has planned and then adds to it. */
    private static let queue = DispatchQueue(label: "ca.gureet.kinfold.deadlines")
    private static let lock = NSLock()
    private static var asked = 0

    /** Has iOS plan [deadlines] and nothing else. Of calls close together the last one counts. [done] runs on the main thread once iOS has them. */
    static func sync(_ deadlines: [Deadline], now: Int64, done: @escaping () -> Void = {}) {
        lock.lock()
        asked += 1
        let mine = asked
        lock.unlock()
        let at = DispatchTime.now().uptimeNanoseconds
        queue.async {
            lock.lock()
            let last = asked == mine
            lock.unlock()
            if last { change(deadlines, now + Int64((DispatchTime.now().uptimeNanoseconds - at) / 1_000_000)) }
            DispatchQueue.main.async(execute: done)
        }
    }

    private static func change(_ deadlines: [Deadline], _ now: Int64) {
        let center = UNUserNotificationCenter.current()
        let group = DispatchGroup()
        var planned: [String] = []
        group.enter()
        center.getPendingNotificationRequests { pending in
            planned = pending.map(\.identifier)
            group.leave()
        }
        // iOS answers in milliseconds; if it ever doesn't, the next call tries again.
        guard group.wait(timeout: .now() + 10) == .success else { return }
        let changes = plan(deadlines, planned: planned, now: now)
        if !changes.stale.isEmpty { center.removePendingNotificationRequests(withIdentifiers: changes.stale) }
        for d in deadlines {
            guard let seconds = changes.new[id(d)] else { continue }
            let content = UNMutableNotificationContent()
            content.title = d.title
            content.body = d.text
            content.sound = .default
            content.interruptionLevel = .timeSensitive
            let trigger = UNTimeIntervalNotificationTrigger(timeInterval: seconds, repeats: false)
            group.enter()
            center.add(UNNotificationRequest(identifier: id(d), content: content, trigger: trigger)) { _ in group.leave() }
        }
        _ = group.wait(timeout: .now() + 10)
    }
}
