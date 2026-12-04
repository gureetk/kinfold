// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What the home-screen widget shows, as the app last wrote it for the widget's extension to read.
// The app and the widget compile this file; the widget doesn't load the core, so nothing here
// uses it.

import CryptoKit
import Foundation
import Security
import WidgetKit

/** The widget's content: the core's Widget.View, as the app gave it. */
struct WidgetSnapshot: Codable, Equatable {
    struct Line: Codable, Equatable, Identifiable {
        /** The person's account ID, in hex. */
        var id: String
        var name: String
        var initials: String
        /** Where they are, in the family's words: "At School", "Paused sharing", "SOS". */
        var place: String
        /** When their position was taken, in milliseconds since 1970. */
        var at: Int64?
        var sos: Bool
        var isMe: Bool
    }

    var lines: [Line]
    var note: String?
    var more: Int
    var inFamily: Bool

    static let notSetUp = WidgetSnapshot(lines: [], note: "Open Kinfold to set up your family.", more: 0, inFamily: false)
}

/**
 * The snapshot's one file, in the app group's container, sealed as the core's files are: with
 * AES-256-GCM under the same Keychain key as KeychainSealer (Sealer.swift), bound to the file's
 * name, so that a copy of it is unreadable off this phone. The file is readable after the phone
 * was first unlocked, and never in a backup. Only the app writes it; the widget only reads it, and
 * never makes the key.
 */
enum WidgetFile {
    /** The widget's kind, which the app names to have it read the file again. */
    static let kind = "ca.gureet.kinfold.family"
    /** What the widget's taps open in the app: Check in, and the app as it was. */
    static let checkInURL = URL(string: "kinfold-widget://checkin")!
    static let openURL = URL(string: "kinfold-widget://open")!

    /** The app group, as Shared.group names it; the extensions that compile Shared.swift don't compile this. */
    private static let group = "group.ca.gureet.kinfold"
    private static let name = "widget/family"
    private static let format: UInt8 = 1

    private static var file: URL {
        let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)?
            .appendingPathComponent("Library/Application Support", isDirectory: true)
            ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return root.appendingPathComponent(name)
    }

    /** Writes [snapshot] and has the widget read it again; false if it couldn't be sealed or written. */
    @discardableResult
    static func write(_ snapshot: WidgetSnapshot) -> Bool {
        guard let key = key(),
              let plain = try? JSONEncoder().encode(snapshot),
              let box = try? AES.GCM.seal(plain, using: key, authenticating: Data(name.utf8)),
              let combined = box.combined
        else { return false }
        var dir = file.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
        do {
            try (Data([format]) + combined).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            return false
        }
        WidgetCenter.shared.reloadTimelines(ofKind: kind)
        return true
    }

    /** The snapshot the app last wrote, or nil: none yet, the phone not yet unlocked since it started, or no key. */
    static func read() -> WidgetSnapshot? {
        guard let key = key(),
              let data = try? Data(contentsOf: file),
              data.first == format,
              let box = try? AES.GCM.SealedBox(combined: data.dropFirst()),
              let plain = try? AES.GCM.open(box, using: key, authenticating: Data(name.utf8))
        else { return nil }
        return try? JSONDecoder().decode(WidgetSnapshot.self, from: plain)
    }

    /** The storage key KeychainSealer made, read only: in the app group's access group, or the app's own in a build signed without it. */
    private static func key() -> SymmetricKey? {
        func load(_ group: String?) -> (Data?, OSStatus) {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "ca.gureet.kinfold.storage",
                kSecAttrAccount as String: "key",
                kSecReturnData as String: true,
            ]
            if let group { query[kSecAttrAccessGroup as String] = group }
            var found: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &found)
            return (found as? Data, status)
        }
        var (bytes, status) = load(group)
        if status == errSecMissingEntitlement { (bytes, status) = load(nil) }
        guard status == errSecSuccess, let bytes, bytes.count == 32 else { return nil }
        return SymmetricKey(data: bytes)
    }
}
