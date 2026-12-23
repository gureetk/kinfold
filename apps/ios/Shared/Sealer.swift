// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What seals the core's secret files: the device's keys, the epoch secrets and the app's records;
// and, for the app, the vault that seals the identity key inside them. The app and both push
// extensions compile it. The widget's extension doesn't, and can't read this key: what it shows is
// sealed under a key of its own (WidgetFile.swift).

import CryptoKit
import Foundation
import KinfoldCore
import LocalAuthentication
import Security

/**
 * AES-256-GCM from CryptoKit, under one key kept in this phone's Keychain, bound to each file's
 * name. The key is readable only on this phone, after it was first unlocked since it started (so
 * sharing works while it is locked), and never goes into a backup or onto another phone: a copy
 * of the files is unreadable elsewhere. A sealed file is a format byte (1), then CryptoKit's
 * combined box: the 12-byte nonce, the ciphertext and the 16-byte tag.
 *
 * The key is in a Keychain access group of its own ([group]), which only the app and its two push
 * extensions are in, as they open the same files. Versions before this kept it in the app group,
 * which the widget is in too: it moves the first time one of the three asks for it. A build signed
 * without the group keeps it in the app group, and one without that, in the app's own.
 *
 * Until the phone is first unlocked after it starts, the Keychain gives no key. Each use asks again
 * until it does, so that an app that iOS started before that works afterwards.
 *
 * A key is made only on a phone not set up yet. Where there are files and no key, a new one would
 * open nothing, and hide that the old one is gone ([gone]).
 */
final class KeychainSealer: NSObject, IosSealer {
    private static let format: UInt8 = 1
    private let lock = NSLock()
    private var loaded: SymmetricKey?
    /** The Keychain's answer when the key couldn't be read or made (an OSStatus), or 0. */
    private(set) var failure: Int32 = 0
    /** Where the key is, for the log: in its `own` group, in the `app_group`, or in the `app`'s, in a build signed without them. */
    private(set) var place = "own"

    private let mayMake: () -> Bool

    /** For the core's files in [dir]. */
    init(dir: URL) {
        let device = dir.appendingPathComponent("device").path
        mayMake = { !FileManager.default.fileExists(atPath: device) }
        super.init()
        _ = key()
    }

    /** Whether the Keychain has no key for the files that are there, or something in its place that isn't one. */
    var gone: Bool { !hasKey() && (failure == errSecItemNotFound || failure == errSecDecode) }

    private func key() -> SymmetricKey? {
        lock.lock()
        defer { lock.unlock() }
        if loaded == nil { (loaded, failure, place) = Self.load(mayMake()) }
        return loaded
    }

    func seal(data: Data, name: String) -> Data? {
        guard let key = key(), let box = try? AES.GCM.seal(data, using: key, authenticating: Data(name.utf8)), let combined = box.combined else { return nil }
        return Data([Self.format]) + combined
    }

    func open(data: Data, name: String) -> Data? {
        guard let key = key(), data.first == Self.format, let box = try? AES.GCM.SealedBox(combined: data.dropFirst()) else { return nil }
        return try? AES.GCM.open(box, using: key, authenticating: Data(name.utf8))
    }

    func hasKey() -> Bool { key() != nil }

    private static let service = "ca.gureet.kinfold.storage"

    /** The access group of the key, with the team's prefix, as the build wrote it in Info.plist: the entitlements of the app and of its push extensions name it. */
    static let group = Bundle.main.object(forInfoDictionaryKey: "KinfoldKeychainGroup") as? String

    /** The key, wherever it is, or if [mayMake] a new one: moved out of the app group if an earlier version left it there. */
    private static func load(_ mayMake: Bool) -> (SymmetricKey?, Int32, String) {
        // A build signed without the key's own group keeps it in the app group, and one without that, in the app's own.
        for (place, group) in [("own", Self.group), ("app_group", Shared.group)] {
            guard let group else { continue }
            let (bytes, status) = loadOrCreate(group: group, mayMake)
            if status != errSecMissingEntitlement { return (bytes.map { SymmetricKey(data: $0) }, status, place) }
        }
        let (bytes, status) = loadOrCreate(group: nil, mayMake)
        return (bytes.map { SymmetricKey(data: $0) }, status, "app")
    }

    private static func loadOrCreate(group: String?, _ mayMake: Bool) -> (Data?, OSStatus) {
        // One an earlier version left in the app group. One is there too if the app was stopped
        // halfway through moving it, or if an earlier version was installed over this one: it found
        // no key, couldn't open the files, and started again with a key of its own, which counts.
        if let group, group == Self.group {
            let (old, status) = read(group: Shared.group)
            if let old {
                let moved = put(old, group: group)
                guard moved == errSecSuccess else { return (nil, moved) }
                SecItemDelete(item(Shared.group) as CFDictionary)
            } else if status != errSecItemNotFound && status != errSecMissingEntitlement {
                return (nil, status)
            }
        }
        // While the phone hasn't been unlocked, this is where it ends: nothing is made that may be there.
        let (kept, status) = read(group: group)
        if status != errSecItemNotFound || !mayMake { return (kept, status) }
        let made = add(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }, group: group)
        // Made now, or by another process at the same moment: what the group holds is the key.
        return made == errSecSuccess || made == errSecDuplicateItem ? read(group: group) : (nil, made)
    }

    private static func item(_ group: String?) -> [String: Any] {
        var item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "key",
        ]
        if let group { item[kSecAttrAccessGroup as String] = group }
        return item
    }

    private static func read(group: String?) -> (Data?, OSStatus) {
        var query = item(group)
        query[kSecReturnData as String] = true
        var found: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &found)
        guard status == errSecSuccess else { return (nil, status) }
        guard let bytes = found as? Data, bytes.count == 32 else { return (nil, errSecDecode) }
        return (bytes, status)
    }

    private static func add(_ bytes: Data, group: String?) -> OSStatus {
        var added = item(group)
        added[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        added[kSecValueData as String] = bytes
        return SecItemAdd(added as CFDictionary, nil)
    }

    /** [bytes] as the key in [group], in place of any there. */
    private static func put(_ bytes: Data, group: String?) -> OSStatus {
        let added = add(bytes, group: group)
        if added != errSecDuplicateItem { return added }
        return SecItemUpdate(item(group) as CFDictionary, [kSecValueData as String: bytes] as CFDictionary)
    }

    #if DEBUG
        /** For the simulator test: a key as the versions before left it, in the app group and nowhere else. */
        static func leaveOldKey() -> Data {
            if let group { SecItemDelete(item(group) as CFDictionary) }
            let old = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            return put(old, group: Shared.group) == errSecSuccess ? old : Data()
        }

        /** For the simulator test: the key gone from everywhere. */
        static func leaveNoKey() {
            for group in [Self.group, Shared.group, nil] { SecItemDelete(item(group) as CFDictionary) }
        }

        /** Whether [old] is the key now, in its own group, with nothing left in the app group. */
        static func hasMoved(_ old: Data) -> Bool {
            guard let group else { return false }
            return read(group: group).0 == old && read(group: Shared.group).1 == errSecItemNotFound
        }
    #endif
}

/**
 * The identity key's vault (PROTOCOL.md §4.1): a P-256 key in the Secure Enclave whose private half
 * works only after Face ID, Touch ID or the passcode, for each use, and only while the phone has a
 * passcode. Sealing is ECIES to its public half (X9.63 with SHA-256, then AES-GCM, done by the
 * Security framework), which asks nobody; opening asks the person, then decrypts in the Secure
 * Enclave with that check. Turning the passcode off deletes the key, and with it the sealed
 * identity key. Only the app has a vault: the extensions never use the identity key, and leave a new
 * one that another of the person's phones sends for the app to take.
 *
 * Without a passcode [seal] gives nil, and the core won't set up, join, link or recover (§4.1). A
 * passcode turned off during such a step leaves the identity key kept as the phone's other keys
 * are, until the core can seal it.
 */
final class EnclaveVault: NSObject, IosIdentityVault {
    /**
     * The vault for the app: none in the simulator, which has no Secure Enclave, so that tests
     * there keep the identity key as the phone's other keys are.
     */
    static var forThisDevice: EnclaveVault? {
        #if targetEnvironment(simulator)
        return nil
        #else
        return EnclaveVault()
        #endif
    }

    private static let tag = Data("ca.gureet.kinfold.identity-vault".utf8)
    private static let algorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    /** A sealed identity key: this byte, then the Security framework's ECIES ciphertext. */
    private static let format: UInt8 = 1

    func seal(seed: Data) -> Data? {
        // True only with a passcode set: Face ID or Touch ID alone needs one too.
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil),
              let key = Self.privateKey(context: nil) ?? Self.create(),
              let pub = SecKeyCopyPublicKey(key),
              let sealed = SecKeyCreateEncryptedData(pub, Self.algorithm, seed as CFData, nil) as Data?
        else { return nil }
        return Data([Self.format]) + sealed
    }

    func open(sealed: Data, reason: String, done: @escaping (Data?, String?) -> Void) {
        guard sealed.first == Self.format else { return done(nil, "lost") }
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { return done(nil, "no_lock") }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, error in
            guard ok else {
                switch (error as? LAError)?.code {
                case .passcodeNotSet: done(nil, "no_lock")
                case .notInteractive: done(nil, "not_now")
                default: done(nil, "cancelled")
                }
                return
            }
            // The key, with the check just passed, so that decrypting doesn't ask again.
            guard let key = Self.privateKey(context: context),
                  let seed = SecKeyCreateDecryptedData(key, Self.algorithm, sealed.dropFirst() as CFData, nil) as Data?
            else { return done(nil, "lost") }
            done(seed, nil)
        }
    }

    private static func privateKey(context: LAContext?) -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag as String: tag,
            kSecReturnRef as String: true,
        ]
        if let context { query[kSecUseAuthenticationContext as String] = context }
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess, let found, CFGetTypeID(found) == SecKeyGetTypeID() else { return nil }
        return (found as! SecKey)
    }

    private static func create() -> SecKey? {
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else { return nil }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
        return SecKeyCreateRandomKey(attributes as CFDictionary, nil)
    }
}
