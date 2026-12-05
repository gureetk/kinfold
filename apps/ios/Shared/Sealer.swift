// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What seals the core's secret files: the device's keys, the epoch secrets and the app's records;
// and, for the app, the vault that seals the identity key inside them. The app and both push
// extensions compile it; the widget's extension reads one file with the same key (WidgetFile.swift).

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
 * The key is in the app group's access group, so that the app's extensions open the same files.
 * A build signed without the group (the simulator's in CI) keeps it in the app's own group.
 */
final class KeychainSealer: NSObject, IosSealer {
    private static let format: UInt8 = 1
    private let key: SymmetricKey?
    /** The Keychain's answer when the key couldn't be read or made (an OSStatus), or 0. */
    let failure: Int32

    override init() {
        let loaded = Self.loadOrCreate()
        key = loaded.0
        failure = loaded.1
        super.init()
    }

    func seal(data: Data, name: String) -> Data? {
        guard let key, let box = try? AES.GCM.seal(data, using: key, authenticating: Data(name.utf8)), let combined = box.combined else { return nil }
        return Data([Self.format]) + combined
    }

    func open(data: Data, name: String) -> Data? {
        guard let key, data.first == Self.format, let box = try? AES.GCM.SealedBox(combined: data.dropFirst()) else { return nil }
        return try? AES.GCM.open(box, using: key, authenticating: Data(name.utf8))
    }

    private static let service = "ca.gureet.kinfold.storage"

    private static func loadOrCreate() -> (SymmetricKey?, Int32) {
        let shared = loadOrCreate(group: Shared.group)
        return shared.1 == errSecMissingEntitlement ? loadOrCreate(group: nil) : shared
    }

    private static func loadOrCreate(group: String?) -> (SymmetricKey?, Int32) {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "key",
            kSecReturnData as String: true,
        ]
        if let group { query[kSecAttrAccessGroup as String] = group }
        var found: CFTypeRef?
        let read = SecItemCopyMatching(query as CFDictionary, &found)
        if read == errSecSuccess, let bytes = found as? Data, bytes.count == 32 {
            return (SymmetricKey(data: bytes), 0)
        }
        if read != errSecItemNotFound { return (nil, read) }
        let key = SymmetricKey(size: .bits256)
        let bytes = key.withUnsafeBytes { Data($0) }
        var add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "key",
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: bytes,
        ]
        if let group { add[kSecAttrAccessGroup as String] = group }
        let status = SecItemAdd(add as CFDictionary, nil)
        return status == errSecSuccess ? (key, 0) : (nil, status)
    }
}

/**
 * The identity key's vault (PROTOCOL.md §4.1): a P-256 key in the Secure Enclave whose private half
 * works only after Face ID, Touch ID or the passcode, for each use, and only while the phone has a
 * passcode. Sealing is ECIES to its public half (X9.63 with SHA-256, then AES-GCM, done by the
 * Security framework), which asks nobody; opening asks the person, then decrypts in the Secure
 * Enclave with that check. Turning the passcode off deletes the key, and with it the sealed
 * identity key. Only the app has a vault: the extensions never use the identity key.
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
