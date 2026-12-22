// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What the app's parts share: the core (IosApp), the family as this phone knows it, sharing, and
// the few settings the person chooses. The core calls back on the main thread, and so does
// everything here.

import CoreLocation
import Foundation
import KinfoldCore
import Network
import os
import Security
import SwiftUI
import UIKit
import UserNotifications

final class Model: NSObject, ObservableObject, IosPlatform, IosHooks {
    static let shared = Model()

    /** The family as the core keeps it; nil until it first reports. */
    @Published private(set) var family: FamilyState?
    /** Whether the stream to the server is open. */
    @Published private(set) var streamUp = false
    /** While a join waits for the inviter's phone: the safety code to compare, and who to compare it with. */
    @Published var waiting: (inviter: String, code: String)?
    /** What a setup or a join is doing, or nil. */
    @Published var flow: String?
    /** What went wrong in the last setup or join. */
    @Published var flowError: String?
    @Published private(set) var joining = false
    /** While this phone is being added to its person's account (§10): the six digits to compare, once known. */
    @Published private(set) var linkDigits: String?
    @Published private(set) var linking = false
    /** While a recovery kit is used (§10.4), and until the person has read [recoverNote]. */
    @Published private(set) var recovering = false
    @Published private(set) var recoverNote: String?
    /** What the kit just scanned opens (§10.4), while the person looks at it: in memory only. */
    @Published private(set) var kitLook: KitLook?
    /** The kit being read or looked at. */
    private var kit: String?
    /** After a recovery that opened the family: the offer of a new identity key (§10.4). */
    @Published private(set) var offerNewKey = false
    @Published private(set) var authorization: CLAuthorizationStatus = .notDetermined
    /** Whether the alerts list shows: the person tapped a notification of one. */
    @Published var showAlerts = false
    /** Whether the chat shows: the person tapped a notification of a message. */
    @Published var showChat = false
    /** Whether the drives show: the person tapped a notification about driving. */
    @Published var showDrives = false
    /** Whether the safe walk shows: the person tapped a notification about a walk. */
    @Published var showWalk = false
    /** Whether Your family shows: from the menu, or the person tapped a notification about their own devices. */
    @Published var showFamily = false
    /** Whether the check-in sheet should show: the person tapped Check in on the widget. */
    @Published var showCheckIn = false
    /** Counts the notifications the person tapped, for the sheets that would stay over the screens they open; [checkIn] if the last one opens the check-in sheet. */
    struct Tapped: Equatable {
        var count = 0
        var checkIn = false
    }

    @Published private(set) var tapped = Tapped()
    /** Whether iOS lets this phone notify, as last looked at when the app came to the front; nil until then. */
    @Published private(set) var notifications: UNAuthorizationStatus?
    /** The question after a possible crash, over any sheet. */
    let crashWindow = CrashWindow()
    /** What the widget was last given (WidgetFile), so that it is written only when that changes. */
    private var widgetShown: WidgetSnapshot?
    /** The deadlines last given to iOS as notifications, by ID and time. */
    private var deadlineKeys: [String]?

    let log = Shared.log
    let locator = Locator()
    let maps = Maps()
    private let driving = Driving()
    private(set) var app: IosApp!
    private var sealer: KeychainSealer
    /**
     * This phone was set up and can't read its keys any more. Until the person has chosen what to
     * do (KeysGoneView), nothing connects, shares or writes a file.
     */
    @Published private(set) var keysGone = false
    private let defaults = Shared.defaults
    private let paths = NWPathMonitor()
    private var path: NWPath?
    /** Set while the app runs on a phone not unlocked yet since it started: what then tells it of the unlocking. */
    private var unlocking: NSObjectProtocol?

    private override init() {
        // Before anything reads the files: those that an erase cut short left can't be opened.
        let halfErased = UserDefaults.standard.bool(forKey: Model.erasingKey)
        if halfErased { Model.eraseStored(Shared.log) }
        #if DEBUG
            TestDriver.beforeKeys()
        #endif
        sealer = KeychainSealer(dir: Shared.storageDirectory)
        super.init()
        app = IosApp(dir: Shared.storageDirectory.path, sealer: sealer, vault: EnclaveVault.forThisDevice, ios: self, hooks: self)
        if sealer.failure != 0 {
            // Without the key, nothing secret can be kept: setting up and joining fail.
            app.log(event: "keychain", keys: ["state", "status"], values: ["failed", KotlinInt(value: sealer.failure)])
        }
        if halfErased { app.log(event: "account", keys: ["state"], values: ["erased"]) }
        if sealer.failure == errSecInteractionNotAllowed {
            // iOS started the app in the background before the phone was unlocked: none of its files can be read yet.
            unlocking = NotificationCenter.default.addObserver(forName: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil, queue: .main) { [weak self] _ in
                self?.unlocked()
            }
            // Unlocked since the key was asked for, just before.
            if UIApplication.shared.isProtectedDataAvailable { DispatchQueue.main.async { [weak self] in self?.unlocked() } }
        }
        // Without the app group, the extensions can't open the device's files: pushes show the fixed text.
        app.log(event: "storage", keys: ["app_group", "key"], values: [KotlinBoolean(value: Shared.inGroup), sealer.place])
        lookAtKeys()
        maps.model = self
        driving.start(app)
        locator.onFix = { [weak self] location in self?.fix(location) }
        locator.onCrossing = { [weak self] inside in
            self?.app.log(event: "region", keys: ["state"], values: [inside ? "entered" : "exited"])
        }
        locator.onWatching = { [weak self] count in
            self?.app.log(event: "region", keys: ["watching"], values: [KotlinInt(value: Int32(count))])
        }
        locator.onEnded = { [weak self] seconds in
            self?.app.log(event: "location", keys: ["state", "again_s"], values: ["ended", KotlinInt(value: Int32(seconds))])
        }
        locator.onAuthorization = { [weak self] status in
            self?.authorization = status
            self?.app.log(event: "permission", keys: ["location"], values: [Self.describe(status)])
            if status == .authorizedAlways { self?.startLocationPushes() }
            self?.settingsChanged()
        }
        // The settings that keep sharing from working as it should: the family hears when one changes.
        for name in [Notification.Name.NSProcessInfoPowerStateDidChange, UIApplication.backgroundRefreshStatusDidChangeNotification, Notification.Name.NSSystemTimeZoneDidChange] {
            _ = NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.settingsChanged()
            }
        }
        UIDevice.current.isBatteryMonitoringEnabled = true
        paths.pathUpdateHandler = { [weak self] path in
            DispatchQueue.main.async { self?.pathChanged(path) }
        }
        paths.start(queue: DispatchQueue(label: "ca.gureet.kinfold.paths"))
    }

    /** Which build this is, for Settings and the log: the version with the commit, and the number (apps/version.sh). */
    static let version = [info("CFBundleShortVersionString"), info("KinfoldCommit")].filter { !$0.isEmpty }.joined(separator: "-")
    static let build = info("CFBundleVersion")

    private static func info(_ key: String) -> String { Bundle.main.object(forInfoDictionaryKey: key) as? String ?? "" }

    // ---- the app's life ----

    /** At launch, with a screen or without one: sharing goes on where it was. */
    func launched(byLocation: Bool) {
        app.log(event: "launch", keys: ["version", "build", "by_location", "sharing", "sos"], values: [Self.version, Self.build, KotlinBoolean(value: byLocation), KotlinBoolean(value: sharingOn), KotlinBoolean(value: app.sosOn)])
        if needsLocation && !keysGone {
            locator.start()
            app.connect()
        }
        #if DEBUG
            TestDriver.run(self)
        #endif
    }

    /** Whether the location runs, and with it the app in the background: for sharing, and for an SOS until the family has heard that it ended. */
    private var needsLocation: Bool { sharingOn || app.sosOn || app.sosEndOwed }

    private func lookAtKeys() {
        keysGone = sealer.gone || !app.keysOpen()
        if keysGone { app.log(event: "keychain", keys: ["state", "status"], values: ["gone", KotlinInt(value: sealer.failure)]) }
    }

    /** The person asks to look for the keys again, as after a restart. */
    func lookForKeys() {
        lookAtKeys()
        if !keysGone { goOn() }
    }

    /** The files can be read, and the app goes on as if it had just started. */
    private func goOn() {
        app.unlocked()
        // For an SOS too, once the family as it is on the phone says there is one (familyChanged).
        if sharingOn { locator.start() }
    }

    /** The person starts again on a phone that lost its keys: erased, it can be added or recover as a new one. */
    func startAgain() {
        stopSharing(told: false)
        erase {}
    }

    /** The files can be read at last. */
    private func unlocked() {
        guard let unlocking else { return }
        NotificationCenter.default.removeObserver(unlocking)
        self.unlocking = nil
        // An erase that was cut short, which the settings couldn't tell while the phone was locked.
        if UserDefaults.standard.bool(forKey: Self.erasingKey) { return erase {} }
        lookAtKeys()
        if !keysGone { goOn() }
    }

    /** The person tapped a notification: [open] says which screen shows, and the sheets over it close. */
    func openTapped(checkIn: Bool = false, _ open: ReferenceWritableKeyPath<Model, Bool>) {
        tapped = Tapped(count: tapped.count + 1, checkIn: checkIn)
        self[keyPath: open] = true
    }

    func phaseChanged(_ phase: ScenePhase) {
        app.inFront(on: phase == .active)
        switch phase {
        case .active:
            // On the screen, so unlocked, whether or not iOS has said so.
            unlocked()
            if keysGone { return }
            app.connect()
            app.pollAsks()
            settingsChanged()
            lookAtNotifications()
            crashWindow.show(until: family?.crashUntil?.int64Value, self)
        case .background:
            showCheckIn = false
            // Sharing keeps the app running in the background; without it, iOS suspends the app
            // soon, and the stream would only die there.
            if !needsLocation { app.disconnect() }
        default:
            break
        }
    }

    /** A connection on the old network can die quietly: the stream starts again on the new one at once. */
    private func pathChanged(_ now: NWPath) {
        let before = path
        path = now
        app.log(event: "net", keys: ["state", "kind"], values: [now.status == .satisfied ? "available" : "lost", Self.kind(now)])
        if let before, before.status == .satisfied, now.status == .satisfied, Self.kind(before) != Self.kind(now) {
            app.restart(why: "network changed")
        }
    }

    private static func kind(_ path: NWPath) -> String {
        if path.usesInterfaceType(.wifi) { return "wifi" }
        if path.usesInterfaceType(.cellular) { return "cellular" }
        if path.usesInterfaceType(.wiredEthernet) { return "wired" }
        return path.status == .satisfied ? "other" : "none"
    }

    // ---- getting in ----

    func setUp(code: String, myName: String, circleName: String) {
        flowError = nil
        app.setUp(code: code, myName: myName, circleName: circleName, progress: { [weak self] text in
            self?.flow = text
        }, done: { [weak self] error in
            self?.flow = nil
            self?.flowError = error
        })
    }

    func createCircle(myName: String, circleName: String) {
        flowError = nil
        flow = "Creating \(circleName)"
        app.createCircle(myName: myName, circleName: circleName) { [weak self] error in
            self?.flow = nil
            self?.flowError = error
        }
    }

    func join(code: String, myName: String) {
        flowError = nil
        joining = true
        flow = "Connecting to the family's server"
        app.join(code: code, myName: myName, waiting: { [weak self] inviter, safetyCode in
            self?.flow = nil
            self?.waiting = (inviter, safetyCode)
        }, done: { [weak self] error in
            self?.flow = nil
            self?.waiting = nil
            self?.joining = false
            // Empty: the check for the account's key was cancelled, on a phone set up before.
            self?.flowError = error?.isEmpty == true ? "The check was cancelled, so this phone didn't join." : error
        })
    }

    /** Whether the phone is on its way into a family, so the start screens stay until it is in. */
    var gettingIn: Bool { joining || linking || recovering }

    /** Adds this phone to its person's account from the code their other phone shows, read by the app's own scanner. */
    func linkThisPhone(code: String) {
        flowError = nil
        linking = true
        linkDigits = nil
        flow = "Connecting to your server"
        app.linkThisPhone(code: code, tablet: UIDevice.current.userInterfaceIdiom == .pad, digits: { [weak self] digits in
            self?.flow = nil
            self?.linkDigits = digits
        }, done: { [weak self] error in
            self?.flow = nil
            self?.linkDigits = nil
            self?.linking = false
            self?.flowError = error
        })
    }

    /** Reads what a recovery kit from the app's own scanner opens, for the person to see. [again] is what to say when it changed since they looked. */
    func lookIntoKit(_ kit: String, again: String? = nil) {
        self.kit = kit
        kitLook = nil
        flowError = nil
        flow = "Reading your kit"
        app.lookIntoKit(code: kit) { [weak self] look, error in
            // The person may have left, or scanned another.
            guard let self, self.kit == kit else { return }
            self.flow = nil
            self.kitLook = look
            self.flowError = error ?? again
        }
    }

    /** Makes this phone the person's in the families [only] of those the kit opened. When these have changed since, the kit is read again. */
    func recover(kit: String, look: KitLook, myName: String, othersLost: Bool, only: [Bytes]) {
        flowError = nil
        recovering = true
        flow = "Recovering your account"
        app.recover(look: look, myName: myName, othersLost: othersLost, only: only, tablet: UIDevice.current.userInterfaceIdiom == .pad, moved: { [weak self] in
            self?.recovering = false
            self?.lookIntoKit(kit, again: KitWords.shared.MOVED)
        }, done: { [weak self] error, note, newKey in
            self?.flow = nil
            self?.flowError = error
            self?.recoverNote = note
            self?.offerNewKey = newKey.boolValue
            if note == nil && !newKey.boolValue { self?.recovering = false }
        })
    }

    /** The screen that showed what a kit opens is gone, and the kit with it. */
    func forgetKit() {
        guard !recovering else { return }
        kit = nil
        kitLook = nil
        flow = nil
        flowError = nil
    }

    /** The person read what recovering said. */
    func recoverNoteRead() {
        recoverNote = nil
        offerNewKey = false
        recovering = false
    }

    func cancelFlow() {
        app.cancel()
        flow = nil
        waiting = nil
        joining = false
        linkDigits = nil
        linking = false
    }

    // ---- sharing ----

    /** Whether the person has turned sharing on; a relaunch keeps it going until they stop it. The location-push extension reads it too. */
    private(set) var sharingOn: Bool {
        get { defaults.bool(forKey: Shared.sharingKey) }
        set {
            objectWillChange.send()
            defaults.set(newValue, forKey: Shared.sharingKey)
        }
    }

    func startSharing(why: String) {
        let was = sharingOn
        sharingOn = true
        askForLocation()
        locator.start()
        app.sharingChanged(on: true, why: why)
        if !was && why.hasPrefix("turned on") { app.sharingTurned(on: true) }
        settingsChanged()
        askForNotifications()
    }

    /** Asks for the location where iOS still asks; after a "no", only the person can change it, in Settings (LocationCard). */
    func askForLocation() { locator.requestPermission() }

    /** Stops sharing; [told] says the person turned it off, so the family hears of it (§8.2 `stopped`). */
    func stopSharing(told: Bool = true) {
        if told && sharingOn { app.sharingTurned(on: false) }
        sharingOn = false
        locator.stop()
        app.sharingChanged(on: false, why: told ? "turned off in the app" : "account being deleted")
    }

    /**
     * While sharing: reads the settings that keep it from working as it should (§8.4), for the
     * heartbeats, and the family hears at once of each that has just come on. Location Services
     * is read off the main thread, as Apple asks.
     */
    func settingsChanged() {
        guard sharingOn else { return }
        let permLow = authorization != .authorizedAlways
        let preciseOff = locator.reducedAccuracy
        let bgOff = UIApplication.shared.backgroundRefreshStatus != .available
        let saver = ProcessInfo.processInfo.isLowPowerModeEnabled
        let zone = TimeZone.current.identifier
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let locOff = !CLLocationManager.locationServicesEnabled()
            DispatchQueue.main.async {
                self?.app.phoneSettings(locOff: locOff, permLow: permLow, preciseOff: preciseOff, bgOff: bgOff, saver: saver, zone: zone)
            }
        }
    }

    // ---- check-in and SOS ----

    /** What a check-in came to, for the screen. */
    enum Outcome { case sent, noPosition, notSent }

    /**
     * Checks in from where the phone is now (§8.2 `checkin`): a fix no older than 10 minutes, or
     * nothing, rather than mislead the family.
     */
    func checkIn(note: String, done: @escaping (Outcome) -> Void) {
        locator.here(timeout: 20, maxAge: 600) { [weak self] location in
            guard let self else { return }
            guard let location else {
                self.app.log(event: "here", keys: ["state"], values: ["none"])
                return done(.noPosition)
            }
            self.logHere(location)
            let fix = PhoneFix(location)
            let battery = Shared.battery()
            self.app.checkIn(atMs: fix.atMs, latE7: fix.latE7, lonE7: fix.lonE7, accM: fix.accM, batPct: battery.pct, charging: battery.charging, note: note) { sent in done(sent.boolValue ? .sent : .notSent) }
        }
    }

    /**
     * Starts an SOS at once, from the last fix the phone has, however old, or from none: the
     * family is better told without a place than later. Then looks for where the phone is now,
     * which follows as soon as it is found. Location keeps going until the SOS ends, sharing or not.
     */
    func startSos(done: @escaping (Bool) -> Void) {
        askForLocation()
        let known = locator.known
        if let known { logHere(known) }
        let fix = known.map { PhoneFix($0) }
        let battery = Shared.battery()
        app.startSos(
            hasFix: fix != nil, atMs: fix?.atMs ?? 0, latE7: fix?.latE7 ?? 0, lonE7: fix?.lonE7 ?? 0, accM: fix?.accM ?? 1,
            batPct: battery.pct, charging: battery.charging
        ) { sent in done(sent.boolValue) }
        locator.start()
        locator.here(timeout: 60, maxAge: 60) { [weak self] location in
            guard let self, let location else { return }
            self.logHere(location)
            let fix = PhoneFix(location)
            let battery = Shared.battery()
            self.app.sosFix(atMs: fix.atMs, latE7: fix.latE7, lonE7: fix.lonE7, accM: fix.accM, batPct: battery.pct, charging: battery.charging)
        }
        askForNotifications()
    }

    /**
     * Ends this phone's SOS; location stops again unless the person shares, once the family has
     * been told: without it iOS stops the app, and nothing would go on trying.
     */
    func endSos(done: @escaping (Bool) -> Void) {
        app.endSos { [weak self] told in
            guard let self else { return }
            self.locator.endLive()
            self.stopIfDone()
            done(told.boolValue)
        }
    }

    /** Stops the location that ran for an SOS alone, once nothing is left to say of it. */
    private func stopIfDone() {
        if !needsLocation { locator.stop() }
    }

    func setPrecision(_ wire: String, done: @escaping (String?) -> Void) {
        let battery = Shared.battery()
        app.setPrecision(wire: wire, batPct: battery.pct, charging: battery.charging, done: done)
    }

    // ---- share links ----

    /**
     * Makes a share link lasting `hours` (spec §12), with where the phone is now if it can tell
     * within ten seconds from a fix at most five minutes old; otherwise the link waits for the next
     * fix. `done` gets the link, or nil if the server didn't take it.
     */
    func createLink(hours: Int, done: @escaping (SharedLink?) -> Void) {
        locator.here(timeout: 10, maxAge: 300) { [weak self] location in
            guard let self else { return }
            if let location { self.logHere(location) }
            let fix = location.map { PhoneFix($0) }
            self.app.createLink(
                lastsMs: Int64(hours) * 3_600_000,
                hasFix: fix != nil, atMs: fix?.atMs ?? 0, latE7: fix?.latE7 ?? 0, lonE7: fix?.lonE7 ?? 0, accM: fix?.accM ?? 1
            ) { link in done(link) }
        }
    }

    /** Ends a share link at once; `done` gets whether the server has ended it too. */
    func endLink(_ link: SharedLink, done: @escaping (LinkEnd) -> Void) {
        app.endLink(linkId: link.linkId) { end in done(end) }
    }

    /** Asks the server how often each open link was opened. */
    func refreshLinks() {
        app.refreshLinks()
    }

    private func logHere(_ location: CLLocation) {
        app.log(
            event: "here", keys: ["state", "age_ms", "acc_m"],
            values: ["found", KotlinLong(value: Int64(-location.timestamp.timeIntervalSinceNow * 1000)), KotlinLong(value: Int64(location.horizontalAccuracy.rounded()))]
        )
    }

    /** One fix from Core Location, for the core's engine to decide on. */
    private func fix(_ location: CLLocation) {
        guard location.horizontalAccuracy >= 0 else { return }
        let fix = PhoneFix(location)
        let battery = Shared.battery()
        app.fix(
            atMs: fix.atMs, latE7: fix.latE7, lonE7: fix.lonE7, accM: fix.accM, spdCms: fix.spdCms, headingDeg: fix.headingDeg,
            batPct: battery.pct, charging: battery.charging, mock: fix.mock
        )
    }

    // ---- the person's data ----

    /** Everything the phone keeps about the person and their family (the core's `Export`), or nil. */
    func exportData(done: @escaping (String?) -> Void) {
        app.exportData(done: done)
    }

    /**
     * Deletes the person's account (API.md §5): sharing stops, the core leaves the family and
     * deletes the account, then the phone erases everything Kinfold keeps and starts again as a
     * phone never set up. [done] gets what went wrong, with sharing back on if it was, or nil.
     *
     * It all runs as a background task: with sharing stopped, nothing else keeps the app running
     * once the person leaves it, and iOS would suspend it with the account gone from the server
     * and the phone half erased. The task ends once the erase has, and the erase keeps the main
     * thread free, so that if iOS runs out of time first, the task's end still reaches it and iOS
     * suspends the app, to finish later, rather than ending it.
     */
    func deleteAccount(done: @escaping (String?) -> Void) {
        let wasSharing = sharingOn
        var task = UIBackgroundTaskIdentifier.invalid
        let finish = {
            if task != .invalid { UIApplication.shared.endBackgroundTask(task) }
            task = .invalid
        }
        task = UIApplication.shared.beginBackgroundTask(withName: "delete account", expirationHandler: finish)
        stopSharing(told: false)
        app.deleteAccount { [weak self] error in
            guard let self else { return finish() }
            if let error {
                if wasSharing, self.family?.circleId != nil { self.startSharing(why: "account not deleted") }
                done(error)
                return finish()
            }
            self.erase {
                done(nil)
                finish()
            }
        }
    }

    /**
     * Erases everything Kinfold keeps on this phone, once the account is gone: what the app does,
     * its notifications, its keys in the Keychain, its files in its own container and the app
     * group's, and its settings. Then a new core on the empty files, for the start screens, and
     * [then]. The Keychain and the files go on another thread, each step timed in the system's
     * log (never a name or a path inside the containers), since removing files can take a while.
     * If the app is ended in the middle, it finishes the erase when it next starts: a setting says
     * so until the very end.
     */
    private func erase(then: @escaping () -> Void) {
        let started = Date()
        UserDefaults.standard.set(true, forKey: Self.erasingKey)
        app.log(event: "account", keys: ["state"], values: ["erasing"])
        app.close()
        locator.stop()
        driving.stop()
        maps.remove()
        locationPushes?.stopMonitoringLocationPushes()
        locationPushes = nil
        notifyToken = nil
        locateToken = nil
        UIApplication.shared.unregisterForRemoteNotifications()
        let center = UNUserNotificationCenter.current()
        center.removeAllPendingNotificationRequests()
        center.removeAllDeliveredNotifications()
        center.setBadgeCount(0)
        DispatchQueue.global(qos: .userInitiated).async { [log] in
            Self.eraseStored(log)
            DispatchQueue.main.async { self.erased(started, then) }
        }
    }

    /** Set while an erase is under way, and gone with the app's other settings at its end. */
    private static let erasingKey = "erasing"

    /** The Keychain items, files, log and settings that [erase] removes, off the main thread, or at the start after one cut short. */
    private static func eraseStored(_ log: EventLog) {
        let trace = Logger(subsystem: "ca.gureet.kinfold", category: "erase")
        var step = Date()
        func took(_ what: String, _ items: Int = 0) {
            trace.log("erase: \(what, privacy: .public), \(items) items, \(Int(-step.timeIntervalSinceNow * 1000)) ms")
            step = Date()
        }
        // Every item of this app's, in each access group it has: the files' key and the identity key's vault.
        for kind in [kSecClassGenericPassword, kSecClassInternetPassword, kSecClassKey, kSecClassCertificate, kSecClassIdentity] {
            SecItemDelete([kSecClass as String: kind] as CFDictionary)
        }
        took("keychain")
        let fm = FileManager.default
        var dirs = [("support", fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]),
                    ("caches", fm.urls(for: .cachesDirectory, in: .userDomainMask)[0]),
                    ("documents", fm.urls(for: .documentDirectory, in: .userDomainMask)[0]),
                    ("tmp", fm.temporaryDirectory)]
        if let group = fm.containerURL(forSecurityApplicationGroupIdentifier: Shared.group) {
            dirs += [("group support", group.appendingPathComponent("Library/Application Support")), ("group caches", group.appendingPathComponent("Library/Caches"))]
        }
        for (name, dir) in dirs {
            let items = (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
            for item in items {
                try? fm.removeItem(at: item)
            }
            took(name, items.count)
        }
        log.erase()
        took("log")
        Shared.defaults.removePersistentDomain(forName: Shared.group)
        if let id = Bundle.main.bundleIdentifier { UserDefaults.standard.removePersistentDomain(forName: id) }
        took("settings")
    }

    /** The end of [erase], back on the main thread: a new core on the empty files. */
    private func erased(_ started: Date, _ then: () -> Void) {
        deadlineKeys = nil
        family = nil
        crashWindow.show(until: nil, self)
        streamUp = false
        waiting = nil
        flow = nil
        flowError = nil
        linkDigits = nil
        recoverNote = nil
        offerNewKey = false
        showAlerts = false
        showChat = false
        showDrives = false
        showWalk = false
        showFamily = false
        showCheckIn = false
        widgetShown = nil
        // The next account's phone registers for pushes of its own.
        pushesAsked = false
        keysGone = false
        sealer = KeychainSealer(dir: Shared.storageDirectory)
        app = IosApp(dir: Shared.storageDirectory.path, sealer: sealer, vault: EnclaveVault.forThisDevice, ios: self, hooks: self)
        driving.start(app)
        let left = (try? FileManager.default.contentsOfDirectory(atPath: Shared.storageDirectory.path))?.count ?? 0
        app.log(event: "account", keys: ["state", "files_left", "keychain", "took_ms"],
                values: ["erased", KotlinInt(value: Int32(left)), KotlinInt(value: sealer.failure), KotlinLong(value: Int64(-started.timeIntervalSinceNow * 1000))])
        then()
    }

    // ---- IosPlatform ----

    func deviceName() -> String { Shared.deviceName() }

    func watchConsent() -> Int32 {
        guard let on = defaults.object(forKey: Shared.watchConsentKey) as? Bool else { return -1 }
        return on ? 1 : 0
    }

    func setWatchConsent(on: Bool) {
        objectWillChange.send()
        defaults.set(on, forKey: Shared.watchConsentKey)
    }

    func writeLog(line: String) {
        log.write(line)
    }

    func timeOfDay(ms: Int64) -> String { Shared.timeOfDay(ms) }

    // ---- IosHooks ----

    func sharing() -> Bool {
        sharingOn
    }

    func live(forMs: Int64) {
        locator.live(forMs: forMs)
    }

    func silenceAlert(id: Int32, title: String, text: String) {
        // Grouped as the notification extension groups the same alert, which tells it by that.
        notify(id: "silence-\(id)", title: title, text: text, urgent: true, thread: "silence:\(id)")
    }

    func alert(tag: String, kind: String, title: String, text: String, urgent: Bool, quiet: Bool) {
        notify(id: tag, title: title, text: text, urgent: urgent, quiet: quiet, thread: tag)
    }

    func joinRequest(name: String) {
        if UIApplication.shared.applicationState != .active {
            let group = JoinWords.shared.GROUP
            notify(id: group, title: JoinWords.shared.title(name: name), text: JoinWords.shared.TEXT, thread: group)
        }
    }

    func connected(up: Bool) {
        streamUp = up
    }

    func familyChanged(state: FamilyState) {
        if family?.mySosEndOwed == true && !state.mySosEndOwed { stopIfDone() }
        // Over without its person ending it: the family it was for is gone from this phone.
        if family?.mySos != nil && state.mySos == nil && state.circleId == nil {
            locator.endLive()
            stopIfDone()
        }
        family = state
        // An SOS was on when the phone restarted, and its files could only now be read.
        if needsLocation && !locator.on { locator.start() }
        crashWindow.show(until: state.crashUntil?.int64Value, self)
        let widget = Self.widget(state)
        if widget != widgetShown, WidgetFile.write(widget) { widgetShown = widget }
        driving.driving(state.driving, app)
        let keys = state.deadlines.map { "\($0.id)-\($0.atMs)" }
        if keys != deadlineKeys {
            deadlineKeys = keys
            Deadlines.sync(state.deadlines, now: app.now())
        }
        locator.watch(places: state.places.map {
            PlaceWatch.Spot(key: "\($0.id.hex)-\($0.latE7)-\($0.lonE7)-\($0.leaveRadiusM)", latE7: $0.latE7, lonE7: $0.lonE7, radiusM: $0.leaveRadiusM)
        })
        if state.setUp && !pushesAsked {
            pushesAsked = true
            registerForPushes()
        }
    }

    /** The widget's content, as the core words it for both apps. */
    private static func widget(_ state: FamilyState) -> WidgetSnapshot {
        let view = KinfoldCore.Widget.shared.of(st: state, max: 4)
        let lines = view.lines.map {
            WidgetSnapshot.Line(id: $0.account.hex, name: $0.name, initials: $0.initials, place: $0.where, at: $0.at?.int64Value, sos: $0.sos, isMe: $0.isMe)
        }
        return WidgetSnapshot(lines: lines, note: view.note, more: Int(view.more), inFamily: view.inFamily)
    }

    /** A tap on the widget: Check in shows the check-in sheet once the family's screen is up; anything else just opens the app. */
    func opened(_ url: URL) {
        if url == WidgetFile.checkInURL { openTapped(checkIn: true, \.showCheckIn) } else { showCheckIn = false }
    }

    // ---- pushes ----

    /** Apple's tokens for this phone (API.md §12): for alerts, and for location pushes once location is allowed all the time. */
    private var notifyToken: Data?
    private var locateToken: Data?
    private var locationPushes: CLLocationManager?

    /** Whether this build's tokens are from Apple's sandbox, as for a build run from Xcode (Config/Kinfold.xcconfig). */
    private static let pushSandbox = (Bundle.main.object(forInfoDictionaryKey: "KinfoldPushEnvironment") as? String) != "production"

    private var pushesAsked = false

    /**
     * Asks iOS for the tokens, so that the server can wake the phone through Apple when iOS has
     * suspended the app: alerts go to the notification extension, live-view requests to the
     * location-push extension. Once the phone is set up, at each launch.
     */
    private func registerForPushes() {
        #if DEBUG
            // The simulator in CI can't reach Apple; the test runs the extensions' core itself.
            if TestDriver.active { return }
        #endif
        UIApplication.shared.registerForRemoteNotifications()
        if locator.status == .authorizedAlways { startLocationPushes() }
    }

    private func startLocationPushes() {
        #if DEBUG
            if TestDriver.active { return }
        #endif
        guard locationPushes == nil else { return }
        let manager = CLLocationManager()
        locationPushes = manager
        manager.startMonitoringLocationPushes { [weak self] token, _ in
            DispatchQueue.main.async {
                guard let self else { return }
                if let token {
                    self.locateToken = token
                    self.registerPush()
                } else {
                    self.locationPushes = nil
                    self.app.log(event: "push_registration", keys: ["state", "route"], values: ["no_token", "location"])
                }
            }
        }
    }

    func gotNotifyToken(_ token: Data) {
        notifyToken = token
        registerPush()
    }

    func notifyTokenFailed() {
        app.log(event: "push_registration", keys: ["state", "route"], values: ["no_token", "alert"])
        app.noPushToken()
    }

    /** Sends the tokens to the server; again whenever iOS gives a new one. */
    private func registerPush() {
        guard let notifyToken else { return }
        app.registerPush(notify: notifyToken, locate: locateToken, sandbox: Self.pushSandbox)
    }

    /**
     * A background push, which the server sends for a live-view request when the phone has no
     * location-push token: iOS gives the app a few seconds, enough for the core to handle it and
     * for sharing to answer.
     */
    func backgroundPush(_ info: [AnyHashable: Any], completion: @escaping (UIBackgroundFetchResult) -> Void) {
        guard let payload = info["kinfold"] as? String else { return completion(.noData) }
        if sharingOn {
            locator.start()
            app.connect()
        }
        app.pushed(payload: payload) { kind in
            completion(kind == "dropped" || kind == "failed" ? .noData : .newData)
        }
    }

    // ---- notifications ----

    /** Asks whether this phone may notify, where iOS still asks; after a "no", only the person can change it, in Settings (NotificationsCard). */
    func askForNotifications() {
        #if DEBUG
            if TestDriver.active { return }
        #endif
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { [weak self] granted, _ in
            DispatchQueue.main.async {
                self?.app.log(event: "permission", keys: ["notifications"], values: [granted ? "granted" : "denied"])
                self?.lookAtNotifications()
            }
        }
    }

    private func lookAtNotifications() {
        UNUserNotificationCenter.current().getNotificationSettings { [weak self] settings in
            let status = settings.authorizationStatus
            DispatchQueue.main.async { self?.notifications = status }
        }
    }

    /**
     * Shows a notification; one with the same [id] replaces it. An [urgent] one is time-sensitive,
     * so a Focus that allows those lets it through. Critical alerts, which sound through silent
     * mode, wait for Apple's answer on the entitlement. A [quiet] one makes no sound.
     */
    private func notify(id: String, title: String, text: String, urgent: Bool = false, quiet: Bool = false, thread: String? = nil) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = text
        content.sound = quiet ? nil : .default
        if urgent { content.interruptionLevel = .timeSensitive }
        if let thread { content.threadIdentifier = thread }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }

    /** The location permission as Settings shows it. */
    static func words(_ status: CLAuthorizationStatus) -> String {
        switch status {
        case .authorizedAlways: return "Always"
        case .authorizedWhenInUse: return "Only while you use Kinfold"
        case .notDetermined: return "Not asked yet"
        default: return "Off"
        }
    }

    /** The location permission as the log has it. */
    static func describe(_ status: CLAuthorizationStatus) -> String {
        switch status {
        case .authorizedAlways: return "always"
        case .authorizedWhenInUse: return "when_in_use"
        case .denied: return "denied"
        case .restricted: return "restricted"
        case .notDetermined: return "not_determined"
        @unknown default: return "unknown"
        }
    }
}
