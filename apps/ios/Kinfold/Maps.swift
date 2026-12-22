// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// The family's map region (API.md §13): listed by the core, downloaded whole here (RegionDownload),
// and kept only once its SHA-256 matches the server's list.

import Foundation
import KinfoldCore
import UIKit

final class Maps: ObservableObject {
    enum State {
        case idle
        case listing
        case offer([RegionOffer], String)
        /** Asked for, before the server has answered. */
        case starting(RegionOffer)
        case downloading(RegionOffer, Int64, Int64)
        case failed(String)
    }

    @Published private(set) var state: State = .idle
    /** Goes up each time the region on the phone changes, so the map loads its style again. */
    @Published private(set) var version = 0
    weak var model: Model?

    private let defaults = UserDefaults.standard
    /** The region being downloaded: set at the tap, so that a second one starts nothing. */
    private var offer: RegionOffer?
    private var download: RegionDownload?
    private var retried = false
    private var background: UIBackgroundTaskIdentifier = .invalid

    private static var dir: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("maps", isDirectory: true)
    }

    private static var part: URL { dir.appendingPathComponent("region.pmtiles.part") }

    /** The region on the phone, or nil. */
    var file: URL? {
        guard defaults.string(forKey: "region_id") != nil else { return nil }
        let url = Self.dir.appendingPathComponent("region.pmtiles")
        return FileManager.default.fileExists(atPath: url.path) ? url : nil
    }

    var regionName: String? { defaults.string(forKey: "region_name") }

    /** The ID of the region on the phone, whose centre an address search goes near. */
    var regionId: String? { file == nil ? nil : defaults.string(forKey: "region_id") }

    func list() {
        guard let model else { return }
        state = .listing
        model.app.regions { [weak self] offers, credit, error in
            guard let self else { return }
            if let offers {
                self.state = .offer(offers, credit ?? "")
            } else {
                self.state = .failed(error ?? "The server's list of maps couldn't be read.")
            }
        }
    }

    /** Downloads [offer] whole, resuming what an earlier download of the same file left. */
    func download(_ offer: RegionOffer) {
        guard model != nil, self.offer == nil else { return }
        // The size bounds what the phone takes, so a region without one isn't downloaded.
        guard offer.size > 0 else {
            state = .failed("Your server didn't say how big this map is, so it can't be downloaded. Tell whoever runs your server.")
            return
        }
        self.offer = offer
        state = .starting(offer)
        retried = false
        try? FileManager.default.createDirectory(at: Self.dir, withIntermediateDirectories: true)
        if defaults.string(forKey: "region_part_sha") != offer.sha256 {
            try? FileManager.default.removeItem(at: Self.part)
        }
        defaults.set(offer.sha256, forKey: "region_part_sha")
        background = UIApplication.shared.beginBackgroundTask(withName: "region") { [weak self] in
            self?.pause()
            self?.endBackground()
        }
        ask(offer, relogin: false)
    }

    private func ask(_ offer: RegionOffer, relogin: Bool) {
        model?.app.regionRequest(region: offer.region, relogin: relogin) { [weak self] url, headers, error in
            // Paused or removed meanwhile.
            guard let self, self.offer === offer, self.download == nil else { return }
            guard let url, let headers, let target = URL(string: url) else {
                return self.finish(failed: error ?? "The map couldn't be downloaded.")
            }
            self.start(offer, target, headers)
        }
    }

    private func start(_ offer: RegionOffer, _ url: URL, _ headers: [String: String]) {
        let download = RegionDownload(part: Self.part, size: offer.size, sha256: offer.sha256)
        self.download = download
        state = .downloading(offer, download.have, offer.size)
        model?.app.log(event: "region", keys: ["state", "size", "have"], values: ["downloading", KotlinLong(value: offer.size), KotlinLong(value: download.have)])
        download.start(url, headers: headers, etag: offer.etag, progress: { [weak self, weak download] have in
            guard let self, let download, self.download === download else { return }
            self.state = .downloading(offer, have, offer.size)
        }, done: { [weak self, weak download] end, have in
            guard let self, let download, self.download === download else { return }
            self.download = nil
            self.ended(offer, end, have)
        })
    }

    /** What the server sent stays for the next try, which goes on from there. */
    func pause() {
        if let download { return download.cancel() }
        finish(failed: nil)
    }

    func remove() {
        download?.cancel()
        download = nil
        try? FileManager.default.removeItem(at: Self.dir.appendingPathComponent("region.pmtiles"))
        try? FileManager.default.removeItem(at: Self.part)
        defaults.removeObject(forKey: "region_id")
        defaults.removeObject(forKey: "region_name")
        defaults.removeObject(forKey: "region_part_sha")
        version += 1
        finish(failed: nil)
    }

    private func ended(_ offer: RegionOffer, _ end: RegionDownload.End, _ have: Int64) {
        func log(_ what: String) {
            model?.app.log(event: "region", keys: ["state", "have"], values: [what, KotlinLong(value: have)])
        }
        switch end {
        case .complete:
            keep(offer)
        case .refused(401) where !retried:
            retried = true
            ask(offer, relogin: true)
        case let .refused(status):
            finish(failed: "The server answered \(status).")
        case .misfit:
            finish(failed: "The download didn't fit the file on the phone. Try again.")
        case .tooBig:
            log("too_big")
            finish(failed: "Your server sent more than this map's size, so the download was stopped. Tell whoever runs your server.")
        case .wrong:
            log("failed")
            finish(failed: "The map that came wasn't the one the server listed. Try again.")
        case .unwritten:
            log("unwritten")
            finish(failed: "This \(thisDeviceWord) couldn't keep more of the map. Its storage may be full: make room, and try again.")
        case .cancelled:
            log("paused")
            finish(failed: nil)
        case .broken:
            log("failed")
            finish(failed: "The download stopped. It goes on from where it stopped when you try again.")
        }
    }

    private func keep(_ offer: RegionOffer) {
        let target = Self.dir.appendingPathComponent("region.pmtiles")
        try? FileManager.default.removeItem(at: target)
        do {
            try FileManager.default.moveItem(at: Self.part, to: target)
        } catch {
            return finish(failed: "The map couldn't be kept on the \(thisDeviceWord).")
        }
        defaults.set(offer.id, forKey: "region_id")
        defaults.set(offer.name, forKey: "region_name")
        model?.app.log(event: "region", keys: ["state", "size"], values: ["done", KotlinLong(value: offer.size)])
        version += 1
        finish(failed: nil)
    }

    private func finish(failed: String?) {
        if let failed { state = .failed(failed) } else { state = .idle }
        offer = nil
        endBackground()
    }

    private func endBackground() {
        guard background != .invalid else { return }
        UIApplication.shared.endBackgroundTask(background)
        background = .invalid
    }
}
