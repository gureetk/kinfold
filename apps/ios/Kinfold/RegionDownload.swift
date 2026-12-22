// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// One download of a map region into a file, away from the main thread.

import CryptoKit
import Foundation

/**
 * Downloads one file whole into [part], going on after what is there already, and checks it against
 * the [size] and the [sha256] (base64url, as the core gives it) the server's list has. A region is
 * hundreds of megabytes: writing it and working out its checksum happen on a queue of its own, and
 * only the answers come to the main thread. For one use.
 */
final class RegionDownload: NSObject, URLSessionDataDelegate {
    enum End: Equatable {
        /** [part] is the file the list has. */
        case complete
        case cancelled
        /** The connection ended first: what came stays, for the next try. */
        case broken
        /** The server's answer was this status. */
        case refused(Int)
        /** The server's answer doesn't go on where [part] ends, which is gone. */
        case misfit
        /** The server sent more than [size]; [part] is gone. */
        case tooBig
        /** Another file than the list has; [part] is gone. */
        case wrong
        /** The phone couldn't write it, as when it is full. */
        case unwritten
    }

    /** How much of the file is there. After [start], only on [queue]. */
    private(set) var have: Int64

    private let part: URL
    private let size: Int64
    private let sha256: String
    private let queue = OperationQueue()
    private var task: URLSessionDataTask?
    private var progress: (Int64) -> Void = { _ in }
    private var done: (End, Int64) -> Void = { _, _ in }

    // Only on [queue].
    private var handle: FileHandle?
    private var told: Int64 = 0
    /** Why this side stopped the download, if it did. */
    private var stopped: End?

    /** The screen moves every megabyte. */
    private static let step: Int64 = 1 << 20

    init(part: URL, size: Int64, sha256: String) {
        self.part = part
        self.size = size
        self.sha256 = sha256
        have = ((try? FileManager.default.attributesOfItem(atPath: part.path))?[.size] as? NSNumber)?.int64Value ?? 0
        queue.maxConcurrentOperationCount = 1
    }

    /** [progress] gets how much is there now and then, and [done] once how it ended; both on the main thread. */
    func start(_ url: URL, headers: [String: String], etag: String, configuration: URLSessionConfiguration = .forRegions, progress: @escaping (Int64) -> Void, done: @escaping (End, Int64) -> Void) {
        self.progress = progress
        self.done = done
        told = have
        var request = URLRequest(url: url)
        for (k, v) in headers { request.setValue(v, forHTTPHeaderField: k) }
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        if have > 0 {
            request.setValue("bytes=\(have)-", forHTTPHeaderField: "Range")
            request.setValue(etag, forHTTPHeaderField: "If-Range")
        }
        let session = URLSession(configuration: configuration, delegate: self, delegateQueue: queue)
        let task = session.dataTask(with: request)
        self.task = task
        task.resume()
        // The session holds on to its delegate until its one task is over.
        session.finishTasksAndInvalidate()
    }

    /** On the main thread. */
    func cancel() { task?.cancel() }

    // ---- URLSessionDataDelegate, on [queue] ----

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let r = response as? HTTPURLResponse
        let status = r?.statusCode ?? 0
        switch status {
        case 206:
            // The rest of the same file: it must start where the part on the phone ends.
            let range = r?.value(forHTTPHeaderField: "Content-Range") ?? ""
            if !range.hasPrefix("bytes \(have)-") { stopped = .misfit }
        case 200:
            // The whole file, from the start: a new region, or a server without ranges.
            try? FileManager.default.removeItem(at: part)
            have = 0
        case 416:
            stopped = .misfit
        default:
            stopped = .refused(status)
        }
        if stopped == nil {
            do {
                if !FileManager.default.fileExists(atPath: part.path) { FileManager.default.createFile(atPath: part.path, contents: nil) }
                let h = try FileHandle(forWritingTo: part)
                try h.seekToEnd()
                handle = h
            } catch {
                stopped = .unwritten
            }
        }
        completionHandler(stopped == nil ? .allow : .cancel)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard stopped == nil, let handle else { return }
        // No more than the server's list said: a server that goes on can't fill the phone.
        if have + Int64(data.count) > size {
            stopped = .tooBig
            return dataTask.cancel()
        }
        do {
            try handle.write(contentsOf: data)
        } catch {
            stopped = .unwritten
            return dataTask.cancel()
        }
        have += Int64(data.count)
        if have - told >= Self.step {
            told = have
            let now = have
            DispatchQueue.main.async { self.progress(now) }
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        try? handle?.close()
        handle = nil
        let end: End
        if let stopped {
            end = stopped
        } else if let error {
            end = (error as? URLError)?.code == .cancelled ? .cancelled : .broken
        } else {
            end = check()
        }
        switch end {
        case .misfit, .tooBig, .wrong: try? FileManager.default.removeItem(at: part)
        default: break
        }
        let now = have
        DispatchQueue.main.async { self.done(end, now) }
    }

    /** Kept only once its SHA-256 is the one in the server's list. */
    private func check() -> End { Self.sha256(of: part) == sha256 ? .complete : .wrong }

    /** The file's SHA-256 as base64url without padding, as the core gives a region's. */
    static func sha256(of url: URL) -> String? {
        guard let h = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? h.close() }
        var hasher = SHA256()
        // The pool lets go of each piece before the next is read.
        while autoreleasepool(invoking: {
            guard let chunk = try? h.read(upToCount: 1 << 20), !chunk.isEmpty else { return false }
            hasher.update(data: chunk)
            return true
        }) {}
        return Data(hasher.finalize()).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

extension URLSessionConfiguration {
    /** TLS 1.3, and nothing kept of what was asked or answered. */
    static var forRegions: URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.tlsMinimumSupportedProtocolVersion = .TLSv13
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.timeoutIntervalForRequest = 60
        return config
    }
}
