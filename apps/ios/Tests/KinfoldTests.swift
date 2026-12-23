// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
//
// What the app works out in Swift by itself. The core's rules have their tests in core/, and the
// app as a whole runs in the simulator (simulator-test.sh).

import CoreLocation
@testable import Kinfold
import KinfoldCore
import XCTest

final class DeadlinesTests: XCTestCase {
    private let now: Int64 = 1_800_000_000_000

    private func walk(_ id: String, inMinutes: Int64) -> Deadline {
        Deadline(id: id, atMs: now + inMinutes * 60_000, title: "Are you there?", text: "")
    }

    /** By the time given, not the phone's clock, which may be hours off. */
    func testShowsAGraceAfterTheDeadline() {
        let plan = Deadlines.plan([walk("walk-1", inMinutes: 10)], planned: [], now: now)
        XCTAssertEqual(plan, Deadlines.Plan(stale: [], new: ["deadline-walk-1-\(now + 600_000)": 720]))
    }

    func testTakesBackWhatIsOverOrMovedAndLeavesTheRest() {
        let kept = "deadline-walk-1-\(now + 600_000)"
        let moved = "deadline-check-\(now + 60_000)"
        let plan = Deadlines.plan(
            [walk("walk-1", inMinutes: 10), walk("check", inMinutes: 5)],
            planned: [kept, moved, "deadline-walk-2-\(now)", "silence-3"], now: now
        )
        XCTAssertEqual(Set(plan.stale), [moved, "deadline-walk-2-\(now)"])
        XCTAssertEqual(plan.new, ["deadline-check-\(now + 300_000)": 420])
    }

    /** iOS takes no time in the past. */
    func testOneLongPastShowsNow() {
        XCTAssertEqual(Array(Deadlines.plan([walk("walk-1", inMinutes: -60)], planned: [], now: now).new.values), [1])
    }
}

final class PlaceWatchTests: XCTestCase {
    private func spot(_ i: Int) -> PlaceWatch.Spot {
        PlaceWatch.Spot(key: "\(i)", latE7: 490_000_000 + Int64(i) * 100_000, lonE7: -1_230_000_000, radiusM: 150)
    }

    func testWatchesTheNearestWhenThereAreTooMany() {
        let spots = (0 ..< 30).map(spot)
        let near = PlaceWatch.nearest(spots, to: spots[29].location)
        XCTAssertEqual(Set(near.map(\.key)), Set((10 ..< 30).map(String.init)))
        XCTAssertEqual(PlaceWatch.nearest(spots, to: nil).count, PlaceWatch.limit)
        XCTAssertEqual(PlaceWatch.nearest(Array(spots.prefix(3)), to: nil), Array(spots.prefix(3)))
    }
}

final class PhoneFixTests: XCTestCase {
    func testUnits() {
        let at = Date(timeIntervalSince1970: 1_800_000_000.5)
        let fix = PhoneFix(CLLocation(
            coordinate: CLLocationCoordinate2D(latitude: 49.12345678, longitude: -123.00000004), altitude: 0,
            horizontalAccuracy: 12.4, verticalAccuracy: -1, course: 271.6, speed: 13.888, timestamp: at
        ))
        XCTAssertEqual(fix.atMs, 1_800_000_000_500)
        XCTAssertEqual(fix.latE7, 491_234_568)
        XCTAssertEqual(fix.lonE7, -1_230_000_000)
        XCTAssertEqual(fix.accM, 12)
        XCTAssertEqual(fix.spdCms, 1_389)
        XCTAssertEqual(fix.headingDeg, 272)
    }

    func testWhatCoreLocationDoesNotKnow() {
        let fix = PhoneFix(CLLocation(
            coordinate: CLLocationCoordinate2D(latitude: 0, longitude: 0), altitude: 0,
            horizontalAccuracy: 0.2, verticalAccuracy: -1, course: -1, speed: -1, timestamp: Date()
        ))
        XCTAssertEqual(fix.accM, 1, "no fix is exact")
        XCTAssertEqual(fix.spdCms, -1)
        XCTAssertEqual(fix.headingDeg, -1)
    }
}

final class ActTests: XCTestCase {
    func testOneAtATimeAndWhatWentWrong() {
        let act = Act()
        var answer: ((String?) -> Void)?
        var starts = 0
        var after = 0
        let go = { act.run { starts += 1; answer = $0 } then: { after += 1 } }
        go()
        go()
        XCTAssertEqual(starts, 1)
        XCTAssertTrue(act.busy)
        answer?("No.")
        XCTAssertEqual(act.failed, "No.")
        XCTAssertFalse(act.busy)
        go()
        XCTAssertNil(act.failed)
        answer?(nil)
        XCTAssertEqual(after, 1)
        // The person cancelled a check: nothing happened, and nothing is wrong.
        go()
        answer?("")
        XCTAssertNil(act.failed)
        XCTAssertEqual(after, 1)
    }
}

final class AgoTests: XCTestCase {
    func testWords() {
        let now: Int64 = 1_800_000_000_000
        XCTAssertEqual(Safety.ago(now - 59_000, now: now), "just now")
        XCTAssertEqual(Safety.ago(now - 60_000, now: now), "1 min ago")
        XCTAssertEqual(Safety.ago(now - 3 * 3_600_000, now: now), "3 h ago")
        XCTAssertEqual(Safety.ago(now - 49 * 3_600_000, now: now), "2 d ago")
        XCTAssertEqual(Safety.ago(now + 120_000, now: now), "at an unclear time")
    }
}

/** A server's answers, given without a network. */
private final class Answers: URLProtocol {
    static var status = 200
    static var headers: [String: String] = [:]
    static var body = Data()
    /** The connection breaks after the body. */
    static var breaks = false
    static var asked: URLRequest?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        Self.asked = request
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: Self.status, httpVersion: "HTTP/1.1", headerFields: Self.headers)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Self.body)
        if Self.breaks {
            // Once the session has taken what came.
            Thread.sleep(forTimeInterval: 0.5)
            client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
        } else {
            client?.urlProtocolDidFinishLoading(self)
        }
    }
}

final class RegionDownloadTests: XCTestCase {
    private var dir: URL!
    private var part: URL { dir.appendingPathComponent("part") }
    /** Named, so that the session doesn't hold the first bytes back to guess what they are. */
    private static let file = ["Content-Type": "application/octet-stream"]
    private let whole = Data("a map of the area".utf8)
    /** printf 'a map of the area' | openssl dgst -sha256 -binary | basenc --base64url | tr -d = */
    private let sha = "nUyyi2gsTSzMvUUKmd5qBgUkIwdSqhLOYIAoLtyiRtU"

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        Answers.status = 200
        Answers.headers = Self.file
        Answers.body = whole
        Answers.breaks = false
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: dir)
    }

    private func download(size: Int64? = nil) -> RegionDownload.End? {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [Answers.self]
        let over = expectation(description: "over")
        var end: RegionDownload.End?
        RegionDownload(part: part, size: size ?? Int64(whole.count), sha256: sha).start(
            URL(string: "https://server.example/region")!, headers: ["X-Test": "1"], etag: "\"e\"", configuration: config, progress: { _ in }
        ) { e, _ in
            XCTAssertTrue(Thread.isMainThread)
            end = e
            over.fulfill()
        }
        wait(for: [over], timeout: 10)
        return end
    }

    func testWhole() throws {
        XCTAssertEqual(download(), .complete)
        XCTAssertEqual(try Data(contentsOf: part), whole)
        XCTAssertNil(Answers.asked?.value(forHTTPHeaderField: "Range"))
        XCTAssertEqual(Answers.asked?.value(forHTTPHeaderField: "X-Test"), "1")
    }

    func testGoesOnWhereItStopped() throws {
        try whole.prefix(5).write(to: part)
        Answers.status = 206
        Answers.headers = Self.file.merging(["Content-Range": "bytes 5-16/17"]) { $1 }
        Answers.body = whole.dropFirst(5)
        XCTAssertEqual(download(), .complete)
        XCTAssertEqual(try Data(contentsOf: part), whole)
        XCTAssertEqual(Answers.asked?.value(forHTTPHeaderField: "Range"), "bytes=5-")
        XCTAssertEqual(Answers.asked?.value(forHTTPHeaderField: "If-Range"), "\"e\"")
    }

    func testARestThatDoesNotFitIsThrownAway() throws {
        try whole.prefix(5).write(to: part)
        Answers.status = 206
        Answers.headers = Self.file.merging(["Content-Range": "bytes 4-16/17"]) { $1 }
        XCTAssertEqual(download(), .misfit)
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
    }

    func testKeepsWhatCameWhenTheConnectionBreaks() throws {
        Answers.body = whole.prefix(7)
        Answers.breaks = true
        XCTAssertEqual(download(), .broken)
        XCTAssertEqual(try Data(contentsOf: part), whole.prefix(7))
    }

    func testAnotherFileIsNotKept() {
        Answers.body = Data("a map of elsewhere".utf8.prefix(17))
        XCTAssertEqual(download(), .wrong)
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
    }

    func testNoMoreThanTheListSaid() {
        XCTAssertEqual(download(size: 10), .tooBig)
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
    }

    func testAnAnswerThatIsNoFile() {
        Answers.status = 401
        XCTAssertEqual(download(), .refused(401))
        XCTAssertFalse(FileManager.default.fileExists(atPath: part.path))
    }
}
