import XCTest
@testable import Klav

/// The person's own input puts off klavd's idle lock (T31): only while
/// Klav is unlocked and the app is in front, at most once a minute. Over
/// the sample engine, which counts `activity` as klavd would: only while
/// unlocked.
@MainActor
final class ActivityTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    func testTheThrottleSendsOnlyWhileUnlockedAndInFront() {
        var throttle = ActivityThrottle(interval: 60)
        let start = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertFalse(throttle.shouldSend(at: start, unlocked: false, appActive: true), "locked")
        XCTAssertFalse(throttle.shouldSend(at: start, unlocked: true, appActive: false), "in the background")
        XCTAssertNil(throttle.sentAt, "input that sends nothing moves nothing")
        XCTAssertTrue(throttle.shouldSend(at: start, unlocked: true, appActive: true))
        for second in 1..<60 {
            let at = start.addingTimeInterval(TimeInterval(second))
            XCTAssertFalse(throttle.shouldSend(at: at, unlocked: true, appActive: true), "\(second) s later")
        }
        XCTAssertTrue(throttle.shouldSend(at: start.addingTimeInterval(60), unlocked: true, appActive: true))
    }

    func testInputReachesKlavdOnlyWhileUnlockedAndAtMostOnceAMinute() async throws {
        let engine = SampleEngine(locked: true, touchID: false)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .locked }
        model.noteUserInput(appActive: true)
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(engine.activityNotes, 0, "locked: nothing sent")

        try await model.unlock(password: "sample")
        try await settle { model.phase == .unlocked }
        let start = Date()
        model.noteUserInput(appActive: false, at: start)
        model.noteUserInput(appActive: true, at: start)
        model.noteUserInput(appActive: true, at: start.addingTimeInterval(30))
        try await settle { engine.activityNotes == 1 }
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(engine.activityNotes, 1, "one a minute")
        model.noteUserInput(appActive: true, at: start.addingTimeInterval(61))
        try await settle { engine.activityNotes == 2 }

        // The status poll never sends one.
        for _ in 0..<5 { model.refresh() }
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(engine.activityNotes, 2)
    }
}
