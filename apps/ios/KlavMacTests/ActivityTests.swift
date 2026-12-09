import AppKit
import XCTest
@testable import Klav

/// The person's own input puts off klavd's idle lock (T31): only while
/// Klav is unlocked and the app is in front, at most once every third of
/// the idle lock (a minute at most). Over the sample engine, which counts
/// `activity` as klavd would: only while unlocked.
@MainActor
final class ActivityTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    func testTheThrottleSendsOnlyWhileUnlockedAndInFront() {
        var throttle = ActivityThrottle()
        let start = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertFalse(throttle.shouldSend(at: start, unlocked: false, appActive: true, idleLockSecs: 900), "locked")
        XCTAssertFalse(throttle.shouldSend(at: start, unlocked: true, appActive: false, idleLockSecs: 900),
                       "in the background")
        XCTAssertNil(throttle.sentAt, "input that sends nothing moves nothing")
        XCTAssertTrue(throttle.shouldSend(at: start, unlocked: true, appActive: true, idleLockSecs: 900))
        for second in 1..<60 {
            let at = start.addingTimeInterval(TimeInterval(second))
            XCTAssertFalse(throttle.shouldSend(at: at, unlocked: true, appActive: true, idleLockSecs: 900),
                           "\(second) s later")
        }
        XCTAssertTrue(throttle.shouldSend(at: start.addingTimeInterval(60), unlocked: true, appActive: true,
                                          idleLockSecs: 900))
    }

    func testTheIntervalIsAThirdOfTheIdleLockBetweenFiveSecondsAndAMinute() {
        XCTAssertEqual(ActivityThrottle.interval(idleLockSecs: 0), 60, "klavd isn't running: not known")
        XCTAssertEqual(ActivityThrottle.interval(idleLockSecs: 900), 60)
        XCTAssertEqual(ActivityThrottle.interval(idleLockSecs: 180), 60)
        XCTAssertEqual(ActivityThrottle.interval(idleLockSecs: 60), 20)
        XCTAssertEqual(ActivityThrottle.interval(idleLockSecs: 30), 10)
        XCTAssertEqual(ActivityThrottle.interval(idleLockSecs: 10), 5)
        XCTAssertEqual(ActivityThrottle.interval(idleLockSecs: 2), 5)
    }

    /// The longest gap between two `activity` while the person types
    /// without a break for ten minutes, a key every quarter of a second,
    /// and how many it sent.
    private func typing(idleLockSecs: UInt64) -> (longestGap: TimeInterval, sent: Int) {
        var throttle = ActivityThrottle()
        let start = Date(timeIntervalSince1970: 1_000_000)
        var lastUse = start
        var longestGap: TimeInterval = 0
        var sent = 0
        for quarter in 0..<(10 * 60 * 4) {
            let now = start.addingTimeInterval(TimeInterval(quarter) / 4)
            longestGap = max(longestGap, now.timeIntervalSince(lastUse))
            if throttle.shouldSend(at: now, unlocked: true, appActive: true, idleLockSecs: idleLockSecs) {
                lastUse = now
                sent += 1
            }
        }
        return (longestGap, sent)
    }

    /// klavd looks every 2 s and locks once the idle lock passed since the
    /// last use (`server.rs`): typing keeps a 30 s and a 60 s lock open.
    func testTypingKeepsAThirtyAndASixtySecondIdleLockOpen() {
        let tick: TimeInterval = 2
        for idle: UInt64 in [30, 60] {
            let (gap, sent) = typing(idleLockSecs: idle)
            XCTAssertLessThan(gap + tick, TimeInterval(idle), "\(idle) s idle lock")
            XCTAssertEqual(sent, idle == 30 ? 60 : 30, "one every third of \(idle) s, not one per key")
        }
        // One a minute, as before, would not keep a 30 s lock open.
        XCTAssertGreaterThanOrEqual(typing(idleLockSecs: 0).longestGap, 30)
    }

    func testInputCountsOnlyWithTheAppOrItsWindowInFront() throws {
        XCTAssertTrue(ActivityMonitor.inFront(appActive: true, windowIsKey: false))
        XCTAssertTrue(ActivityMonitor.inFront(appActive: false, windowIsKey: true), "the menu bar's panel, key")
        XCTAssertFalse(ActivityMonitor.inFront(appActive: false, windowIsKey: false), "a window in the background")
        // An event outside any window: in front exactly when the app is active.
        let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0,
                                                   windowNumber: 0, context: nil, characters: "a",
                                                   charactersIgnoringModifiers: "a", isARepeat: false, keyCode: 0))
        XCTAssertNil(event.window)
        XCTAssertEqual(ActivityMonitor.inFront(event), NSApp.isActive)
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
