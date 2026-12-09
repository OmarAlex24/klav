import AppKit
import SwiftUI
import XCTest
@testable import Klav

/// One-time codes with the presence gate on (ADR 0041): live in the rows
/// and the item while this app's window is open, behind «Show» while it is
/// closed, and a protected item's always behind «Show» (ADR 0032 §3.1).
@MainActor
final class LiveCodeTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    /// A Mac without Touch ID, the gate on, the setting on 5 minutes.
    private func gated() async throws -> (MacModel, SampleEngine) {
        let engine = SampleEngine(locked: false, touchID: false, signedOut: false, deletion: "")
        engine.presenceGate = true
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        return (model, engine)
    }

    /// A Mac with Touch ID, the gate on, the setting on `setting`: locked,
    /// or already unlocked elsewhere as the app starts.
    private func withTouchID(_ setting: PresenceSetting, locked: Bool) async throws -> (MacModel, SampleEngine) {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        engine.presenceGate = true
        _ = try engine.setPresenceWindow(window: setting, password: nil)
        if locked { try engine.lock() }
        let model = MacModel.sample(engine)
        model.refresh()
        let phase: MacModel.Phase = locked ? .locked : .unlocked
        try await settle { model.phase == phase }
        return (model, engine)
    }

    /// How many times a fetch ran, from any thread.
    private final class Calls: @unchecked Sendable {
        private let lock = NSLock()
        private var n = 0
        var count: Int { lock.lock(); defer { lock.unlock() }; return n }
        func add() { lock.lock(); n += 1; lock.unlock() }
    }

    // MARK: How long a shown code stays current

    func testTheSettingSaysHowLongAShownCodeStaysCurrent() {
        XCTAssertNil(CodeLife.liveFor(.always), "every code asks: shown once, then hidden")
        XCTAssertNil(CodeLife.liveFor(nil), "the gate off, or the setting not read")
        XCTAssertEqual(CodeLife.liveFor(.fiveMinutes), CodeLife.fiveMinutes)
        XCTAssertLessThan(CodeLife.fiveMinutes, CodeLife.klavdWindow, "never past an undeclared window")
        XCTAssertEqual(CodeLife.klavdWindow, 300)
        XCTAssertEqual(CodeLife.liveFor(.whileUnlocked), .infinity)
    }

    // MARK: The app's presence window

    /// «Until Klav locks» and Touch ID at the app's lock screen: every
    /// unprotected code is live at once; a protected one still waits.
    func testAnUnlockHereUntilKlavLocksShowsCodesLive() async throws {
        let (model, _) = try await withTouchID(.whileUnlocked, locked: true)
        XCTAssertFalse(model.canShowLiveCodes(), "locked: nothing to show")
        try await model.unlockWithTouchID()
        try await settle { model.canShowLiveCodes() }
        XCTAssertEqual(model.presenceWindowSetting, .whileUnlocked)
        XCTAssertEqual(model.presenceWindowUntil, .distantFuture)
        XCTAssertFalse(model.codeOnDemand(protectedBy: []), "the item's code is live")
        XCTAssertTrue(model.codeOnDemand(protectedBy: ["production"]), "a protected one asks every time")
        let code = try await model.liveCode(id: "i-gh")
        XCTAssertEqual(code.code.count, 6)
    }

    /// An unlock of its own that `klavd` says opened no window (the first
    /// one of a `klavd` that just started without its advisory hint, ADR
    /// 0041 decision A): codes stay behind «Show», so the first one never
    /// shows a second Touch ID dialog nobody asked for.
    func testAnUnlockThatOpenedNoWindowKeepsCodesBehindShow() async throws {
        let (model, engine) = try await withTouchID(.whileUnlocked, locked: true)
        engine.nextUnlockOpensNone = true
        try await model.unlockWithTouchID()
        try await settle { model.phase == .unlocked }
        XCTAssertFalse(model.canShowLiveCodes())
        XCTAssertNil(model.presenceWindowUntil)
        XCTAssertTrue(model.codeOnDemand(protectedBy: []))
        do {
            _ = try await model.liveCode(id: "i-gh")
            XCTFail("a live code with no window open")
        } catch is CancellationError {}
        // «Show live codes» is the click that may ask, and opens it.
        try await model.unlockLiveCodes(firstItemId: "i-gh")
        try await settle { model.canShowLiveCodes() }
    }

    /// An unlock that found Klav already unlocked, with nothing typed,
    /// gave the app nothing (Q-N1): codes wait for one confirmation, and
    /// «Show live codes» is it.
    func testAnUnlockThatFoundKlavUnlockedOpensNothing() async throws {
        let (model, _) = try await withTouchID(.whileUnlocked, locked: false)
        try await settle { model.presenceWindowSetting == .whileUnlocked }
        XCTAssertFalse(model.canShowLiveCodes(), "already unlocked as the app started: not open")
        try await model.unlockWithTouchID()
        try await settle { model.toast != nil }
        XCTAssertFalse(model.canShowLiveCodes())
        XCTAssertTrue(model.codeOnDemand(protectedBy: []))
        do {
            _ = try await model.liveCode(id: "i-gh")
            XCTFail("a live code with the window closed")
        } catch is CancellationError {}
        try await model.unlockLiveCodes(firstItemId: "i-gh")
        XCTAssertTrue(model.canShowLiveCodes())
        XCTAssertEqual(model.presenceWindowUntil, .distantFuture)
    }

    /// «5 minutes»: the window ends short of `klavd`'s, and a value got
    /// while `klavd` may still cover the last one opens nothing.
    func testFiveMinutesEndsBeforeKlavdsWindow() async throws {
        let (model, _) = try await gated()
        try await settle { model.presenceWindowSetting == .fiveMinutes }
        XCTAssertFalse(model.canShowLiveCodes())
        let now = Date()
        model.notePresenceConfirmed(at: now)
        XCTAssertTrue(model.canShowLiveCodes(at: now.addingTimeInterval(1)))
        XCTAssertTrue(model.canShowLiveCodes(at: now.addingTimeInterval(CodeLife.fiveMinutes - 1)))
        XCTAssertFalse(model.canShowLiveCodes(at: now.addingTimeInterval(CodeLife.fiveMinutes)), "expired")
        XCTAssertTrue(model.codeOnDemand(protectedBy: [], at: now.addingTimeInterval(CodeLife.fiveMinutes)))
        // Another confirmation inside the window moves nothing.
        model.notePresenceConfirmed(at: now.addingTimeInterval(60))
        XCTAssertEqual(model.presenceWindowUntil, now.addingTimeInterval(CodeLife.fiveMinutes))
        // Past the app's window, inside klavd's: maybe covered, opens nothing.
        let gap = now.addingTimeInterval(CodeLife.fiveMinutes + 10)
        XCTAssertFalse(model.presenceWindowSettled(at: gap))
        model.notePresenceConfirmed(at: gap)
        XCTAssertFalse(model.canShowLiveCodes(at: gap.addingTimeInterval(1)))
        // Past klavd's: that one asked, and opens a new window.
        let later = now.addingTimeInterval(CodeLife.klavdWindow + 1)
        XCTAssertTrue(model.presenceWindowSettled(at: later))
        model.notePresenceConfirmed(at: later)
        XCTAssertTrue(model.canShowLiveCodes(at: later.addingTimeInterval(1)))
        model.clearPresenceWindow()
        XCTAssertFalse(model.canShowLiveCodes(at: later.addingTimeInterval(1)))
    }

    /// «Ask every time»: no confirmation keeps a code live.
    func testUnderAlwaysNoCodeStaysLive() async throws {
        let (model, engine) = try await gated()
        try await settle { model.presenceWindowSetting == .fiveMinutes }
        _ = try engine.setPresenceWindow(window: .always, password: nil)
        _ = try await model.presenceSetting()
        XCTAssertEqual(model.presenceWindowSetting, .always)
        model.notePresenceConfirmed()
        XCTAssertFalse(model.canShowLiveCodes())
        XCTAssertNil(model.presenceWindowUntil)
    }

    /// Without Touch ID, «Show live codes» asks for the master password
    /// once; the next codes ask nothing.
    func testShowLiveCodesAsksOnceForThePassword() async throws {
        let (model, _) = try await gated()
        try await settle { model.presenceWindowSetting == .fiveMinutes }
        let confirm = Task { @MainActor in try await model.unlockLiveCodes(firstItemId: "i-gh") }
        try await settle { model.passwordPrompt != nil }
        try await model.passwordPrompt?.retry("sample")
        try await confirm.value
        XCTAssertTrue(model.canShowLiveCodes())
        let next = try await model.liveCode(id: "i-gh")
        XCTAssertEqual(next.code.count, 6)
        XCTAssertNil(model.passwordPrompt, "no sheet for a live code")
    }

    /// A live code `klavd` refuses closes the window: nothing goes on
    /// asking, and no sheet comes up for it.
    func testARefusedLiveCodeClosesTheWindow() async throws {
        let (model, _) = try await gated()
        try await settle { model.presenceWindowSetting == .fiveMinutes }
        // The app thinks it is open; klavd's is not (no password given).
        model.notePresenceConfirmed()
        XCTAssertTrue(model.canShowLiveCodes())
        do {
            _ = try await model.liveCode(id: "i-gh")
            XCTFail("a code klavd would have asked for")
        } catch is CancellationError {}
        XCTAssertFalse(model.canShowLiveCodes())
        XCTAssertTrue(model.presenceWindowSettled(), "klavd said it is closed: the next confirmation opens one")
        XCTAssertNil(model.passwordPrompt)
    }

    /// Tightening the setting, locking or signing out closes the window.
    func testTighteningLockingAndSigningOutCloseTheWindow() async throws {
        let (model, _) = try await withTouchID(.whileUnlocked, locked: true)
        try await model.unlockWithTouchID()
        try await settle { model.canShowLiveCodes() }
        try await model.setPresenceSetting(.fiveMinutes) { _ in }
        XCTAssertEqual(model.presenceWindowSetting, .fiveMinutes)
        XCTAssertFalse(model.canShowLiveCodes(), "tighter applies at once")

        // klavd may still cover it without asking: a value now opens nothing.
        try await model.unlockLiveCodes(firstItemId: "i-gh")
        XCTAssertFalse(model.canShowLiveCodes())
        XCTAssertNotNil(model.presenceWindowOpenedAt)
        model.lock()
        try await settle { model.phase == .locked }
        XCTAssertNil(model.presenceWindowUntil)
        XCTAssertNil(model.presenceWindowOpenedAt)
        XCTAssertNil(model.presenceWindowSetting)

        try await model.unlockWithTouchID()
        try await settle { model.canShowLiveCodes() }
        // Signing out goes through the same: the snapshot and the window go.
        model.forgetVaultSnapshot()
        XCTAssertNil(model.presenceWindowUntil)
        XCTAssertFalse(model.canShowLiveCodes())
    }

    // MARK: What the window lets the next codes do

    /// After «Show» and the master password, the app's held connection
    /// reads the next codes without asking again: what keeps the code live.
    func testAfterShowTheNextCodesAskNothing() async throws {
        let (model, _) = try await gated()
        let first = Task { @MainActor in
            try await model.value({ try $0.totp(id: "i-gh") },
                                  withPassword: { try $0.totpWithPassword(id: "i-gh", password: $1) })
        }
        try await settle { model.passwordPrompt != nil }
        try await model.passwordPrompt?.retry("sample")
        let code = try await first.value
        XCTAssertEqual(code.code.count, 6)
        let next = try await model.run { try $0.totp(id: "i-gh") }
        XCTAssertEqual(next.code.count, 6)
        XCTAssertNil(model.passwordPrompt, "no sheet for the next code")
        // Locking closes the window: the next one is refused, and the code
        // goes back to «Show».
        _ = try await model.run { try $0.lock() }
        do {
            _ = try await model.run { try $0.totp(id: "i-gh") }
            XCTFail("a code after locking")
        } catch KlavError.Locked {}
    }

    /// Under «Ask every time» each code asks: the next one is refused
    /// without a sheet, so nothing keeps fetching.
    func testUnderAlwaysTheNextCodeIsRefused() async throws {
        let (model, engine) = try await gated()
        _ = try engine.setPresenceWindow(window: .always, password: nil)
        let setting = try await model.presenceSetting()
        XCTAssertNil(CodeLife.liveFor(setting))
        do {
            _ = try await model.run { try $0.totp(id: "i-gh") }
            XCTFail("a code without asking under Always")
        } catch KlavError.PresenceRequired {}
        XCTAssertNil(model.passwordPrompt)
    }

    // MARK: The view

    private func host<V: View>(_ view: V) -> NSWindow {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 120),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: view)
        return window
    }

    /// On demand, nothing is fetched until the person asks: no Touch ID
    /// on opening an item.
    func testOnDemandFetchesNothingByItself() async throws {
        let calls = Calls()
        let window = host(LiveCode(id: "i-gh", title: "GitHub", style: .field,
                                   fetch: { _ in calls.add(); return TotpInfo(code: "123456", remaining: 20, period: 30) },
                                   onCopy: { _ in }, onDemand: true))
        defer { window.close() }
        try await Task.sleep(for: .milliseconds(400))
        XCTAssertEqual(calls.count, 0)
    }

    /// With the gate off the field row fetches on its own, as before.
    func testWithoutTheGateTheFieldFetchesByItself() async throws {
        let calls = Calls()
        let window = host(LiveCode(id: "i-gh", title: "GitHub", style: .field,
                                   fetch: { _ in calls.add(); return TotpInfo(code: "123456", remaining: 20, period: 30) },
                                   onCopy: { _ in }))
        defer { window.close() }
        try await settle { calls.count >= 1 }
    }

    func testTheNewWordsAreInSpanish() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        for (key, spanish) in [("Show the one-time code", "Mostrar el código de un solo uso"),
                               ("Hide the one-time code", "Ocultar el código de un solo uso"),
                               ("Copy the one-time code", "Copiar el código de un solo uso"),
                               ("Show live codes", "Mostrar códigos en vivo"),
                               ("Confirm once to show live codes.", "Confirma una vez para ver los códigos en vivo.")] {
            XCTAssertEqual(es.localizedString(forKey: key, value: "∅", table: nil), spanish)
        }
    }
}
