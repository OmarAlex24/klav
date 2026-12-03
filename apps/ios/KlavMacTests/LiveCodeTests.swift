import AppKit
import SwiftUI
import XCTest
@testable import Klav

/// The one-time code in an item's fields with the presence gate on (ADR
/// 0041): hidden behind «Show» until asked, then kept current while the
/// window lasts, and hidden again, never an error, once it doesn't.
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
        XCTAssertLessThan(CodeLife.fiveMinutes, 300, "never past an undeclared window")
        XCTAssertEqual(CodeLife.liveFor(.whileUnlocked), .infinity)
    }

    func testAShownCodeStaysLiveOnlyInsideItsTime() {
        let start = Date(timeIntervalSince1970: 1_000)
        XCTAssertFalse(LiveCode.staysLive(since: start, now: start.addingTimeInterval(1), liveFor: nil))
        XCTAssertTrue(LiveCode.staysLive(since: start, now: start.addingTimeInterval(60), liveFor: 270))
        XCTAssertFalse(LiveCode.staysLive(since: start, now: start.addingTimeInterval(271), liveFor: 270))
        XCTAssertTrue(LiveCode.staysLive(since: start, now: start.addingTimeInterval(86_400), liveFor: .infinity))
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
                                   onCopy: { _ in }, onDemand: true, liveFor: .infinity))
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
                               ("Copy the one-time code", "Copiar el código de un solo uso")] {
            XCTAssertEqual(es.localizedString(forKey: key, value: "∅", table: nil), spanish)
        }
    }
}
