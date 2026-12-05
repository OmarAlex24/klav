import XCTest
@testable import Klav

/// «Revoke…» in Sentinel › Credentials (`klav proxy revoke` in the app):
/// Touch ID in klavd, or the master password over the sheet; the item
/// leaves what the account's proxy holds, the sheet closes and says so,
/// and the block reads the proxy again. Over the sample engine: no klavd.
/// The real `klavd` side is `crates/klav-ffi/tests/daemon.rs`.
@MainActor
final class RevokeCredentialTests: XCTestCase {
    private func unlocked(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(model.phase, .unlocked)
        await model.loadCloudProxy()
        return model
    }

    private func row(_ id: String, in model: MacModel) throws -> ProxyCredentialRowInfo {
        try XCTUnwrap(model.credentialProxy?.credentials.first { $0.itemId == id })
    }

    /// With Touch ID: the sheet opens on the row, klavd revokes it with no
    /// password, the sheet closes with a toast, and the proxy no longer
    /// holds it.
    func testWithTouchIDTheCredentialLeavesTheProxy() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await unlocked(engine)
        XCTAssertEqual(model.credentialProxy?.credentials.map(\.itemId), ["i-nf", "i-maple"])
        let northflank = try row("i-nf", in: model)
        model.revokeFromSentinel(northflank)
        XCTAssertEqual(model.revokingCredential?.itemId, "i-nf")
        XCTAssertTrue(model.sheetOpen)

        let report = Box<ProxyGrantReportInfo?>(nil)
        try await model.revokeCredential(northflank) { report.value = $0 }
        XCTAssertEqual(report.value?.complete, true)
        XCTAssertEqual(report.value?.grantVersion, 3, "the grant's version moves on")
        XCTAssertNil(model.passwordPrompt, "Touch ID answered")
        XCTAssertEqual(engine.proxyRevokeCalls, ["i-nf"])
        XCTAssertNil(model.revokingCredential, "the sheet closes")
        XCTAssertEqual(model.toast?.text, String(localized: "Revoked “Northflank” from Sentinel."))

        await model.loadCloudProxy()
        XCTAssertEqual(model.credentialProxy?.credentials.map(\.itemId), ["i-maple"])
    }

    /// Without Touch ID the master password asks over the sheet, nothing
    /// is revoked before it or with a wrong one, and the right one finishes.
    func testWithoutTouchIDThePasswordAsksOverTheSheet() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = try await unlocked(engine)
        let maple = try row("i-maple", in: model)
        model.revokeFromSentinel(maple)

        let report = Box<ProxyGrantReportInfo?>(nil)
        try await model.revokeCredential(maple) { report.value = $0 }
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertEqual(prompt.host, .revokeCredentialSheet)
        XCTAssertEqual(prompt.reason, String(localized: "Revoke “Maple” from Sentinel"))
        XCTAssertTrue(engine.proxyRevokeCalls.isEmpty, "nothing before the password")
        XCTAssertNotNil(model.revokingCredential, "the sheet stays under the prompt")

        do {
            try await prompt.retry("not it")
            XCTFail("a wrong password revoked it")
        } catch KlavError.WrongCredentials {}
        XCTAssertTrue(engine.proxyRevokeCalls.isEmpty)
        XCTAssertNotNil(model.passwordPrompt, "the prompt stays for another try")

        try await prompt.retry("sample")
        XCTAssertEqual(report.value?.complete, true)
        XCTAssertEqual(engine.proxyRevokeCalls, ["i-maple"])
        XCTAssertNil(model.passwordPrompt)
        XCTAssertNil(model.revokingCredential)
        await model.loadCloudProxy()
        XCTAssertEqual(model.credentialProxy?.credentials.map(\.itemId), ["i-nf"])
    }

    /// Klav Cloud Sentinel: the same, and its row counts one credential less.
    func testRevokingFromKlavCloudSentinel() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        engine.sampleProxy = SampleCredentialProxy(ownPending: false, cloudHolds: true)
        let model = try await unlocked(engine)
        XCTAssertEqual(model.credentialProxy?.mode, .klav)
        let northflank = try row("i-nf", in: model)
        try await model.revokeCredential(northflank)
        XCTAssertEqual(engine.proxyRevokeCalls, ["i-nf"])
        await model.loadCloudProxy()
        XCTAssertEqual(model.credentialProxy?.credentials.count, 0)
        XCTAssertEqual(model.cloudProxy?.credentials, 0)
    }

    /// An item the proxy doesn't hold is refused before Touch ID, and the
    /// sheet stays with what went wrong.
    func testWhatTheProxyDoesntHoldIsRefused() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await unlocked(engine)
        let gone = ProxyCredentialRowInfo(itemId: "i-gh", title: "GitHub", profile: "github",
                                          upstream: "https://api.github.com")
        model.revokingCredential = gone
        do {
            try await model.revokeCredential(gone)
            XCTFail("revoked what the proxy doesn't hold")
        } catch KlavError.NotFound {}
        XCTAssertTrue(engine.proxyRevokeCalls.isEmpty)
        XCTAssertEqual(model.revokingCredential?.itemId, "i-gh")
        XCTAssertNil(model.toast)
    }

    /// «Revoke…» never opens over another sheet, and locking closes it.
    func testTheSheetOpensAloneAndLockingClosesIt() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await unlocked(engine)
        let northflank = try row("i-nf", in: model)
        model.sharingCredential = true
        model.revokeFromSentinel(northflank)
        XCTAssertNil(model.revokingCredential, "never over another sheet")
        model.sharingCredential = false
        model.revokeFromSentinel(northflank)
        XCTAssertEqual(model.revokingCredential?.itemId, "i-nf")
        model.lock()
        for _ in 0..<100 where model.phase != .locked {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertNil(model.revokingCredential, "locking closes it")
    }

    // MARK: Words

    func testWhatTheSheetSays() {
        XCTAssertEqual(RevokeCredentialWords.name(SampleCredentialProxy.maple), "Maple")
        let unseen = ProxyCredentialRowInfo(itemId: "0193aaaa-0000-7000-8000-000000000001", title: "",
                                            profile: nil, upstream: nil)
        let prefix = "0193aaaa"
        XCTAssertEqual(RevokeCredentialWords.name(unseen), String(localized: "item \(prefix)"))

        let unfinished = ProxyGrantReportInfo(granted: true, complete: false, grantVersion: 4,
                                              failed: "re-issuing stopped", notRegranted: ["deploy-bot: timeout"])
        let why = "re-issuing stopped deploy-bot: timeout"
        XCTAssertEqual(RevokeCredentialWords.unfinished(unfinished),
                       String(localized: "Revoked, but not finished: \(why) Revoke it again to finish."))
        let refused = ProxyGrantReportInfo(granted: false, complete: false, grantVersion: 3,
                                           failed: "the server refused the grant", notRegranted: [])
        let refusal = "the server refused the grant"
        XCTAssertEqual(RevokeCredentialWords.unfinished(refused),
                       String(localized: "Not revoked: \(refusal) Nothing changed. Try again."))
    }

    func testTheWordsAreInSpanish() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        XCTAssertEqual(es.localizedString(forKey: "What revoking does", value: nil, table: nil), "Qué hace revocar")
        XCTAssertEqual(String(format: es.localizedString(forKey: "Revoked “%@” from Sentinel.", value: nil, table: nil), "Maple"),
                       "Se revocó «Maple» en Sentinel.")
        XCTAssertNotEqual(es.localizedString(forKey: "Sentinel loses access to it right away.", value: nil, table: nil),
                          "Sentinel loses access to it right away.")
    }
}
