import XCTest
@testable import Klav

/// «Share a credential…» (ADR 0036 §2, §7; ADR 0051 §6.1) and what Omar hit
/// after «Use Klav Cloud Proxy»: the proxy's pending agent showed in
/// Requests as a registration that klavd then refused to approve, and the
/// only way to give it a credential was the terminal.
@MainActor
final class ShareCredentialTests: XCTestCase {
    private func unlocked(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(model.phase, .unlocked)
        return model
    }

    private func requestsLoaded(_ model: MacModel) async throws {
        model.loadRequests()
        for _ in 0..<100 where model.registrations.isEmpty {
            try await Task.sleep(for: .milliseconds(30))
        }
    }

    private func agent(_ name: String, proxy: Bool, status: String = "pending") -> AgentItem {
        AgentItem(id: UUID().uuidString, name: name, note: nil, status: status, pairingWords: "a b c d e f",
                  createdAt: 0, expiresAt: 0, projects: [], credentialProxy: proxy)
    }

    private var stripe: String { "i-stripe" }
    private var northflank: ProxyGrantSpecInput {
        proxyPresets().first { $0.name == "northflank" }!.spec
    }

    // MARK: Requests

    func testOnlyTheAccountsProxyIsLeftOutOfRegistrations() {
        let proxy = agent("klav-cloud-proxy", proxy: true)
        let coder = agent("claude-code", proxy: false)
        let issuer = agent("sandbox-issuer", proxy: false)
        let active = agent("klav-proxy", proxy: true, status: "active")
        let shown = MacModel.registrations(in: [proxy, coder, issuer, active])
        XCTAssertEqual(shown.map(\.name), ["claude-code", "sandbox-issuer"])
    }

    /// «Use Klav Cloud Proxy»: its pending agent never reaches Requests nor
    /// the count, and a coding agent waiting there still does.
    func testUsingKlavCloudLeavesRequestsAsTheyWere() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.cloudProxyInfo = SampleCloud.notUsed()
        let model = try await unlocked(engine)
        try await requestsLoaded(model)
        let before = model.pendingCount
        XCTAssertEqual(model.registrations.map(\.name), ["claude-code"])

        await model.actOnCloudProxy(.use)
        // Read again: the model knows the proxy's agent once it has.
        model.loadRequests()
        for _ in 0..<100 where model.knownAgents["6f1c"] == nil {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertNotNil(model.knownAgents["6f1c"])
        let listed = try engine.agents()
        XCTAssertTrue(listed.contains { $0.name == "klav-cloud-proxy" && $0.status == "pending" && $0.credentialProxy },
                      "the server lists it pending, marked as the proxy")
        XCTAssertEqual(model.registrations.map(\.name), ["claude-code"])
        XCTAssertEqual(model.pendingCount, before)
    }

    // MARK: Klav Cloud, end to end

    func testSharingTheFirstCredentialActivatesKlavCloud() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.cloudProxyInfo = SampleCloud.notUsed()
        let model = try await unlocked(engine)
        await model.actOnCloudProxy(.use)
        await model.loadCloudProxy()
        let proxy = try XCTUnwrap(model.credentialProxy)
        XCTAssertEqual(proxy.mode, .klav)
        XCTAssertTrue(proxy.pending)
        XCTAssertTrue(proxy.canShare)
        XCTAssertEqual(ShareWords.status(proxy), "Attested — share a credential to activate it.")

        // No words to compare: its attestation stands for them.
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: northflank)
        XCTAssertFalse(preview.first)
        XCTAssertEqual(preview.allowedMethods, ["GET", "POST", "PATCH"])
        XCTAssertEqual(preview.askMethods, ["DELETE"])

        let finished = expectation(description: "shared")
        var got: ProxyGrantReportInfo?
        try await model.shareCredential(preview, spec: northflank, everyDeviceUpdated: false) { report in
            got = report
            finished.fulfill()
        }
        await fulfillment(of: [finished], timeout: 5)
        XCTAssertEqual(got?.complete, true)
        XCTAssertEqual(engine.proxyGrantCalls, [stripe])

        await model.loadCloudProxy()
        let after = try XCTUnwrap(model.credentialProxy)
        XCTAssertFalse(after.pending)
        XCTAssertEqual(after.credentials.map(\.title), ["Stripe"])
        XCTAssertEqual(after.credentials.first?.profile, "northflank")
        XCTAssertEqual(model.cloudProxy?.credentials, 1)
        XCTAssertNil(ShareWords.status(after))
        XCTAssertEqual(try engine.agents().first { $0.name == "klav-cloud-proxy" }?.status, "active")
    }

    /// Without Touch ID the master password asks over the sheet, and
    /// nothing is shared before it.
    func testWithoutTouchIDThePasswordAsksOverTheSheet() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = try await unlocked(engine)
        await model.loadCloudProxy()
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: northflank)
        var done = false
        try await model.shareCredential(preview, spec: northflank, everyDeviceUpdated: false) { _ in done = true }
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertEqual(prompt.host, .shareCredentialSheet)
        XCTAssertEqual(prompt.reason, "Share “Stripe” with proxy-fly")
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty, "nothing before the password")
        try await prompt.retry("sample")
        XCTAssertTrue(done)
        XCTAssertEqual(engine.proxyGrantCalls, [stripe])
    }

    // MARK: What klavd refuses, as the sample does

    func testAPendingOwnProxysWordsMustBeTheOnesShown() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.sampleProxy = SampleCredentialProxy(ownPending: true, cloudHolds: false)
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: northflank)
        XCTAssertTrue(preview.first)
        XCTAssertEqual(preview.pairingWords, SampleCredentialProxy.ownWords)
        XCTAssertThrowsError(try engine.proxyGrantWithPassword(
            itemId: stripe, spec: northflank, baseVersion: preview.baseVersion, shownWords: "other words",
            everyDeviceUpdated: false, password: nil)) { error in
            guard case KlavError.Security = error else { return XCTFail("\(error)") }
        }
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty)
        let report = try engine.proxyGrantWithPassword(
            itemId: stripe, spec: northflank, baseVersion: preview.baseVersion, shownWords: preview.pairingWords,
            everyDeviceUpdated: false, password: nil)
        XCTAssertTrue(report.complete)
        XCTAssertFalse(try engine.credentialProxy().pending)
    }

    func testAStaleVersionAndAMissingWordShareNothing() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: northflank)
        XCTAssertThrowsError(try engine.proxyGrantWithPassword(
            itemId: stripe, spec: northflank, baseVersion: preview.baseVersion + 1, shownWords: nil,
            everyDeviceUpdated: false, password: nil))
        engine.sampleProxy.firstOnAccount = true
        let first = try engine.proxyGrantPreview(itemId: stripe, spec: northflank)
        XCTAssertTrue(first.needsEveryDeviceUpdated)
        XCTAssertThrowsError(try engine.proxyGrantWithPassword(
            itemId: stripe, spec: northflank, baseVersion: first.baseVersion, shownWords: nil,
            everyDeviceUpdated: false, password: nil))
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty)
        XCTAssertTrue(try engine.proxyGrantWithPassword(
            itemId: stripe, spec: northflank, baseVersion: first.baseVersion, shownWords: nil,
            everyDeviceUpdated: true, password: nil).complete)
    }

    func testAnUnfinishedShareSaysSo() {
        let unfinished = ProxyGrantReportInfo(granted: true, complete: false, grantVersion: 3,
                                              failed: "re-issuing stopped", notRegranted: ["deploy-bot: timeout"])
        XCTAssertEqual(ShareWords.unfinished(unfinished),
                       "Shared, but not finished: re-issuing stopped deploy-bot: timeout Share it again to finish.")
    }

    // MARK: The sheet's choices

    func testThePresetsAreTheCLIs() {
        XCTAssertEqual(proxyPresets().map(\.name), ["northflank", "maple"])
        let maple = proxyPresets().first { $0.name == "maple" }!.spec
        XCTAssertEqual(maple.upstream, "https://api.maple.dev")
        XCTAssertEqual(maple.pathPrefixes, ["/mcp"])
    }

    func testADraftNeedsWhatKlavdWouldRefuse() {
        let presets = proxyPresets()
        var draft = ShareDraft()
        XCTAssertNil(draft.spec(presets: presets, kind: .apiKey), "no item yet")
        draft.itemId = "i-note"
        // A note has no main secret: its field must be named.
        XCTAssertNotNil(draft.problem(presets: presets, kind: .note))
        draft.field = "token"
        XCTAssertEqual(draft.spec(presets: presets, kind: .note)?.field, "token")
        XCTAssertEqual(draft.spec(presets: presets, kind: .note)?.upstream, "https://api.northflank.com")
        // A field the sheet doesn't show for this item is never signed.
        XCTAssertNil(draft.spec(presets: presets, kind: .login)?.field)

        draft.how = .custom
        draft.field = ""
        XCTAssertNotNil(draft.problem(presets: presets, kind: .apiKey), "a profile name")
        draft.profile = "cloudflare"
        draft.upstream = "https://api.cloudflare.com"
        draft.methods = ["GET": .through, "POST": .through, "PATCH": .through, "PUT": .asks, "DELETE": .asks]
        XCTAssertNotNil(draft.problem(presets: presets, kind: .apiKey), "five methods")
        draft.methods["PUT"] = .off
        draft.paths = "/client/v4, /graphql"
        let spec = draft.spec(presets: presets, kind: .apiKey)
        XCTAssertEqual(spec?.methods, ["GET", "POST", "PATCH"])
        XCTAssertEqual(spec?.askMethods, ["DELETE"])
        XCTAssertEqual(spec?.pathPrefixes, ["/client/v4", "/graphql"])
        XCTAssertNil(spec?.field)
        draft.upstream = "https://api.cloudflare.com/client"
        XCTAssertNil(draft.spec(presets: presets, kind: .apiKey), "no path in where calls go")
        XCTAssertFalse(ShareDraft.validProfile("Cloud"))
        XCTAssertFalse(ShareDraft.validProfile("9lives"))
    }

    // MARK: Spanish

    func testSpanishIsWrittenNatively() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Share a credential…"), "Compartir una credencial…")
        XCTAssertEqual(say("Attested — share a credential to activate it."),
                       "Atestado: compártele una credencial para activarlo.")
        XCTAssertEqual(say("They match"), "Coinciden")
        XCTAssertEqual(say("method.through"), "Pasa")
    }
}
