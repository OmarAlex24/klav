import XCTest
@testable import Klav

/// «Add MCP server…» in Development › MCP servers (ADR 0049 §2.2), through
/// the sample engine: the draft's spec is previewed and granted as «Share
/// a credential…» does, with the same checks before presence, and the new
/// server is in the list right after, with its local URL.
@MainActor
final class AddMcpServerTests: XCTestCase {
    private func unlocked(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(model.phase, .unlocked)
        return model
    }

    private var stripe: String { "i-stripe" }

    /// The draft for Zenith, with the sample's API key and the profiles
    /// the sample's proxy already holds taken.
    private func zenith(_ engine: SampleEngine) throws -> (McpServerDraft, ProxyGrantSpecInput) {
        let taken = Set(try engine.credentialProxy().credentials.compactMap(\.profile))
        var draft = McpServerDraft()
        draft.itemId = stripe
        draft.url = "https://zenith.decodelabs.ai/mcp"
        draft.urlChanged(taken: taken)
        draft.toolsDeny = "delete_project"
        return (draft, try XCTUnwrap(draft.spec(kind: .apiKey, taken: taken)))
    }

    func testAddingAServerListsItWithItsLocalUrl() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await unlocked(engine)
        await model.loadCloudProxy()
        let (_, spec) = try zenith(engine)
        XCTAssertFalse(try engine.mcpServers().servers.contains { $0.profile == "zenith" })

        // The review reads what is signed, lane by lane.
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertEqual(preview.profile, "zenith")
        XCTAssertEqual(preview.hosts, ["zenith.decodelabs.ai"])
        XCTAssertEqual(preview.mcpEndpoint, "/mcp")
        XCTAssertEqual(preview.toolsAllow, [])
        XCTAssertEqual(preview.toolsAsk, ["*"])
        XCTAssertEqual(preview.toolsDeny, ["delete_project"])
        XCTAssertFalse(preview.turnsMcpGatewayOn)
        XCTAssertFalse(preview.needsEveryDeviceUpdated)

        let before = model.generation
        let finished = expectation(description: "added")
        var got: ProxyGrantReportInfo?
        try await model.addMcpServer(preview, spec: spec, everyDeviceUpdated: false) { report in
            got = report
            finished.fulfill()
        }
        await fulfillment(of: [finished], timeout: 5)
        XCTAssertEqual(got?.complete, true)
        XCTAssertEqual(engine.proxyGrantCalls, [stripe])
        // The pane reads its list again on the next generation.
        XCTAssertGreaterThan(model.generation, before)
        let server = try XCTUnwrap(try engine.mcpServers().servers.first { $0.profile == "zenith" })
        XCTAssertEqual(server.upstream + server.endpoint, "https://zenith.decodelabs.ai/mcp")
        XCTAssertEqual(server.localUrl, "http://127.0.0.1:8790/zenith/mcp")
        XCTAssertEqual(server.toolsAsk, ["*"])
        XCTAssertEqual(server.toolsDeny, ["delete_project"])
        await model.loadCloudProxy()
        XCTAssertEqual(model.credentialProxy?.credentials.last?.profile, "zenith")
    }

    /// A profile the proxy holds for another item is taken: the name from
    /// the host moves on to the next free one.
    func testAHeldProfileIsNotTakenAgain() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let taken = Set(try engine.credentialProxy().credentials.compactMap(\.profile))
        XCTAssertTrue(taken.contains("maple"))
        var draft = McpServerDraft()
        draft.itemId = stripe
        draft.url = "https://mcp.maple.dev/mcp"
        draft.urlChanged(taken: taken)
        XCTAssertEqual(draft.profile, "maple-2")
        draft.profile = "maple"
        draft.profileTyped = true
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: taken))
    }

    /// The gateway off with something older on the account: the review
    /// says the grant turns it on, and nothing is granted without the word.
    func testTurningTheGatewayOnNeedsTheWord() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.mcpGatewayOn = false
        engine.mcpNeedsUpdateWarning = true
        let (_, spec) = try zenith(engine)
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertTrue(preview.turnsMcpGatewayOn)
        XCTAssertTrue(preview.needsEveryDeviceUpdated)
        XCTAssertThrowsError(try engine.proxyGrantWithPassword(
            itemId: stripe, spec: spec, baseVersion: preview.baseVersion, shownWords: nil,
            everyDeviceUpdated: false, password: nil))
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty)
        XCTAssertTrue(try engine.proxyGrantWithPassword(
            itemId: stripe, spec: spec, baseVersion: preview.baseVersion, shownWords: nil,
            everyDeviceUpdated: true, password: nil).complete)
        XCTAssertEqual(try engine.mcpServers().gatewayOn, true)
        // With nothing older, it turns on without the word.
        let alone = SampleEngine(locked: false, touchID: true)
        alone.mcpGatewayOn = false
        alone.mcpNeedsUpdateWarning = false
        let shown = try alone.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertTrue(shown.turnsMcpGatewayOn)
        XCTAssertFalse(shown.needsEveryDeviceUpdated)
    }

    /// A pending proxy of the person's own: its words, as for any share.
    func testAPendingProxysWordsMustBeTheOnesShown() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.sampleProxy = SampleCredentialProxy(ownPending: true, cloudHolds: false)
        let (_, spec) = try zenith(engine)
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertTrue(preview.first)
        XCTAssertThrowsError(try engine.proxyGrantWithPassword(
            itemId: stripe, spec: spec, baseVersion: preview.baseVersion, shownWords: "other words",
            everyDeviceUpdated: false, password: nil)) { error in
            guard case KlavError.Security = error else { return XCTFail("\(error)") }
        }
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty)
    }

    /// Without Touch ID the master password asks over the sheet, and
    /// nothing is added before it.
    func testWithoutTouchIDThePasswordAsksOverTheSheet() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = try await unlocked(engine)
        await model.loadCloudProxy()
        let (_, spec) = try zenith(engine)
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        var done = false
        try await model.addMcpServer(preview, spec: spec, everyDeviceUpdated: false) { _ in done = true }
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertEqual(prompt.host, .addMcpServerSheet)
        XCTAssertEqual(prompt.reason, "Add the MCP server zenith to proxy-fly")
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty, "nothing before the password")
        try await prompt.retry("sample")
        XCTAssertTrue(done)
        XCTAssertEqual(engine.proxyGrantCalls, [stripe])
    }

    /// «Sandboxes» in «Add MCP server…»: a new server starts with every
    /// issuer that can take it checked, the review lists it from the
    /// preview, and one grant (one presence) adds the server and gives its
    /// profile to the issuer, whose row then names it.
    func testANewServerGoesToTheCheckedIssuersInTheSameGrant() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = try await unlocked(engine)
        await model.loadCloudProxy()
        let proxy = try XCTUnwrap(model.credentialProxy)
        let issuer = try XCTUnwrap(proxy.issuers.first)
        var (_, spec) = try zenith(engine)
        XCTAssertEqual(SandboxIssuerWords.row(profile: "zenith", in: proxy), .notEnabled)
        XCTAssertTrue(SandboxIssuerChoice.checkedByDefault(issuer, profile: spec.profile, replacing: nil))
        spec.grantToIssuers = SandboxIssuerPicks().grantToIssuers(proxy.issuers, profile: spec.profile, replacing: nil)
        XCTAssertEqual(spec.grantToIssuers, [issuer.agentId])

        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertEqual(SandboxIssuerWords.review(preview), [SandboxIssuerReviewLine(name: "t3code", gains: true)])
        try await model.addMcpServer(preview, spec: spec, everyDeviceUpdated: false) { _ in }
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertEqual(prompt.reason, "Add the MCP server zenith to proxy-fly and allow it for t3code")
        try await prompt.retry("sample")
        XCTAssertEqual(engine.proxyGrantCalls, [stripe])
        XCTAssertEqual(engine.issuerAddCalls, [], "no second change, no second presence")
        await model.loadCloudProxy()
        XCTAssertEqual(SandboxIssuerWords.row(profile: "zenith", in: model.credentialProxy), .usedBy(["t3code"]))
    }

    /// Unchecked, nothing goes to the issuers: the grant is the one it was.
    func testAnUncheckedIssuerDoesNotGetTheServer() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let proxy = try engine.credentialProxy()
        let issuer = try XCTUnwrap(proxy.issuers.first)
        var (_, spec) = try zenith(engine)
        var picks = SandboxIssuerPicks()
        picks.toggle(issuer, in: proxy.issuers, profile: spec.profile, replacing: nil)
        spec.grantToIssuers = picks.grantToIssuers(proxy.issuers, profile: spec.profile, replacing: nil)
        XCTAssertEqual(spec.grantToIssuers, [])
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertEqual(SandboxIssuerWords.review(preview), [])
        _ = try engine.proxyGrantWithPassword(itemId: stripe, spec: spec, baseVersion: preview.baseVersion,
                                              shownWords: preview.first ? preview.pairingWords : nil,
                                              everyDeviceUpdated: true, password: nil)
        XCTAssertEqual(engine.sampleIssuers.first?.profiles, ["northflank"])
    }

    /// A missing local proxy does not rule out Klav Cloud Sentinel.
    func testAddingTheFirstServerWithCloudSentinel() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.sandboxScenario = "none"
        engine.mcpGatewayOn = false
        engine.mcpNeedsUpdateWarning = false
        let info = try engine.mcpServers()
        XCTAssertNil(info.proxy)
        XCTAssertFalse(McpServersWords.canAdd(info, proxy: nil))
        XCTAssertFalse(McpServersWords.canAdd(info, proxy: try engine.credentialProxy()))
        engine.cloudProxyInfo = SampleCloud.verified(agent: "6f1c", credentials: 0)
        XCTAssertTrue(McpServersWords.canAdd(info, proxy: try engine.credentialProxy()))
        engine.cloudProxyInfo = SampleCloud.failing(.unverified, reason: "image_revoked")
        XCTAssertFalse(McpServersWords.canAdd(info, proxy: try engine.credentialProxy()))
    }

    /// The button: only once the server knows the gateway, and the
    /// account's proxy can take a credential.
    func testTheButtonNeedsAProxyThatCanTakeACredential() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let info = try engine.mcpServers()
        let proxy = try engine.credentialProxy()
        XCTAssertTrue(McpServersWords.canAdd(info, proxy: proxy))
        // Before the proxy is read, the list's word that there is one.
        XCTAssertEqual(McpServersWords.canAdd(info, proxy: nil), info.proxy != nil)
        var cannot = proxy
        cannot.canShare = false
        XCTAssertFalse(McpServersWords.canAdd(info, proxy: cannot))
        var older = info
        older.gatewayOn = nil
        XCTAssertFalse(McpServersWords.canAdd(older, proxy: proxy))
    }

    // MARK: Spanish

    func testSpanishIsWrittenNatively() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Add MCP server…"), "Añadir servidor MCP…")
        XCTAssertEqual(say("Add an MCP server"), "Añadir un servidor MCP")
        XCTAssertEqual(say("Reads go through, writes ask"), "Las lecturas pasan, las escrituras preguntan")
        XCTAssertEqual(say("Ask for every tool"), "Preguntar por cada herramienta")
        XCTAssertEqual(say("Bearer token"), "Token bearer")
        XCTAssertEqual(say("Add server"), "Añadir servidor")
        XCTAssertEqual(say("Add the MCP server %@ to %@"), "Añadir el servidor MCP %@ a %@")
        XCTAssertEqual(say("Add the MCP server %@ to %@ and allow it for %@"),
                       "Añadir el servidor MCP %@ a %@ y permitirlo para %@")
        XCTAssertEqual(say("This also turns the MCP gateway on for your account. It can’t be turned off."),
                       "Esto también activa el gateway MCP de tu cuenta. No se puede desactivar.")
        XCTAssertEqual(say("* allows every tool, including ones the server adds later, unless «Denied» or «Asks you» catches it."),
                       "* permite todas las herramientas, incluso las que el servidor añada después, salvo las que coincidan con «Denegadas» o «Te preguntan».")
    }
}
