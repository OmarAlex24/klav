import XCTest
@testable import Klav

/// Sentinel on the iPhone (ADR 0068 §9): who sees it, that every change
/// that signs asks for Face ID first with fixed words (T140), what each
/// sends, and that a theft signal or a revocation the server didn't log is
/// never lost. Over `SampleSentinel`, without a core.
@MainActor
final class SentinelTests: XCTestCase {
    private var reasons: [String] = []
    private var confirms = true

    override func setUp() async throws {
        reasons = []
        confirms = true
    }

    private func sentinel(_ engine: SampleSentinel) -> SentinelModel {
        SentinelModel(engine: engine) { [unowned self] reason in
            reasons.append(reason)
            return confirms
        }
    }

    private func spec(_ profile: String = "openai") -> ProxyGrantSpecInput {
        ProxyGrantSpecInput(profile: profile, upstream: "https://api.openai.com", header: "authorization", prefix: "Bearer ",
                            field: nil, methods: ["POST"], askMethods: [], pathPrefixes: ["/v1"],
                            grantToIssuers: [SandboxRequestSamples.runner])
    }

    // MARK: Who sees it

    func testOnlyAnAccountWithAProxySeesSentinel() {
        let agents = SampleSentinel.agents(now: SentinelModel.now)
        XCTAssertTrue(SentinelVisibility.shows(agents))
        XCTAssertFalse(SentinelVisibility.shows([]))
        let plain = agents.filter { $0.role == .standard }
        XCTAssertFalse(plain.isEmpty)
        XCTAssertFalse(SentinelVisibility.shows(plain), "an account with only agents keeps its screens as they were")
        var gone = agents.filter { $0.role != .standard }
        for i in gone.indices { gone[i].agent.status = "revoked" }
        XCTAssertFalse(SentinelVisibility.shows(gone))
    }

    // MARK: Face ID

    /// Every change, refused: nothing reaches the engine, and no reason
    /// names an agent, an item or a profile.
    func testNothingIsSignedWithoutFaceID() async throws {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        confirms = false
        let proxy = try XCTUnwrap(sentinel.proxy)
        let issuer = proxy.issuers[0], credential = proxy.credentials[0]
        let share = try await sentinel.previewGrant(itemId: "i-openai", spec: spec())
        var server = spec("linear")
        server.mcp = McpSpecInput(endpoint: "/mcp", toolsAsk: ["*"])
        let mcp = try await sentinel.previewGrant(itemId: "i-openai", spec: server)
        let profiles = try await sentinel.previewProfiles(of: issuer.agentId, ["maple"])
        let add = IssuerDraft(profiles: ["github"], maxTtlSecs: 3_600, maxLive: 3, url: "tls://proxy-fly.example:9443")
        let addSpec = try XCTUnwrap(add.spec())
        let adding = try await sentinel.previewIssuer(agentId: SampleSentinel.candidate, spec: addSpec)

        let changes: [(String, () async throws -> Void)] = [
            ("share", { _ = try await sentinel.grant(share, spec: self.spec(), everyDeviceUpdated: true) }),
            ("mcp", { _ = try await sentinel.grant(mcp, spec: server, everyDeviceUpdated: true) }),
            ("revoke", { _ = try await sentinel.revoke(credential) }),
            ("remove mcp", { _ = try await sentinel.revoke(credential, mcp: true) }),
            ("profiles", { _ = try await sentinel.setProfiles(profiles) }),
            ("asking on", { _ = try await sentinel.setAsking(issuer, on: true, everyDeviceUpdated: true) }),
            ("asking off", { _ = try await sentinel.setAsking(issuer, on: false, everyDeviceUpdated: false) }),
            ("add", { _ = try await sentinel.addIssuer(adding, spec: addSpec, everyDeviceUpdated: true) }),
            ("remove", { _ = try await sentinel.removeIssuer(issuer) }),
            ("gateway", { try await sentinel.turnGatewayOn(everyDeviceUpdated: true) }),
        ]
        for (name, change) in changes {
            do {
                try await change()
                XCTFail("\(name) went through without Face ID")
            } catch RequestError.notConfirmed {} catch { XCTFail("\(name): \(error)") }
        }
        XCTAssertEqual(engine.calls, [])
        XCTAssertEqual(reasons.count, changes.count)
        XCTAssertEqual(Set(reasons).count, changes.count, "each says what it does")
        for reason in reasons {
            for name in ["t3code", "boat-runner", "home-orchestrator", "proxy-fly", "Northflank", "OpenAI", "openai", "linear", "github"] {
                XCTAssertFalse(reason.contains(name), "\(reason) names \(name)")
            }
        }
    }

    /// Stopping a sandbox only takes access away: it asks nothing.
    func testRevokingASandboxAsksNothing() async throws {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        confirms = false
        await sentinel.loadSandboxes()
        try await sentinel.revokeSandbox(proxyId: SampleSentinel.proxyId, sandboxId: SandboxRequestSamples.live, label: "chat-123")
        try await sentinel.revokeAll(proxyId: SampleSentinel.proxyId)
        XCTAssertTrue(reasons.isEmpty)
        XCTAssertEqual(engine.calls, ["stop ad1e2f3a", "stop all"])
        XCTAssertTrue(sentinel.unregistered.isEmpty, "the log shows both")
    }

    // MARK: Credentials

    func testSharingSendsWhatTheReviewShowed() async throws {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        let shown = try await sentinel.previewGrant(itemId: "i-openai", spec: spec())
        XCTAssertEqual(shown.issuersAdding, ["boat-runner"])
        XCTAssertTrue(GrantReview.ready(shown, wordsMatch: false, everyDeviceUpdated: false), "nothing to confirm")
        let report = try await sentinel.grant(shown, spec: spec(), everyDeviceUpdated: false)
        XCTAssertTrue(report.complete)
        XCTAssertEqual(engine.calls, ["grant i-openai openai to=1 words=false updated=false"])
        XCTAssertEqual(sentinel.proxy?.credentials.last?.profile, "openai", "read again after the change")
        XCTAssertEqual(reasons, ["Allow a credential in Sentinel"])

        // The same review again is about an older grant: refused.
        do {
            _ = try await sentinel.grant(shown, spec: spec(), everyDeviceUpdated: false)
            XCTFail("a stale review")
        } catch { XCTAssertTrue(GrantRefusal.reviewsAgain(error), "\(error)") }
        XCTAssertFalse(GrantRefusal.reviewsAgain(RequestError.notConfirmed), "a cancelled Face ID keeps the review")
        XCTAssertFalse(GrantRefusal.reviewsAgain(KlavError.Network(message: "x")))
    }

    func testAProxysFirstCredentialNeedsItsWords() async throws {
        let engine = SampleSentinel(pending: true)
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        let shown = try await sentinel.previewGrant(itemId: "i-openai", spec: spec())
        XCTAssertTrue(shown.first)
        XCTAssertFalse(GrantReview.ready(shown, wordsMatch: false, everyDeviceUpdated: true))
        XCTAssertFalse(GrantReview.ready(shown, wordsMatch: true, everyDeviceUpdated: false))
        XCTAssertTrue(GrantReview.ready(shown, wordsMatch: true, everyDeviceUpdated: true))
        _ = try await sentinel.grant(shown, spec: spec(), everyDeviceUpdated: true)
        XCTAssertEqual(engine.calls, ["grant i-openai openai to=1 words=true updated=true"])
    }

    /// On the iPhone no issuer starts checked for a new profile; one that
    /// keeps a profile being replaced does.
    func testIssuersStartUncheckedForANewProfile() {
        let issuers = SampleSentinel.issuers
        let fresh = SandboxIssuerPicks.unchecked(issuers, replacing: nil)
        XCTAssertEqual(fresh.grantToIssuers(issuers, profile: "openai", replacing: nil), [])
        var checked = fresh
        checked.toggle(issuers[1], in: issuers, profile: "openai", replacing: nil)
        XCTAssertEqual(checked.grantToIssuers(issuers, profile: "openai", replacing: nil), [SandboxRequestSamples.runner])
        let renamed = SandboxIssuerPicks.unchecked(issuers, replacing: "northflank")
        XCTAssertEqual(renamed.grantToIssuers(issuers, profile: "northflank-ci", replacing: "northflank"), [SandboxRequestSamples.t3code])
    }

    // MARK: Issuers

    func testChangingAnIssuersProfiles() async throws {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        let shown = try await sentinel.previewProfiles(of: SandboxRequestSamples.t3code, ["github", "maple"])
        let change = IssuerWords.difference(from: ["github", "northflank"], to: shown.profiles)
        XCTAssertEqual(change.added, ["maple"])
        XCTAssertEqual(change.removed, ["northflank"])
        _ = try await sentinel.setProfiles(shown)
        XCTAssertEqual(engine.calls, ["profiles a41c9e07 github,maple"])
        XCTAssertEqual(sentinel.proxy?.issuers[0].profiles, ["github", "maple"])
        _ = try await sentinel.setAsking(try XCTUnwrap(sentinel.proxy?.issuers[0]), on: false, everyDeviceUpdated: false)
        XCTAssertEqual(engine.calls.last, "asking a41c9e07 false updated=false")
        XCTAssertEqual(reasons, ["Change what an issuer’s sandboxes can use", "Turn off secret requests from these sandboxes"])
    }

    /// Six words while it waits, and the person's word for a limit older
    /// versions refuse.
    func testAddingAnIssuerNeedsItsSixWords() async throws {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        var draft = IssuerDraft(profiles: ["github"], maxTtlSecs: 28_800, maxLive: 3, url: "proxy-fly.example:9443")
        var shown = try await sentinel.previewIssuer(agentId: SampleSentinel.candidate, spec: try XCTUnwrap(draft.spec()))
        XCTAssertTrue(shown.pending)
        XCTAssertEqual(shown.url, "tls://proxy-fly.example:9443")
        XCTAssertFalse(AddIssuerCheck.ready(shown, wordsMatch: false, everyDeviceUpdated: true))
        XCTAssertTrue(AddIssuerCheck.ready(shown, wordsMatch: true, everyDeviceUpdated: false))
        shown.pairingWords = "only three words"
        XCTAssertFalse(AddIssuerCheck.ready(shown, wordsMatch: true, everyDeviceUpdated: true))

        draft.maxLive = 80
        shown = try await sentinel.previewIssuer(agentId: SampleSentinel.candidate, spec: try XCTUnwrap(draft.spec()))
        XCTAssertFalse(AddIssuerCheck.ready(shown, wordsMatch: true, everyDeviceUpdated: false))
        XCTAssertTrue(AddIssuerCheck.ready(shown, wordsMatch: true, everyDeviceUpdated: true))
        _ = try await sentinel.addIssuer(shown, spec: try XCTUnwrap(draft.spec()), everyDeviceUpdated: true)
        XCTAssertEqual(engine.calls, ["add c4d5e6f7 github words=true updated=true"])
        XCTAssertEqual(sentinel.proxy?.issuers.count, 3)
    }

    func testWhoCanBecomeAnIssuer() async {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        let now = SentinelModel.now
        var agents = SampleSentinel.agents(now: now)
        XCTAssertEqual(IssuerCandidates.list(agents, proxy: sentinel.proxy, now: now).map(\.agent.name), ["home-orchestrator"],
                       "not the proxy, nor those that are issuers already")
        XCTAssertTrue(IssuerCandidates.list(agents, proxy: sentinel.proxy, now: now + 3_600_000).isEmpty, "its registration expired")
        agents[3].paused = AgentPauseInfo(everyone: false, sinceMs: 0, untilMs: nil)
        XCTAssertTrue(IssuerCandidates.list(agents, proxy: sentinel.proxy, now: now).isEmpty)
        // A reset leaves an issuer with its role and no proxy.
        agents = SampleSentinel.agents(now: now)
        agents[1].proxyHost = nil
        agents[1].targetProxyName = nil
        let none = CredentialProxyInfo(mode: .own, agentId: SampleSentinel.proxyId, agentName: nil, pending: false, canShare: true,
                                       credentials: [], issuers: [], hosted: SampleSentinel.hosted)
        XCTAssertEqual(IssuerCandidates.list(agents, proxy: none, now: now).map(\.agent.name), ["home-orchestrator", "t3code"])
    }

    // MARK: Sandboxes

    /// A revocation the log never shows turns red, stays through failed
    /// reads and a lock, and goes only when a read shows it or the account
    /// signs out.
    func testARevocationTheServerDidntLogStaysRed() async throws {
        let engine = SampleSentinel()
        engine.hidesRevocations = true
        let sentinel = sentinel(engine)
        await sentinel.loadSandboxes()
        XCTAssertTrue(sentinel.needsYou, "the sample has a theft signal")
        sentinel.gotIt(theft: "6f7a8b9c-0d1e-4f2a-3b4c-5d6e7f8a9b0c")
        XCTAssertFalse(sentinel.needsYou)
        try await sentinel.revokeSandbox(proxyId: SampleSentinel.proxyId, sandboxId: SandboxRequestSamples.live, label: "chat-123")
        XCTAssertEqual(sentinel.unregistered.map(\.scope), [SandboxRequestSamples.live])
        XCTAssertTrue(sentinel.needsYou)
        XCTAssertNil(sentinel.shownNotice, "never «revoked» beside the red block")
        sentinel.forget()
        XCTAssertNil(sentinel.sandboxes)
        XCTAssertEqual(sentinel.unregistered.count, 1, "a lock doesn't hide it")
        engine.hidesRevocations = false
        try await sentinel.revokeAgain(try XCTUnwrap(sentinel.unregistered.first))
        XCTAssertTrue(sentinel.unregistered.isEmpty)

        engine.hidesRevocations = true
        try await sentinel.revokeSandbox(proxyId: SampleSentinel.proxyId, sandboxId: SandboxRequestSamples.nightly, label: "n")
        XCTAssertEqual(sentinel.unregistered.count, 1)
        sentinel.forget(signedOut: true)
        XCTAssertTrue(sentinel.unregistered.isEmpty)
    }

    /// A read that fails its checks shows no list at all; a network failure
    /// keeps the last one and says so.
    func testAListThatFailsItsChecksIsNotShown() async throws {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadSandboxes()
        let now = SentinelModel.now
        XCTAssertEqual(sentinel.board(now: now)?.live.map(\.label), ["chat-123", "instabox-nightly"])
        engine.failsOnce = .Network(message: "offline")
        await sentinel.loadSandboxes()
        XCTAssertNotNil(sentinel.sandboxProblem)
        XCTAssertEqual(sentinel.board(now: now)?.stale, true)
        XCTAssertEqual(sentinel.board(now: now)?.live.count, 2)
        engine.sandboxAnswer = .refused(check: .log, message: "the chain does not verify")
        await sentinel.loadSandboxes()
        XCTAssertNil(sentinel.board(now: now))
        XCTAssertTrue(try XCTUnwrap(sentinel.sandboxIntegrity).text.contains("doesn’t verify"))
        XCTAssertTrue(sentinel.needsYou)
        engine.sandboxAnswer = nil
        engine.failsOnce = .Security(message: "SECURITY: x")
        await sentinel.loadSandboxes()
        XCTAssertNil(sentinel.sandboxes)
        XCTAssertEqual(sentinel.sandboxIntegrity?.detail, "x")
    }

    /// Sentinel's home and «Sandboxes» open one after the other, and a read
    /// takes as long as the log is: they share it, and it shows as soon as
    /// it lands.
    func testScreensShareTheReadInFlight() async throws {
        let engine = SampleSentinel()
        let gate = DispatchSemaphore(value: 0)
        engine.sandboxGate = gate
        let sentinel = sentinel(engine)
        let home = Task { await sentinel.loadSandboxes(maxAge: SentinelModel.sandboxAge) }
        while engine.sandboxReads < 1 { await Task.yield() }
        let list = Task { await sentinel.loadSandboxes(maxAge: SentinelModel.sandboxAge) }
        await Task.yield()
        XCTAssertTrue(sentinel.readingSandboxes)
        gate.signal()
        await home.value
        XCTAssertNotNil(sentinel.sandboxes, "the first read shows, whoever asked for it")
        gate.signal()
        await list.value
        XCTAssertEqual(engine.sandboxReads, 1)
        XCTAssertFalse(sentinel.readingSandboxes)
        // Back and forth between the two: the list was read a moment ago.
        await sentinel.loadSandboxes(maxAge: SentinelModel.sandboxAge)
        XCTAssertEqual(engine.sandboxReads, 1)
    }

    /// A read that started before a revocation can't tell whether the
    /// server logged it: another one starts after it, and only one.
    func testARevocationReadsAgainAfterTheReadInFlight() async throws {
        let engine = SampleSentinel()
        let gate = DispatchSemaphore(value: 0)
        engine.sandboxGate = gate
        let sentinel = sentinel(engine)
        let first = Task { await sentinel.loadSandboxes() }
        while engine.sandboxReads < 1 { await Task.yield() }
        let revoke = Task {
            try await sentinel.revokeSandbox(proxyId: SampleSentinel.proxyId, sandboxId: SandboxRequestSamples.live, label: "chat-123")
        }
        while sentinel.revocationChecks.isEmpty { await Task.yield() }
        let pulled = Task { await sentinel.loadSandboxes() }
        gate.signal()
        await first.value
        gate.signal()
        try await revoke.value
        await pulled.value
        XCTAssertEqual(engine.sandboxReads, 2)
        XCTAssertTrue(sentinel.revocationChecks.isEmpty, "the second read shows it")
        XCTAssertNotNil(sentinel.shownNotice)
    }

    /// A read that fails isn't a recent one: the next screen tries again.
    func testAFailedReadIsTriedAgainByTheNextScreen() async {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        engine.failsOnce = .Network(message: "offline")
        await sentinel.loadSandboxes(maxAge: SentinelModel.sandboxAge)
        XCTAssertNotNil(sentinel.sandboxProblem)
        await sentinel.loadSandboxes(maxAge: SentinelModel.sandboxAge)
        XCTAssertNil(sentinel.sandboxProblem)
        XCTAssertNotNil(sentinel.sandboxes)
    }

    /// Locked in the middle of a read: its list never shows, and the next
    /// unlock reads without waiting for it.
    func testALockForgetsTheReadInFlight() async {
        let engine = SampleSentinel()
        let gate = DispatchSemaphore(value: 0)
        engine.sandboxGate = gate
        let sentinel = sentinel(engine)
        let old = Task { await sentinel.loadSandboxes() }
        while engine.sandboxReads < 1 { await Task.yield() }
        sentinel.forget()
        XCTAssertFalse(sentinel.readingSandboxes)
        let new = Task { await sentinel.loadSandboxes(maxAge: SentinelModel.sandboxAge) }
        while engine.sandboxReads < 2 { await Task.yield() }
        XCTAssertNil(sentinel.sandboxes)
        gate.signal()
        gate.signal()
        await old.value
        await new.value
        XCTAssertNotNil(sentinel.sandboxes)
        XCTAssertFalse(sentinel.readingSandboxes)
    }

    /// An answer that comes back after Klav locked shows nothing.
    func testAnAnswerAfterALockIsDropped() async {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        let read = Task { await sentinel.loadProxy() }
        while !sentinel.readingProxy { await Task.yield() }
        sentinel.forget()
        await read.value
        XCTAssertNil(sentinel.proxy)
        XCTAssertFalse(sentinel.readingProxy)
    }

    /// Each read of the proxy attests Klav Cloud's again: a screen that
    /// opens takes a recent one, and a change reads it now.
    func testOpeningAScreenTakesARecentRead() async {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadProxy(maxAge: SentinelModel.proxyAge)
        XCTAssertNotNil(sentinel.proxy)
        engine.failsOnce = .Network(message: "offline")
        await sentinel.loadProxy(maxAge: SentinelModel.proxyAge)
        XCTAssertNil(sentinel.proxyProblem, "read a moment ago")
        await sentinel.loadProxy()
        XCTAssertNotNil(sentinel.proxyProblem)
        XCTAssertNotNil(sentinel.proxy, "the last one stays, with why")
    }

    // MARK: MCP servers

    func testAddingAnMcpServerAndTurningTheGatewayOn() async throws {
        let engine = SampleSentinel(gateway: false)
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        await sentinel.loadMcp()
        XCTAssertEqual(sentinel.mcp?.gatewayOn, false)
        try await sentinel.turnGatewayOn(everyDeviceUpdated: true)
        XCTAssertEqual(sentinel.mcp?.gatewayOn, true)

        var draft = McpServerDraft()
        draft.itemId = "i-openai"
        draft.url = "https://mcp.linear.app/mcp"
        draft.urlChanged(taken: [])
        let spec = try XCTUnwrap(draft.spec(kind: .apiKey, taken: []))
        let shown = try await sentinel.previewGrant(itemId: "i-openai", spec: spec)
        _ = try await sentinel.grant(shown, spec: spec, everyDeviceUpdated: false)
        XCTAssertEqual(sentinel.mcp?.servers.map(\.profile), ["maple", "linear"])
        XCTAssertEqual(engine.calls, ["gateway updated=true", "grant i-openai linear to=0 words=false updated=false"])
        XCTAssertEqual(reasons, ["Turn on the MCP gateway for your account", "Add an MCP server to Sentinel"])
        _ = try await sentinel.revoke(try XCTUnwrap(sentinel.proxy?.credentials.last), mcp: true)
        XCTAssertEqual(sentinel.mcp?.servers.map(\.profile), ["maple"])
    }

    // MARK: Words

    func testHowMuchThereIs() async throws {
        let engine = SampleSentinel()
        let sentinel = sentinel(engine)
        await sentinel.loadProxy()
        await sentinel.loadSandboxes()
        let proxy = try XCTUnwrap(sentinel.proxy)
        XCTAssertEqual(SentinelCounts.credentials(proxy), "3 allowed")
        XCTAssertEqual(SentinelCounts.issuers(proxy), "2 issuers")
        XCTAssertEqual(SentinelCounts.sandboxes(try XCTUnwrap(sentinel.board(now: SentinelModel.now))), "2 live")
        var unfinished = proxy.issuers[0]
        unfinished.active = false
        XCTAssertEqual(IssuerWords.state(unfinished)?.text, "Not finished")
        XCTAssertNil(IssuerWords.state(proxy.issuers[0]))
    }

    /// The iPhone never says «this Mac», and its Spanish is its own.
    func testTheWordsAreTheIPhones() throws {
        XCTAssertEqual(SandboxWords.ended(.personLocal), "You revoked it on the machine that runs the proxy")
        XCTAssertTrue(SandboxWords.noSigns(.ahead).contains("this iPhone"))
        XCTAssertFalse(SandboxWords.revoked(.notApplied(scope: "all", laterMs: 0)).contains("Mac"))
        let es = try XCTUnwrap(Bundle.main.path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        for (key, spanish) in [("Sandbox issuers", "Emisores de sandboxes"), ("Add an issuer", "Añadir un emisor"),
                               ("Its sandboxes may ask you for secrets", "Sus sandboxes pueden pedirte secretos"),
                               ("All six words match", "Las seis palabras coinciden"),
                               ("Allow a credential in Sentinel", "Permitir una credencial en Sentinel"),
                               ("Revoke a credential from Sentinel", "Revocar una credencial de Sentinel"),
                               ("Let an agent start sandboxes", "Dejar que un agente inicie sandboxes"),
                               ("What your sandboxes and MCP servers may use", "Lo que pueden usar tus sandboxes y servidores MCP"),
                               ("You revoked it on the machine that runs the proxy", "Lo revocaste en la máquina donde corre el proxy")] {
            XCTAssertEqual(es.localizedString(forKey: key, value: "∅", table: nil), spanish, key)
        }
    }
}
