import XCTest
@testable import Klav

/// «Allow credential…» (ADR 0036 §2, §7; ADR 0051 §6.1) and what Omar hit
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
        XCTAssertEqual(ShareWords.status(proxy), "Attested — allow a credential to activate it.")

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
        XCTAssertEqual(prompt.reason, "Allow “Stripe” in Sentinel")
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
                       "Allowed, but not finished: re-issuing stopped deploy-bot: timeout Allow it again to finish.")
    }

    // MARK: The sheet's choices

    func testThePresetsAreTheCLIs() {
        let presets = proxyPresets()
        XCTAssertEqual(presets.map(\.name), ["northflank", "maple", "anthropic", "openai", "github", "github-git"])
        let maple = presets.first { $0.name == "maple" }!.spec
        XCTAssertEqual(maple.upstream, "https://api.maple.dev")
        XCTAssertEqual(maple.pathPrefixes, ["/mcp"])
        let anthropic = presets.first { $0.name == "anthropic" }!.spec
        XCTAssertEqual(anthropic.upstream, "https://api.anthropic.com")
        XCTAssertEqual(anthropic.header, "x-api-key")
        XCTAssertEqual(anthropic.prefix, "")
        XCTAssertEqual(anthropic.methods, ["POST"])
        XCTAssertEqual(anthropic.pathPrefixes, ["/v1"])
        let openai = presets.first { $0.name == "openai" }!.spec
        XCTAssertEqual(openai.upstream, "https://api.openai.com")
        XCTAssertEqual(openai.header, "authorization")
        XCTAssertEqual(openai.prefix, "Bearer ")
        XCTAssertEqual(openai.methods, ["POST", "GET"])
        XCTAssertEqual(openai.pathPrefixes, ["/v1"])
        let github = presets.first { $0.name == "github" }!.spec
        XCTAssertEqual(github.upstream, "https://api.github.com")
        XCTAssertEqual(github.methods, ["GET", "POST", "PATCH"])
        XCTAssertEqual(github.askMethods, ["DELETE"])
        XCTAssertEqual(github.pathPrefixes, ["/"])
        let git = presets.first { $0.name == "github-git" }!.spec
        XCTAssertEqual(git.profile, "github-git")
        XCTAssertEqual(git.upstream, "https://github.com")
        XCTAssertEqual(git.header, "authorization")
        XCTAssertEqual(git.prefix, "Bearer ")
        XCTAssertEqual(git.methods, ["GET", "POST"])
        XCTAssertTrue(git.askMethods.isEmpty)
        XCTAssertEqual(git.pathPrefixes, ["/"])
        XCTAssertEqual(ShareWords.presetName("anthropic"), "Anthropic")
        XCTAssertEqual(ShareWords.presetName("openai"), "OpenAI")
        XCTAssertEqual(ShareWords.presetName("github"), "GitHub API")
        XCTAssertEqual(ShareWords.presetName("github-git"), "GitHub Git")
        XCTAssertTrue(ShareWords.presetHint("github")?.contains("GitHub Git") == true)
        XCTAssertTrue(ShareWords.presetHint("github")?.contains("github.com") == true)
        XCTAssertTrue(ShareWords.presetNote("github-git")?.contains("every path on github.com") == true)
        XCTAssertTrue(ShareWords.presetNote("github-git")?.contains("fine-grained personal access token") == true)
        XCTAssertTrue(ShareWords.presetHint("github-git")?.contains("insteadOf") == true)
        XCTAssertNotNil(ShareWords.presetNote("anthropic"))
        XCTAssertNotNil(ShareWords.presetNote("openai"))
        XCTAssertNotNil(ShareWords.presetNote("github"))
    }

    /// The LLM gateway starter fills everything but the host, keeps the
    /// item already chosen and only becomes reviewable once the host is there.
    func testTheLlmGatewayStarterFillsCustomAndKeepsTheItem() {
        let presets = proxyPresets()
        var draft = ShareDraft()
        draft.itemId = "i-openai"
        draft.how = .custom
        draft.profile = "old"
        draft.upstream = "https://api.example.com"
        draft.header = "x-old"
        draft.prefix = ""
        draft.methods = ["GET": .through, "DELETE": .asks]
        draft.paths = "/"
        draft.fillLlmGateway()
        XCTAssertEqual(draft.itemId, "i-openai")
        XCTAssertEqual(draft.profile, "cliproxy")
        XCTAssertEqual(draft.upstream, "https://")
        XCTAssertEqual(draft.header, "authorization")
        XCTAssertEqual(draft.prefix, "Bearer ")
        XCTAssertEqual(draft.methods(.through), ["POST"])
        XCTAssertTrue(draft.methods(.asks).isEmpty)
        XCTAssertEqual(draft.paths, "/v1")
        XCTAssertNil(draft.spec(presets: presets, kind: .apiKey), "the host is still missing")
        draft.upstream = "https://llm.example.com"
        let spec = draft.spec(presets: presets, kind: .apiKey)
        XCTAssertEqual(spec?.profile, "cliproxy")
        XCTAssertEqual(spec?.upstream, "https://llm.example.com")
        XCTAssertEqual(spec?.methods, ["POST"])
        XCTAssertEqual(spec?.pathPrefixes, ["/v1"])
    }

    func testADraftNeedsWhatKlavdWouldRefuse() {
        let presets = proxyPresets()
        var draft = ShareDraft()
        XCTAssertNil(draft.how, "no way before an item: never a blind Northflank")
        XCTAssertNil(draft.spec(presets: presets, kind: .apiKey), "no item yet")
        draft.itemId = "i-note"
        XCTAssertEqual(draft.problem(presets: presets, kind: .apiKey), "Choose how Sentinel uses it.")
        XCTAssertNil(draft.spec(presets: presets, kind: .apiKey), "no way yet")
        draft.how = .preset("northflank")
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


    // MARK: Sandbox issuers (ADR 0036 §4)

    private func issuerRow(profiles: [String], active: Bool = true, paused: Bool = false,
                           url: String = "tls://proxy.example:9443",
                           agentId: String = "a41c9e07-58b2-4d36-9e1f-0c7b3a5d2e84",
                           name: String = "t3code") -> ProxyIssuerRowInfo {
        ProxyIssuerRowInfo(agentId: agentId, name: name, profiles: profiles, url: url,
                           maxTtlSecs: 28_800, maxLive: 3, active: active, paused: paused)
    }

    /// A new profile: every issuer that can take it starts checked; one
    /// that has it, is at its 6, has no proxy address or is pending can't
    /// be checked; a paused one can, but starts unchecked.
    func testANewProfileChecksEveryIssuerThatCanTakeIt() {
        let room = issuerRow(profiles: ["northflank"])
        XCTAssertEqual(SandboxIssuerChoice.of(room, profile: "maple", replacing: nil), .available)
        XCTAssertTrue(SandboxIssuerChoice.checkedByDefault(room, profile: "maple", replacing: nil))
        XCTAssertEqual(SandboxIssuerChoice.of(room, profile: "northflank", replacing: nil), .alreadyAllowed)
        XCTAssertFalse(SandboxIssuerChoice.checkedByDefault(room, profile: "northflank", replacing: nil))
        let full = issuerRow(profiles: ["a", "b", "c", "d", "e", "f"])
        XCTAssertEqual(SandboxIssuerChoice.of(full, profile: "maple", replacing: nil), .atLimit)
        XCTAssertEqual(SandboxIssuerChoice.of(full, profile: "maple", replacing: "f"), .available,
                       "renaming one of its six frees its place")
        let pending = issuerRow(profiles: ["northflank"], active: false)
        XCTAssertEqual(SandboxIssuerChoice.of(pending, profile: "maple", replacing: nil), .unavailable)
        XCTAssertFalse(SandboxIssuerChoice.checkedByDefault(pending, profile: "maple", replacing: nil))
        // `klav proxy use` left its own grant with no address for this proxy.
        let unaddressed = issuerRow(profiles: ["northflank"], url: " ")
        XCTAssertEqual(SandboxIssuerChoice.of(unaddressed, profile: "maple", replacing: nil), .noAddress)
        XCTAssertFalse(SandboxIssuerChoice.of(unaddressed, profile: "maple", replacing: nil).canChoose)
        XCTAssertFalse(SandboxIssuerChoice.checkedByDefault(unaddressed, profile: "maple", replacing: nil))
        XCTAssertFalse(SandboxIssuerChoice.checkedByDefault(unaddressed, profile: "nf", replacing: "northflank"),
                       "not even when it has the profile a new name replaces")
        let paused = issuerRow(profiles: ["northflank"], paused: true)
        XCTAssertEqual(SandboxIssuerChoice.of(paused, profile: "maple", replacing: nil), .paused)
        XCTAssertTrue(SandboxIssuerChoice.of(paused, profile: "maple", replacing: nil).canChoose)
        XCTAssertFalse(SandboxIssuerChoice.checkedByDefault(paused, profile: "maple", replacing: nil))
        XCTAssertTrue(SandboxIssuerChoice.checkedByDefault(paused, profile: "maple", replacing: "northflank"),
                      "a rename keeps it on a paused issuer so pausing all agents doesn't strip its profile")
        XCTAssertFalse(SandboxIssuerChoice.checkedByDefault(paused, profile: "maple", replacing: "other"),
                       "a rename never widens a paused issuer that didn't hold the old profile")
        XCTAssertNil(SandboxIssuerWords.note(.available))
        XCTAssertEqual(SandboxIssuerWords.note(.paused), "Paused. Its sandboxes can use it once you resume it.")
        XCTAssertEqual(SandboxIssuerWords.note(.noAddress),
                       "Its sandboxes can’t reach this proxy yet: set its proxy address from the agent’s page first.")
        XCTAssertEqual(SandboxIssuerWords.note(.alreadyAllowed), "Already allowed")
        XCTAssertEqual(SandboxIssuerWords.note(.atLimit), "At the 6-profile limit")
        XCTAssertEqual(SandboxIssuerWords.count(5), "5 of 6 max", "of the most an issuer may carry")
        XCTAssertEqual(SandboxIssuerWords.note(.unavailable), "Finish its setup from the agent’s page first.")
    }

    /// Replacing an item's profile reflects who has it now: under a new
    /// name the issuers that had the old one stay checked, the others
    /// start unchecked; under the same name they keep it, nothing to send.
    func testReplacingAProfileReflectsWhoHasItNow() {
        let has = issuerRow(profiles: ["nf"], agentId: "a1", name: "t3code")
        let lacks = issuerRow(profiles: ["maple"], agentId: "a2", name: "ci")
        XCTAssertTrue(SandboxIssuerChoice.checkedByDefault(has, profile: "northflank", replacing: "nf"))
        XCTAssertFalse(SandboxIssuerChoice.checkedByDefault(lacks, profile: "northflank", replacing: "nf"))
        XCTAssertEqual(SandboxIssuerChoice.of(has, profile: "nf", replacing: "nf"), .alreadyAllowed)
        let picks = SandboxIssuerPicks()
        XCTAssertEqual(picks.grantToIssuers([has, lacks], profile: "northflank", replacing: "nf"), ["a1"])
        XCTAssertEqual(picks.grantToIssuers([has, lacks], profile: "nf", replacing: "nf"), [])
    }

    /// What the share sends: the checked issuers that gain the profile,
    /// the person's choice over the default; one that has it, is pending or
    /// has no proxy address can't be toggled, and a paused one only when
    /// the person checks it.
    func testTheShareSendsOnlyTheCheckedIssuersThatGainIt() {
        let t3 = issuerRow(profiles: ["northflank"], agentId: "a1", name: "t3code")
        let ci = issuerRow(profiles: ["northflank"], agentId: "a2", name: "ci")
        let has = issuerRow(profiles: ["maple"], agentId: "a3", name: "mini-pc")
        let pending = issuerRow(profiles: ["northflank"], active: false, agentId: "a4", name: "half-done")
        let unaddressed = issuerRow(profiles: ["northflank"], url: "", agentId: "a5", name: "moved")
        let paused = issuerRow(profiles: ["northflank"], paused: true, agentId: "a6", name: "asleep")
        let rows = [t3, ci, has, pending, unaddressed, paused]
        var picks = SandboxIssuerPicks()
        XCTAssertEqual(picks.grantToIssuers(rows, profile: "maple", replacing: nil), ["a1", "a2"])
        picks.toggle(ci, in: rows, profile: "maple", replacing: nil)
        picks.toggle(has, in: rows, profile: "maple", replacing: nil)
        picks.toggle(pending, in: rows, profile: "maple", replacing: nil)
        picks.toggle(unaddressed, in: rows, profile: "maple", replacing: nil)
        XCTAssertFalse(picks.isOn(ci, in: rows, profile: "maple", replacing: nil))
        XCTAssertTrue(picks.isOn(has, in: rows, profile: "maple", replacing: nil), "it keeps it")
        XCTAssertFalse(picks.isOn(pending, in: rows, profile: "maple", replacing: nil))
        XCTAssertFalse(picks.isOn(unaddressed, in: rows, profile: "maple", replacing: nil))
        XCTAssertFalse(picks.canToggle(unaddressed, in: rows, profile: "maple", replacing: nil))
        XCTAssertFalse(picks.isOn(paused, in: rows, profile: "maple", replacing: nil))
        XCTAssertEqual(picks.grantToIssuers(rows, profile: "maple", replacing: nil), ["a1"])
        picks.toggle(ci, in: rows, profile: "maple", replacing: nil)
        picks.toggle(paused, in: rows, profile: "maple", replacing: nil)
        XCTAssertTrue(picks.isOn(paused, in: rows, profile: "maple", replacing: nil))
        XCTAssertEqual(picks.grantToIssuers(rows, profile: "maple", replacing: nil), ["a1", "a2", "a6"])
    }

    /// klavd's Touch ID names each issuer that gains the profile, so one
    /// share reaches 4 at most: the first 4 start checked, a fifth can't be
    /// checked until one of them is unchecked, and the sheet says why.
    func testOneShareGivesTheProfileToFourIssuersAtMost() {
        let rows = (1...5).map { issuerRow(profiles: ["northflank"], agentId: "a\($0)", name: "issuer-\($0)") }
        var picks = SandboxIssuerPicks()
        XCTAssertEqual(SandboxIssuerPicks.limit, 4)
        XCTAssertEqual(picks.grantToIssuers(rows, profile: "maple", replacing: nil), ["a1", "a2", "a3", "a4"])
        XCTAssertFalse(picks.isOn(rows[4], in: rows, profile: "maple", replacing: nil))
        XCTAssertFalse(picks.canToggle(rows[4], in: rows, profile: "maple", replacing: nil))
        picks.toggle(rows[4], in: rows, profile: "maple", replacing: nil)
        XCTAssertEqual(picks.grantToIssuers(rows, profile: "maple", replacing: nil), ["a1", "a2", "a3", "a4"],
                       "a fifth is refused")
        picks.toggle(rows[0], in: rows, profile: "maple", replacing: nil)
        XCTAssertTrue(picks.canToggle(rows[4], in: rows, profile: "maple", replacing: nil))
        picks.toggle(rows[4], in: rows, profile: "maple", replacing: nil)
        XCTAssertEqual(picks.grantToIssuers(rows, profile: "maple", replacing: nil), ["a2", "a3", "a4", "a5"])
        XCTAssertFalse(picks.canToggle(rows[0], in: rows, profile: "maple", replacing: nil))
        XCTAssertEqual(SandboxIssuerWords.atShareLimit, "Up to 4 issuers get it at once. Uncheck one to choose this one.")
    }

    /// As klavd: a fifth issuer in one grant is refused before anything is
    /// signed, and a paused or unaddressed one gets a warning.
    func testTheSampleRefusesAFifthIssuerAndWarnsAboutPausedOnes() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let row = try XCTUnwrap(engine.sampleIssuers.first)
        var spec = try XCTUnwrap(proxyPresets().first { $0.name == "maple" }).spec
        engine.sampleIssuers = (1...5).map {
            issuerRow(profiles: ["northflank"], agentId: "a\($0)", name: "issuer-\($0)")
        }
        spec.grantToIssuers = engine.sampleIssuers.map(\.agentId)
        XCTAssertThrowsError(try engine.proxyGrantPreview(itemId: stripe, spec: spec)) { error in
            guard case KlavError.Invalid = error else { return XCTFail("\(error)") }
        }
        engine.sampleIssuers = [issuerRow(profiles: row.profiles, paused: true, agentId: row.agentId, name: "t3code")]
        spec.grantToIssuers = [row.agentId]
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertEqual(preview.issuersAdding, ["t3code"])
        XCTAssertTrue(preview.warnings.contains { $0.hasPrefix("the sandbox issuer \"t3code\" is paused") },
                      "\(preview.warnings)")
    }

    /// One grant and one presence: the profile and the issuer's new profile
    /// are signed together, with no issuer change of their own. The review
    /// lists who gets it and who keeps it, from the preview; an agent that
    /// isn't an issuer is refused before anything is signed.
    func testTheChosenIssuersGetTheProfileInTheSameGrant() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let row = try XCTUnwrap(engine.sampleIssuers.first)
        var spec = try XCTUnwrap(proxyPresets().first { $0.name == "maple" }).spec
        spec.grantToIssuers = [row.agentId]
        let preview = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertEqual(preview.issuersAdding, ["t3code"])
        XCTAssertEqual(preview.issuersKeeping, [])
        XCTAssertEqual(SandboxIssuerWords.review(preview), [SandboxIssuerReviewLine(name: "t3code", gains: true)])
        XCTAssertEqual(ShareWords.presenceReason(preview), "Allow “Stripe” in Sentinel and for t3code")
        let report = try engine.proxyGrantWithPassword(
            itemId: stripe, spec: spec, baseVersion: preview.baseVersion,
            shownWords: preview.first ? preview.pairingWords : nil, everyDeviceUpdated: true, password: nil)
        XCTAssertTrue(report.complete)
        XCTAssertEqual(report.grantVersion, preview.baseVersion + 1, "one signed version")
        XCTAssertEqual(engine.sampleIssuers.first?.profiles, ["northflank", "maple"])
        XCTAssertEqual(engine.sampleIssuers.first?.url, row.url)
        XCTAssertEqual(engine.sampleIssuers.first?.maxLive, row.maxLive)
        XCTAssertEqual(engine.issuerAddCalls, [], "no issuer change of its own")

        // Again: it keeps it once, and the review says so.
        let again = try engine.proxyGrantPreview(itemId: stripe, spec: spec)
        XCTAssertEqual(again.issuersAdding, [])
        XCTAssertEqual(SandboxIssuerWords.review(again), [SandboxIssuerReviewLine(name: "t3code", gains: false)])
        XCTAssertEqual(ShareWords.presenceReason(again), "Allow “Stripe” in Sentinel")

        // Never a new issuer.
        spec.grantToIssuers = ["ag-not-an-issuer"]
        XCTAssertThrowsError(try engine.proxyGrantPreview(itemId: stripe, spec: spec)) { error in
            guard case KlavError.Invalid = error else { return XCTFail("\(error)") }
        }
    }

    /// The issuer's own sheet, which «Allow in sandboxes…» opens, still
    /// previews, adds and removes on its own.
    func testSampleEngineIssuerPreviewAddAndRemove() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let row = try XCTUnwrap(engine.sampleIssuers.first)
        let spec = ProxyIssuerSpecInput(profiles: row.profiles + ["maple"], url: row.url, maxTtlSecs: row.maxTtlSecs,
                                        maxLive: row.maxLive, injectAsk: false)
        let preview = try engine.proxyIssuerPreview(agent: row.agentId, spec: spec)
        XCTAssertEqual(preview.profiles, ["northflank", "maple"])
        XCTAssertFalse(preview.pending)
        let report = try engine.proxyIssuerAddWithPassword(
            agent: row.agentId, spec: spec, proxyBaseVersion: preview.proxyBaseVersion,
            issuerBaseVersion: preview.issuerBaseVersion, shownIssuer: preview.issuerId,
            shownProxy: preview.proxyId, everyDeviceUpdated: false, shownWords: nil, password: nil)
        XCTAssertTrue(report.complete)
        XCTAssertEqual(engine.sampleIssuers.first?.profiles, ["northflank", "maple"])
        let removed = try engine.proxyIssuerRemoveWithPassword(agent: row.agentId, password: nil)
        XCTAssertTrue(removed.complete)
        XCTAssertTrue(engine.sampleIssuers.isEmpty)
    }

    /// «Allow in sandboxes…» opens the issuer's sheet with the profile
    /// checked when it has room, and as it is when it doesn't.
    func testAllowInSandboxesChecksTheProfileInTheIssuersDraft() {
        let row = issuerRow(profiles: ["northflank"])
        var draft = IssuerDraft(row: row)
        draft.toggle("maple")
        XCTAssertEqual(draft.profiles, ["northflank", "maple"])
        XCTAssertEqual(IssuerProfilesRequest(agentId: row.agentId, adding: "maple").adding, "maple")
        XCTAssertNil(IssuerProfilesRequest(agentId: row.agentId).adding)
        var full = IssuerDraft(row: issuerRow(profiles: ["a", "b", "c", "d", "e", "f"]))
        full.toggle("maple")
        XCTAssertEqual(full.profiles.count, 6, "no seventh")
    }

    // MARK: From an item (ADR 0055 §3.2)

    /// «Use in Sentinel…» opens the sheet on that item when the sheet lists
    /// it, filled in from it; anything else opens it on none, with no way
    /// chosen yet, as from Sentinel.
    func testOpeningFromAnItemChoosesIt() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let presets = proxyPresets()
        let proxy = try engine.credentialProxy()
        let items = try engine.items(query: ItemQuery()).filter { $0.kind != .environment && !$0.trashed }
        XCTAssertTrue(items.contains { $0.id == stripe })
        let opened = ShareDraft(opening: stripe, in: items, presets: presets, proxy: proxy)
        XCTAssertEqual(opened.itemId, stripe)
        XCTAssertEqual(opened.how, .custom, "no preset names Stripe")
        XCTAssertEqual(opened.profile, "stripe")
        XCTAssertEqual(opened.upstream, "https://dashboard.stripe.com")
        // Northflank is in Sentinel already: its preset, as it is now.
        XCTAssertEqual(ShareDraft(opening: "i-nf", in: items, presets: presets, proxy: proxy).how, .preset("northflank"))
        XCTAssertNil(ShareDraft(opening: "i-not-listed", in: items, presets: presets).itemId)
        XCTAssertEqual(ShareDraft(opening: nil, in: items, presets: presets), ShareDraft())
        XCTAssertNil(ShareDraft(opening: nil, in: items, presets: presets).how)
    }

    /// An item like the sample's, with this title, these sites and kind:
    /// metadata only, the way the sheet reads it.
    private func item(_ title: String, _ urls: [String] = [], kind: Kind = .apiKey, id: String = "i-x") throws -> ItemInfo {
        var info = try SampleEngine(locked: false, touchID: true).item(id: stripe).info
        info.id = id
        info.title = title
        info.urls = urls
        info.kind = kind
        return info
    }

    func testCredentialPickerKeepsTheDraftOnCancelAndSelectsByIDOnSave() throws {
        var picker = SentinelItems()
        XCTAssertEqual(picker.load, .reading)
        picker.load = .failed("offline")
        XCTAssertNotEqual(picker.load, .ready)
        picker.loaded([])
        XCTAssertEqual(picker.load, .ready)
        XCTAssertTrue(picker.shown.isEmpty)

        let first = try item("GitHub", id: "first")
        let other = try item("Key", id: "other")
        var trashed = try item("Deleted", id: "trash")
        trashed.trashed = true
        picker.loaded([first, trashed, try item("Env", kind: .environment), other], opening: other.id)
        XCTAssertEqual(picker.shown.map(\.id), ["other", "first"])
        picker.search = "key"
        picker.creatingKey = true
        picker.finish(nil)
        XCTAssertFalse(picker.creatingKey)
        XCTAssertEqual(picker.shown.map(\.id), ["other"])
        picker.creatingKey = true
        let saved = try item("GitHub", id: "new")
        picker.finish(saved)
        XCTAssertFalse(picker.creatingKey)
        XCTAssertEqual(picker.search, "")
        XCTAssertEqual(picker.shown.map(\.id), ["new", "other", "first"])
    }

    func testSavingAKeyLeavesCloudWaitingUntilTheSeparateReview() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.sandboxScenario = "none"
        engine.cloudProxyInfo = SampleCloud.notUsed()
        engine.sampleIssuers = []
        let model = try await unlocked(engine)
        await model.actOnCloudProxy(.use)
        await model.loadCloudProxy()
        let proxy = try XCTUnwrap(model.credentialProxy)
        XCTAssertTrue(proxy.pending)
        let input = ItemDraft.newItem(kind: .apiKey, title: "GitHub API for Mac", project: nil,
                                      specs: ItemDraft.templateFields(.apiKey), typed: ["api_key": "sample"],
                                      site: "", notes: "")
        let saved = try engine.createItem(input: input)
        var draft = ShareDraft()
        let presets = proxyPresets()
        draft.choose(saved, presets: presets, proxy: proxy)
        let spec = try XCTUnwrap(draft.spec(presets: presets, kind: saved.kind))
        XCTAssertEqual(spec.upstream, "https://api.github.com")
        let preview = try engine.proxyGrantPreview(itemId: saved.id, spec: spec)
        XCTAssertEqual(preview.profile, "github")
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty)
        XCTAssertTrue(try engine.credentialProxy().pending)
        XCTAssertTrue(try engine.credentialProxy().credentials.isEmpty)
    }

    /// Omar's AWS key no longer opens on Northflank: the way comes from the
    /// item's sites and title, a preset only when they name it, Custom
    /// otherwise, filled in from its title and first site.
    func testTheWayIsSuggestedFromTheItem() throws {
        let presets = proxyPresets()
        func way(_ title: String, _ urls: [String] = [], kind: Kind = .apiKey) throws -> ShareHow {
            ShareDraft.suggested(for: try item(title, urls, kind: kind), presets: presets, existing: nil)
        }
        XCTAssertEqual(try way("AWS klav-terraform", ["https://signin.aws.amazon.com"]), .custom)
        XCTAssertEqual(try way("Deploy token", ["https://app.northflank.com/t/team"]), .preset("northflank"))
        XCTAssertEqual(try way("Token", ["api.github.com"]), .preset("github"))
        XCTAssertEqual(try way("Token", ["https://github.com"]), .preset("github"))
        XCTAssertEqual(try way("My GitHub PAT"), .preset("github"))
        XCTAssertEqual(try way("Claude Code key"), .preset("anthropic"))
        XCTAssertEqual(try way("Key", ["https://console.anthropic.com/settings/keys"]), .preset("anthropic"))
        XCTAssertEqual(try way("ChatGPT"), .preset("openai"))
        XCTAssertEqual(try way("Key", ["https://platform.openai.com"]), .preset("openai"))
        XCTAssertEqual(try way("Maple MCP"), .preset("maple"))
        XCTAssertEqual(try way("Key", ["https://app.maple.dev"]), .preset("maple"))
        XCTAssertEqual(try way("Key", ["https://notgithub.com"]), .custom, "a look-alike host isn't GitHub's")
        XCTAssertEqual(try way("OpenAI", ["https://api.github.com"]), .preset("github"), "a site's host before the title")
        XCTAssertEqual(try way("Postgres for github", kind: .database), .custom, "a database never gets a web API's preset")
        XCTAssertEqual(ShareDraft.suggested(for: try item("GitHub (work)"), presets: presets, existing: nil, taken: ["github"]),
                       .custom, "another item holds the github profile")

        var draft = ShareDraft()
        draft.choose(try item("AWS klav-terraform", ["https://signin.aws.amazon.com/console"]), presets: presets, proxy: nil)
        XCTAssertEqual(draft.how, .custom)
        XCTAssertEqual(draft.profile, "aws-klav-terraform")
        XCTAssertEqual(draft.upstream, "https://signin.aws.amazon.com")
        XCTAssertEqual(draft.spec(presets: presets, kind: .apiKey)?.upstream, "https://signin.aws.amazon.com")
        draft.choose(try item("GitHub", id: "i-gh"), presets: presets, proxy: nil)
        XCTAssertEqual(draft.itemId, "i-gh")
        XCTAssertEqual(draft.how, .preset("github"))
        XCTAssertEqual(draft.profile, "", "what was typed for another item starts over")
        XCTAssertEqual(draft.spec(presets: presets, kind: .apiKey)?.upstream, "https://api.github.com")
    }

    /// An item Sentinel holds opens with what this Mac can read of it: its
    /// preset when the profile and host are the preset's, else its own
    /// profile name and host with no method or path guessed (Sentinel's
    /// row doesn't say them), and its tunnel hosts asking first. A profile
    /// another item holds is never offered again.
    func testAnItemInSentinelOpensAsItIsThere() throws {
        let presets = proxyPresets()
        var proxy = try SampleEngine(locked: false, touchID: true).credentialProxy()
        let github = ProxyCredentialRowInfo(itemId: "i-x", title: "x", profile: "github", upstream: "https://api.github.com")
        XCTAssertEqual(ShareDraft.suggested(for: try item("Anything"), presets: presets, existing: github), .preset("github"))
        let git = ProxyCredentialRowInfo(itemId: "i-x", title: "x", profile: "github-git", upstream: "https://github.com")
        XCTAssertEqual(ShareDraft.suggested(for: try item("GitHub"), presets: presets, existing: git), .preset("github-git"))
        let enterprise = ProxyCredentialRowInfo(itemId: "i-x", title: "x", profile: "github",
                                                upstream: "https://github.example.com")
        XCTAssertEqual(ShareDraft.suggested(for: try item("GitHub"), presets: presets, existing: enterprise), .custom,
                       "its own host isn't the preset's")

        let tunnels = ProxyCredentialRowInfo(itemId: "i-nf2", title: "NF", profile: "nf-deploy",
                                             upstream: "https://api.northflank.com",
                                             tunnelHosts: [TunnelHostInfo(host: "tunnel.example.net", wildcard: false),
                                                           TunnelHostInfo(host: "*.tunnels.example.org", wildcard: true)])
        proxy.credentials.append(tunnels)
        var draft = ShareDraft()
        draft.choose(try item("NF", id: "i-nf2"), presets: presets, proxy: proxy)
        XCTAssertEqual(draft.how, .custom)
        XCTAssertEqual(draft.profile, "nf-deploy")
        XCTAssertEqual(draft.upstream, "https://api.northflank.com")
        XCTAssertEqual(draft.tunnels, .asks, "never less than asking")
        XCTAssertEqual(draft.tunnelHostList, ["tunnel.example.net", "*.tunnels.example.org"])
        // Its methods and paths aren't in the row: none is guessed, and
        // «Review» waits for the person to choose them.
        XCTAssertTrue(draft.methods(.through).isEmpty)
        XCTAssertTrue(draft.methods(.asks).isEmpty)
        XCTAssertEqual(draft.paths, "")
        XCTAssertTrue(draft.rulesUnset)
        XCTAssertEqual(draft.problem(presets: presets, kind: .apiKey), "Let at least one method go through.")
        XCTAssertNil(draft.spec(presets: presets, kind: .apiKey))
        XCTAssertEqual(ShareWords.replacing(tunnels, with: draft.profile, issuers: [], rulesUnset: draft.rulesUnset),
                       "Replaces profile “nf-deploy” on Sentinel with the rules below, keeping its name and host. This Mac can’t read its methods and paths, so choose them again.")
        draft.methods = ["GET": .through, "DELETE": .asks]
        XCTAssertEqual(draft.problem(presets: presets, kind: .apiKey),
                       "Write one to three paths, each starting with /, separated by commas.")
        draft.paths = "/v1"
        XCTAssertFalse(draft.rulesUnset)
        XCTAssertEqual(draft.spec(presets: presets, kind: .apiKey)?.methods, ["GET"])
        XCTAssertEqual(draft.spec(presets: presets, kind: .apiKey)?.askMethods, ["DELETE"])
        XCTAssertEqual(draft.spec(presets: presets, kind: .apiKey)?.pathPrefixes, ["/v1"])
        // A preset is the preset's rules whole: nothing left to choose.
        draft.choose(try item("Anything", id: "i-x"), presets: presets, proxy: CredentialProxyInfo(
            mode: .own, agentId: "p", agentName: "proxy-fly", pending: false, canShare: true,
            credentials: [github], issuers: [], hosted: SampleCloud.notUsed()))
        XCTAssertEqual(draft.how, .preset("github"))
        XCTAssertFalse(draft.rulesUnset)
        XCTAssertNotNil(draft.spec(presets: presets, kind: .apiKey))

        // The sample's proxy holds northflank for i-nf: another Northflank
        // item goes Custom, under a name of its own.
        draft.choose(try item("Northflank", id: "i-nf3"), presets: presets, proxy: proxy)
        XCTAssertEqual(draft.how, .custom)
        XCTAssertEqual(draft.profile, "northflank-2")
        XCTAssertEqual(ShareWords.taken("northflank", by: "i-nf3", in: proxy),
                       "Sentinel already uses profile “northflank” for “Northflank”: give this one its own name under Custom.")
        XCTAssertNil(ShareWords.taken("northflank", by: "i-nf", in: proxy), "its own profile")
        XCTAssertNil(ShareWords.taken("northflank-2", by: "i-nf3", in: proxy))
    }

    func testProfileNamesAndHostsComeFromTheItem() {
        XCTAssertEqual(ShareDraft.slug("AWS klav-terraform"), "aws-klav-terraform")
        XCTAssertEqual(ShareDraft.slug("Postgres (staging)"), "postgres-staging")
        XCTAssertEqual(ShareDraft.slug("Café  API!!"), "cafe-api")
        XCTAssertEqual(ShareDraft.slug("9lives — prod"), "lives-prod", "a name starts with a letter")
        XCTAssertEqual(ShareDraft.slug("日本"), "")
        let long = ShareDraft.slug(String(repeating: "abc ", count: 20))
        XCTAssertLessThanOrEqual(long.count, ShareDraft.maxProfile)
        XCTAssertTrue(ShareDraft.validProfile(long))
        XCTAssertEqual(ShareDraft.upstream(from: ["https://dashboard.stripe.com/apikeys"]), "https://dashboard.stripe.com")
        XCTAssertEqual(ShareDraft.upstream(from: ["api.example.com:8443/v1"]), "https://api.example.com:8443")
        XCTAssertEqual(ShareDraft.upstream(from: []), "https://")
        XCTAssertEqual(ShareDraft.unique("github", taken: ["github"]), "github-2")
        XCTAssertEqual(ShareDraft.unique("github", taken: ["github", "github-2"]), "github-3")
        XCTAssertEqual(ShareDraft.unique("stripe", taken: ["github"]), "stripe")
        XCTAssertEqual(ShareDraft.ordered(proxyPresets()).map(\.name), ["northflank", "github", "github-git", "openai", "anthropic", "maple"])
    }

    /// The chosen preset in one line, from its own spec, and what replacing
    /// a profile Sentinel holds does, named before the review.
    func testTheSheetSaysTheWayInOneLine() {
        let presets = proxyPresets()
        func spec(_ name: String) -> ProxyGrantSpecInput { presets.first { $0.name == name }!.spec }
        XCTAssertEqual(ShareWords.presetSummary(spec("northflank")),
                       "api.northflank.com · Bearer token · Allows GET, POST, PATCH · Asks before DELETE")
        XCTAssertEqual(ShareWords.presetSummary(spec("anthropic")), "api.anthropic.com/v1 · x-api-key header · Allows POST")
        XCTAssertEqual(ShareWords.presetSummary(spec("maple")), "api.maple.dev/mcp · Bearer token · Allows POST, GET, DELETE")
        XCTAssertEqual(ShareWords.presetSummary(spec("github-git")), "github.com · Bearer token · Allows GET, POST")
        XCTAssertNotNil(ShareWords.presetHint("openai"))
        XCTAssertNil(ShareWords.presetHint("northflank"))

        let held = ProxyCredentialRowInfo(itemId: "i-x", title: "x", profile: "github", upstream: "https://api.github.com")
        XCTAssertEqual(ShareWords.inSentinel(held), "In Sentinel · github")
        XCTAssertEqual(ShareWords.replacing(held, with: "github", issuers: ["t3code"]),
                       "Replaces profile “github” on Sentinel with the rules below, keeping its name and host.")
        XCTAssertEqual(ShareWords.replacing(held, with: "gh", issuers: []),
                       "Replaces profile “github” on Sentinel with “gh”: whatever calls “github” stops working.")
        XCTAssertEqual(ShareWords.replacing(held, with: "gh", issuers: ["t3code", "ci"]),
                       "Replaces profile “github” on Sentinel with “gh”: whatever calls “github” stops working. Issuers that use “github” now: t3code and ci. Those checked under Sandboxes get “gh” instead.")
        XCTAssertEqual(ShareWords.replacing(held, with: "", issuers: []), "Replaces how Sentinel currently uses this item.")
        XCTAssertEqual(ShareWords.replacing(held, with: "gh", issuers: [], rulesUnset: true),
                       "Replaces profile “github” on Sentinel with “gh”: whatever calls “github” stops working. This Mac can’t read its methods and paths, so choose them again.")
    }

    /// A title names a preset only with whole words, and a common word
    /// only in a phrase; two presets named are none, and so are two sites.
    func testTitlesNameAPresetWithWholeWordsAndOnlyOne() throws {
        let presets = proxyPresets()
        func way(_ title: String, _ urls: [String] = []) throws -> ShareHow {
            ShareDraft.suggested(for: try item(title, urls), presets: presets, existing: nil)
        }
        XCTAssertEqual(try way("OpenAI key for Claude Code"), .custom, "two presets named: neither")
        XCTAssertEqual(try way("Maple Street Bank API"), .custom, "«maple» alone is a word, not Maple's MCP server")
        XCTAssertEqual(try way("Maple MCP"), .preset("maple"))
        XCTAssertEqual(try way("maple.dev key"), .preset("maple"))
        XCTAssertEqual(try way("githubber notes"), .custom, "a whole word, not a piece of one")
        XCTAssertEqual(try way("Claude Code key"), .preset("anthropic"))
        XCTAssertEqual(try way("openai-prod"), .preset("openai"))
        XCTAssertEqual(try way("GitHub — CI token"), .preset("github"))
        XCTAssertEqual(try way("Key", ["https://github.com", "https://platform.openai.com"]), .custom, "two sites, two presets")
        XCTAssertEqual(try way("OpenAI", ["https://api.github.com"]), .preset("github"), "one site's preset before the title")
        XCTAssertEqual(ShareDraft.words("OpenAI-key for Claude_Code (prod)"), ["openai", "key", "for", "claude", "code", "prod"])
        XCTAssertTrue(ShareDraft.has(["maple", "mcp"], in: ["the", "maple", "mcp", "key"]))
        XCTAssertFalse(ShareDraft.has(["maple", "mcp"], in: ["maple", "key", "mcp"]))
        XCTAssertFalse(ShareDraft.has(["maple", "mcp"], in: ["maple"]))
    }

    /// An item's «Sentinel» row: allowed with its profile and host, «Use in
    /// Sentinel…» while Sentinel can take it, «Set up Sentinel» without
    /// one, and no row for a login Sentinel doesn't hold.
    func testAnItemsSentinelRow() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let proxy = try engine.credentialProxy()
        XCTAssertEqual(proxy.mode, .own)
        XCTAssertTrue(proxy.canShare)
        let key = try engine.item(id: stripe).info
        let database = try engine.item(id: "i-db").info
        let login = try XCTUnwrap(try engine.items(query: ItemQuery()).first { $0.kind == .login })

        XCTAssertNil(SentinelItemState.of(key, proxy: nil), "nothing before the proxy is read")
        XCTAssertEqual(SentinelItemState.of(key, proxy: proxy), .allowable)
        XCTAssertEqual(SentinelItemState.of(database, proxy: proxy), .allowable)
        XCTAssertNil(SentinelItemState.of(login, proxy: proxy), "a login Sentinel doesn't hold has no row")

        var holding = proxy
        let row = ProxyCredentialRowInfo(itemId: stripe, title: "Stripe", profile: "stripe",
                                         upstream: "https://api.stripe.com")
        let loginRow = ProxyCredentialRowInfo(itemId: login.id, title: login.title, profile: "northflank",
                                              upstream: "https://api.northflank.com")
        holding.credentials += [row, loginRow]
        XCTAssertEqual(SentinelItemState.of(key, proxy: holding), .allowed(row))
        XCTAssertEqual(SentinelItemState.of(login, proxy: holding), .allowed(loginRow), "any item Sentinel holds")
        XCTAssertEqual(ShareWords.detail(row), "stripe · api.stripe.com")

        var unverified = proxy
        unverified.canShare = false
        XCTAssertEqual(SentinelItemState.of(key, proxy: unverified), .unavailable)

        let none = CredentialProxyInfo(mode: .none, agentId: nil, agentName: nil, pending: false, canShare: false,
                                       credentials: [], issuers: [], hosted: SampleCloud.notUsed())
        XCTAssertEqual(SentinelItemState.of(key, proxy: none), .notSetUp)
        XCTAssertNil(SentinelItemState.of(login, proxy: none))
    }

    /// Credentials lists which Sentinel it is and, for each credential,
    /// the issuers whose grant names its profile; with issuers and none
    /// for it, «Not enabled for sandboxes». Without issuers, open Setup.
    func testCredentialsSayWhoHoldsThemAndWhoMayUseThem() throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let proxy = try engine.credentialProxy()
        XCTAssertEqual(ShareWords.who(proxy), "proxy-fly · your own klav-proxy")
        let northflank = try XCTUnwrap(proxy.credentials.first { $0.profile == "northflank" })
        let maple = try XCTUnwrap(proxy.credentials.first { $0.profile == "maple" })
        XCTAssertEqual(ShareWords.issuers(of: northflank, in: proxy), ["t3code"])
        XCTAssertEqual(ShareWords.issuers(of: maple, in: proxy), [], "no issuer names maple")
        var noProfile = northflank
        noProfile.profile = nil
        XCTAssertEqual(ShareWords.issuers(of: noProfile, in: proxy), [])
        XCTAssertEqual(SandboxIssuerWords.row(profile: northflank.profile, in: proxy), .usedBy(["t3code"]))
        XCTAssertEqual(SandboxIssuerWords.row(profile: maple.profile, in: proxy), .notEnabled)
        XCTAssertNil(SandboxIssuerWords.row(profile: nil, in: proxy))
        XCTAssertNil(SandboxIssuerWords.row(profile: "maple", in: nil), "nothing before the proxy is read")
        var noIssuers = proxy
        noIssuers.issuers = []
        XCTAssertEqual(SandboxIssuerWords.row(profile: "maple", in: noIssuers), .needsIssuer)
        XCTAssertNil(SandboxIssuerWords.row(profile: "missing", in: noIssuers))

        engine.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        XCTAssertEqual(ShareWords.who(try engine.credentialProxy()), "klav-cloud-proxy · Klav Cloud Sentinel")
    }

    /// «Use in Sentinel…», the map's «+» and «Allow credential…» open one
    /// sheet over the window: a second never replaces it, nor its item.
    func testAllowingOpensOneSheet() async throws {
        let model = try await unlocked(SampleEngine(locked: false, touchID: true))
        model.allowInSentinel(itemId: stripe)
        XCTAssertTrue(model.sharingCredential)
        XCTAssertEqual(model.sharingItemId, stripe)
        XCTAssertTrue(model.sheetOpen)
        model.allowInSentinel()
        XCTAssertEqual(model.sharingItemId, stripe, "the open sheet keeps its item")
        model.sharingCredential = false
        model.allowInSentinel()
        XCTAssertTrue(model.sharingCredential)
        XCTAssertNil(model.sharingItemId, "from Sentinel, no item is chosen")
    }

    // MARK: Spanish

    func testSpanishIsWrittenNatively() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Allow credential…"), "Permitir credencial…")
        XCTAssertEqual(say("Allow a credential in Sentinel"), "Permitir una credencial en Sentinel")
        XCTAssertEqual(say("Allow in Sentinel"), "Permitir en Sentinel")
        XCTAssertEqual(say("New API key…"), "Nueva llave de API…")
        XCTAssertEqual(say("GitHub API"), "API de GitHub")
        XCTAssertEqual(say("GitHub Git"), "Git en GitHub")
        XCTAssertEqual(say("Use a fine-grained token for Git over HTTPS. Limit Git’s insteadOf rule to your private repositories."),
                       "Usa un token de granularidad fina para Git por HTTPS. Aplica la regla insteadOf de Git solo a tus repositorios privados.")
        XCTAssertEqual(say("Use in Sentinel…"), "Usar en Sentinel…")
        XCTAssertEqual(say("Attested — allow a credential to activate it."),
                       "Atestado: permítele una credencial para activarlo.")
        XCTAssertEqual(say("They match"), "Coinciden")
        XCTAssertEqual(say("Replaces how Sentinel currently uses this item."),
                       "Sustituye el uso que Sentinel hace ahora de este elemento.")
        XCTAssertEqual(say("Klav checks the enclave’s attestation again and shares only if it passes."),
                       "Klav vuelve a comprobar la atestación del enclave y solo comparte si es válida.")
        XCTAssertEqual(say("method.through"), "Pasa")
        XCTAssertEqual(say("LLM gateway (cliproxy)"), "Pasarela LLM (cliproxy)")
        XCTAssertEqual(say("Already allowed"), "Ya permitido")
        XCTAssertEqual(say("At the 6-profile limit"), "En el límite de 6 perfiles")
        XCTAssertEqual(say("Not enabled for sandboxes"), "Sin acceso desde sandboxes")
        XCTAssertEqual(say("Allow in sandboxes…"), "Permitir en sandboxes…")
        XCTAssertEqual(say("Manage issuers…"), "Gestionar emisores…")
        XCTAssertEqual(say("Gets it now"), "Lo recibe ahora")
        XCTAssertEqual(say("Already has it"), "Ya lo tiene")
        XCTAssertEqual(say("%lld of 6 max"), "%lld de 6 máx.")
        XCTAssertEqual(say("Choose how Sentinel uses it."), "Elige cómo lo usa Sentinel.")
        XCTAssertEqual(say("Advanced"), "Avanzado")
        XCTAssertEqual(say("In Sentinel · %@"), "En Sentinel · %@")
        XCTAssertEqual(say("Allows %@"), "Permite %@")
        XCTAssertEqual(say("Asks before %@"), "Pregunta antes de %@")
        XCTAssertEqual(say("Not listed?"), "¿No aparece?")
        XCTAssertEqual(say("This Mac can’t read its methods and paths, so choose them again."),
                       "Este Mac no puede leer sus métodos y rutas, así que elígelos otra vez.")
        XCTAssertEqual(say("Finish its setup from the agent’s page first."),
                       "Termina primero su configuración desde la página del agente.")
        XCTAssertEqual(say("No sandbox issuer can use it yet. You can allow it later from its row in Sentinel."),
                       "Ningún emisor de sandboxes puede usarlo todavía. Puedes permitirlo más tarde desde su fila en Sentinel.")
        XCTAssertEqual(say("Allow for sandbox issuers: each one you check can give this profile to the sandboxes it starts. It’s signed with the rest, in one confirmation."),
                       "Permitir a emisores de sandboxes: cada uno que marques podrá dar este perfil a los sandboxes que inicie. Se firma junto con lo demás, en una sola confirmación.")
        XCTAssertEqual(say("Allow “%@” in Sentinel and for %@"), "Permitir «%@» en Sentinel y para %@")
        XCTAssertEqual(say("Fills a bearer profile for your gateway; type its host next."),
                       "Rellena un perfil con bearer para tu pasarela; después escribe su host.")
        XCTAssertEqual(say("Your GitHub token as a bearer, to every path of api.github.com. GET, POST and PATCH go through, and each DELETE asks you first. Use a fine-grained personal access token scoped to the repositories you want."),
                       "Tu token de GitHub como bearer, a cualquier ruta de api.github.com. GET, POST y PATCH pasan, y cada DELETE te pregunta antes. Usa un token de acceso personal de granularidad fina limitado a los repositorios que quieras.")
    }
}
