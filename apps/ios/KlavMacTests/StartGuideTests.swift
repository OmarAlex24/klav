import XCTest
@testable import Klav

/// «Get started»: one place for passwords, MCP servers and sandboxes. Each
/// step says what is known and its next action, and opens the existing
/// screen or sheet; nothing counts as done from a read that is missing,
/// failed, stale or offline, and no step adds, allows or grants anything
/// by itself. Over the sample engine and made-up reads: no klavd.
@MainActor
final class StartGuideTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    private func unlocked(_ engine: SampleEngine = SampleEngine(locked: false, touchID: true, signedOut: false,
                                                                 deletion: "")) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked && model.vaultCurrent }
        return model
    }

    // MARK: Made-up reads

    private func proxy(_ mode: CredentialProxyMode, canShare: Bool = true, pending: Bool = false,
                       credentials: Int = 1, issuers: Int = 1,
                       hosted: HostedProxyInfo = SampleCloud.notUsed()) -> CredentialProxyInfo {
        CredentialProxyInfo(
            mode: mode, agentId: mode == .none ? nil : "a-proxy", agentName: mode == .own ? "proxy-fly" : nil,
            pending: pending, canShare: canShare,
            credentials: (0..<credentials).map {
                ProxyCredentialRowInfo(itemId: "i-\($0)", title: "Sample \($0)", profile: "sample\($0)",
                                       upstream: "https://api.example.com")
            },
            issuers: (0..<issuers).map {
                ProxyIssuerRowInfo(agentId: "a-issuer-\($0)", name: "issuer-\($0)", profiles: ["sample0"],
                                   url: "tls://issuer.example:9443", maxTtlSecs: 3_600, maxLive: 2, active: true)
            },
            hosted: hosted)
    }

    private func mcp(on: Bool?, servers: Int = 1, problems: [String] = []) -> McpServersInfo {
        McpServersInfo(
            gatewayOn: on, needsUpdateWarning: false, proxy: "proxy-fly",
            servers: (0..<servers).map {
                McpServerInfo(profile: "sample\($0)", itemId: "i-\($0)", title: "Sample", upstream: "https://mcp.example.com",
                              endpoint: "/mcp", localUrl: "http://127.0.0.1:8790/sample\($0)/mcp",
                              toolsAllow: ["get_*"], toolsAsk: [], toolsDeny: [], clients: [])
            },
            localClients: [], problems: problems)
    }

    private func guide(vault: StartFact<StartVaultCount> = .read(StartVaultCount(logins: 3, items: 5)),
                       proxy: StartFact<CredentialProxyInfo>, mcp: StartFact<McpServersInfo> = .reading,
                       sandboxesNeedYou: Bool = false, setupNeedsYou: Bool = false) -> StartGuide {
        StartGuide(StartFacts(vault: vault, proxy: proxy, mcp: mcp, sandboxesNeedYou: sandboxesNeedYou,
                              setupNeedsYou: setupNeedsYou, proxyFresh: true, mcpFresh: true))
    }

    // MARK: Passwords

    func testPasswordsStepFollowsTheVault() {
        let reading = StartGuide.passwords(.reading)
        XCTAssertEqual(reading.status, .checking)
        XCTAssertTrue(reading.actions.isEmpty, "no action before the vault is read")

        let failed = StartGuide.passwords(.failed("klavd didn’t answer"))
        XCTAssertEqual(failed.status, .unknown, "a failed read is never done")
        XCTAssertEqual(failed.problem, "klavd didn’t answer")
        XCTAssertEqual(failed.actions, [.checkVault])

        let empty = StartGuide.passwords(.read(StartVaultCount(logins: 0, items: 0)))
        XCTAssertEqual(empty.status, .next)
        XCTAssertEqual(empty.line, StartWords.emptyVault)
        XCTAssertEqual(empty.actions, [.newLogin, .importPasswords], "save a first login or import, in one place")

        let noLogins = StartGuide.passwords(.read(StartVaultCount(logins: 0, items: 4)))
        XCTAssertEqual(noLogins.status, .next, "a vault with only keys still has no login")
        XCTAssertEqual(noLogins.line, StartWords.noLogins)

        let done = StartGuide.passwords(.read(StartVaultCount(logins: 1, items: 1)))
        XCTAssertEqual(done.status, .done)
        XCTAssertEqual(done.line, StartWords.logins(1))
        XCTAssertEqual(done.actions.first, .openLogins)
    }

    // MARK: Sentinel

    func testSentinelIsDoneOnlyWhenItCanTakeACredentialNow() {
        XCTAssertEqual(guide(proxy: .reading).sentinel.status, .checking)

        let failed = guide(proxy: .failed("offline")).sentinel
        XCTAssertEqual(failed.status, .unknown, "offline is not done")
        XCTAssertEqual(failed.actions, [.checkSentinel, .openSetup])

        let none = guide(proxy: .read(proxy(.none, canShare: false, credentials: 0, issuers: 0))).sentinel
        XCTAssertEqual(none.status, .next)
        XCTAssertEqual(none.actions, [.setUpSentinel])

        let own = guide(proxy: .read(proxy(.own))).sentinel
        XCTAssertEqual(own.status, .done)
        XCTAssertTrue(own.line.contains("proxy-fly"))

        let ownBroken = guide(proxy: .read(proxy(.own, canShare: false))).sentinel
        XCTAssertEqual(ownBroken.status, .attention, "a proxy that can't take a credential needs the person")

        let cloud = guide(proxy: .read(proxy(.klav, hosted: SampleCloud.verified(agent: "6f1c")))).sentinel
        XCTAssertEqual(cloud.status, .done)
        XCTAssertEqual(cloud.line, StartWords.sentinelReady(proxy(.klav)))

        let pending = guide(proxy: .read(proxy(.klav, pending: true, credentials: 0,
                                               hosted: SampleCloud.verified(agent: "6f1c", credentials: 0)))).sentinel
        XCTAssertEqual(pending.status, .done)
        XCTAssertEqual(pending.next, StartWords.pendingNext)

        let unreachable = guide(proxy: .read(proxy(.klav, canShare: false,
                                                   hosted: SampleCloud.failing(.unreachable, reason: nil)))).sentinel
        XCTAssertEqual(unreachable.status, .unknown, "Klav Cloud Sentinel out of reach is not done")
        XCTAssertEqual(unreachable.actions.first, .checkSentinel)

        let unverified = guide(proxy: .read(proxy(.klav, canShare: false,
                                                  hosted: SampleCloud.failing(.unverified, reason: "image_revoked")))).sentinel
        XCTAssertEqual(unverified.status, .attention)
        XCTAssertEqual(unverified.actions, [.openSetup])

        let rollback = guide(proxy: .read(proxy(.own)), setupNeedsYou: true).sentinel
        XCTAssertEqual(rollback.status, .attention, "Setup's red square")
    }

    /// MCP servers and sandboxes wait for a Sentinel that is done: never a
    /// next action from a guess.
    func testMcpAndSandboxesWaitForSentinel() {
        let notReady: [StartFact<CredentialProxyInfo>] = [
            .failed(nil), .read(proxy(.none, canShare: false, credentials: 0, issuers: 0)), .read(proxy(.own, canShare: false)),
        ]
        for fact in notReady {
            let shown = guide(proxy: fact, mcp: .read(mcp(on: true)))
            XCTAssertEqual(shown.mcp.status, .waiting)
            XCTAssertEqual(shown.sandboxes.status, .waiting)
            XCTAssertTrue(shown.mcp.actions.isEmpty)
            XCTAssertTrue(shown.sandboxes.actions.isEmpty)
        }
        let checking = guide(proxy: .reading, mcp: .read(mcp(on: true)))
        XCTAssertEqual(checking.mcp.status, .checking)
        XCTAssertEqual(checking.sandboxes.status, .checking)
    }

    // MARK: MCP servers

    func testMcpStepFollowsTheGateway() {
        let ready = StartFact<CredentialProxyInfo>.read(proxy(.own))
        XCTAssertEqual(guide(proxy: ready, mcp: .reading).mcp.status, .checking)
        let failed = guide(proxy: ready, mcp: .failed("offline")).mcp
        XCTAssertEqual(failed.status, .unknown)
        XCTAssertEqual(failed.actions.first, .checkMcpServers)
        XCTAssertEqual(guide(proxy: ready, mcp: .read(mcp(on: nil, servers: 0))).mcp.status, .unavailable)
        let off = guide(proxy: ready, mcp: .read(mcp(on: false, servers: 0))).mcp
        XCTAssertEqual(off.status, .next)
        XCTAssertEqual(off.next, StartWords.gatewayNext)
        XCTAssertEqual(off.actions, [.addMcpServer, .openMcpServers])
        let none = guide(proxy: ready, mcp: .read(mcp(on: true, servers: 0))).mcp
        XCTAssertEqual(none.status, .next)
        XCTAssertEqual(none.next, StartWords.mcpNext)
        XCTAssertEqual(none.actions, [.addMcpServer, .openMcpServers])
        let two = guide(proxy: ready, mcp: .read(mcp(on: true, servers: 2))).mcp
        XCTAssertEqual(two.status, .done)
        XCTAssertEqual(two.actions, [.openMcpServers])
        XCTAssertEqual(two.line, StartWords.mcpServers(2))
        XCTAssertEqual(guide(proxy: ready, mcp: .read(mcp(on: true, problems: ["grant doesn't verify"]))).mcp.status,
                       .attention)
    }

    func testFirstServerRequiresTwoFreshReads() {
        var facts = StartFacts(proxy: .read(proxy(.own)), mcp: .read(mcp(on: false, servers: 0)))
        XCTAssertEqual(StartGuide(facts).mcp.actions, [.checkSentinel, .openMcpServers])
        facts.proxyFresh = true
        XCTAssertEqual(StartGuide(facts).mcp.actions, [.checkMcpServers, .openMcpServers])
        facts.mcpFresh = true
        XCTAssertEqual(StartGuide(facts).mcp.actions.first, .addMcpServer)
        facts.mcp = .read(mcp(on: false, servers: 0, problems: ["offline"]))
        XCTAssertEqual(StartGuide(facts).mcp.actions, [.openMcpServers])
    }

    // MARK: Sandboxes

    func testSandboxesStepNamesTheNextConcreteAction() {
        let noCredential = StartGuide.sandboxes(proxy(.own, credentials: 0, issuers: 0), needYou: false)
        XCTAssertEqual(noCredential.status, .next)
        XCTAssertEqual(noCredential.actions, [.allowCredential])
        let noIssuer = StartGuide.sandboxes(proxy(.own, credentials: 1, issuers: 0), needYou: false)
        XCTAssertEqual(noIssuer.status, .next, "no issuer known is not done")
        XCTAssertEqual(noIssuer.actions, [.openSetup])
        let done = StartGuide.sandboxes(proxy(.own), needYou: false)
        XCTAssertEqual(done.status, .done)
        XCTAssertEqual(done.line, StartWords.issuers(1))
        let theft = StartGuide.sandboxes(proxy(.own), needYou: true)
        XCTAssertEqual(theft.status, .attention, "Sandboxes' red square")
        XCTAssertEqual(theft.actions, [.openSandboxes])
    }

    func testSandboxNeedsAnActiveIssuerWithAUsableGrant() {
        var info = proxy(.own)
        func step() -> StartStep { StartGuide.sandboxes(info, needYou: false) }
        info.issuers[0].active = false
        XCTAssertEqual(step().status, .attention)
        info.issuers[0].active = true
        info.issuers[0].paused = true
        XCTAssertEqual(step().status, .attention)
        info.issuers[0].paused = false
        info.issuers[0].url = "  "
        XCTAssertEqual(step().status, .attention)
        info = proxy(.own)
        info.issuers[0].profiles = ["unrelated"]
        XCTAssertEqual(step().status, .next)
        XCTAssertEqual(step().actions, [.openCredentials])
        for profile in [nil, ""] {
            info.credentials[0].profile = profile
            XCTAssertEqual(step().actions, [.allowCredential], "there is no profile to enable on the credential row")
        }
        info = proxy(.own, issuers: 2)
        info.issuers[0].paused = true
        info.issuers[1].profiles = ["unrelated"]
        XCTAssertEqual(step().actions, [.openSetup], "only the paused issuer has the profile")
        info.issuers[1].profiles = ["sample0"]
        XCTAssertEqual(step().line, StartWords.issuers(1))
        info.issuers[0].paused = false
        XCTAssertEqual(step().line, StartWords.issuers(2))
    }

    // MARK: What counts as read

    /// A cache counts only once a read landed after the last change: never
    /// one that failed, nor one a change made stale.
    func testOnlyACurrentReadCounts() {
        var cache = PaneCache<CredentialProxyInfo>()
        guard case .reading = MacModel.startFact(cache, problem: nil) else { return XCTFail("nothing read") }
        cache.land(proxy(.own), mark: cache.mark, at: Date())
        guard case .read(let read) = MacModel.startFact(cache, problem: nil) else { return XCTFail("landed") }
        XCTAssertEqual(read.mode, .own)
        cache.invalidate()
        guard case .reading = MacModel.startFact(cache, problem: nil) else { return XCTFail("stale is not read") }
        cache.fail("offline", mark: cache.mark, at: Date())
        XCTAssertNotNil(cache.value, "the last answer stays on the cache")
        guard case .failed(let why) = MacModel.startFact(cache, problem: "fallback") else {
            return XCTFail("a failure over an old answer is a failure")
        }
        XCTAssertEqual(why, "offline")
        cache.land(proxy(.own), mark: cache.mark, at: Date())
        guard case .read = MacModel.startFact(cache, problem: nil) else { return XCTFail("retry landed") }
    }

    func testTheSampleAccountReadsAsItIs() async throws {
        let model = try await unlocked()
        guard case .read(let count) = model.startFacts.vault else { return XCTFail("the snapshot landed") }
        XCTAssertGreaterThan(count.logins, 0)
        XCTAssertEqual(model.startGuide.passwords.status, .done)
        // The unlock's prefetch may have read them already; these wait
        // for it or read now.
        await model.loadCredentialProxy()
        XCTAssertEqual(model.startGuide.sentinel.status, .done, "the sample's own klav-proxy")
        await model.loadMcpServers()
        XCTAssertEqual(model.startGuide.mcp.status, .done)
        // The sample's sandboxes carry a theft signal once read: Sandboxes'
        // red square, the same one its tab shows.
        await model.loadSandboxes(maxAge: 0)
        XCTAssertEqual(model.startGuide.sandboxes.status, model.sandboxesNeedYou ? .attention : .done)

        model.lock()
        try await settle { model.phase == .locked }
        for action in StartAction.allCases {
            XCTAssertFalse(model.canRunStart(action))
            model.runStart(action)
        }
        XCTAssertFalse(model.sheetOpen)
        guard case .reading = model.startFacts.proxy else { return XCTFail("locking forgets the proxy") }
        guard case .reading = model.startFacts.vault else { return XCTFail("and the vault") }
    }

    func testRetryAfterLosingCloudVerificationRechecksBothPanes() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        engine.sandboxScenario = "empty"
        engine.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        let model = try await unlocked(engine)
        model.section = .start
        await model.loadCredentialProxy()
        await model.loadMcpServers()
        XCTAssertEqual(model.startGuide.mcp.status, .done)

        engine.cloudProxyInfo = SampleCloud.failing(.unreachable, reason: nil)
        await model.loadCloudProxy()
        XCTAssertEqual(model.startGuide.sentinel.status, .unknown)
        XCTAssertTrue(model.startGuide.mcp.actions.isEmpty)
        XCTAssertTrue(model.startGuide.sandboxes.actions.isEmpty)
        XCTAssertEqual(model.startGuide.passwords.status, .done)

        engine.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        engine.mcpGatewayOn = false
        model.runStart(.checkSentinel)
        try await settle { model.startGuide.sentinel.status == .done }
        XCTAssertEqual(model.startGuide.mcp.status, .checking)
        await model.loadMcpServers()
        XCTAssertEqual(model.startGuide.mcp.status, .next)
        XCTAssertEqual(model.startGuide.mcp.line, StartWords.gatewayOff)
        XCTAssertFalse(model.sheetOpen)
    }

    // MARK: Routes

    func testTheGuideHasItsOwnPlaceAndTheDefaultStays() {
        XCTAssertEqual(MacModel.sample(SampleEngine(locked: true)).section, .vault(.all), "the default section stays")
        XCTAssertEqual(Section(launchName: "start"), .start)
        XCTAssertEqual(Section.start.sidebarRow, .start)
        let shows = SidebarDisclosure(section: .start)
        XCTAssertFalse(shows.development, "it shows no group by itself")
        XCTAssertFalse(shows.agentsGroup)
        XCTAssertEqual(Section.sentinelTabs, [.sandboxes, .sentinelCredentials, .mcpServers, .proxies, .map],
                       "Sentinel keeps its five tabs")
    }

    func testEachActionLandsOnItsExistingScreen() async throws {
        let model = try await unlocked()
        let lands: [(StartAction, Section)] = [
            (.openLogins, .vault(.kind(.login))), (.setUpSentinel, .proxies), (.openSetup, .proxies),
            (.openCredentials, .sentinelCredentials), (.openMcpServers, .mcpServers), (.openSandboxes, .sandboxes),
            (.connectApps, .clients),
        ]
        for (action, section) in lands {
            model.section = .start
            model.runStart(action)
            XCTAssertEqual(model.section, section, "\(action)")
            XCTAssertFalse(model.sheetOpen, "\(action) opens no sheet")
            XCTAssertTrue(SidebarDisclosure(section: model.section).development
                || SidebarDisclosure(section: model.section).agentsGroup
                || model.section == .vault(.kind(.login)), "\(action) shows its group")
        }
        for action in StartAction.allCases {
            XCTAssertEqual(action.section == nil, [.newLogin, .importPasswords, .checkVault, .checkSentinel,
                                                   .checkMcpServers,
                                                   .allowCredential, .addMcpServer].contains(action), "\(action)")
        }
    }

    func testFirstMcpServerOnlyOpensTheDraft() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        engine.mcpGatewayOn = false
        let model = try await unlocked(engine)
        model.section = .start
        await model.loadCredentialProxy()
        await model.loadMcpServers()
        XCTAssertEqual(model.startGuide.mcp.actions.first, .addMcpServer)

        model.runStart(.allowCredential)
        model.runStart(.addMcpServer)
        XCTAssertFalse(model.addingMcpServer)
        model.sharingCredential = false
        model.invalidate([.mcpServers])
        model.runStart(.addMcpServer)
        XCTAssertFalse(model.sheetOpen, "a button from an invalidated read cannot open a draft")
        engine.mcpServersFail = KlavError.Network(message: "offline")
        await model.loadMcpServers(force: true)
        XCTAssertEqual(model.startGuide.mcp.status, .unknown)
        XCTAssertFalse(model.startGuide.mcp.actions.contains(.addMcpServer))
        engine.mcpServersFail = nil
        await model.loadMcpServers(force: true)
        model.runStart(.addMcpServer)
        XCTAssertTrue(model.addingMcpServer)
        XCTAssertEqual(model.section, .start)
        XCTAssertFalse(engine.mcpGatewayOn)
        XCTAssertTrue(engine.proxyGrantCalls.isEmpty)
        model.runStart(.newLogin)
        XCTAssertNil(model.editor)
        model.lock()
        try await settle { model.phase == .locked }
        XCTAssertFalse(model.addingMcpServer)
    }

    func testSheetsAreTheWindowsOwnAndNeverTwo() async throws {
        let model = try await unlocked()
        model.section = .start
        model.runStart(.newLogin)
        XCTAssertEqual(model.editor, .create(.login))
        XCTAssertEqual(model.section, .vault(.all), "the new login shows in All items")
        XCTAssertFalse(model.canRunStart(.importPasswords), "no second sheet over the editor")
        model.runStart(.importPasswords)
        XCTAssertFalse(model.importing)
        model.editor = nil

        model.section = .start
        model.runStart(.importPasswords)
        XCTAssertTrue(model.importing)
        model.runStart(.allowCredential)
        XCTAssertFalse(model.sharingCredential, "one sheet at a time")
        model.importing = false

        model.runStart(.allowCredential)
        XCTAssertTrue(model.sharingCredential, "the window's «Allow credential…», reviewed before anything is shared")
        XCTAssertNil(model.sharingItemId, "no item chosen for the person")
        XCTAssertEqual(model.section, .start)
    }

    func testAfterTheDeletionTheGuideGoes() async throws {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "deleted"))
        model.section = .start
        model.refresh()
        try await settle { model.accountDeleted }
        XCTAssertEqual(model.section, .vault(.all), "only the vault is left (D-C)")
        for action in StartAction.allCases {
            XCTAssertFalse(model.canRunStart(action), "\(action)")
        }
    }

    // MARK: Words

    func testPasswordsAndLocalAppsWorkIndependentlyOfSentinel() {
        for line in [StartWords.emptyVault, StartWords.noLogins, StartWords.logins(2), StartWords.connectApps] {
            XCTAssertFalse(line.contains("Sentinel"), line)
        }
        let empty = StartFact<StartVaultCount>.read(StartVaultCount(logins: 0, items: 0))
        let steps = guide(vault: empty, proxy: .failed("offline"))
        XCTAssertEqual(steps.passwords.actions, [.newLogin, .importPasswords])
        XCTAssertEqual(steps.sentinel.status, .unknown)
    }

    func testSpanishIsWrittenNatively() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Get started"), "Primeros pasos")
        XCTAssertEqual(say("Save a password…"), "Guardar contraseña…")
        XCTAssertEqual(say("Import passwords…"), "Importar contraseñas…")
        XCTAssertEqual(say("Needs attention"), "Requiere atención")
        XCTAssertEqual(say("No sandbox issuer yet."), "Todavía no hay ningún emisor de sandboxes.")
        for key in ["Open logins", "Open MCP servers", "Open sandboxes", "Open credentials", "Needs Sentinel",
                    "Not available", "%lld logins in your vault.", "%lld MCP servers go through Sentinel.",
                    "%lld sandbox issuers have access to a credential.", "Your own klav-proxy, “%@”."] {
            XCTAssertNotEqual(say(key), "∅", key)
        }
    }
}
