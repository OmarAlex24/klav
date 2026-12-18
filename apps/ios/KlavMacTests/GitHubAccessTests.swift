import XCTest
@testable import Klav

/// «GitHub in sandboxes»: which profile Sentinel holds on exactly
/// `https://github.com` and which issuer, by ID, may use it, only from a
/// fresh read of a Sentinel nothing is wrong with. `api.github.com` is the
/// GitHub API's, look-alike hosts and names never count, and the check is
/// the configured permission, never a clone. Over made-up reads and the
/// sample engine: no klavd.
@MainActor
final class GitHubAccessTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    // MARK: Made-up reads

    private func row(_ profile: String?, _ upstream: String?, id: String = UUID().uuidString,
                     title: String = "Token") -> ProxyCredentialRowInfo {
        ProxyCredentialRowInfo(itemId: id, title: title, profile: profile, upstream: upstream)
    }

    private func issuer(_ id: String, _ name: String, _ profiles: [String], active: Bool = true,
                        paused: Bool = false, url: String = "tls://proxy.example:9443") -> ProxyIssuerRowInfo {
        ProxyIssuerRowInfo(agentId: id, name: name, profiles: profiles, url: url, maxTtlSecs: 3_600, maxLive: 2,
                           active: active, paused: paused)
    }

    private func proxy(_ credentials: [ProxyCredentialRowInfo], _ issuers: [ProxyIssuerRowInfo],
                       mode: CredentialProxyMode = .own, canShare: Bool = true,
                       hosted: HostedProxyInfo = SampleCloud.notUsed()) -> CredentialProxyInfo {
        CredentialProxyInfo(mode: mode, agentId: mode == .none ? nil : "a-proxy",
                            agentName: mode == .own ? "proxy-fly" : nil, pending: false, canShare: canShare,
                            credentials: credentials, issuers: issuers, hosted: hosted)
    }

    private let git = "https://github.com"
    private let api = "https://api.github.com"

    private func access(_ read: StartFact<CredentialProxyInfo>, fresh: Bool = true, quiet: Bool = false,
                        needYou: Bool = false, setupNeedsYou: Bool = false) -> GitHubAccess {
        StartGuide(StartFacts(vault: .read(StartVaultCount(logins: 1, items: 1)), proxy: read,
                              sandboxesNeedYou: needYou, setupNeedsYou: setupNeedsYou,
                              proxyFresh: fresh, proxyQuiet: quiet)).github
    }

    private func access(_ info: CredentialProxyInfo, fresh: Bool = true, quiet: Bool = false,
                        needYou: Bool = false) -> GitHubAccess {
        access(.read(info), fresh: fresh, quiet: quiet, needYou: needYou)
    }

    // MARK: Hosts

    func testOnlyExactlyGitHubsHostsCount() {
        for upstream in ["https://github.com", "https://GitHub.com", "https://github.com/", "https://github.com:443"] {
            XCTAssertEqual(GitHubHost(upstream: upstream), .git, upstream)
        }
        XCTAssertEqual(GitHubHost(upstream: "https://api.github.com"), .api)
        XCTAssertEqual(GitHubHost(upstream: "https://API.GITHUB.COM/"), .api)
        for lookalike in [nil, "", "github.com", "http://github.com", "https://github.com.", "https://github.com.example",
                          "https://notgithub.com", "https://gist.github.com", "https://github.com:8443",
                          "https://user@github.com", "https://github.com@evil.example", "https://github.com/acme/repo",
                          "https://github.com?x=1", "https://github.com#x", "https://xn--gthub-cta.com",
                          "https://github%2Ecom", "https://githubusercontent.com", "https://api.github.com.evil.example",
                          "wss://github.com", "https://uploads.github.com", "https://ｇithub.com",
                          "https://github.com:", "https://github.com:99999999999999999999"] as [String?] {
            XCTAssertNil(GitHubHost(upstream: lookalike), lookalike ?? "nil")
        }
    }

    // MARK: Profiles and issuers

    func testAGitHubNamedProfileOnAnotherHostIsNotGit() {
        let info = proxy([row("github", api), row("github-git", "https://github.com.example"),
                          row("git", "https://gitlab.com")],
                         [issuer("a-1", "t3code", ["github", "github-git", "git"])])
        let check = access(info)
        XCTAssertEqual(check.state, .noProfile, "names never make a profile GitHub's")
        XCTAssertTrue(check.git.isEmpty)
        XCTAssertEqual(check.api.map(\.profile), ["github"], "the GitHub API only")
        XCTAssertTrue(check.issuers.isEmpty, "an issuer with the API's profile has no Git access")
        XCTAssertEqual(check.step.actions, [.allowCredential])
        XCTAssertEqual(check.step.line, GitHubWords.noProfile)
        XCTAssertTrue(check.step.next?.contains("GitHub Git") == true)
    }

    func testIssuersMatchByTheProfileTheyHoldAndKeepTheirIDs() {
        let info = proxy([row("work-git", git, title: "GitHub (work)"), row("github", api)],
                         [issuer("a-paused", "t3code", ["work-git"], paused: true),
                          issuer("a-live", "t3code", ["northflank", "work-git", "github"]),
                          issuer("a-api", "github-runner", ["github"]),
                          issuer("a-none", "github", [])])
        let check = access(info)
        XCTAssertEqual(check.state, .configured)
        XCTAssertEqual(check.step.status, .done)
        XCTAssertEqual(check.step.tag, GitHubWords.configuredTag, "configured, never «Done» as if cloned")
        XCTAssertEqual(check.step.line, GitHubWords.configured(1))
        XCTAssertEqual(check.git, [GitHubAccess.Profile(profile: "work-git", title: "GitHub (work)")])
        XCTAssertEqual(check.issuers.map(\.agentId), ["a-live", "a-paused"],
                       "two issuers named alike stay two, by ID; the usable one first")
        XCTAssertEqual(check.issuers.map(\.profiles), [["work-git"], ["work-git"]], "only github.com profiles")
        XCTAssertEqual(check.issuers.map(\.standing), [.usable, .paused])
        XCTAssertFalse(check.issuers.contains { $0.agentId == "a-api" || $0.agentId == "a-none" },
                       "an issuer's name never grants it anything")
    }

    func testEachReasonAnIssuerCantUseIt() {
        func standing(_ issuer: ProxyIssuerRowInfo) -> GitHubAccess.Issuer.Standing? {
            access(proxy([row("gh", git)], [issuer])).issuers.first?.standing
        }
        XCTAssertEqual(standing(issuer("a", "x", ["gh"], active: false)), .inactive)
        XCTAssertEqual(standing(issuer("a", "x", ["gh"], active: false, paused: true)), .inactive)
        XCTAssertEqual(standing(issuer("a", "x", ["gh"], paused: true)), .paused)
        XCTAssertEqual(standing(issuer("a", "x", ["gh"], url: " ")), .noAddress)
        XCTAssertEqual(standing(issuer("a", "x", ["gh"])), .usable)

        let check = access(proxy([row("gh", git)], [issuer("a", "x", ["gh"], paused: true)]))
        XCTAssertEqual(check.state, .unusable)
        XCTAssertEqual(check.step.status, .attention)
        XCTAssertEqual(check.step.actions, [.openSetup])
    }

    func testMissingPiecesPointToTheirOwnScreens() {
        let noIssuer = access(proxy([row("gh", git)], []))
        XCTAssertEqual(noIssuer.state, .noIssuer)
        XCTAssertEqual(noIssuer.step.actions, [.openSetup])
        let notGranted = access(proxy([row("gh", git)], [issuer("a", "t3code", ["northflank"])]))
        XCTAssertEqual(notGranted.state, .notGranted)
        XCTAssertTrue(notGranted.step.actions.isEmpty, "«Allow…» on each issuer, in place, not the Credentials list")
        XCTAssertEqual(notGranted.candidates.map(\.agentId), ["a"])
        let noProfile = access(proxy([row(nil, git), row("", git)], [issuer("a", "t3code", [""])]))
        XCTAssertEqual(noProfile.state, .noProfile, "an unnamed profile can't be granted")
        XCTAssertEqual(noProfile.step.actions, [.allowCredential])
        let noSentinel = access(proxy([], [], mode: .none, canShare: false))
        XCTAssertEqual(noSentinel.state, .noSentinel)
        XCTAssertEqual(noSentinel.step.actions, [.setUpSentinel])
        for check in [noIssuer, notGranted, noProfile] {
            XCTAssertTrue(check.listsAccess)
            XCTAssertNotEqual(check.step.status, .done)
        }
    }

    // MARK: Choosing the issuer while none has a Git profile

    func testNotGrantedListsEveryIssuerByIDAndChoosesNone() {
        let info = proxy([row("work-git", git, title: "GitHub (work)"), row("acme-git", git), row("github", api)],
                         [issuer("a-paused", "t3code", ["northflank"], paused: true),
                          issuer("a-one", "t3code", ["github"]),
                          issuer("a-off", "ci", [], active: false),
                          issuer("a-two", "t3code", []),
                          issuer("a-nourl", "runner", [], url: "  "),
                          issuer("a-full", "full", ["p1", "p2", "p3", "p4", "p5", "p6"])])
        let check = access(info)
        XCTAssertEqual(check.state, .notGranted, "the API's profile gives no Git access")
        XCTAssertEqual(check.step.status, .next)
        XCTAssertEqual(check.step.next, GitHubWords.chooseIssuer)
        XCTAssertTrue(check.step.actions.isEmpty)
        XCTAssertTrue(check.issuers.isEmpty, "nobody is listed as holding a Git profile")
        XCTAssertEqual(check.git.map(\.profile), ["acme-git", "work-git"], "each Git profile, to choose exactly one")
        XCTAssertEqual(check.api.map(\.profile), ["github"], "the API's profile is never offered for Git")
        XCTAssertEqual(check.proxyId, "a-proxy")
        XCTAssertEqual(check.candidates.map(\.agentId), ["a-one", "a-two", "a-paused", "a-off", "a-nourl", "a-full"],
                       "namesakes stay two by ID; those that can take one first, in the proxy's order")
        XCTAssertEqual(check.candidates.map(\.choice), [.available, .available, .paused, .unavailable, .noAddress, .atLimit])
        XCTAssertEqual(check.candidates.filter(\.canAllow).map(\.agentId), ["a-one", "a-two"],
                       "paused, inactive, without an address or full: opened, never allowed implicitly")
        XCTAssertEqual(GitHubWords.candidate(.paused), GitHubWords.standing(.paused))
        XCTAssertEqual(GitHubWords.candidate(.noAddress), GitHubWords.standing(.noAddress))
        XCTAssertEqual(GitHubWords.candidate(.unavailable), GitHubWords.standing(.inactive))
        XCTAssertNil(GitHubWords.candidate(.available))
        XCTAssertEqual(GitHubWords.profile(check.git[1]), "work-git (“GitHub (work)”)")

        let stuck = access(proxy([row("gh", git)], [issuer("a", "t3code", [], paused: true)]))
        XCTAssertEqual(stuck.state, .notGranted)
        XCTAssertEqual(stuck.step.next, GitHubWords.unusableNext, "nobody can take it: open the issuer")
        XCTAssertTrue(stuck.step.actions.isEmpty)
    }

    func testOnlyNotGrantedOffersCandidates() {
        let granted = access(proxy([row("gh", git)], [issuer("a", "t3code", ["gh"]), issuer("b", "t3code", [])]))
        XCTAssertEqual(granted.state, .configured)
        XCTAssertTrue(granted.candidates.isEmpty, "a configured permission isn't offered again here")
        let unusable = access(proxy([row("gh", git)], [issuer("a", "t3code", ["gh"], paused: true)]))
        XCTAssertTrue(unusable.candidates.isEmpty)
        let failed = access(.failed("offline"))
        XCTAssertTrue(failed.candidates.isEmpty)
        XCTAssertNil(failed.proxyId)
        let stale = access(proxy([row("gh", git)], [issuer("a", "t3code", [])]), fresh: false)
        XCTAssertEqual(stale.state, .stale)
        XCTAssertTrue(stale.candidates.isEmpty, "a stale read offers nobody")
        let alerts = access(proxy([row("gh", git)], [issuer("a", "t3code", [])]), needYou: true)
        XCTAssertTrue(alerts.candidates.isEmpty)
    }

    // MARK: What counts as known

    func testOnlyAFreshReadOfAWorkingSentinelListsAnyone() {
        let good = proxy([row("gh", git)], [issuer("a", "t3code", ["gh"])])
        XCTAssertEqual(access(good).state, .configured)

        let reading = access(.reading)
        XCTAssertEqual(reading.state, .checking)
        let failed = access(.failed("offline"))
        XCTAssertEqual(failed.state, .unknown)
        XCTAssertEqual(failed.step.problem, "offline")
        XCTAssertEqual(failed.step.actions, [.checkSentinel, .openSetup])
        let stale = access(good, fresh: false)
        XCTAssertEqual(stale.state, .stale)
        XCTAssertEqual(stale.step.actions, [.checkSentinel], "the existing refresh, nothing new")
        let quiet = access(good, quiet: true)
        XCTAssertEqual(quiet.state, .disconnected)
        let alerts = access(good, needYou: true)
        XCTAssertEqual(alerts.state, .attention)
        XCTAssertEqual(alerts.step.actions, [.openSandboxes])
        let unreachable = access(proxy([row("gh", git)], [issuer("a", "t3code", ["gh"])], mode: .klav,
                                       canShare: false, hosted: SampleCloud.failing(.unreachable, reason: nil)))
        XCTAssertEqual(unreachable.state, .disconnected)
        let unverified = access(proxy([row("gh", git)], [issuer("a", "t3code", ["gh"])], mode: .klav,
                                      canShare: false, hosted: SampleCloud.failing(.unverified, reason: nil)))
        XCTAssertEqual(unverified.state, .attention)
        let cantTake = access(proxy([row("gh", git)], [issuer("a", "t3code", ["gh"])], canShare: false))
        XCTAssertEqual(cantTake.state, .attention)
        XCTAssertEqual(cantTake.step.actions, [.openSetup])

        for check in [reading, failed, stale, quiet, alerts, unreachable, unverified, cantTake] {
            XCTAssertFalse(check.listsAccess, "\(check.state)")
            XCTAssertTrue(check.git.isEmpty && check.api.isEmpty && check.issuers.isEmpty, "\(check.state)")
            XCTAssertNotEqual(check.step.status, .done, "\(check.state)")
        }
    }

    func testFreshnessFollowsTheCache() {
        var cache = PaneCache<CredentialProxyInfo>()
        let start = Date()
        cache.land(proxy([row("gh", git)], []), mark: cache.mark, at: start)
        XCTAssertTrue(cache.isFresh(maxAge: PaneRead.credentialProxy.maxAge, now: start.addingTimeInterval(10)))
        XCTAssertFalse(cache.isFresh(maxAge: PaneRead.credentialProxy.maxAge,
                                     now: start.addingTimeInterval(PaneRead.credentialProxy.maxAge + 1)),
                       "an old read is stale, so the check asks to check again")
        cache.invalidate()
        XCTAssertFalse(cache.isFresh(maxAge: PaneRead.credentialProxy.maxAge, now: start))
    }

    func testTheCheckNeverSaysItCloned() {
        for line in [GitHubWords.configured(1), GitHubWords.configured(3), GitHubWords.configuredTag] {
            for claim in ["clone", "verified", "works"] {
                XCTAssertFalse(line.lowercased().contains(claim), line)
            }
        }
        XCTAssertTrue(GitHubWords.checkout.contains("orchestrator"))
        for line in [GitHubWords.about, GitHubWords.noProfile, GitHubWords.profileNext, GitHubWords.notGranted,
                     GitHubWords.checkout, GitHubWords.unusable] {
            XCTAssertFalse(line.contains("https://"), "hosts, never URLs: \(line)")
        }
    }

    func testTheSandboxesPaneDoesntOfferItself() {
        let check = access(proxy([row("gh", git)], [issuer("a", "t3code", ["gh"])]))
        XCTAssertTrue(check.step.actions.isEmpty, "the Sandboxes step already opens this pane")
        XCTAssertTrue(access(.read(proxy([], [])), needYou: true).step.without(.sandboxes).actions.isEmpty)
        XCTAssertEqual(access(.failed(nil)).step.without(.sandboxes).actions, [.checkSentinel, .openSetup])
    }

    // MARK: Over the sample engine

    private func unlocked(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked && model.vaultCurrent }
        return model
    }

    private func engine(github: String?) -> SampleEngine {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "", github: github)
        engine.sandboxScenario = "empty"
        return engine
    }

    func testPausingSandboxesHidesPreviouslyUsableIssuersUntilTheyResume() async throws {
        let sample = engine(github: "granted")
        let model = try await unlocked(sample)
        await model.loadCredentialProxy()
        await model.loadSandboxes(maxAge: 0)
        XCTAssertEqual(model.startGuide.github.state, .configured)

        sample.setSandboxes(SandboxSamples.list("paused", now: model.nowMs))
        await model.loadSandboxes(maxAge: 0)
        XCTAssertEqual(model.sandboxBoard?.paused, true)
        XCTAssertEqual(model.startGuide.github.state, .attention)
        XCTAssertTrue(model.startGuide.github.issuers.isEmpty)
        XCTAssertEqual(model.startGuide.sandboxes.status, .attention)

        sample.setSandboxes(SandboxSamples.list("empty", now: model.nowMs))
        await model.loadSandboxes(maxAge: 0)
        XCTAssertEqual(model.startGuide.github.state, .configured)
    }

    func testFailedSandboxReadHidesPermissionsUntilTheListRecovers() async throws {
        let sample = engine(github: "granted")
        let model = try await unlocked(sample)
        await model.loadCredentialProxy()
        await model.loadSandboxes(maxAge: 0)
        XCTAssertEqual(model.startGuide.github.state, .configured)
        sample.sandboxListFails = KlavError.Network(message: "offline")
        await model.loadSandboxes(maxAge: 0)
        XCTAssertFalse(model.startGuide.github.listsAccess)
        sample.sandboxListFails = nil
        await model.loadSandboxes(maxAge: 0)
        XCTAssertEqual(model.startGuide.github.state, .configured)
        XCTAssertTrue(sample.proxyGrantCalls.isEmpty)
        XCTAssertTrue(sample.issuerAddCalls.isEmpty)
    }

    func testTheSampleRendersBothCasesAndLockForgetsThem() async throws {
        let sample = engine(github: "granted")
        let model = try await unlocked(sample)
        await model.loadCredentialProxy()
        await model.loadSandboxes(maxAge: 0)
        var check = model.startGuide.github
        XCTAssertEqual(check.state, .configured)
        XCTAssertEqual(check.git.map(\.profile), ["github-git"])
        XCTAssertEqual(check.api.map(\.profile), ["github"])
        XCTAssertEqual(check.issuers.map(\.agentId), [SandboxSamples.t3code, SandboxSamples.runner])
        XCTAssertEqual(Set(check.issuers.map(\.name)), ["t3code"], "the namesakes the ID tells apart")

        // An issuer the check lists opens its page; another doesn't.
        model.section = .start
        model.openGitHubIssuer("a-unknown")
        XCTAssertEqual(model.section, .start)
        model.openGitHubIssuer(SandboxSamples.runner)
        XCTAssertEqual(model.section, .agents)
        XCTAssertEqual(model.openAgent, SandboxSamples.runner)
        let selected = try XCTUnwrap(sample.devAgents().first { $0.agent.id == model.openAgent })
        XCTAssertEqual(selected.role, .sandboxIssuer)
        XCTAssertEqual(try sample.grantEditor(id: selected.agent.id).readOnly, .issuer)

        model.lock()
        try await settle { model.phase == .locked }
        check = model.startGuide.github
        XCTAssertEqual(check.state, .checking, "locking forgets the read")
        XCTAssertTrue(check.issuers.isEmpty)
        model.section = .start
        model.openGitHubIssuer(SandboxSamples.t3code)
        XCTAssertEqual(model.section, .start, "nothing opens while locked")

        let missing = try await unlocked(engine(github: "api"))
        await missing.loadCredentialProxy()
        await missing.loadSandboxes(maxAge: 0)
        XCTAssertEqual(missing.startGuide.github.state, .noProfile)
        XCTAssertEqual(missing.startGuide.github.api.map(\.profile), ["github"])
    }

    /// `-KlavSampleGitHub ungranted`: «Allow…» opens only the issuer's
    /// own sheet with exactly the chosen github.com profile, and only from
    /// a fresh read of the same proxy; nothing is granted until the person
    /// reviews and confirms there.
    func testAllowOpensTheIssuersOwnSheetWithTheChosenProfileOnly() async throws {
        let sample = engine(github: "ungranted")
        let model = try await unlocked(sample)
        await model.loadCredentialProxy()
        await model.loadSandboxes(maxAge: 0)
        let check = model.startGuide.github
        XCTAssertEqual(check.state, .notGranted)
        XCTAssertEqual(check.git.map(\.profile), ["github-acme", "github-git"])
        XCTAssertEqual(check.api.map(\.profile), ["github"])
        XCTAssertEqual(check.candidates.map(\.agentId), [SandboxSamples.t3code, SandboxSamples.runner, SandboxSamples.writer])
        XCTAssertEqual(check.candidates.map(\.name), ["t3code", "t3code", "ci-runner"])
        XCTAssertEqual(check.candidates.map(\.canAllow), [true, true, false])
        let proxyId = try XCTUnwrap(check.proxyId)
        model.section = .start

        // Never the API's profile, a paused issuer, another proxy or an
        // issuer the read doesn't list.
        model.allowGitHubProfile("github", issuer: SandboxSamples.t3code, proxy: proxyId)
        model.allowGitHubProfile("github-git", issuer: SandboxSamples.writer, proxy: proxyId)
        model.allowGitHubProfile("github-git", issuer: SandboxSamples.t3code, proxy: "another-proxy")
        model.allowGitHubProfile("github-git", issuer: "a-unknown", proxy: proxyId)
        model.allowGitHubProfile("northflank", issuer: SandboxSamples.t3code, proxy: proxyId)
        XCTAssertNil(model.managingIssuer)

        // The namesake by its ID, with the profile the person chose.
        model.allowGitHubProfile("github-acme", issuer: SandboxSamples.runner, proxy: proxyId)
        XCTAssertEqual(model.managingIssuer, IssuerProfilesRequest(agentId: SandboxSamples.runner, adding: "github-acme"))
        XCTAssertTrue(model.sheetOpen)
        let plan = IssuerSheetPlan(proxy: model.credentialProxy, agentId: SandboxSamples.runner,
                                   wasIssuer: true, formerProxy: nil)
        guard case .manage(let row, _) = plan else {
            return XCTFail("the issuer's own «Manage sandbox profiles»")
        }
        var draft = IssuerDraft(row: row)
        draft.toggle("github-acme")
        XCTAssertEqual(draft.profiles, ["maple", "github-acme"], "its profiles kept, the chosen one added")
        model.allowGitHubProfile("github-git", issuer: SandboxSamples.t3code, proxy: proxyId)
        XCTAssertEqual(model.managingIssuer?.agentId, SandboxSamples.runner, "never over another sheet")
        XCTAssertTrue(sample.issuerAddCalls.isEmpty, "opening the sheet signs nothing")
        XCTAssertTrue(sample.proxyGrantCalls.isEmpty)
        XCTAssertEqual(model.section, .start)
        model.managingIssuer = nil

        // A read that isn't current offers nothing.
        model.credentialProxyCache.invalidate()
        model.allowGitHubProfile("github-git", issuer: SandboxSamples.t3code, proxy: proxyId)
        XCTAssertNil(model.managingIssuer)

        // The paused one opens its page in Agents instead.
        await model.loadCredentialProxy()
        model.openGitHubIssuer(SandboxSamples.writer)
        XCTAssertEqual(model.section, .agents)
        XCTAssertEqual(model.openAgent, SandboxSamples.writer)
        model.openAgent = nil
        model.section = .start

        // Confirmed in the sheet (preview, then presence), the check reads
        // the grant again and the offer goes.
        let spec = try XCTUnwrap(draft.spec())
        let preview = try sample.proxyIssuerPreview(agent: SandboxSamples.runner, spec: spec)
        _ = try sample.proxyIssuerAddWithPassword(
            agent: SandboxSamples.runner, spec: spec, proxyBaseVersion: preview.proxyBaseVersion,
            issuerBaseVersion: preview.issuerBaseVersion, shownIssuer: preview.issuerId, shownProxy: preview.proxyId,
            everyDeviceUpdated: false, shownWords: nil, password: "sample")
        await model.loadCloudProxy()
        XCTAssertEqual(model.startGuide.github.state, .configured)
        XCTAssertEqual(model.startGuide.github.issuers.map(\.agentId), [SandboxSamples.runner])
        XCTAssertTrue(model.startGuide.github.candidates.isEmpty)
        model.allowGitHubProfile("github-git", issuer: SandboxSamples.t3code, proxy: proxyId)
        XCTAssertNil(model.managingIssuer, "the data changed: nothing opens from the old offer")
    }

    func testLockClosesTheIssuerSheetAndOffersNothing() async throws {
        let sample = engine(github: "ungranted")
        let model = try await unlocked(sample)
        await model.loadCredentialProxy()
        await model.loadSandboxes(maxAge: 0)
        let proxyId = try XCTUnwrap(model.startGuide.github.proxyId)
        model.allowGitHubProfile("github-git", issuer: SandboxSamples.t3code, proxy: proxyId)
        XCTAssertNotNil(model.managingIssuer)

        model.lock()
        try await settle { model.phase == .locked }
        XCTAssertNil(model.managingIssuer, "locking closes the sheet")
        XCTAssertTrue(model.startGuide.github.candidates.isEmpty)
        model.allowGitHubProfile("github-git", issuer: SandboxSamples.t3code, proxy: proxyId)
        XCTAssertNil(model.managingIssuer)
        XCTAssertTrue(sample.issuerAddCalls.isEmpty)
    }

    func testAFailedReadThenARetryRecovers() async throws {
        let sample = engine(github: "granted")
        sample.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        sample.sampleProxy.cloud = [SampleCredentialProxy.githubGit]
        let model = try await unlocked(sample)
        await model.loadCredentialProxy()
        XCTAssertEqual(model.startGuide.github.state, .configured)

        sample.cloudProxyInfo = SampleCloud.failing(.unreachable, reason: nil)
        await model.loadCloudProxy()
        XCTAssertEqual(model.startGuide.github.state, .disconnected)
        XCTAssertFalse(model.startGuide.github.listsAccess)

        sample.cloudProxyInfo = SampleCloud.verified(agent: "6f1c")
        model.runStart(.checkSentinel)
        try await settle { model.startGuide.github.state == .configured }
        XCTAssertFalse(model.sheetOpen, "checking again opens nothing")
    }

    func testSpanishIsWrittenNatively() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("GitHub in sandboxes"), "GitHub en sandboxes")
        XCTAssertEqual(say("GitHub API only"), "Solo la API de GitHub")
        XCTAssertEqual(say("Git over HTTPS"), "Git por HTTPS")
        XCTAssertEqual(say("To clone over HTTPS, choose “GitHub Git” for github.com."),
                       "Para clonar por HTTPS desde github.com, elige «Git en GitHub».")
        XCTAssertEqual(say("Configured"), "Configurado")
        for key in ["%lld sandbox issuers may use a github.com profile.", "Open issuer %@, %@", "May use it",
                    "Not active", "No address", "No Git profile for github.com yet.", "Allow…",
                    "Allow a Git profile for issuer %@, %@",
                    "Choose the issuer and the Git profile its sandboxes may use. You review the change before it’s signed."] {
            XCTAssertNotEqual(say(key), "∅", key)
        }
    }
}
