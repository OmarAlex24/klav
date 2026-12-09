import AppKit
import SwiftUI
import XCTest
@testable import Klav

/// The panes' reads kept on the model (docs/macos.md §14): a pane that
/// opens again paints what was read and asks `klavd` nothing while it is
/// fresh; callers that come while a read runs wait for it; a change here or
/// a new revision reads again under what is shown; the reads after an
/// unlock warm Sentinel; and locking, signing out, the account's deletion
/// or another account forget them all. Over the sample engine, which counts
/// each read that reaches it, with «Show developer & agent sections» read
/// from defaults of the test's own, never the app's.
@MainActor
final class PaneReadsTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    private func sampleEngine(locked: Bool = false) -> SampleEngine {
        SampleEngine(locked: locked, touchID: true, signedOut: false, deletion: "")
    }

    /// A model over `engine`, with the switch off unless `developerMode`.
    private func makeModel(_ engine: SampleEngine, developerMode: Bool = false) -> MacModel {
        let suite = "dev.klav.tests.panes.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.set(developerMode, forKey: DeveloperMode.key)
        addTeardownBlock { UserDefaults().removePersistentDomain(forName: suite) }
        let model = MacModel.sample(engine)
        model.developerModeDefaults = defaults
        return model
    }

    /// Unlocked, without the prefetch: these tests count reads by hand.
    private func unlocked(_ engine: SampleEngine) async throws -> MacModel {
        let model = makeModel(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        model.prefetch?.cancel()
        return model
    }

    /// Every read that reaches the engine, once.
    private func warm(_ model: MacModel) async {
        await model.loadAgents()
        await model.loadMcpServers()
        await model.loadActivity()
        await model.loadHealth()
        await model.loadCredentialProxy()
    }

    private func load(_ read: PaneRead, _ model: MacModel, force: Bool = false) async {
        switch read {
        case .agents: await model.loadAgents(force: force)
        case .mcpServers: await model.loadMcpServers(force: force)
        case .activity: await model.loadActivity(force: force)
        case .health: await model.loadHealth(force: force)
        case .credentialProxy: await model.loadCredentialProxy(force: force)
        case .clients: XCTFail("`klav client list` runs the bundle's klav, not the engine")
        }
    }

    private static let engineReads: [PaneRead] = [.agents, .mcpServers, .activity, .health, .credentialProxy]

    /// Nothing of any pane's read is left, nor a read or the prefetch that
    /// could still land one.
    private func assertForgotten(_ model: MacModel, _ when: String, line: UInt = #line) {
        XCTAssertNil(model.agentsCache.value, when, line: line)
        XCTAssertNil(model.mcpServersCache.value, when, line: line)
        XCTAssertNil(model.clientsCache.value, when, line: line)
        XCTAssertNil(model.activityCache.value, when, line: line)
        XCTAssertNil(model.healthCache.value, when, line: line)
        XCTAssertNil(model.credentialProxyCache.value, when, line: line)
        XCTAssertNil(model.credentialProxy, when, line: line)
        XCTAssertNil(model.cloudProxy, when, line: line)
        XCTAssertNil(model.cloudProxyProblem, when, line: line)
        XCTAssertTrue(model.cloudProxyNotes.isEmpty, when, line: line)
        XCTAssertNil(model.mcpServersCache.problem, when, line: line)
        XCTAssertNil(model.agentsCache.fetchedAt, when, line: line)
        XCTAssertFalse(model.holdsPaneReads, when, line: line)
        XCTAssertTrue(model.paneReads.isEmpty, when, line: line)
        XCTAssertTrue(model.deferredExpiries.isEmpty, when, line: line)
        XCTAssertNil(model.prefetch, when, line: line)
        XCTAssertNil(model.agentsFingerprint, when, line: line)
        XCTAssertFalse(model.topologyReady, when, line: line)
        XCTAssertTrue(model.topologyClients.isEmpty, when, line: line)
    }

    // MARK: Fresh reads

    /// Coming back to a pane, or a new generation (a sync), asks `klavd`
    /// nothing while the read is younger than its age; older, it is read
    /// again.
    func testAFreshReadAnswersWithoutKlavd() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        for read in Self.engineReads { XCTAssertEqual(engine.reads(read), 1, "\(read)") }
        let agents = try XCTUnwrap(model.agentsCache.value).agents.map(\.agent.id)
        XCTAssertFalse(agents.isEmpty)
        XCTAssertNotNil(model.agentsCache.fetchedAt)
        XCTAssertNotNil(model.cloudProxy, "Klav Cloud's row comes with the proxy's read")

        model.refresh()
        try await Task.sleep(for: .milliseconds(100))
        for _ in 0..<3 { await warm(model) }
        await model.loadCredentialProxy(ifMissing: true)
        for read in Self.engineReads { XCTAssertEqual(engine.reads(read), 1, "\(read): fresh, kept") }

        await model.loadAgents(maxAge: 0)
        XCTAssertEqual(engine.reads(.agents), 2, "older than its age: read again")
        XCTAssertEqual(model.agentsCache.value?.agents.map(\.agent.id), agents)
    }

    /// A pane in a window, as opening its tab shows it.
    private func host(_ pane: AnyView, _ model: MacModel) -> NSWindow {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 700),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: pane.environmentObject(model))
        return window
    }

    /// Shows each pane in a window for a moment.
    private func showPanes(_ model: MacModel) async throws {
        let panes: [AnyView] = [AnyView(ActivityPane()), AnyView(HealthPane()), AnyView(SentinelCredentialsPane())]
        for pane in panes {
            let window = host(pane, model)
            try await Task.sleep(for: .milliseconds(250))
            window.close()
        }
    }

    /// The panes paint from the model at once, and their own reads ask
    /// `klavd` nothing while the kept ones are fresh: no spinner, no call.
    /// Stale, the same panes read again, once each.
    func testAPaneThatOpensAgainPaintsWhatWasRead() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        try await showPanes(model)
        for read in Self.engineReads { XCTAssertEqual(engine.reads(read), 1, "\(read): fresh, kept") }
        XCTAssertNotNil(model.activityCache.value)
        XCTAssertNotNil(model.healthCache.value)

        model.invalidate([.activity, .health, .credentialProxy])
        try await showPanes(model)
        XCTAssertEqual(engine.reads(.activity), 2, "the pane's own read, under what it showed")
        XCTAssertEqual(engine.reads(.health), 2)
        XCTAssertEqual(engine.reads(.credentialProxy), 2)
        XCTAssertEqual(engine.reads(.agents), 1)
    }

    // MARK: Reads in flight

    /// Callers that come while a read runs wait for it: one call to
    /// `klavd`, whichever pane, the map or the prefetch asked.
    func testConcurrentReadsAskKlavdOnce() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        for read in [PaneRead.agents, .mcpServers, .credentialProxy] {
            let gate = Gate()
            model.paneReadHolds[read] = { await gate.wait() }
            let first = Task { await self.load(read, model) }
            try await settle { gate.waiting }
            XCTAssertEqual(engine.reads(read), 1, "\(read)")
            let others = (0..<4).map { _ in Task { await self.load(read, model) } }
            try await Task.sleep(for: .milliseconds(100))
            XCTAssertNotNil(model.paneReads[read], "\(read): still in flight")
            gate.open()
            await first.value
            for other in others { await other.value }
            XCTAssertEqual(engine.reads(read), 1, "\(read): the others waited for it")
            XCTAssertNil(model.paneReads[read])
        }
        XCTAssertNotNil(model.agentsCache.value)
        XCTAssertNotNil(model.mcpServersCache.value)
        XCTAssertNotNil(model.credentialProxy)
    }

    /// A read that started before a change doesn't answer for it: the
    /// caller after the change waits for it, then reads once more.
    func testAReadFromBeforeAChangeIsReadAgain() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        let gate = Gate()
        model.paneReadHolds[.mcpServers] = { await gate.wait() }
        let early = Task { await model.loadMcpServers() }
        try await settle { gate.waiting }
        let after = Task { await model.loadMcpServers(force: true) }
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(engine.reads(.mcpServers), 1, "it waits for the read in flight")
        gate.open()
        await early.value
        await after.value
        XCTAssertEqual(engine.reads(.mcpServers), 2, "then one read that starts after the change")
        XCTAssertTrue(model.mcpServersCache.current)
    }

    // MARK: Changes

    /// A change here makes what it may have moved stale: the panes on
    /// screen read again (their key moves), showing what they had meanwhile.
    /// The proxy's status (the proxy and the MCP servers; with Klav Cloud,
    /// an attestation each) isn't among them: an edit reads neither again,
    /// an action on the proxy does.
    func testAChangeReadsAgainUnderWhatIsShown() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        let agents = try XCTUnwrap(model.agentsCache.value).agents.map(\.agent.id)
        let keys = PaneRead.allCases.map { model.paneReadKey($0) }

        model.changed()
        for (read, key) in zip(PaneRead.allCases, keys) {
            if PaneRead.afterChange.contains(read) {
                XCTAssertNotEqual(model.paneReadKey(read), key, "\(read): the pane on screen reads again")
            }
        }
        XCTAssertFalse(model.agentsCache.isFresh(maxAge: PaneRead.agents.maxAge))
        XCTAssertFalse(model.healthCache.current)
        XCTAssertTrue(model.credentialProxyCache.isFresh(maxAge: PaneRead.credentialProxy.maxAge))
        XCTAssertTrue(model.mcpServersCache.isFresh(maxAge: PaneRead.mcpServers.maxAge))
        XCTAssertEqual(model.agentsCache.value?.agents.map(\.agent.id), agents, "stale, still shown")

        let gate = Gate()
        model.paneReadHolds[.agents] = { await gate.wait() }
        let reading = Task { await model.loadAgents() }
        try await settle { gate.waiting }
        XCTAssertEqual(engine.reads(.agents), 2)
        XCTAssertEqual(model.agentsCache.value?.agents.map(\.agent.id), agents, "the last list stays while it reads")
        XCTAssertNil(model.agentsCache.problem)
        gate.open()
        await reading.value
        XCTAssertTrue(model.agentsCache.isFresh(maxAge: PaneRead.agents.maxAge))

        for read in PaneRead.allCases where read != .clients { await load(read, model) }
        for read in PaneRead.afterChange { XCTAssertEqual(engine.reads(read), 2, "\(read)") }
        for read in PaneRead.proxyStatus { XCTAssertEqual(engine.reads(read), 1, "\(read): an edit doesn't read it") }
        await model.loadCloudProxy()
        await model.loadMcpServers()
        XCTAssertEqual(engine.reads(.credentialProxy), 2, "an action on the proxy reads it now")
        XCTAssertEqual(engine.reads(.mcpServers), 2, "and the MCP servers, from the same status")
    }

    /// A new revision (a change from the CLI or another device) reloads the
    /// panes on screen: Activity at once, and the proxy's status, which was
    /// still fresh, once its age is up, never left as it was.
    func testANewRevisionReloadsThePanesOnScreen() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        // The proxy's status, read a moment before its age is up.
        let old = Date().addingTimeInterval(1.5 - PaneRead.credentialProxy.maxAge)
        let proxy = try XCTUnwrap(model.credentialProxy)
        let mcp = try XCTUnwrap(model.mcpServersCache.value)
        model.credentialProxyCache.land(proxy, mark: model.credentialProxyCache.mark, at: old)
        model.mcpServersCache.land(mcp, mark: model.mcpServersCache.mark, at: old)

        let windows = [host(AnyView(ActivityPane()), model), host(AnyView(SentinelCredentialsPane()), model)]
        defer { windows.forEach { $0.close() } }
        try await Task.sleep(for: .milliseconds(250))
        XCTAssertEqual(engine.reads(.activity), 1, "fresh: the panes ask nothing")
        XCTAssertEqual(engine.reads(.credentialProxy), 1)

        engine.bumpRevision()
        model.refresh()
        try await settle { engine.reads(.activity) == 2 }
        XCTAssertFalse(model.agentsCache.current, "stale at once")
        XCTAssertFalse(model.healthCache.current)
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "the proxy's status waits for its age")
        XCTAssertNotNil(model.deferredExpiries[.credentialProxy])
        XCTAssertNotNil(model.deferredExpiries[.mcpServers])

        try await settle { engine.reads(.credentialProxy) == 2 }
        // The MCP servers, from the same status, go stale too.
        try await settle { !model.mcpServersCache.current && model.deferredExpiries.isEmpty }
    }

    /// A new revision while the proxy's status is being read: the read
    /// lands and stands (its attestation isn't thrown away), and goes stale
    /// when its age is up, like any other.
    func testARevisionDuringAReadOfTheProxyLetsItLand() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        let gate = Gate()
        model.paneReadHolds[.credentialProxy] = { await gate.wait() }
        let reading = Task { await model.loadCredentialProxy() }
        try await settle { gate.waiting }
        model.revisionMoved()
        XCTAssertNotNil(model.deferredExpiries[.credentialProxy], "it expires after it lands")
        gate.open()
        await reading.value
        XCTAssertNotNil(model.credentialProxy)
        XCTAssertTrue(model.credentialProxyCache.current, "not thrown away")
        await model.loadCredentialProxy()
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "no second attestation")
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertNotNil(model.deferredExpiries[.credentialProxy], "waiting for its age")
        XCTAssertTrue(model.credentialProxyCache.current)
    }

    /// When the proxy's status reaches its age after a revision, a read
    /// that started since answers for the change: the expiry leaves it.
    func testAnExpiryLeavesAReadThatStartedSince() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await model.loadCredentialProxy()
        let proxy = try XCTUnwrap(model.credentialProxy)
        model.credentialProxyCache.land(proxy, mark: model.credentialProxyCache.mark,
                                        at: Date().addingTimeInterval(0.4 - PaneRead.credentialProxy.maxAge))
        model.revisionMoved()
        XCTAssertNotNil(model.deferredExpiries[.credentialProxy])

        let gate = Gate()
        model.paneReadHolds[.credentialProxy] = { await gate.wait() }
        let reading = Task { await model.loadCredentialProxy(maxAge: 0) }
        try await settle { gate.waiting }
        // Its age comes while that read is in flight.
        try await settle { model.deferredExpiries[.credentialProxy] == nil }
        gate.open()
        await reading.value
        XCTAssertTrue(model.credentialProxyCache.current, "the read that started since stands")
        XCTAssertEqual(engine.reads(.credentialProxy), 2)
    }

    /// Two actions on the proxy back to back, each reading it now: neither
    /// returns while what is shown is from before them. The first one's
    /// read is stale for the second, so it waits for the second one's.
    func testBackToBackActionsNeverReturnWhatWasBefore() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await model.loadCredentialProxy()
        XCTAssertFalse(model.credentialProxy?.issuers.isEmpty ?? true)

        engine.sampleIssuers = []   // what the actions changed, in klavd
        let gate = Gate()
        model.paneReadHolds[.credentialProxy] = { await gate.wait() }
        let first = Task { await model.loadCloudProxy() }
        try await settle { gate.waiting }
        let second = Task { await model.loadCloudProxy() }
        try await Task.sleep(for: .milliseconds(100))
        gate.open()

        await first.value
        XCTAssertEqual(model.credentialProxy?.issuers.count, 0, "the first returns with what klavd says now")
        XCTAssertTrue(model.credentialProxyCache.current)
        await second.value
        XCTAssertEqual(model.credentialProxy?.issuers.count, 0)
        XCTAssertTrue(model.credentialProxyCache.current)
        XCTAssertEqual(engine.reads(.credentialProxy), 3, "the second needs a read that started after it")
    }

    /// The requests' list says the account's agents changed (another
    /// device denied one): Agents and the proxy's status are stale. The
    /// same list again changes nothing.
    func testAnAgentChangeMakesTheProxyStale() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        try await settle { model.agentsFingerprint != nil && !model.registrations.isEmpty }
        await model.loadAgents()
        await model.loadCredentialProxy()
        await model.loadMcpServers()
        model.loadRequests()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertTrue(model.credentialProxyCache.current, "the same agents: nothing stale")

        let pending = try XCTUnwrap(model.registrations.first)
        _ = try await model.run { try $0.denyAgent(id: pending.id) }
        model.loadRequests()
        try await settle { !model.credentialProxyCache.current }
        XCTAssertFalse(model.agentsCache.current)
        XCTAssertFalse(model.mcpServersCache.current)
        await model.loadCredentialProxy()
        await model.loadAgents()
        XCTAssertEqual(engine.reads(.credentialProxy), 2)
        XCTAssertEqual(engine.reads(.agents), 2)
        XCTAssertEqual(model.agentsCache.value?.agents.first { $0.agent.id == pending.id }?.agent.status, "denied")
    }

    // MARK: Forgetting

    /// Locking forgets every pane's read at once, before `klavd` answers,
    /// and after; the sandboxes' list stays for the menu bar's theft
    /// signals (ADR 0036 E4).
    func testLockingForgetsEveryRead() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        await model.loadSandboxes(maxAge: 0)
        model.cloudProxyNotes = ["a note"]
        model.topologyReady = true
        model.revisionMoved()
        XCTAssertFalse(model.deferredExpiries.isEmpty, "the proxy's status waits for its age")
        XCTAssertTrue(model.holdsPaneReads)

        model.lock()
        assertForgotten(model, "at once")
        try await settle { model.phase == .locked }
        assertForgotten(model, "once locked")
        XCTAssertNotNil(model.sandboxList, "theft signals stay in the menu bar while locked")

        // Nothing reads while locked.
        await warm(model)
        for read in Self.engineReads { XCTAssertEqual(engine.reads(read), 1, "\(read)") }
        assertForgotten(model, "a read asked while locked")
    }

    /// Signing out forgets them too, with the sandboxes' list.
    func testSigningOutForgetsEveryRead() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        await model.loadSandboxes(maxAge: 0)
        try engine.deleteThisCopy(discardUnsent: true)
        model.refresh()
        try await settle { model.phase == .signedOut }
        assertForgotten(model, "signed out")
        XCTAssertNil(model.sandboxList)
    }

    /// Klav locked elsewhere (the CLI, the menu bar of another app, idle):
    /// the next poll forgets every read, as `lock()` does.
    func testLockedElsewhereForgetsEveryRead() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        await model.loadSandboxes(maxAge: 0)
        try engine.lock()
        model.refresh()
        try await settle { model.phase == .locked }
        assertForgotten(model, "locked elsewhere")
        XCTAssertNotNil(model.sandboxList, "theft signals stay in the menu bar while locked")
    }

    /// The account deleted: every read goes, and one in flight never lands.
    func testTheAccountDeletedForgetsEveryRead() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        let gate = Gate()
        model.paneReadHolds[.agents] = { await gate.wait() }
        let reading = Task { await model.loadAgents(force: true) }
        try await settle { gate.waiting }

        engine.finishDeletion()
        model.refresh()
        try await settle { model.accountDeleted }
        assertForgotten(model, "deleted")
        gate.open()
        await reading.value
        assertForgotten(model, "the read landed after the deletion")
        await warm(model)
        XCTAssertEqual(engine.reads(.agents), 2, "nothing reads after it")
        assertForgotten(model, "a read asked after the deletion")
    }

    /// Another account between two polls (signed out and in again): nothing
    /// of the last one stays, and the new one starts as after an unlock.
    func testAnotherAccountForgetsTheLastOne() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        await warm(model)
        await model.loadSandboxes(maxAge: 0)
        engine.switchAccount(email: "other@example.com")
        model.refresh()
        try await settle { model.info?.email == "other@example.com" }
        XCTAssertEqual(model.phase, .unlocked)
        XCTAssertNil(model.agentsCache.value)
        XCTAssertNil(model.credentialProxy)
        XCTAssertNil(model.mcpServersCache.value)
        XCTAssertNil(model.activityCache.value)
        XCTAssertNil(model.healthCache.value)
        XCTAssertNil(model.sandboxList, "the last account's sandboxes go too")
        XCTAssertNotNil(model.prefetch, "the new account is prefetched")
    }

    /// A read in flight as Klav locks never lands after.
    func testAReadInFlightWhenLockingNeverLands() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        let gate = Gate()
        model.paneReadHolds[.credentialProxy] = { await gate.wait() }
        let reading = Task { await model.loadCredentialProxy() }
        try await settle { gate.waiting }
        XCTAssertEqual(engine.reads(.credentialProxy), 1)

        model.lock()
        gate.open()
        await reading.value
        assertForgotten(model, "the read landed after locking")
        try await settle { model.phase == .locked }
        assertForgotten(model, "locked")
    }

    // MARK: After unlocking

    /// After an unlock, once the vault's list and the requests' list
    /// landed, the prefetch reads the proxy, the MCP servers and the
    /// sandboxes: a Sentinel pane opened then asks `klavd` nothing. The
    /// requests' list already said which agents there are, so it doesn't
    /// ask for them again; the Agents pane reads them when it opens.
    func testThePrefetchWarmsSentinelAfterUnlocking() async throws {
        let engine = sampleEngine(locked: true)
        let model = makeModel(engine)
        model.refresh()
        try await settle { model.phase == .locked }
        XCTAssertNil(model.prefetch, "nothing while locked")
        try await model.unlockWithTouchID()
        try await settle { model.phase == .unlocked }
        XCTAssertNotNil(model.prefetch)
        XCTAssertNil(model.credentialProxy, "the vault's list first, then a moment")

        try await settle {
            model.credentialProxy != nil && model.mcpServersCache.value != nil && model.sandboxList != nil
        }
        await model.prefetch?.value
        XCTAssertNotNil(model.vaultItems)
        XCTAssertFalse(model.knownAgents.isEmpty)
        XCTAssertNotNil(model.cloudProxy)
        XCTAssertEqual(engine.reads(.agents), 0, "the requests' list said which agents there are")
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "one read of the proxy's status")
        XCTAssertEqual(engine.reads(.mcpServers), 1, "and one of the MCP servers'")
        XCTAssertEqual(engine.sandboxListCalls, 1)
        XCTAssertEqual(engine.reads(.health), 0, "only what Sentinel shows")
        XCTAssertEqual(engine.reads(.activity), 0)

        await model.loadCredentialProxy()
        await model.loadMcpServers()
        await model.loadSandboxes(maxAge: 30)
        XCTAssertEqual(engine.reads(.credentialProxy), 1)
        XCTAssertEqual(engine.reads(.mcpServers), 1)
        XCTAssertEqual(engine.sandboxListCalls, 1)
    }

    /// A personal vault, with no agent and the switch off, asks for none of
    /// Sentinel's reads after unlocking; with the switch on, it does.
    func testAPersonalVaultPrefetchesNothingOfSentinel() async throws {
        for developerMode in [false, true] {
            let engine = sampleEngine(locked: true)
            engine.forgetAgents()
            let model = makeModel(engine, developerMode: developerMode)
            model.refresh()
            try await settle { model.phase == .locked }
            try await model.unlockWithTouchID()
            try await settle { model.phase == .unlocked && model.agentsFingerprint != nil }
            await model.prefetch?.value
            XCTAssertTrue(model.knownAgents.isEmpty)
            XCTAssertEqual(engine.reads(.agents), 0, "the requests' list said there are none")
            let reads = engine.reads(.credentialProxy) + engine.reads(.mcpServers) + engine.sandboxListCalls
            XCTAssertEqual(reads, developerMode ? 3 : 0, "developer mode \(developerMode)")
        }
    }

    /// Locking while the prefetch runs stops it: what it hadn't read yet
    /// is never asked for, and what it read is forgotten.
    func testLockingStopsThePrefetch() async throws {
        let engine = sampleEngine(locked: true)
        let model = makeModel(engine)
        let gate = Gate()
        model.prefetchHold = { await gate.wait() }
        model.refresh()
        try await settle { model.phase == .locked }
        try await model.unlockWithTouchID()
        try await settle { gate.waiting }
        XCTAssertFalse(model.knownAgents.isEmpty, "the requests' list first")
        XCTAssertEqual(engine.reads(.credentialProxy), 0)

        model.lock()
        XCTAssertNil(model.prefetch)
        gate.open()
        try await settle { model.phase == .locked }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(engine.reads(.credentialProxy), 0, "no read of the proxy's status after locking")
        XCTAssertEqual(engine.reads(.mcpServers), 0)
        assertForgotten(model, "locked mid-prefetch")
    }

    /// A model that read no agent, with the switch off, never asks for
    /// Sentinel's reads on its own; one with agents, or the switch on, does.
    func testThePrefetchAsksForSentinelOnlyWhereItShows() throws {
        let model = makeModel(sampleEngine(locked: true))
        XCTAssertFalse(model.prefetchesSentinel)
        let agents = try sampleEngine().devAgents()
        XCTAssertFalse(agents.isEmpty)
        model.agentsCache.land(AgentsRead(agents: agents, revocations: []), mark: model.agentsCache.mark, at: Date())
        XCTAssertTrue(model.prefetchesSentinel)
        XCTAssertTrue(makeModel(sampleEngine(locked: true), developerMode: true).prefetchesSentinel)
    }

    // MARK: Activity

    /// A filtered Activity reads the log itself and leaves the kept first
    /// page alone; back to no filter, it shows the kept page.
    func testAFilteredActivityLeavesTheKeptPageAlone() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        model.activityAgent = "ag1"
        let window = host(AnyView(ActivityPane()), model)
        defer { window.close() }
        try await settle { engine.reads(.activity) == 1 }
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertFalse(model.activityCache.settledOnce, "a filtered page is never the kept one")

        model.activityAgent = nil
        try await settle { model.activityCache.value != nil }
        XCTAssertEqual(engine.reads(.activity), 2)
        XCTAssertTrue(model.activityCache.value?.lines.contains { $0.agentId != "ag1" } ?? false, "every agent's")
    }

    // MARK: The cache itself

    func testACacheKnowsWhenItIsFresh() {
        var cache = PaneCache<Int>()
        let now = Date()
        XCTAssertFalse(cache.isFresh(maxAge: 60, now: now), "nothing read")
        XCTAssertFalse(cache.settledOnce)
        XCTAssertFalse(cache.landed)
        cache.land(1, mark: cache.mark, at: now)
        XCTAssertTrue(cache.landed)
        XCTAssertTrue(cache.isFresh(maxAge: 60, now: now.addingTimeInterval(59)))
        XCTAssertEqual(cache.freshFor(maxAge: 60, now: now.addingTimeInterval(45)), 15)
        XCTAssertFalse(cache.isFresh(maxAge: 60, now: now.addingTimeInterval(61)))
        XCTAssertNil(cache.freshFor(maxAge: 60, now: now.addingTimeInterval(61)))

        let before = cache.mark
        cache.invalidate()
        XCTAssertFalse(cache.isFresh(maxAge: 60, now: now))
        XCTAssertEqual(cache.value, 1, "stale, still shown")
        XCTAssertFalse(cache.land(2, mark: before, at: now), "a read from before the change doesn't replace it")
        XCTAssertEqual(cache.value, 1)
        XCTAssertFalse(cache.current)

        cache.fail("offline", mark: cache.mark, at: now)
        XCTAssertFalse(cache.landed)
        XCTAssertEqual(cache.value, 1, "a failure keeps the last answer")
        XCTAssertEqual(cache.problem, "offline")
        XCTAssertTrue(cache.isFresh(maxAge: 60, now: now.addingTimeInterval(PaneRead.retryAfterFailure - 1)))
        XCTAssertFalse(cache.isFresh(maxAge: 60, now: now.addingTimeInterval(PaneRead.retryAfterFailure + 1)),
                       "tried again soon after a failure")
        XCTAssertTrue(cache.land(3, mark: cache.mark, at: now))
        XCTAssertNil(cache.problem)

        var empty = PaneCache<Int>()
        empty.invalidate()
        XCTAssertTrue(empty.land(4, mark: 0, at: now), "with nothing to show, an older answer shows")
        XCTAssertFalse(empty.landed, "but it isn't current")
    }

    /// An action's error stays until a read that started after it lands.
    func testAnActionsErrorStaysUntilALaterReadLands() {
        var cache = PaneCache<Int>()
        cache.land(1, mark: cache.mark, at: Date().addingTimeInterval(-1))
        var problem = ActionProblem()
        problem.set("refused")
        problem.clear(after: cache)
        XCTAssertEqual(problem.text, "refused", "a read from before the error")
        cache.invalidate()
        cache.fail("offline", mark: cache.mark, at: Date().addingTimeInterval(1))
        problem.clear(after: cache)
        XCTAssertEqual(problem.text, "refused", "a read that failed")
        cache.land(2, mark: cache.mark, at: Date().addingTimeInterval(1))
        problem.clear(after: cache)
        XCTAssertNil(problem.text)
    }
}

/// Holds a read until the test opens it, on the main actor, without
/// blocking a thread.
@MainActor
private final class Gate {
    private var continuation: CheckedContinuation<Void, Never>?
    private var opened = false
    private(set) var waiting = false

    func wait() async {
        guard !opened else { return }
        waiting = true
        await withCheckedContinuation { continuation = $0 }
    }

    func open() {
        opened = true
        continuation?.resume()
        continuation = nil
    }
}
