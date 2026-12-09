import AppKit
import SwiftUI
import XCTest
@testable import Klav

/// The panes' reads kept on the model (docs/macos.md §14): a pane that
/// opens again paints what was read and asks `klavd` nothing while it is
/// fresh; callers that come while a read runs wait for it; a change here
/// reads again under what is shown; the reads after an unlock warm the
/// Agents and Sentinel panes; and locking or signing out forgets them all.
/// Over the sample engine, which counts each read that reaches it.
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

    /// Unlocked, without the prefetch: these tests count reads by hand.
    private func unlocked(_ engine: SampleEngine) async throws -> MacModel {
        let model = MacModel.sample(engine)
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

    /// Shows each pane in a window for a moment, as opening its tab does.
    private func showPanes(_ model: MacModel) async throws {
        let panes: [AnyView] = [AnyView(ActivityPane()), AnyView(HealthPane()), AnyView(SentinelCredentialsPane())]
        for pane in panes {
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 700),
                                  styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: pane.environmentObject(model))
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
    /// The account's proxy isn't among them: an edit asks the enclave
    /// nothing, an action on the proxy does.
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

        for read in PaneRead.afterChange { await load(read, model) }
        await model.loadCredentialProxy()
        for read in PaneRead.afterChange { XCTAssertEqual(engine.reads(read), 2, "\(read)") }
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "an edit asks the enclave nothing")
        await model.loadCloudProxy()
        XCTAssertEqual(engine.reads(.credentialProxy), 2, "an action on the proxy reads it now")
    }

    /// The requests' list says the account's agents changed (another
    /// device denied one): Agents and the proxy's read are stale. The same
    /// list again changes nothing.
    func testAnAgentChangeMakesTheProxyStale() async throws {
        let engine = sampleEngine()
        let model = try await unlocked(engine)
        try await settle { model.agentsFingerprint != nil && !model.registrations.isEmpty }
        await model.loadAgents()
        await model.loadCredentialProxy()
        model.loadRequests()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertTrue(model.credentialProxyCache.current, "the same agents: nothing stale")

        let pending = try XCTUnwrap(model.registrations.first)
        _ = try await model.run { try $0.denyAgent(id: pending.id) }
        model.loadRequests()
        try await settle { !model.credentialProxyCache.current }
        XCTAssertFalse(model.agentsCache.current)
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

    /// After an unlock, once the vault's list landed, the prefetch reads
    /// the agents, then the proxy, the MCP servers and the sandboxes; a
    /// pane opened then asks `klavd` nothing. Nothing else is read.
    func testThePrefetchWarmsThePanesAfterUnlocking() async throws {
        let engine = sampleEngine(locked: true)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .locked }
        XCTAssertNil(model.prefetch, "nothing while locked")
        try await model.unlockWithTouchID()
        try await settle { model.phase == .unlocked }
        XCTAssertNotNil(model.prefetch)
        XCTAssertNil(model.credentialProxy, "the vault's list first, then a moment")

        try await settle {
            model.agentsCache.value != nil && model.credentialProxy != nil
                && model.mcpServersCache.value != nil && model.sandboxList != nil
        }
        XCTAssertNotNil(model.vaultItems)
        XCTAssertNotNil(model.cloudProxy)
        XCTAssertEqual(engine.reads(.agents), 1)
        XCTAssertEqual(engine.reads(.credentialProxy), 1, "one attestation")
        XCTAssertEqual(engine.reads(.mcpServers), 1)
        XCTAssertEqual(engine.sandboxListCalls, 1)
        XCTAssertEqual(engine.reads(.health), 0, "only what Agents and Sentinel show")

        await model.loadAgents()
        await model.loadCredentialProxy()
        await model.loadMcpServers()
        await model.loadSandboxes(maxAge: 30)
        XCTAssertEqual(engine.reads(.agents), 1)
        XCTAssertEqual(engine.reads(.credentialProxy), 1)
        XCTAssertEqual(engine.reads(.mcpServers), 1)
        XCTAssertEqual(engine.sandboxListCalls, 1)
    }

    /// Locking while the prefetch runs stops it: what it hadn't read yet
    /// is never asked for, and what it read is forgotten.
    func testLockingStopsThePrefetch() async throws {
        let engine = sampleEngine(locked: true)
        let model = MacModel.sample(engine)
        let gate = Gate()
        model.prefetchHold = { await gate.wait() }
        model.refresh()
        try await settle { model.phase == .locked }
        try await model.unlockWithTouchID()
        try await settle { gate.waiting }
        XCTAssertNotNil(model.agentsCache.value, "the agents first")
        XCTAssertEqual(engine.reads(.credentialProxy), 0)

        model.lock()
        XCTAssertNil(model.prefetch)
        gate.open()
        try await settle { model.phase == .locked }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(engine.reads(.credentialProxy), 0, "no attestation after locking")
        XCTAssertEqual(engine.reads(.mcpServers), 0)
        assertForgotten(model, "locked mid-prefetch")
    }

    /// A personal vault, with no agent and the switch off, never asks for
    /// Sentinel's reads on its own; an account with agents does.
    func testThePrefetchAsksForSentinelOnlyWhereItShows() throws {
        let model = MacModel.sample(sampleEngine(locked: true))
        XCTAssertFalse(UserDefaults.standard.bool(forKey: DeveloperMode.key), "the switch is off in the tests")
        XCTAssertFalse(model.prefetchesSentinel)
        let agents = try sampleEngine().devAgents()
        XCTAssertFalse(agents.isEmpty)
        model.agentsCache.replace(AgentsRead(agents: agents, revocations: []))
        XCTAssertTrue(model.prefetchesSentinel)
    }

    // MARK: The cache itself

    func testACacheKnowsWhenItIsFresh() {
        var cache = PaneCache<Int>()
        let now = Date()
        XCTAssertFalse(cache.isFresh(maxAge: 60, now: now), "nothing read")
        XCTAssertFalse(cache.settledOnce)
        cache.land(1, mark: cache.mark, at: now)
        XCTAssertTrue(cache.isFresh(maxAge: 60, now: now.addingTimeInterval(59)))
        XCTAssertFalse(cache.isFresh(maxAge: 60, now: now.addingTimeInterval(61)))

        let before = cache.mark
        cache.invalidate()
        XCTAssertFalse(cache.isFresh(maxAge: 60, now: now))
        XCTAssertEqual(cache.value, 1, "stale, still shown")
        XCTAssertFalse(cache.land(2, mark: before, at: now), "a read from before the change doesn't replace it")
        XCTAssertEqual(cache.value, 1)
        XCTAssertFalse(cache.current)

        cache.fail("offline", mark: cache.mark, at: now)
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
