import XCTest
@testable import Klav

/// The Mac app's model over the sample engine: no klavd, no real home.
@MainActor
final class MacModelTests: XCTestCase {
    private func settle(_ model: MacModel, until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    func testThePhaseFollowsKlavd() async throws {
        let model = MacModel.sample(SampleEngine(locked: true, touchID: true))
        model.refresh()
        try await settle(model) { model.phase == .locked }
        XCTAssertTrue(model.touchIDReady)
        try await model.unlockWithTouchID()
        try await settle(model) { model.phase == .unlocked }
        model.lock()
        try await settle(model) { model.phase == .locked }
        XCTAssertTrue(model.approvals.isEmpty, "locking forgets the requests")
    }

    func testTheMapKeepsWhatItReadAcrossAFailedRead() async throws {
        // Development › Map paints from the model's copy when it comes
        // back, so a read that fails must not empty it.
        let model = MacModel.sample(SampleEngine(locked: false))
        XCTAssertFalse(model.topologyMcpRead)
        await model.loadTopologyMcp()
        XCTAssertTrue(model.topologyMcpRead)
        let servers = try XCTUnwrap(model.topologyMcp).servers.map(\.profile)
        XCTAssertTrue(servers.contains("maple"))
        _ = try await model.run { try $0.lock() }
        await model.loadTopologyMcp()
        XCTAssertEqual(model.topologyMcp?.servers.map(\.profile), servers)
    }

    func testAWrongPasswordLeavesItLocked() async throws {
        let model = MacModel.sample(SampleEngine(locked: true, touchID: false))
        model.refresh()
        try await settle(model) { model.phase == .locked }
        XCTAssertFalse(model.touchIDReady)
        do {
            try await model.unlock(password: "nope")
            XCTFail("unlocked with a wrong password")
        } catch KlavError.WrongCredentials {}
        try await model.unlock(password: "sample")
        try await settle(model) { model.phase == .unlocked }
    }

    /// Without Touch ID, approving asks for the master password and then
    /// goes through with it.
    func testWithoutTouchIDApprovingAsksForThePassword() async throws {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: false))
        model.loadRequests()
        try await settle(model) { model.approvals.count == 2 }
        let first = model.approvals[0]
        try await model.decide(first, approve: true, leaseMinutes: 0)
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertEqual(model.approvals.count, 2, "nothing approved before the password")
        try await prompt.retry("sample")
        XCTAssertFalse(model.approvals.contains { $0.id == first.id })
    }

    func testATaskWithEveryBoxClearedIsNotApproved() async throws {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true))
        model.loadRequests()
        try await settle(model) { model.tasks.contains { $0.status == "pending" } }
        let card = try XCTUnwrap(model.tasks.first { $0.status == "pending" })
        for row in card.rows { model.editTask(card) { $0.set(row, false) } }
        do {
            try await model.decideTask(card, approve: true)
            XCTFail("approved a task with nothing checked")
        } catch RequestError.nothingChecked {}
        model.editTask(card) { $0.set(card.rows[0], true) }
        try await model.decideTask(card, approve: true)
        XCTAssertFalse(model.tasks.contains { $0.id == card.id && $0.status == "pending" })
    }

    func testPendingCountsWhatWaitsForThePerson() async throws {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true))
        model.loadRequests()
        // Two approvals, one agent to approve, one task to decide; the
        // running task does not wait for anyone.
        try await settle(model) { model.pendingCount == 4 }
    }

    // MARK: The vault's snapshot

    private func loadedModel() async throws -> (MacModel, SampleEngine) {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle(model) { model.phase == .unlocked && model.vaultCurrent }
        return (model, engine)
    }

    /// Unlocked, the model reads the vault's items, vaults and projects
    /// once per generation, and counts them for the sidebar.
    func testTheSnapshotIsReadOncePerGenerationAndCounted() async throws {
        let (model, engine) = try await loadedModel()
        // The 2 s refresh, the sidebar, the vault list and the menu bar all
        // ask again for this generation: nobody reads it again.
        model.loadVaultSnapshot()
        model.refresh()
        model.loadVaultSnapshot()
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(engine.itemListReads, 1)
        XCTAssertEqual(model.vaultReadsStarted, 1)

        let items = try XCTUnwrap(model.vaultItems)
        let engineItems = try await model.run { try $0.items(query: QuickSearch.everything) }
        XCTAssertEqual(items, engineItems)
        XCTAssertEqual(model.kindCounts, Dictionary(grouping: items, by: \.kind).mapValues(\.count))
        XCTAssertEqual(model.kindCounts[.login], items.filter { $0.kind == .login }.count)
        XCTAssertEqual(model.projectCounts, Dictionary(grouping: items, by: \.projectId).mapValues(\.count))
        XCTAssertEqual(model.projectCounts.values.reduce(0, +), items.count)
        XCTAssertEqual(model.vaults.map(\.name), ["Personal", "Trabajo"])
        XCTAssertEqual(Set(model.projects.map(\.id)), ["p1", "p2", "p3"])
    }

    /// Locking forgets every title and count: nothing of the vault stays
    /// in memory, and a read started before never lands after.
    func testLockingForgetsTheSnapshot() async throws {
        let (model, _) = try await loadedModel()
        model.changed()
        model.lock()
        try await settle(model) { model.phase == .locked }
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertNil(model.vaultItems)
        XCTAssertFalse(model.vaultLoaded)
        XCTAssertNil(model.vaultLoadedGeneration)
        XCTAssertTrue(model.vaults.isEmpty)
        XCTAssertTrue(model.projects.isEmpty)
        XCTAssertTrue(model.kindCounts.isEmpty)
        XCTAssertTrue(model.projectCounts.isEmpty)
        XCTAssertTrue(model.quickCodes.isEmpty)
        model.loadVaultSnapshot()
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertNil(model.vaultItems, "nothing is read while locked")
    }

    /// A change made here reads the snapshot again: the trashed item and
    /// its count go, and the old list stays until the new one lands.
    func testChangedReadsTheSnapshotAgain() async throws {
        let (model, engine) = try await loadedModel()
        let before = try XCTUnwrap(model.vaultItems)
        let gone = try XCTUnwrap(before.first { $0.id == "i-gh" })
        let kindBefore = try XCTUnwrap(model.kindCounts[gone.kind])
        let projectBefore = try XCTUnwrap(model.projectCounts[gone.projectId])
        _ = try await model.run { try $0.trashItem(id: "i-gh") }
        model.changed()
        XCTAssertEqual(model.vaultItems, before, "the old list stays while the new one is read")
        XCTAssertFalse(model.vaultCurrent)
        try await settle(model) { model.vaultCurrent }
        XCTAssertEqual(engine.itemListReads, 2)
        XCTAssertFalse(model.vaultItems?.contains { $0.id == "i-gh" } ?? true)
        XCTAssertEqual(model.vaultItems?.count, before.count - 1)
        XCTAssertEqual(model.kindCounts[gone.kind] ?? 0, kindBefore - 1)
        XCTAssertEqual(model.projectCounts[gone.projectId] ?? 0, projectBefore - 1)
    }

    func testDaemonErrorsSayWhatToDo() {
        XCTAssertEqual(KlavError.DaemonUnavailable(message: "klavd connect").macMessage,
                       "Klav’s background service isn’t running.")
        XCTAssertTrue(KlavError.BiometryUnavailable(message: "touch id is off").wantsPassword)
        XCTAssertFalse(KlavError.WrongCredentials.wantsPassword)
    }

    /// The app, the CLI and klavd agree on the home (klav-client's home.rs).
    func testTheHomeIsTheCLIsOne() throws {
        let home = try KlavHome.directory().path
        if let custom = ProcessInfo.processInfo.environment["KLAV_HOME"], !custom.isEmpty {
            XCTAssertEqual(home, (custom as NSString).expandingTildeInPath)
        } else {
            XCTAssertTrue(home.hasSuffix("/Library/Application Support/klav"), home)
        }
    }

    func testRequestWordsMatchTheIPhone() {
        XCTAssertEqual(RequestWords.target("klav://Trabajo/Infra/AWS%20console/password").title, "AWS console (password)")
        XCTAssertEqual(RequestWords.target("klav://Trabajo/Infra/AWS console/password").title, "AWS console (password)")
        XCTAssertEqual(RequestWords.wants("fill", "GitHub"), "Wants to fill GitHub")
    }
}
