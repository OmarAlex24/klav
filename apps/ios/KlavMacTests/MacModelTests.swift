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
        // Development › Map and MCP servers paint from the model's copy
        // when they come back, so a read that fails must not empty it.
        let engine = SampleEngine(locked: false)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle(model) { model.phase == .unlocked }
        model.prefetch?.cancel()
        XCTAssertFalse(model.mcpServersCache.settledOnce)
        await model.loadMcpServers()
        XCTAssertTrue(model.mcpServersCache.settledOnce)
        let servers = try XCTUnwrap(model.mcpServersCache.value).servers.map(\.profile)
        XCTAssertTrue(servers.contains("maple"))
        engine.mcpServersFail = KlavError.Network(message: "offline")
        await model.loadMcpServers(force: true)
        XCTAssertEqual(model.mcpServersCache.value?.servers.map(\.profile), servers)
        XCTAssertNotNil(model.mcpServersCache.problem, "and says why")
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

    // MARK: Notifications

    /// klavd unlocked by the CLI or the extension before the app started:
    /// no unlock runs here, and notifications are still wanted.
    func testNotificationsAreWantedWhenKlavWasAlreadyUnlocked() async throws {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true))
        XCTAssertFalse(model.notificationsWanted)
        model.refresh()
        try await settle(model) { model.phase == .unlocked }
        XCTAssertTrue(model.notificationsWanted)
    }

    func testNotificationsAreWantedOnceUnlocked() async throws {
        let model = MacModel.sample(SampleEngine(locked: true, touchID: true))
        model.refresh()
        try await settle(model) { model.phase == .locked }
        XCTAssertFalse(model.notificationsWanted, "nothing to tell while locked")
        try await model.unlockWithTouchID()
        try await settle(model) { model.phase == .unlocked }
        XCTAssertTrue(model.notificationsWanted)
    }

    /// Never in the tests or on the sample vault: nothing is left in the
    /// Mac's notification settings or its defaults.
    func testOnlyTheRealAppAsksForNotifications() {
        XCTAssertFalse(MacModel.mayNotify, "the tests")
        XCTAssertFalse(RequestNotices.mayNotify(bundleID: "dev.klav.mac", environment: ["XCTestConfigurationFilePath": "x"],
                                                sample: false))
        XCTAssertFalse(RequestNotices.mayNotify(bundleID: "dev.klav.mac", environment: [:], sample: true))
        XCTAssertFalse(RequestNotices.mayNotify(bundleID: nil, environment: [:], sample: false))
        XCTAssertTrue(RequestNotices.mayNotify(bundleID: "dev.klav.mac", environment: [:], sample: false))
    }

    /// A secret request names what it asks for and why, in one line each,
    /// and never anything the person would type.
    func testASecretRequestNamesTheItemAndTheKind() throws {
        var card = try XCTUnwrap(DatabaseRequestSamples.cards(now: 0).first)
        card.placeholder = "sk-live-do-not-show"
        card.notes = "a note"
        let notice = RequestNotices.secretRequest(card)
        XCTAssertEqual(notice.title, "claude-code")
        XCTAssertEqual(notice.body, "Asks for “Redis (cache)” (Database)\n“The worker queue needs REDIS_URL in development to run the tests.”")
        XCTAssertEqual(notice.thread, "ag1")
        XCTAssertEqual(notice.subtitle, "")
        XCTAssertFalse(notice.body.contains("sk-live"))
        XCTAssertFalse(notice.body.contains("a note"))

        card.mode = "update"
        card.targetTitle = "Stripe"
        card.targetKind = "api_key"
        XCTAssertTrue(RequestNotices.secretRequest(card).body.hasPrefix("Asks to update “Stripe” (API key)"))

        // A kind this app doesn't know is left out, never said raw.
        card.mode = "create"
        card.kind = "quantum_key"
        XCTAssertTrue(RequestNotices.secretRequest(card).body.hasPrefix("Asks for “Redis (cache)”\n"))
        card.title = nil
        XCTAssertTrue(RequestNotices.secretRequest(card).body.hasPrefix("Asks you to save a secret in Klav"))

        // The agent's words in one line, its controls gone (T136).
        card.reason = "Needs\nit \u{202E}now\u{0007}"
        card.agent = "evil\nagent"
        let cleaned = RequestNotices.secretRequest(card)
        XCTAssertEqual(cleaned.title, "evil agent")
        XCTAssertTrue(cleaned.body.hasSuffix("\n“Needs it now”"), cleaned.body)
    }

    func testASandboxRequestNamesItsIssuer() throws {
        let card = try XCTUnwrap(SandboxRequestSamples.cards(now: 0).first)
        let notice = RequestNotices.secretRequest(card)
        XCTAssertEqual(notice.title, "t3code")
        XCTAssertEqual(notice.subtitle, SandboxRequestWords.badge)
        XCTAssertTrue(notice.body.hasPrefix("Asks for “OpenAI” (API key)"), notice.body)
        XCTAssertEqual(notice.thread, card.agentId)
    }

    func testTheNotificationAsksForAttention() throws {
        let card = try XCTUnwrap(DatabaseRequestSamples.cards(now: 0).first)
        let content = RequestNotices.content(RequestNotices.secretRequest(card))
        XCTAssertNotNil(content.sound)
        XCTAssertEqual(content.interruptionLevel, .timeSensitive)
        XCTAssertEqual(content.threadIdentifier, "ag1")
        XCTAssertEqual(content.categoryIdentifier, RequestNotices.category)
        XCTAssertEqual(content.userInfo["request"] as? String, card.id)
    }

    /// Each request is told once, across launches; several at once (they
    /// came while Klav was closed or locked) are told as one.
    func testEachRequestIsToldOnceAndManyAsOne() {
        let seen = SeenRequests(defaults: nil)
        let notice = { (id: String) in RequestNotice(id: id, title: "claude-code", body: "b", thread: "ag1") }
        XCTAssertEqual(RequestNotices.plan([notice("a"), notice("b")], seen: seen).map(\.id), ["a", "b"])
        XCTAssertTrue(RequestNotices.plan([notice("a"), notice("b")], seen: seen).isEmpty, "told already")
        let many = RequestNotices.plan([notice("a"), notice("c"), notice("d"), notice("e")], seen: seen)
        XCTAssertEqual(many.count, 1)
        XCTAssertEqual(many.first?.body, "3 agent requests are waiting")
        XCTAssertTrue(["c", "d", "e"].allSatisfy(seen.contains))
    }

    func testSeenRequestsLastAcrossLaunchesAndAreCapped() throws {
        let suite = "klav-seen-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let first = SeenRequests(defaults: defaults)
        first.insert(["sr-1", "sr-2"])
        XCTAssertTrue(SeenRequests(defaults: defaults).contains("sr-2"), "kept for the next launch")
        first.insert((0..<250).map { "r\($0)" })
        let again = SeenRequests(defaults: defaults)
        XCTAssertEqual(again.ids.count, SeenRequests.cap)
        XCTAssertTrue(again.contains("r249"))
        XCTAssertFalse(again.contains("sr-1"), "the oldest go first")
    }

    /// Loading the requests remembers them (in memory in the tests).
    func testLoadedRequestsAreSeen() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        engine.showSandboxRequests()
        let model = MacModel.sample(engine)
        model.loadRequests()
        try await settle(model) { !model.secretRequests.isEmpty }
        for card in model.secretRequests { XCTAssertTrue(model.seenRequests.contains(card.id), card.id) }
        for approval in model.approvals { XCTAssertTrue(model.seenRequests.contains(approval.id), approval.id) }
    }

    func testRequestWordsMatchTheIPhone() {
        XCTAssertEqual(RequestWords.target("klav://Trabajo/Infra/AWS%20console/password").title, "AWS console (password)")
        XCTAssertEqual(RequestWords.target("klav://Trabajo/Infra/AWS console/password").title, "AWS console (password)")
        XCTAssertEqual(RequestWords.wants("fill", "GitHub"), "Wants to fill GitHub")
    }
}
