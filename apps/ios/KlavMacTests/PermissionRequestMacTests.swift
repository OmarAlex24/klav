import XCTest
@testable import Klav

/// An agent's permission request on the Mac (ADR 0067): a missing project
/// created and shared, Touch ID or the password before anything is signed,
/// and the notification. What the card checks and says is tested with the
/// iPhone's (KlavTests/PermissionRequestTests.swift): it is the same card.
@MainActor
final class PermissionRequestMacTests: XCTestCase {
    private let now = Int64(Date().timeIntervalSince1970 * 1000)

    private func card(_ id: String) throws -> SecretRequestItem {
        try XCTUnwrap(PermissionRequestSamples.cards("YES", now: now).first { $0.id == id }, id)
    }

    private func ask(_ id: String) throws -> PermissionRequestInfo { try XCTUnwrap(card(id).permissions) }

    private func model(_ engine: SampleEngine) async throws -> MacModel {
        engine.showPermissionRequests()
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked { try await Task.sleep(for: .milliseconds(30)) }
        XCTAssertEqual(model.phase, .unlocked)
        return model
    }

    func testAMissingProjectIsCreatedAndShared() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await model(engine)
        let card = try card(PermissionRequestSamples.missing), ask = try ask(PermissionRequestSamples.missing)
        let new = try await model.createProject(vaultId: try XCTUnwrap(ask.projects[0].vaultId), name: ask.projects[0].name)
        XCTAssertEqual("\(new.vault)/\(new.name)", "Trabajo/Atlas")

        var draft = PermissionDraft(ask)
        draft.choose(PermissionProjectChoice(id: new.id, name: "Trabajo/Atlas"), for: 0)
        // Read again, the request finds the new project: still the person's choice.
        var again = ask
        again.projects[0].state = .changes
        again.projects[0].project = PermissionProjectChoice(id: new.id, name: "Trabajo/Atlas")
        draft.refresh(from: ask, to: again)
        XCTAssertEqual(draft.input(digest: "d", again).projectIds, [new.id])

        try await model.approvePermissions(card, input: draft.input(digest: card.proposalDigest, again))
        XCTAssertEqual(engine.permissionApprovals.map(\.projectIds), [[new.id]])
        XCTAssertFalse(model.secretRequests.contains { $0.id == card.id })
        XCTAssertEqual(model.toast?.text, "claude-code has the permissions you chose.")
        XCTAssertTrue(try engine.grantEditor(id: "ag1").projects.contains { $0.projectId == new.id })
    }

    func testWhatItAlreadyHasOnlyNeedsAnAnswer() async throws {
        let engine = SampleEngine(locked: false, touchID: true)
        let model = try await model(engine)
        let card = try card(PermissionRequestSamples.already), ask = try ask(PermissionRequestSamples.already)
        XCTAssertTrue(ask.hasItAll && !ask.canApprove)
        let input = PermissionDraft(ask).input(digest: card.proposalDigest, ask)
        XCTAssertTrue(input.projectIds.isEmpty)
        try await model.approvePermissions(card, input: input)
        XCTAssertEqual(model.toast?.text, "claude-code knows it already has them.")
    }

    // MARK: Presence

    func testApprovingWaitsForThePassword() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = try await model(engine)
        let card = try card(PermissionRequestSamples.known), ask = try ask(PermissionRequestSamples.known)
        try await model.approvePermissions(card, input: PermissionDraft(ask).input(digest: card.proposalDigest, ask))
        XCTAssertTrue(engine.permissionApprovals.isEmpty, "waits for the password")
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertFalse(prompt.reason.contains("claude-code"), "never a name the agent chose (T140)")
        try await prompt.retry("sample")
        XCTAssertEqual(engine.permissionApprovals.count, 1)
    }

    func testTheNoticeNamesTheAgentAndItsReason() throws {
        let notice = RequestNotices.secretRequest(try card(PermissionRequestSamples.missing))
        XCTAssertEqual(notice.title, "claude-code")
        XCTAssertEqual(notice.body, "Wants more access\n“I need Atlas’s keys to run its migrations and check the deploy.”")
    }
}
