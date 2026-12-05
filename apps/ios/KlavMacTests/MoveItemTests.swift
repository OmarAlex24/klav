import XCTest
@testable import Klav

/// «Move…» (`klav item move` in the app): a copy in another project, or in
/// a project of another vault, under a new ID; the item in the trash; the
/// vault read again; and what klavd refuses, refused by the sample and
/// said by the sheet first. Over the sample engine: no klavd. The real
/// `klavd` side is `crates/klav-ffi/tests/daemon.rs`.
@MainActor
final class MoveItemTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    /// Unlocked, with the vault's snapshot (and its trash) read.
    private func loaded() async throws -> (MacModel, SampleEngine) {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked && model.vaultCurrent }
        return (model, engine)
    }

    private func item(_ id: String, in model: MacModel) throws -> ItemInfo {
        try XCTUnwrap(model.vaultItems?.first { $0.id == id })
    }

    private func project(_ id: String, in model: MacModel) throws -> ProjectInfo {
        try XCTUnwrap(model.projects.first { $0.id == id })
    }

    // MARK: Moving

    /// Trabajo / Backend to Trabajo / Infra, from Backend's own list: the
    /// copy has a new ID and everything the item had, the item waits in the
    /// trash, and the copy opens in All items, which shows it.
    func testMovingToAnotherProjectMakesACopyAndTrashesTheItem() async throws {
        let (model, engine) = try await loaded()
        let github = try item("i-gh", in: model)
        let before = try engine.item(id: github.id)
        model.section = .vault(.project("p2"))
        model.selectedItem = github.id
        model.moveItem(github)
        XCTAssertEqual(model.moving?.id, github.id)
        XCTAssertTrue(model.sheetOpen)

        let moved = try await model.move(github, to: try project("p3", in: model))
        XCTAssertNotEqual(moved.id, github.id, "a fresh item ID")
        XCTAssertEqual(moved.vaultId, "v2")
        XCTAssertEqual(moved.projectId, "p3")
        XCTAssertEqual(moved.title, "GitHub")
        XCTAssertEqual(moved.reference, "klav://Trabajo/Infra/GitHub")
        XCTAssertNil(model.moving, "the sheet closes")
        XCTAssertEqual(model.selectedItem, moved.id, "the copy opens")
        XCTAssertEqual(model.section, .vault(.all), "Backend’s list would hide it")
        XCTAssertEqual(model.toast?.text, String(localized: "Moved to \(moved.vault) / \(moved.project)."))

        try await settle { model.vaultCurrent }
        XCTAssertFalse(model.vaultItems?.contains { $0.id == github.id } ?? true)
        XCTAssertEqual(model.vaultItems?.first { $0.id == moved.id }?.projectId, "p3")
        XCTAssertEqual(model.projectCounts["p3"], 4)
        let trashed = try XCTUnwrap(model.trashItems?.first { $0.id == github.id }, "the item waits in the trash")
        XCTAssertTrue(trashed.trashed)
        XCTAssertEqual(trashed.projectId, "p2")

        let copy = try engine.item(id: moved.id)
        XCTAssertEqual(copy.fields.map(\.name), before.fields.map(\.name))
        XCTAssertEqual(copy.info.username, "ana-dev")
        XCTAssertEqual(copy.info.urls, ["https://github.com"])
        XCTAssertTrue(copy.hasTotp)
        XCTAssertEqual(try engine.notes(id: moved.id), "Recovery codes are in the safe.")
    }

    /// Trabajo / Infra to Personal / General: another vault, and its
    /// attachment crosses with a new ID its file field points at.
    func testMovingToAnotherVaultKeepsTheAttachment() async throws {
        let (model, engine) = try await loaded()
        let aws = try item("i-aws", in: model)
        model.section = .vault(.vault("v2"))
        let moved = try await model.move(aws, to: try project("p1", in: model))
        XCTAssertEqual(moved.vaultId, "v1")
        XCTAssertEqual(moved.projectId, "p1")
        XCTAssertEqual(moved.reference, "klav://Personal/General/AWS console")
        XCTAssertEqual(model.section, .vault(.all), "Trabajo’s list would hide it")

        let copy = try engine.item(id: moved.id)
        let attachment = try XCTUnwrap(copy.attachments.first)
        XCTAssertEqual(attachment.fileName, "aws-recovery-codes.txt")
        XCTAssertNotEqual(attachment.id, "att-aws-1", "a new attachment in the destination")
        XCTAssertEqual(copy.fields.first { $0.name == "recovery_codes" }?.value, attachment.id)
        let bytes = try engine.attachmentBytes(id: moved.id, field: "recovery_codes")
        XCTAssertTrue(String(decoding: bytes, as: UTF8.self).hasPrefix("AWS console recovery codes"))

        try await settle { model.vaultCurrent }
        XCTAssertTrue(model.trashItems?.contains { $0.id == aws.id } ?? false)
        XCTAssertEqual(model.vaultItems?.first { $0.id == moved.id }?.vault, "Personal")
    }

    /// A list that shows the copy keeps its place.
    func testAListThatShowsTheCopyStays() async throws {
        let (model, _) = try await loaded()
        let stripe = try item("i-stripe", in: model)
        model.section = .vault(.developer)
        let moved = try await model.move(stripe, to: try project("p3", in: model))
        XCTAssertEqual(model.section, .vault(.developer))
        XCTAssertEqual(model.selectedItem, moved.id)
        XCTAssertTrue(moved.protectedBy.isEmpty, "production’s reference names the old item")
    }

    // MARK: What klavd refuses

    /// The project it is in, a title the destination has, an environment
    /// and a trashed item: the sample refuses them as klav-client does, and
    /// nothing moves.
    func testWhatKlavdRefusesIsRefusedAndNothingMoves() async throws {
        let (model, engine) = try await loaded()
        func refusedAsInvalid(_ id: String, _ vault: String?, _ project: String?,
                              file: StaticString = #filePath, line: UInt = #line) {
            XCTAssertThrowsError(try engine.moveItem(id: id, vaultId: vault, projectId: project),
                                 file: file, line: line) { error in
                guard case KlavError.Invalid = error else { return XCTFail("\(error)", file: file, line: line) }
            }
        }
        refusedAsInvalid("i-gh", "v2", "p2")
        refusedAsInvalid("i-gh", "Trabajo", "Backend")
        refusedAsInvalid("e-dev", "v2", "p3")
        refusedAsInvalid("t-heroku", "v1", "p1")
        _ = try engine.createItem(input: NewItemInput(kind: .login, title: "github", vaultId: "v2", projectId: "p3"))
        refusedAsInvalid("i-gh", "v2", "p3")
        XCTAssertThrowsError(try engine.moveItem(id: "i-gh", vaultId: "v2", projectId: "nowhere")) { error in
            guard case KlavError.NotFound = error else { return XCTFail("\(error)") }
        }
        XCTAssertEqual(try engine.item(id: "i-gh").info.projectId, "p2", "still where it was")
        XCTAssertNoThrow(try engine.item(id: "e-dev"))

        // The model passes klavd's refusal on and leaves the sheet open.
        let github = try item("i-gh", in: model)
        model.moveItem(github)
        do {
            _ = try await model.move(github, to: try project("p2", in: model))
            XCTFail("moved into its own project")
        } catch KlavError.Invalid {}
        XCTAssertEqual(model.moving?.id, github.id)
    }

    /// «Move…» isn't offered for a trashed item or an environment, and
    /// never opens over another sheet.
    func testMoveIsOfferedOnlyForLiveItemsThatArentEnvironments() async throws {
        let (model, _) = try await loaded()
        let env = try item("e-dev", in: model)
        XCTAssertFalse(MoveWords.canMove(env))
        model.moveItem(env)
        XCTAssertNil(model.moving)

        let trashed = try XCTUnwrap(model.trashItems?.first)
        XCTAssertFalse(MoveWords.canMove(trashed))
        model.moveItem(trashed)
        XCTAssertNil(model.moving)

        let github = try item("i-gh", in: model)
        XCTAssertTrue(MoveWords.canMove(github))
        model.trashing = github
        model.moveItem(github)
        XCTAssertNil(model.moving, "never over another sheet")
        model.trashing = nil
        model.moveItem(github)
        XCTAssertEqual(model.moving?.id, github.id)

        model.lock()
        try await settle { model.phase == .locked }
        XCTAssertNil(model.moving, "locking closes it")
    }

    // MARK: The sheet's choices

    /// The sheet opens on another project of the item's vault, else on
    /// Personal / General; a vault chosen in it opens on a project that
    /// isn't the item's own.
    func testTheSheetNeverOpensOnTheItemsOwnProject() async throws {
        let (model, _) = try await loaded()
        let projects = model.projects
        let github = try item("i-gh", in: model)
        XCTAssertEqual(MoveWords.defaultDestination(for: github, in: projects)?.id, "p3", "Trabajo / Infra")
        let fastmail = try item("i-mail", in: model)
        XCTAssertEqual(MoveWords.defaultDestination(for: fastmail, in: projects)?.id, "p2",
                       "Personal has only General: the first project elsewhere")
        XCTAssertEqual(MoveWords.firstProject(in: "v1", for: github, of: projects)?.id, "p1")
        XCTAssertEqual(MoveWords.firstProject(in: "v2", for: github, of: projects)?.id, "p3")
        XCTAssertEqual(MoveWords.firstProject(in: "v1", for: fastmail, of: projects)?.id, "p1",
                       "the item’s own only when the vault has nothing else")

        let only = [try project("p2", in: model)]
        XCTAssertNil(MoveWords.defaultDestination(for: github, in: only), "nowhere else to go")
    }

    /// What the sheet says before klavd would refuse: the project the item
    /// is in, and a title the destination already has (ASCII case aside,
    /// as klav-client).
    func testTheSheetSaysWhyBeforeKlavdRefuses() async throws {
        let (model, engine) = try await loaded()
        let github = try item("i-gh", in: model)
        let backend = try project("p2", in: model), infra = try project("p3", in: model)
        XCTAssertEqual(MoveWords.problem(github, to: backend, items: model.vaultItems ?? []),
                       String(localized: "“\(github.title)” is already in \(backend.vault) / \(backend.name). Choose another project."))
        XCTAssertNil(MoveWords.problem(github, to: infra, items: model.vaultItems ?? []))

        _ = try engine.createItem(input: NewItemInput(kind: .login, title: "GITHUB", vaultId: "v2", projectId: "p3"))
        model.changed()
        try await settle { model.vaultCurrent && model.vaultItems?.contains { $0.title == "GITHUB" } == true }
        XCTAssertEqual(MoveWords.problem(github, to: infra, items: model.vaultItems ?? []),
                       String(localized: "\(infra.vault) / \(infra.name) already has an item called “\(github.title)”. Rename one of them first."))
    }

    func testTheWordsAreInSpanish() throws {
        let bundle = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        XCTAssertEqual(bundle.localizedString(forKey: "Move to another project", value: nil, table: nil),
                       "Mover a otro proyecto")
        XCTAssertEqual(String(format: bundle.localizedString(forKey: "Moved to %@ / %@.", value: nil, table: nil),
                              "Trabajo", "Infra"),
                       "Movido a Trabajo / Infra.")
    }
}
