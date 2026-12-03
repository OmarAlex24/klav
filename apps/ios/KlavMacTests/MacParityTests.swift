import XCTest
@testable import Klav

/// What the CLI does, in the Mac app too (ADR 0055, layer 2): imports
/// from another password manager, the trash, new vaults and projects, and
/// attachments. Over the sample engine: no klavd. The real `klavd` side is
/// `crates/klav-ffi/tests/daemon.rs`.
@MainActor
final class MacParityTests: XCTestCase {
    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<100 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    /// Unlocked, with the vault's snapshot (and its trash) read.
    private func loaded(touchID: Bool = true) async throws -> (MacModel, SampleEngine) {
        let engine = SampleEngine(locked: false, touchID: touchID, signedOut: false, deletion: "")
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked && model.vaultCurrent }
        return (model, engine)
    }

    // MARK: Import

    /// The sample's Chrome export: read, reviewed into Personal / General
    /// (GitHub and Fastmail merge into the items there), imported, and the
    /// vault read again. `klavd` forgets the files once it is done.
    func testAnImportAddsReviewsAppliesAndForgetsTheFiles() async throws {
        let (model, engine) = try await loaded()
        let flow = ImportFlow(model: model)
        await flow.loadProjects()
        XCTAssertEqual(flow.projects.first { $0.id == flow.projectId }.map { "\($0.vault)/\($0.name)" }, "Personal/General")
        XCTAssertEqual(flow.destination.vault, "v1")
        XCTAssertEqual(flow.destination.project, "p1")
        XCTAssertFalse(flow.canReview, "nothing to review yet")

        let export = ImportSamples.chrome
        let added = await flow.add(export.data, name: export.name, file: export.name)
        XCTAssertTrue(added)
        XCTAssertTrue(engine.importOpen)
        XCTAssertEqual(flow.files.map(\.format), ["Chrome"])
        XCTAssertEqual(flow.files.map(\.items), [7])
        XCTAssertEqual(flow.entries, 7)
        XCTAssertEqual(flow.names, [export.name])
        XCTAssertTrue(flow.canReview)

        await flow.review()
        XCTAssertEqual(flow.step, .preview)
        let preview = try XCTUnwrap(flow.preview)
        XCTAssertEqual(preview.vault, "Personal")
        XCTAssertEqual(preview.project, "General")
        XCTAssertEqual(preview.new, 5)
        XCTAssertEqual(preview.merged, 2)
        XCTAssertEqual(Set(preview.rows.filter { $0.action == "merge" }.map(\.target)), ["GitHub", "Fastmail"])
        XCTAssertTrue(engine.importOpen, "reviewing changes nothing")

        let before = try XCTUnwrap(model.vaultItems).count
        await flow.apply()
        XCTAssertEqual(flow.step, .done)
        XCTAssertEqual(flow.result?.created, 5)
        XCTAssertEqual(flow.result?.updated, 2)
        XCTAssertNil(flow.problem)
        XCTAssertFalse(engine.importOpen, "klavd forgets the files once imported")
        try await settle { model.vaultCurrent && model.vaultItems?.count == before + 5 }
        XCTAssertEqual(model.vaultItems?.first { $0.title == "Linear" }?.projectId, "p1")

        // «Import more» starts from nothing.
        flow.reset()
        XCTAssertEqual(flow.step, .files)
        XCTAssertNil(flow.added)
        XCTAssertNil(flow.result)
        XCTAssertTrue(flow.names.isEmpty)
    }

    /// Cancelling forgets the files here and in `klavd`; the next import
    /// starts from nothing.
    func testCancellingForgetsTheFilesHereAndInKlavd() async throws {
        let (model, engine) = try await loaded()
        let flow = ImportFlow(model: model)
        await flow.loadProjects()
        await flow.add(ImportSamples.chrome.data, name: "a.csv", file: "a.csv")
        await flow.review()
        XCTAssertEqual(flow.step, .preview)

        await flow.cancel()
        XCTAssertEqual(flow.step, .files)
        XCTAssertNil(flow.added)
        XCTAssertNil(flow.preview)
        XCTAssertNil(flow.result)
        XCTAssertNil(flow.problem)
        XCTAssertTrue(flow.names.isEmpty)
        XCTAssertFalse(engine.importOpen)

        await flow.add(Data("otpauth://totp/GitHub:ana-dev?secret=JBSWY3DPEHPK3PXP".utf8), name: "QR code 1")
        XCTAssertEqual(flow.entries, 1)
        XCTAssertEqual(flow.files.map(\.format), ["Google Authenticator"])
    }

    /// A file added after the review changes the plan: back to the files.
    func testAFileAddedAfterTheReviewGoesBackToTheFiles() async throws {
        let (model, _) = try await loaded()
        let flow = ImportFlow(model: model)
        await flow.loadProjects()
        await flow.add(ImportSamples.chrome.data, name: "a.csv", file: "a.csv")
        await flow.review()
        XCTAssertEqual(flow.step, .preview)
        await flow.add(Data("otpauth://totp/Discord:analopez?secret=JBSWY3DPEHPK3PXP".utf8), name: "QR code 1")
        XCTAssertEqual(flow.step, .files)
        XCTAssertNil(flow.preview)
        XCTAssertEqual(flow.entries, 8)
        XCTAssertEqual(flow.files.count, 2)
        XCTAssertEqual(flow.names, ["a.csv"], "a QR code's text is not a file to delete")
    }

    /// A file Klav can't read says why and adds nothing.
    func testAFileKlavCantReadSaysWhy() async throws {
        let (model, engine) = try await loaded()
        let flow = ImportFlow(model: model)
        let added = await flow.add(Data("just some words".utf8), name: "notes.txt", file: "notes.txt")
        XCTAssertFalse(added)
        XCTAssertNotNil(flow.problem)
        XCTAssertNil(flow.added)
        XCTAssertTrue(flow.names.isEmpty)
        XCTAssertFalse(engine.importOpen)
    }

    /// The project chosen is where it goes, by ID.
    func testTheChosenProjectIsWhereItGoes() async throws {
        let (model, _) = try await loaded()
        let flow = ImportFlow(model: model)
        await flow.loadProjects()
        flow.projectId = "p3"
        XCTAssertEqual(flow.destination.vault, "v2")
        XCTAssertEqual(flow.destination.project, "p3")
        await flow.add(ImportSamples.chrome.data, name: "a.csv", file: "a.csv")
        await flow.review()
        XCTAssertEqual(flow.preview?.vault, "Trabajo")
        XCTAssertEqual(flow.preview?.project, "Infra")
        await flow.apply()
        try await settle { model.vaultCurrent && model.vaultItems?.contains { $0.title == "Vercel" } == true }
        XCTAssertEqual(model.vaultItems?.first { $0.title == "Vercel" }?.projectId, "p3")
    }

    // MARK: Trash

    /// The trash is read with the snapshot, apart from the live items.
    func testTheTrashIsReadWithTheSnapshot() async throws {
        let (model, _) = try await loaded()
        let trash = try XCTUnwrap(model.trashItems)
        XCTAssertEqual(Set(trash.map(\.id)), ["t-heroku", "t-dropbox", "t-wifi"])
        XCTAssertTrue(trash.allSatisfy(\.trashed))
        XCTAssertTrue(trash.allSatisfy { VaultFilter.trash.includes($0) })
        let live = try XCTUnwrap(model.vaultItems)
        XCTAssertFalse(live.contains { $0.trashed })
        XCTAssertFalse(live.contains { VaultFilter.trash.includes($0) })
        XCTAssertEqual(Section(launchName: "trash"), .vault(.trash))
    }

    /// «Move to the trash», then «Restore»: back where it was.
    func testATrashedItemIsRestored() async throws {
        let (model, _) = try await loaded()
        let github = try XCTUnwrap(model.vaultItems?.first { $0.id == "i-gh" })
        try await model.trash(github)
        try await settle { model.vaultCurrent }
        XCTAssertFalse(model.vaultItems?.contains { $0.id == "i-gh" } ?? true)
        let trashed = try XCTUnwrap(model.trashItems?.first { $0.id == "i-gh" })
        XCTAssertTrue(trashed.trashed)

        try await model.restore(trashed)
        XCTAssertEqual(model.toast?.text, String(localized: "Restored."))
        try await settle { model.vaultCurrent }
        XCTAssertEqual(model.vaultItems?.first { $0.id == "i-gh" }?.projectId, github.projectId)
        XCTAssertFalse(model.trashItems?.contains { $0.id == "i-gh" } ?? true)
    }

    /// «Delete forever» goes for good, and only from the trash.
    func testDeletingForeverIsOnlyFromTheTrash() async throws {
        let (model, _) = try await loaded()
        let dropbox = try XCTUnwrap(model.trashItems?.first { $0.id == "t-dropbox" })
        model.section = .vault(.trash)
        model.selectedItem = dropbox.id
        model.purging = dropbox
        try await model.purge(dropbox)
        XCTAssertNil(model.purging)
        XCTAssertNil(model.selectedItem)
        XCTAssertEqual(model.toast?.text, String(localized: "Deleted for good."))
        try await settle { model.vaultCurrent }
        XCTAssertFalse(model.trashItems?.contains { $0.id == "t-dropbox" } ?? true)

        let live = try XCTUnwrap(model.vaultItems?.first)
        do {
            try await model.purge(live)
            XCTFail("a live item was deleted for good")
        } catch KlavError.NotFound {}
        try await settle { model.vaultCurrent }
        XCTAssertTrue(model.vaultItems?.contains { $0.id == live.id } ?? false)
    }

    /// «Trash» shows under «More» only while it holds something, or while
    /// it is chosen; ⌘E never edits a trashed item.
    func testTrashShowsUnderMoreOnlyWithSomethingInIt() async throws {
        let (model, _) = try await loaded()
        XCTAssertTrue(model.showsTrash)
        for item in model.trashItems ?? [] { try await model.purge(item) }
        try await settle { model.vaultCurrent && model.trashItems?.isEmpty == true }
        XCTAssertFalse(model.showsTrash, "an empty trash adds no row")
        model.section = .vault(.trash)
        XCTAssertTrue(model.showsTrash, "chosen, it stays")

        model.selectedItem = "i-gh"
        XCTAssertFalse(model.canEditSelected, "nothing is edited from the trash")
        model.section = .vault(.all)
        XCTAssertTrue(model.canEditSelected)
    }

    // MARK: Vaults and projects

    func testANameIsCheckedBeforeKlavdSeesIt() {
        let taken = ["Personal", "Trabajo"], again = "personal"
        XCTAssertEqual(VaultNames.problem(again, taken: taken),
                       String(localized: "There’s already one called “\(again)”."), "ASCII case aside, as klav-client")
        XCTAssertNil(VaultNames.problem("", taken: taken), "empty says nothing: the button is off")
        XCTAssertFalse(VaultNames.isValid("   ", taken: taken))
        XCTAssertNotNil(VaultNames.problem("a/b", taken: taken))
        XCTAssertNotNil(VaultNames.problem(String(repeating: "x", count: 65), taken: taken))
        XCTAssertNotNil(VaultNames.problem("0193aaaa-0000-7000-8000-000000000001", taken: taken))
        XCTAssertTrue(VaultNames.isValid(" Family ", taken: taken), "sent without the spaces around it")
    }

    /// A new vault comes with its «General» project, and opens in the window.
    func testANewVaultComesWithItsGeneralProject() async throws {
        let (model, _) = try await loaded()
        let vault = try await model.createVault(name: "Family")
        XCTAssertEqual(vault.name, "Family")
        XCTAssertEqual(model.toast?.text, String(localized: "Vault “\(vault.name)” created."))
        try await settle { model.vaultCurrent && model.vaults.contains { $0.id == vault.id } }
        XCTAssertEqual(model.projects.filter { $0.vaultId == vault.id }.map(\.name), ["General"])
        XCTAssertEqual(ProjectMenu.first(in: vault.id, of: model.projects)?.name, "General")
        do {
            _ = try await model.createVault(name: "family")
            XCTFail("a second vault with the same name")
        } catch KlavError.Invalid {}
    }

    func testANewProjectGoesInItsVault() async throws {
        let (model, _) = try await loaded()
        let project = try await model.createProject(vaultId: "v2", name: "Mobile")
        XCTAssertEqual(project.vault, "Trabajo")
        XCTAssertEqual(project.vaultId, "v2")
        try await settle { model.vaultCurrent && model.projects.contains { $0.id == project.id } }
        XCTAssertNotNil(VaultNames.problem("mobile", taken: model.projects.filter { $0.vaultId == "v2" }.map(\.name)))
        XCTAssertNil(VaultNames.problem("Mobile", taken: model.projects.filter { $0.vaultId == "v1" }.map(\.name)),
                     "another vault may have one with that name")
        let flow = ImportFlow(model: model)
        await flow.loadProjects(select: project.id)
        XCTAssertEqual(flow.destination.vault, "v2")
        XCTAssertEqual(flow.destination.project, project.id)
    }

    /// The menus open one sheet at a time, and locking closes them.
    func testTheMenusOpenOneSheetAtATime() async throws {
        let (model, _) = try await loaded()
        model.startImport()
        XCTAssertTrue(model.importing)
        model.newVault()
        XCTAssertFalse(model.creatingVault, "never over another sheet")
        model.importing = false
        model.newProject()
        XCTAssertTrue(model.creatingProject)
        model.lock()
        try await settle { model.phase == .locked }
        XCTAssertFalse(model.creatingProject, "locking closes it")
        XCTAssertNil(model.trashItems, "and forgets the trash with the rest")
    }

    // MARK: Attachments

    func testAFileNameMakesAFieldName() {
        XCTAssertEqual(AttachmentNames.fieldName(from: "Lease 2026.pdf"), "lease_2026")
        XCTAssertEqual(AttachmentNames.fieldName(from: "AWS--Recovery Codes!!.txt"), "aws_recovery_codes")
        XCTAssertEqual(AttachmentNames.fieldName(from: "日本.png"), "file")
        XCTAssertEqual(AttachmentNames.fieldName(from: String(repeating: "a", count: 80) + ".txt").count, 64)
        XCTAssertTrue(AttachmentNames.isValid("recovery_codes"))
        XCTAssertTrue(AttachmentNames.isValid("a-1"))
        XCTAssertFalse(AttachmentNames.isValid(""))
        XCTAssertFalse(AttachmentNames.isValid("_x"))
        XCTAssertFalse(AttachmentNames.isValid("Upper"))
        XCTAssertFalse(AttachmentNames.isValid(String(repeating: "a", count: 65)))
        XCTAssertFalse(AttachmentNames.isValid("0193aaaa-0000-7000-8000-000000000001"), "shaped like an ID")
    }

    /// Attaching shows the file on the item; again, it replaces it; a field
    /// that holds something else is refused.
    func testAttachingAFileShowsItOnTheItem() async throws {
        let (model, _) = try await loaded()
        let before = try await model.run { try $0.item(id: "i-gh") }
        XCTAssertTrue(ItemAttachment.of(before).isEmpty)

        let bytes = Data("sample lease, not real".utf8)
        try await model.attach(itemId: "i-gh", field: "lease", filename: "Lease 2026.pdf", data: bytes)
        XCTAssertEqual(model.toast?.text, String(localized: "Attached."))
        let after = ItemAttachment.of(try await model.run { try $0.item(id: "i-gh") })
        XCTAssertEqual(after.map(\.field.name), ["lease"])
        XCTAssertEqual(after.first?.attachment.fileName, "Lease 2026.pdf")
        XCTAssertEqual(after.first?.attachment.size, UInt64(bytes.count))
        let read = try await model.attachmentBytes(itemId: "i-gh", field: "lease")
        XCTAssertEqual(read, bytes)

        try await model.attach(itemId: "i-gh", field: "lease", filename: "Lease 2027.pdf", data: Data("v2".utf8))
        let replaced = ItemAttachment.of(try await model.run { try $0.item(id: "i-gh") })
        XCTAssertEqual(replaced.map(\.attachment.fileName), ["Lease 2027.pdf"])

        do {
            try await model.attach(itemId: "i-gh", field: "username", filename: "x.txt", data: bytes)
            XCTFail("a user name became a file")
        } catch KlavError.Invalid {}
    }

    /// With the presence gate on and no Touch ID, an attachment's bytes
    /// wait for the master password in the window's sheet (ADR 0041).
    func testAnAttachmentWaitsForTheMasterPasswordBehindTheGate() async throws {
        let engine = SampleEngine(locked: false, touchID: false, signedOut: false, deletion: "")
        engine.presenceGate = true
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        let bytes = Task { try await model.attachmentBytes(itemId: "i-aws", field: "recovery_codes") }
        try await settle { model.passwordPrompt != nil }
        let prompt = try XCTUnwrap(model.passwordPrompt)
        XCTAssertEqual(prompt.host, .window)
        do {
            try await prompt.retry("nope")
            XCTFail("a wrong password went through")
        } catch KlavError.WrongCredentials {}
        try await prompt.retry("sample")
        let data = try await bytes.value
        XCTAssertTrue(String(decoding: data, as: UTF8.self).hasPrefix("AWS console recovery codes"))
        XCTAssertNil(model.passwordPrompt)
    }

    /// A saved attachment is this user's only (0600), replaces what was
    /// there, and never goes through a link.
    func testASavedAttachmentIsForThisUserOnly() throws {
        let base = ProcessInfo.processInfo.environment["KLAV_TEST_TMPDIR"].map(URL.init(fileURLWithPath:))
            ?? FileManager.default.temporaryDirectory
        let url = base.appendingPathComponent("kms-att-\(UUID().uuidString.prefix(8)).txt")
        let link = base.appendingPathComponent("kms-link-\(UUID().uuidString.prefix(8)).txt")
        defer {
            try? FileManager.default.removeItem(at: url)
            try? FileManager.default.removeItem(at: link)
        }
        XCTAssertTrue(FileManager.default.createFile(atPath: url.path, contents: Data("old, longer content".utf8),
                                                     attributes: [.posixPermissions: 0o644]))
        try PrivateFile.save(Data("new".utf8), to: url)
        XCTAssertEqual(try Data(contentsOf: url), Data("new".utf8))
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)

        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: url)
        XCTAssertThrowsError(try PrivateFile.save(Data("x".utf8), to: link))
        XCTAssertEqual(try Data(contentsOf: url), Data("new".utf8), "the link's target is untouched")
    }
}
