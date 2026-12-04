import XCTest
@testable import Klav

/// «Link a repository» (ADR 0032 §2) from Keys & environments: the
/// Repositories bar on every developer tab, one sheet over the window from
/// the list, an environment or an item, and «Choose local repo…», which
/// reads a folder's `origin` from its Git config without running `git`.
@MainActor
final class LinkRepoTests: XCTestCase {
    // MARK: The Repositories bar

    /// «Link repo…» and the chips work on every tab of «Keys &
    /// environments», Environments and SSH keys included; a repository's
    /// own list keeps the bar, without chips (it is one already).
    func testTheRepositoriesBarIsOnEveryDeveloperTab() {
        for kind in Kind.developer {
            XCTAssertTrue(VaultFilter.kind(kind).showsRepositories, "\(kind)")
            XCTAssertTrue(VaultFilter.kind(kind).keysAndEnvironments, "\(kind) has the chips")
        }
        XCTAssertTrue(VaultFilter.kind(.environment).showsRepositories, "Environments has «Link repo…»")
        XCTAssertTrue(VaultFilter.kind(.sshKey).showsRepositories, "SSH keys has «Link repo…»")
        XCTAssertTrue(VaultFilter.developer.showsRepositories)
        XCTAssertTrue(VaultFilter.developer.keysAndEnvironments)
        XCTAssertTrue(VaultFilter.project("p2").showsRepositories)
        XCTAssertFalse(VaultFilter.project("p2").keysAndEnvironments, "a repository's list is one already")
        for filter: VaultFilter in [.all, .kind(.login), .kind(.totp), .kind(.card), .kind(.note), .vault("v1"), .trash] {
            XCTAssertFalse(filter.showsRepositories, "\(filter)")
            XCTAssertFalse(filter.keysAndEnvironments, "\(filter)")
        }
    }

    func testTheLineUnderATitleShortensTheRepository() {
        XCTAssertEqual(LinkedRepoLine.repos(["github.com/acme/backend"]), "acme/backend")
        XCTAssertEqual(LinkedRepoLine.repos(["github.com/acme/backend", "gitlab.com/acme/infra"]), "acme/backend +1")
        XCTAssertEqual(LinkedRepoLine.repos(["git.example.com/acme/api"]), "git.example.com/acme/api")
        XCTAssertEqual(LinkedRepoLine.repos([]), "")
    }

    // MARK: One sheet

    private func unlocked() async throws -> MacModel {
        let model = MacModel.sample(SampleEngine(locked: false, touchID: true, signedOut: false, deletion: ""))
        model.refresh()
        for _ in 0..<100 where !(model.phase == .unlocked && model.vaultCurrent) {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(model.phase, .unlocked)
        return model
    }

    /// From the list, an environment or an item: one sheet over the
    /// window, on that project, and never two at once.
    func testLinkRepoOpensOneSheetOnTheProject() async throws {
        let model = try await unlocked()
        model.linkRepo(projectId: "p2")
        XCTAssertEqual(model.linkingRepo, LinkRepoRequest(projectId: "p2"))
        XCTAssertTrue(model.sheetOpen, "⌘N waits for it")
        model.linkRepo(projectId: "p3")
        XCTAssertEqual(model.linkingRepo?.projectId, "p2", "a second one waits for the first to close")
        model.linkingRepo = nil

        model.allowInSentinel(itemId: "i-stripe")
        model.linkRepo(projectId: "p3")
        XCTAssertNil(model.linkingRepo, "never over «Allow credential…»")
    }

    // MARK: Never General on its own

    private let personal = ProjectInfo(id: "p1", vaultId: "v1", vault: "Personal", name: "General", repos: [])
    private let backend = ProjectInfo(id: "p2", vaultId: "v2", vault: "Trabajo", name: "Backend", repos: [])
    private let workGeneral = ProjectInfo(id: "v2-general", vaultId: "v2", vault: "Trabajo", name: "general", repos: [])

    /// General holds a person's own items: linking a repository to it
    /// would show all of them as the repository's. Opened from the bar
    /// (no project asked for), the sheet takes the first other project.
    func testItSkipsGeneralWhenAnotherProjectExists() {
        let listed = ProjectMenu.sorted([backend, personal, workGeneral])
        XCTAssertEqual(listed.first?.id, "p1", "Personal / General sorts first")
        XCTAssertEqual(LinkRepoSheet.defaultProject(in: listed, initial: nil)?.id, "p2")
    }

    /// A new account has only Personal / General: nothing is chosen, and
    /// the sheet offers a project for the repository instead.
    func testOnlyGeneralChoosesNothing() {
        XCTAssertNil(LinkRepoSheet.defaultProject(in: [personal], initial: nil))
        XCTAssertNil(LinkRepoSheet.defaultProject(in: [personal, workGeneral], initial: nil), "General in any vault, any case")
        XCTAssertNil(LinkRepoSheet.defaultProject(in: [], initial: nil))
    }

    /// From an item or a repository's own list, its project, General too
    /// (the sheet then warns); a project no longer listed falls back.
    func testAProjectAskedForIsKept() {
        let listed = ProjectMenu.sorted([backend, personal, workGeneral])
        XCTAssertEqual(LinkRepoSheet.defaultProject(in: listed, initial: "p2")?.id, "p2")
        XCTAssertEqual(LinkRepoSheet.defaultProject(in: listed, initial: "p1")?.id, "p1", "asked for, so kept")
        XCTAssertEqual(LinkRepoSheet.defaultProject(in: listed, initial: "gone")?.id, "p2")
        XCTAssertNil(LinkRepoSheet.defaultProject(in: [personal], initial: "gone"))
    }

    /// The sample vault, read as the sheet reads it: Personal / General
    /// sorts first, and the bar's «Link repo…» opens on Trabajo / Backend.
    func testTheSampleVaultOpensOnBackend() async throws {
        let model = try await unlocked()
        let listed = try await ProjectMenu.sorted(model.run { try $0.projects(vaultId: nil) })
        XCTAssertEqual(ProjectMenu.standard(listed)?.name, "General", "the item editor's default stays")
        XCTAssertEqual(LinkRepoSheet.defaultProject(in: listed, initial: nil)?.name, "Backend")
    }

    func testGeneralInAnyCase() {
        for name in ["General", "general", "GENERAL", "gEnErAl"] {
            XCTAssertTrue(LinkRepoSheet.isGeneral(ProjectInfo(id: "x", vaultId: "v", vault: "V", name: name, repos: [])), name)
        }
        for name in ["Backend", "General stuff", "Generals", "Gen", ""] {
            XCTAssertFalse(LinkRepoSheet.isGeneral(ProjectInfo(id: "x", vaultId: "v", vault: "V", name: name, repos: [])), name)
        }
    }

    // MARK: A project named after the repository

    func testTheRepositorysName() {
        XCTAssertEqual(GitRemote.repoName(from: "https://github.com/omaralex24/horizon.git"), "horizon")
        XCTAssertEqual(GitRemote.repoName(from: "https://github.com/omaralex24/horizon"), "horizon")
        XCTAssertEqual(GitRemote.repoName(from: "https://github.com/omaralex24/horizon/"), "horizon")
        XCTAssertEqual(GitRemote.repoName(from: "https://github.com/omaralex24/horizon.git/"), "horizon")
        XCTAssertEqual(GitRemote.repoName(from: "git@github.com:omaralex24/t3-boat-sentinel.git"), "t3-boat-sentinel")
        XCTAssertEqual(GitRemote.repoName(from: "ssh://git@github.com:22/acme/api.GIT"), "api")
        XCTAssertEqual(GitRemote.repoName(from: "github.com/acme/backend"), "backend")
        XCTAssertEqual(GitRemote.repoName(from: "  github.com/acme/backend/  \n"), "backend")
        XCTAssertEqual(GitRemote.repoName(from: "gitlab.com/group/sub/Infra"), "Infra", "the last segment, as typed")
        XCTAssertEqual(GitRemote.repoName(from: "https://github.com/acme/web?tab=readme#top"), "web")
    }

    func testNoNameWithoutARepository() {
        for bad in ["", "   ", "\n", "github.com", "github.com/", "github.com/only-owner", "horizon",
                    "https://github.com", "https:///acme/web", ":acme/web", "/acme/web",
                    "github.com/acme/has space", "https://github.com/acme/../evil", "github.com/acme/.git"] {
            XCTAssertNil(GitRemote.repoName(from: bad), "\(bad.debugDescription)")
        }
    }

    func testLockingClosesIt() async throws {
        let engine = SampleEngine(locked: false, touchID: true, signedOut: false, deletion: "")
        let model = MacModel.sample(engine)
        model.refresh()
        for _ in 0..<100 where model.phase != .unlocked { try await Task.sleep(for: .milliseconds(30)) }
        model.linkRepo(projectId: nil)
        XCTAssertNotNil(model.linkingRepo)
        model.lock()
        for _ in 0..<100 where model.phase != .locked { try await Task.sleep(for: .milliseconds(30)) }
        XCTAssertNil(model.linkingRepo)
    }

    // MARK: The config

    func testOriginOverHTTPS() {
        let config = """
        [core]
        \trepositoryformatversion = 0
        \tbare = false
        [remote "origin"]
        \turl = https://github.com/acme/backend.git
        \tfetch = +refs/heads/*:refs/remotes/origin/*
        [branch "main"]
        \tremote = origin
        """
        XCTAssertEqual(GitRemote.originURL(inConfig: config), "https://github.com/acme/backend.git")
    }

    func testOriginOverSSH() {
        let config = """
        [remote "upstream"]
        \turl = git@github.com:klav/klav.git
        [remote "origin"]
        \turl = git@github.com:acme/backend.git
        """
        XCTAssertEqual(GitRemote.originURL(inConfig: config), "git@github.com:acme/backend.git",
                       "origin, not the first remote")
    }

    /// What Git itself accepts: any case in the section and the key, the
    /// old `[remote.origin]`, quotes, comments after the value, no spaces.
    func testOriginAsGitWritesItByHand() {
        XCTAssertEqual(GitRemote.originURL(inConfig: "[Remote \"origin\"]\n  URL=ssh://git@host.example/acme/api.git\n"),
                       "ssh://git@host.example/acme/api.git")
        XCTAssertEqual(GitRemote.originURL(inConfig: "[remote.origin]\nurl = github.com/acme/web\n"), "github.com/acme/web")
        XCTAssertEqual(GitRemote.originURL(inConfig: "[remote \"origin\"]\nurl = \"https://github.com/acme/web\" # mine\n"),
                       "https://github.com/acme/web")
        XCTAssertEqual(GitRemote.originURL(inConfig: "[remote \"origin\"]\n; url = old\n# url = older\nurl = git@github.com:acme/web.git ; note\n"),
                       "git@github.com:acme/web.git")
        XCTAssertEqual(GitRemote.originURL(inConfig: "[remote \"origin\"] url = git@github.com:acme/web.git\n"),
                       "git@github.com:acme/web.git", "a key on the header's line")
    }

    func testNoOriginIsNoURL() {
        XCTAssertNil(GitRemote.originURL(inConfig: "[core]\n\tbare = false\n"))
        XCTAssertNil(GitRemote.originURL(inConfig: "[remote \"upstream\"]\n\turl = git@github.com:klav/klav.git\n"))
        XCTAssertNil(GitRemote.originURL(inConfig: "[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\turl = nope\n"),
                     "a url outside origin's section isn't origin's")
        XCTAssertNil(GitRemote.originURL(inConfig: "[remote \"Origin\"]\n\turl = git@github.com:acme/web.git\n"),
                     "the remote's name keeps its case")
        XCTAssertNil(GitRemote.originURL(inConfig: ""))
    }

    /// A token in an `https://` remote never reaches the field; SSH users
    /// are no secret and stay.
    func testATokenInTheURLIsTakenOut() {
        XCTAssertEqual(GitRemote.withoutPassword("https://x-access-token:ghp_abc@github.com/acme/web.git"),
                       "https://github.com/acme/web.git")
        XCTAssertEqual(GitRemote.withoutPassword("https://ana@github.com/acme/web.git"), "https://github.com/acme/web.git")
        XCTAssertEqual(GitRemote.withoutPassword("ssh://deploy:hunter2@host.example/acme/web.git"),
                       "ssh://host.example/acme/web.git")
        XCTAssertEqual(GitRemote.withoutPassword("ssh://git@github.com/acme/web.git"), "ssh://git@github.com/acme/web.git")
        XCTAssertEqual(GitRemote.withoutPassword("git@github.com:acme/web.git"), "git@github.com:acme/web.git")
        XCTAssertEqual(GitRemote.withoutPassword("https://github.com/acme/web"), "https://github.com/acme/web")
    }

    // MARK: Folders on disk

    /// A temporary folder (`KLAV_TEST_TMPDIR`, as the other tests), gone
    /// when the test ends, pass or fail.
    private func temporaryFolder() throws -> URL {
        let base = ProcessInfo.processInfo.environment["KLAV_TEST_TMPDIR"].map(URL.init(fileURLWithPath:))
            ?? FileManager.default.temporaryDirectory
        let folder = base.appendingPathComponent("kgr-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        return folder
    }

    private func write(_ text: String, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try text.write(to: url, atomically: true, encoding: .utf8)
    }

    func testAClone() throws {
        let repo = try temporaryFolder().appendingPathComponent("backend")
        try write("[remote \"origin\"]\n\turl = git@github.com:acme/backend.git\n",
                  to: repo.appendingPathComponent(".git/config"))
        XCTAssertEqual(GitRemote.origin(ofFolder: repo), .url("git@github.com:acme/backend.git"))
    }

    /// `git worktree add`: a `.git` file names the worktree's directory,
    /// whose `commondir` leads back to the main repository's config.
    func testAWorktreeReadsTheMainRepositorysRemote() throws {
        let root = try temporaryFolder()
        let main = root.appendingPathComponent("backend")
        try write("[remote \"origin\"]\n\turl = https://github.com/acme/backend.git\n",
                  to: main.appendingPathComponent(".git/config"))
        let own = main.appendingPathComponent(".git/worktrees/feature")
        try write("../..\n", to: own.appendingPathComponent("commondir"))
        let tree = root.appendingPathComponent("backend-feature")
        try write("gitdir: \(own.path)\n", to: tree.appendingPathComponent(".git"))
        XCTAssertEqual(GitRemote.origin(ofFolder: tree), .url("https://github.com/acme/backend.git"))
    }

    /// A submodule: a relative `gitdir:` and no `commondir`.
    func testASubmoduleReadsItsOwnConfig() throws {
        let root = try temporaryFolder()
        try write("[remote \"origin\"]\n\turl = git@github.com:acme/parent.git\n",
                  to: root.appendingPathComponent(".git/config"))
        try write("[remote \"origin\"]\n\turl = git@github.com:acme/lib.git\n",
                  to: root.appendingPathComponent(".git/modules/lib/config"))
        let lib = root.appendingPathComponent("lib")
        try write("gitdir: ../.git/modules/lib\n", to: lib.appendingPathComponent(".git"))
        XCTAssertEqual(GitRemote.origin(ofFolder: lib), .url("git@github.com:acme/lib.git"))
    }

    func testAFolderThatIsntARepository() throws {
        let folder = try temporaryFolder()
        XCTAssertEqual(GitRemote.origin(ofFolder: folder), .noRepository)
        try write("not a pointer\n", to: folder.appendingPathComponent(".git"))
        XCTAssertEqual(GitRemote.origin(ofFolder: folder), .noRepository, "a .git file without gitdir:")
    }

    func testARepositoryWithoutOrigin() throws {
        let repo = try temporaryFolder()
        try write("[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = git@github.com:klav/klav.git\n",
                  to: repo.appendingPathComponent(".git/config"))
        XCTAssertEqual(GitRemote.origin(ofFolder: repo), .noOrigin)
    }

    func testAnHTTPSTokenNeverReachesTheField() throws {
        let repo = try temporaryFolder()
        try write("[remote \"origin\"]\n\turl = https://bot:ghp_secret@github.com/acme/web.git\n",
                  to: repo.appendingPathComponent(".git/config"))
        XCTAssertEqual(GitRemote.origin(ofFolder: repo), .url("https://github.com/acme/web.git"))
    }

    // MARK: Words

    func testWhatTheSheetSaysAboutAFolder() throws {
        XCTAssertTrue(GitRemote.Found.url("x").note(folder: "backend").contains("“backend”"))
        XCTAssertTrue(GitRemote.Found.noRepository.note(folder: "Downloads").contains(".git"))
        XCTAssertTrue(GitRemote.Found.noOrigin.note(folder: "backend").contains("origin"))

        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String) -> String { es.localizedString(forKey: key, value: "∅", table: nil) }
        XCTAssertEqual(say("Choose local repo…"), "Elegir repo local…")
        XCTAssertEqual(say("“%@” has no origin remote. Type the repository’s URL instead."),
                       "«%@» no tiene un remoto origin. Escribe la URL del repositorio.")
        XCTAssertEqual(say("No repository linked"), "Sin repositorio enlazado")
        XCTAssertEqual(say("Choose a project…"), "Elegir un proyecto…")
        XCTAssertEqual(say("Create “%@” project"), "Crear proyecto «%@»")
        XCTAssertTrue(say("General holds your personal items. Link repositories to a dedicated project instead so agents and repository views stay scoped to this repo.")
            .hasPrefix("General guarda tus elementos personales."))
    }
}
