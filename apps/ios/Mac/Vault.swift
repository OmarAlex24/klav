import SwiftUI

/// The vault: the list on the left, the item on the right.
struct VaultPane: View {
    @EnvironmentObject private var model: MacModel
    let filter: VaultFilter

    @State private var query = ""
    /// `query` as the list applies it: after a short pause in the typing,
    /// at once when it is cleared, the filter changes or the menu bar opens
    /// an item.
    @State private var searched = ""
    @State private var repoProjectFilter: String?
    /// What the list shows, worked out again only when what it depends on
    /// changes (`relist`), never on a redraw: a snapshot can hold thousands.
    @State private var listing = VaultListing()
    /// How many variables each environment in the list has (ADR 0032 §6).
    @State private var environmentCounts: [String: Int] = [:]
    /// An item opened from the menu bar, to scroll to once it is listed.
    @State private var scrollPending: String?
    /// «Show live codes» is waiting for Touch ID or the master password.
    @State private var confirmingLiveCodes = false
    @FocusState private var searching: Bool
    @FocusState private var listFocused: Bool

    /// The snapshot through this list's filter and search (`VaultListing`).
    private var items: [ItemInfo] { listing.items }

    /// The trash (ADR 0055, layer 2): read-only rows, «Restore» and
    /// «Delete forever…» on the right.
    private var inTrash: Bool { filter == .trash }

    private var projects: [ProjectInfo] { model.projects }

    /// Why the vault could not be read, while there is no list to show.
    private var problem: String? { model.vaultLoaded ? nil : model.vaultProblem }

    private var listsEnvironments: Bool { listing.hasEnvironments }

    private var projectsById: [String: ProjectInfo] {
        Dictionary(uniqueKeysWithValues: projects.map { ($0.id, $0) })
    }

    private var repoProjects: [ProjectInfo] {
        projects.filter { !$0.repos.isEmpty }
    }

    private var visibleItems: [ItemInfo] { listing.visible }

    /// The «Repositories» bar: on «Keys & environments», each of its tabs
    /// and a repository's own list (ADR 0032 §2).
    private var showsRepoBar: Bool { filter.showsRepositories }

    /// «Keys & environments» (ADR 0055 §3.1): the developer kinds share
    /// one sidebar row, and the list has their tabs.
    private var showsDeveloperTabs: Bool { filter.keysAndEnvironments }

    /// «All», then each developer kind with something in it, plus the
    /// chosen one even if it emptied (as the sidebar's kinds). Until the
    /// snapshot lands, every kind shows.
    private var developerTabs: [PaneTab<VaultFilter>] {
        let kinds = Kind.developer.filter {
            !model.vaultLoaded || (model.kindCounts[$0] ?? 0) > 0 || filter == .kind($0)
        }
        let all = Kind.developer.reduce(0) { $0 + (model.kindCounts[$1] ?? 0) }
        var tabs: [PaneTab<VaultFilter>] = [PaneTab(value: .developer, title: Text("All"), count: all)]
        for kind in kinds {
            tabs.append(PaneTab(value: .kind(kind), title: Text(verbatim: kind.plural), icon: kind.icon,
                                count: model.kindCounts[kind] ?? 0))
        }
        return tabs
    }

    var body: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                searchBar
                if inTrash {
                    Text("Restore an item to use it again, or delete it forever.")
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 14)
                        .padding(.bottom, 10)
                }
                if let id = liveCodesItem { liveCodesBar(first: id) }
                if showsDeveloperTabs {
                    // Their own hairline closes them.
                    PaneTabs(tabs: developerTabs, selected: filter, inset: 14) { model.section = .vault($0) }
                }
                if showsRepoBar {
                    repoBar.padding(.top, showsDeveloperTabs ? 10 : 0)
                }
                if showsRepoBar || !showsDeveloperTabs { Rule() }
                list
            }
            .frame(width: 320)
            Rectangle().fill(Palette.linea).frame(width: 1)
            Group {
                if inTrash {
                    // Only what the list knows: no value of a trashed item is read.
                    if let id = model.selectedItem, let item = items.first(where: { $0.id == id }) {
                        TrashedItemView(item: item).id(id)
                    } else {
                        empty
                    }
                } else if let id = model.selectedItem, let env = items.first(where: { $0.id == id && $0.kind == .environment }) {
                    // An environment has its own page (ADR 0032 §6).
                    EnvironmentDetailView(projectId: env.projectId, name: env.title).id(id)
                } else if let id = model.selectedItem {
                    ItemDetailView(id: id).id(id)
                } else {
                    empty
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .task(id: "\(model.generation)|\(listsEnvironments)") { await loadEnvironmentCounts() }
        .onAppear {
            model.loadVaultSnapshot()
            relist()
            settleSelection()
        }
        .onChange(of: filter) { _, _ in
            repoProjectFilter = nil
            searched = query
            relist()
            settleSelection()
        }
        // Typing waits for a short pause; clearing the search applies at once.
        .task(id: query) {
            let typed = query
            if !typed.isEmpty {
                try? await Task.sleep(for: .milliseconds(120))
                if Task.isCancelled { return }
            }
            searched = typed
        }
        .onChange(of: searched) { _, _ in
            relist()
            settleSelection()
        }
        .onChange(of: repoProjectFilter) { _, _ in relist() }
        .onChange(of: model.vaultItems) { _, _ in relist() }
        .onChange(of: model.trashItems) { _, _ in relist() }
        // Every landing, also one with the same list: it makes it current.
        .onChange(of: model.vaultLoadedGeneration) { _, _ in
            relist()
            settleSelection()
        }
        // A new pane (the window just opened, or another section) shows the
        // open item, however far down the list it is.
        .onAppear { scrollPending = model.selectedItem }
        // The menu bar opened an item: nothing of this list's own may hide it.
        .onChange(of: model.itemOpenRequests) { _, _ in
            query = ""
            searched = ""
            repoProjectFilter = nil
            relist()
            scrollPending = model.selectedItem
        }
    }

    /// Works the list out again from the snapshot, the filter, the search
    /// and the chip, each time one of them changes. The trash has its own
    /// list, read with the snapshot.
    private func relist() {
        listing = VaultListing((inTrash ? model.trashItems : model.vaultItems) ?? [], filter: filter,
                               query: searched, projectId: repoProjectFilter)
    }

    /// The project «Link repo…» opens on: the repository's own list or the
    /// chosen chip. Else none, and the sheet picks one that isn't General
    /// (`LinkRepoSheet.defaultProject`): the open item is often in General,
    /// which holds a person's own items, not a repository's.
    private var initialLinkProjectId: String? {
        if case .project(let id) = filter { return id }
        return repoProjectFilter
    }

    private var repoBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                if case .project(let id) = filter, let project = projectsById[id] {
                    Text(verbatim: project.displayWithRepo)
                        .font(.ui(12, .medium)).foregroundStyle(Palette.tinta)
                        .lineLimit(1).truncationMode(.middle)
                } else {
                    Text("Repositories")
                        .font(.ui(12, .medium)).foregroundStyle(Palette.gris)
                }
                Spacer(minLength: 6)
                if model.canChangeItems {
                    SmallAction(title: "Link repo…") { model.linkRepo(projectId: initialLinkProjectId) }
                }
            }
            // A repository's own list is one already: no chips there.
            if filter.keysAndEnvironments, !repoProjects.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Chip(text: String(localized: "All"), on: repoProjectFilter == nil) {
                            repoProjectFilter = nil
                        }
                        ForEach(repoProjects, id: \.id) { project in
                            Chip(text: project.primaryRepoShort ?? project.name,
                                 on: repoProjectFilter == project.id) {
                                repoProjectFilter = repoProjectFilter == project.id ? nil : project.id
                            }
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 10)
    }

    private var searchBar: some View {
        HStack(spacing: 8) {
            IconView(icon: .search, size: 14).foregroundStyle(Palette.gris)
            TextField(searchPrompt, text: $query)
                .textFieldStyle(.plain)
                .font(.ui(14))
                .focused($searching)
                .onSubmit { listFocused = true }
            Text(verbatim: "⌘F").font(.ui(11)).foregroundStyle(Palette.gris)
            // Read-only after the deletion (ADR 0037 D-C); nothing is made in the trash.
            if model.canChangeItems, !inTrash {
                IconButton(icon: .plus, label: "New item", size: 26) { model.newItem() }
                    .help("New item (⌘N)")
            }
        }
        .padding(.horizontal, 14)
        .frame(height: 52)
        .background {
            Button { searching = true } label: { EmptyView() }
                .keyboardShortcut("f", modifiers: .command)
                .opacity(0)
        }
    }

    private var searchPrompt: String {
        switch filter {
        case .all: return String(localized: "Search your vault")
        case .kind(let kind): return String(localized: "Search \(kind.plural.lowercased())")
        case .developer: return String(localized: "Search keys and environments")
        case .vault: return String(localized: "Search this vault")
        case .project: return String(localized: "Search this repository")
        case .trash: return String(localized: "Search the trash")
        }
    }

    /// On «One-time codes» with the presence gate on and the window
    /// closed, the first code one confirmation would show (ADR 0041). Not
    /// under «Ask every time», where no code stays live, nor while `klavd`
    /// may still cover the last window without asking.
    private var liveCodesItem: String? {
        guard filter == .kind(.totp), model.info?.presenceGate == true, model.presenceWindowSetting != .always,
              !model.canShowLiveCodes(), model.presenceWindowSettled() else { return nil }
        return items.first { $0.protectedBy.isEmpty && !$0.trashed && !CodeMemo.none.contains($0.id) }?.id
    }

    private func liveCodesBar(first id: String) -> some View {
        HStack(spacing: 10) {
            Text("Confirm once to show live codes.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            SmallAction(title: "Show live codes", filled: true, disabled: confirmingLiveCodes) {
                Task { await showLiveCodes(first: id) }
            }
            .accessibilityIdentifier("show-live-codes")
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 10)
    }

    private func showLiveCodes(first id: String) async {
        confirmingLiveCodes = true
        defer { confirmingLiveCodes = false }
        do {
            try await model.unlockLiveCodes(firstItemId: id)
        } catch is CancellationError {
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            model.show(Toast(text: describe(error)))
        }
    }

    private var list: some View {
        // Once per redraw, not once per row.
        let projectsById = projectsById
        let liveCodes = model.canShowLiveCodes()
        return ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 0) {
                    if let problem {
                        Notice(text: problem).padding(14)
                    } else if visibleItems.isEmpty, model.vaultLoaded {
                        Text(!searched.isEmpty ? "Nothing matches “\(searched)”." : inTrash ? "The trash is empty." : "Nothing here yet.")
                            .font(.ui(13)).foregroundStyle(Palette.gris)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                    }
                    ForEach(visibleItems) { item in
                        ItemRow(item: item,
                                repoBadge: rowBadge(for: item, projectsById),
                                variables: environmentCounts[item.id],
                                selected: model.selectedItem == item.id,
                                model: model,
                                liveCodes: liveCodes)
                            .id(item.id)
                            .onTapGesture { model.selectedItem = item.id }
                            .contextMenu {
                                if model.canChangeItems, MoveWords.canMove(item) {
                                    Button("Move…") { model.moveItem(item) }
                                }
                            }
                        Rule().padding(.leading, 58)
                    }
                }
            }
            .focusable()
            .focused($listFocused)
            .focusEffectDisabled()
            .onKeyPress(.downArrow) { move(1, proxy); return .handled }
            .onKeyPress(.upArrow) { move(-1, proxy); return .handled }
            // After each new list, not the snapshot it came from: only then is it current.
            .onChange(of: visibleItems) { _, _ in scrollToPending(proxy) }
            .onChange(of: scrollPending) { _, _ in scrollToPending(proxy) }
        }
    }

    private func scrollToPending(_ proxy: ScrollViewProxy) {
        guard let id = scrollPending, visibleItems.contains(where: { $0.id == id }) else { return }
        scrollPending = nil
        proxy.scrollTo(id, anchor: .center)
    }

    private func rowBadge(for item: ItemInfo, _ projectsById: [String: ProjectInfo]) -> String? {
        if let repo = projectsById[item.projectId]?.primaryRepoShort {
            return repo
        }
        if item.kind == .apiKey || item.kind == .database {
            return "\(item.vault) / \(item.project)"
        }
        return nil
    }

    @ViewBuilder
    private var empty: some View {
        if model.vaultLoaded {
            emptyNotice
        }
    }

    private var emptyNotice: some View {
        VStack(spacing: 14) {
            KeyGlyphShape(square: true)
                .fill(Palette.linea)
                .frame(width: 56, height: 56)
            if inTrash {
                Text(visibleItems.isEmpty ? "The trash is empty" : "Pick an item")
                    .font(.ui(15, .medium)).foregroundStyle(Palette.tinta)
                Text("What you move to the trash waits here until you restore it or delete it forever.")
                    .font(.ui(13)).foregroundStyle(Palette.gris)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 340)
            } else {
                Text(visibleItems.isEmpty ? "Your vault is empty" : "Pick an item")
                    .font(.ui(15, .medium)).foregroundStyle(Palette.tinta)
                if model.canChangeItems, model.vaultItems?.isEmpty == true {
                    if filter == .all {
                        Button("Get started") { model.section = .start }
                            .buttonStyle(PrimaryButtonStyle(compact: true))
                    }
                    Button("Import…") { model.startImport() }
                        .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                } else {
                    Text("Copy a password with ⌘C and a user name with ⇧⌘C once it’s open.")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                }
            }
        }
    }

    private func move(_ step: Int, _ proxy: ScrollViewProxy) {
        let shown = visibleItems
        guard !shown.isEmpty else { return }
        let index = shown.firstIndex { $0.id == model.selectedItem } ?? (step > 0 ? -1 : shown.count)
        let next = min(max(index + step, 0), shown.count - 1)
        model.selectedItem = shown[next].id
        proxy.scrollTo(shown[next].id)
    }

    /// Opens the first item when none is, or when the open one left the
    /// list. Only against a current snapshot: right after a save or a move
    /// to the trash the list is the old one until the next read lands, and
    /// that landing settles it again.
    private func settleSelection() {
        guard model.vaultCurrent else { return }
        if let selected = model.selectedItem, !visibleItems.contains(where: { $0.id == selected }) {
            model.selectedItem = visibleItems.first?.id
        } else if model.selectedItem == nil {
            model.selectedItem = visibleItems.first?.id
        }
    }

    /// How many variables each listed environment has (ADR 0032 §6).
    private func loadEnvironmentCounts() async {
        guard listsEnvironments else { return }
        let listed = (try? await model.run { try $0.environments(projectId: nil) }) ?? []
        guard !Task.isCancelled else { return }
        environmentCounts = Dictionary(listed.map { ($0.id, Int($0.variables)) }, uniquingKeysWith: { a, _ in a })
    }
}

/// What the vault list shows: the model's snapshot (`loadVaultSnapshot`)
/// through the list's filter, its search and the repository chip, in
/// klavd's order. Filtering it here gives what asking klavd with the same
/// query gives, without asking again. Pure, so the tests check it without
/// a window.
struct VaultListing {
    /// Through the filter and the search.
    private(set) var items: [ItemInfo] = []
    /// `items` with the chosen repository chip.
    private(set) var visible: [ItemInfo] = []
    /// `items` holds an environment, whose variables the rows count.
    private(set) var hasEnvironments = false

    init() {}

    init(_ snapshot: [ItemInfo], filter: VaultFilter, query: String, projectId: String?) {
        let text = query.trimmingCharacters(in: .whitespaces).lowercased()
        items = snapshot.filter { filter.includes($0) && (text.isEmpty || QuickSearch.matches($0, lowercased: text)) }
        visible = projectId.map { id in items.filter { $0.projectId == id } } ?? items
        hasEnvironments = items.contains { $0.kind == .environment }
    }
}

/// «Link a repository» (ADR 0032 §2): a project's Git repositories, typed
/// or read from a local clone's `origin` («Choose local repo…»), with «New
/// project…» in the project's menu. One sheet over the window
/// (`MacModel.linkRepo`), from the vault's list, an environment or an item.
/// It never picks General on its own: General holds a person's own items,
/// and a repository linked to it would show all of them as the repo's.
struct LinkRepoSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    let initialProjectId: String?

    /// Read here, so a project made with «New project…» is listed at once.
    @State private var projects: [ProjectInfo] = []
    @State private var selectedProjectId: String?
    @State private var repoInput = ""
    @State private var repos: [String] = []
    @State private var busy = false
    @State private var problem: String?
    /// What «Choose local repo…» found, and whether it filled the field.
    @State private var localNote: String?
    @State private var localFound = false
    @State private var newProject = false

    private var selectedProject: ProjectInfo? {
        projects.first { $0.id == selectedProjectId }
    }

    /// No project yet, or General: the sheet offers one for this repository.
    private var needsOwnProject: Bool {
        selectedProject.map(Self.isGeneral) ?? true
    }

    /// The project it opens on: the one asked for, if it is listed (an
    /// item's or a repository's own, General too, with the warning). Else
    /// the first that isn't General, else none.
    static func defaultProject(in projects: [ProjectInfo], initial: String?) -> ProjectInfo? {
        if let initial, let asked = projects.first(where: { $0.id == initial }) { return asked }
        return projects.first { !isGeneral($0) }
    }

    /// General, in any case: the project every vault comes with.
    static func isGeneral(_ project: ProjectInfo) -> Bool {
        project.name.caseInsensitiveCompare("General") == .orderedSame
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Title("Link a repository", size: 20)
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 22)
            .frame(height: 56)
            .overlay(alignment: .bottom) { Rule() }

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Link a Git repository to a project so Klav groups its API keys and helps agents find the right project automatically.")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)

                    VStack(alignment: .leading, spacing: 6) {
                        FieldLabel("Project")
                        ProjectMenu(projects: projects, selection: $selectedProjectId, accessibility: "Project",
                                    newProject: model.canChangeItems ? { newProject = true } : nil)
                        if let selectedProject, Self.isGeneral(selectedProject) {
                            Notice(text: String(localized: "General holds your personal items. Link repositories to a dedicated project instead so agents and repository views stay scoped to this repo."))
                                .padding(.top, 2)
                        }
                        if needsOwnProject, model.canChangeItems {
                            Button(ownProjectTitle) { newProject = true }
                                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                                .fixedSize()
                                .padding(.top, 2)
                        }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        FieldLabel("Repository URL")
                        HStack(spacing: 8) {
                            TextField(String(localized: "github.com/owner/repo or git@github.com:owner/repo.git"), text: $repoInput)
                                .textFieldStyle(.plain)
                                .font(.ui(13)).foregroundStyle(Palette.tinta)
                                .padding(.horizontal, 10).padding(.vertical, 8)
                                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                                .onSubmit { Task { await addRepo() } }
                            Button(busy ? String(localized: "Saving…") : String(localized: "Link")) {
                                Task { await addRepo() }
                            }
                            .buttonStyle(PrimaryButtonStyle(compact: true))
                            .fixedSize()
                            .disabled(busy || repoInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || selectedProject == nil)
                        }
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Button("Choose local repo…") { Task { await chooseLocalRepo() } }
                                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                                .fixedSize()
                                .disabled(busy)
                            if localFound, let localNote {
                                Text(verbatim: localNote)
                                    .font(.ui(12)).foregroundStyle(Palette.gris)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .padding(.top, 4)
                        if !localFound, let localNote {
                            Notice(text: localNote, tone: .info).padding(.top, 2)
                        }
                    }

                    if !repos.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            FieldLabel("Linked repositories")
                            FieldBlock {
                                ForEach(Array(repos.enumerated()), id: \.element) { idx, repo in
                                    if idx > 0 { Rule() }
                                    HStack {
                                        Text(verbatim: repo).font(.mono(12)).foregroundStyle(Palette.tinta)
                                        Spacer()
                                        SmallAction(title: "Remove") { Task { await removeRepo(repo) } }
                                    }
                                    .padding(.horizontal, 12).padding(.vertical, 8)
                                }
                            }
                        }
                    }

                    if let problem { Notice(text: problem) }
                }
                .padding(22)
            }
        }
        .background(Palette.papel)
        .task {
            // What the window already read first, then a fresh list.
            show(ProjectMenu.sorted(model.projects), select: initialProjectId)
            await reloadProjects(select: initialProjectId)
        }
        .onChange(of: selectedProjectId) { _, _ in syncSelected() }
        .sheet(isPresented: $newProject) {
            NewProjectSheet(vaultId: selectedProject?.vaultId,
                            initialName: GitRemote.repoName(from: repoInput) ?? "") { project in
                Task { await reloadProjects(select: project.id) }
            }
            .environmentObject(model)
        }
    }

    /// «Create “horizon” project» when the field names a repository, else
    /// «New project…»: both open «New project», the name already typed.
    private var ownProjectTitle: String {
        guard let name = GitRemote.repoName(from: repoInput) else { return String(localized: "New project…") }
        return String(localized: "Create “\(name)” project")
    }

    private func show(_ listed: [ProjectInfo], select id: String?) {
        projects = listed
        if let id, listed.contains(where: { $0.id == id }) {
            selectedProjectId = id
        } else if selectedProject == nil {
            selectedProjectId = Self.defaultProject(in: listed, initial: id)?.id
        }
        syncSelected()
    }

    private func reloadProjects(select id: String?) async {
        guard let listed = try? await model.run({ try $0.projects(vaultId: nil) }) else { return }
        show(ProjectMenu.sorted(listed), select: id)
    }

    private func syncSelected() {
        repos = selectedProject?.repos ?? []
        problem = nil
    }

    /// «Choose local repo…»: a folder, and its `origin` remote in the
    /// field, read from its Git config (never by running `git`).
    private func chooseLocalRepo() async {
        guard let folder = await FilePanels.chooseFolder(prompt: String(localized: "Choose")) else { return }
        let found = await Task.detached(priority: .userInitiated) { GitRemote.origin(ofFolder: folder) }.value
        localNote = found.note(folder: folder.lastPathComponent)
        if case .url(let url) = found {
            repoInput = url
            localFound = true
        } else {
            localFound = false
        }
    }

    private func addRepo() async {
        guard let project = selectedProject else { return }
        let raw = repoInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return }
        busy = true
        problem = nil
        do {
            let updated = try await model.setProjectRepos(vaultId: project.vaultId, projectId: project.id,
                                                          repos: repos + [raw])
            saved(updated)
            repoInput = ""
            localNote = nil
        } catch {
            problem = describe(error)
        }
        busy = false
    }

    private func removeRepo(_ repo: String) async {
        guard let project = selectedProject else { return }
        busy = true
        problem = nil
        do {
            let next = repos.filter { $0 != repo }
            let updated = try await model.setProjectRepos(vaultId: project.vaultId, projectId: project.id,
                                                          repos: next)
            saved(updated)
        } catch {
            problem = describe(error)
        }
        busy = false
    }

    /// The project as `klavd` saved it, also in the menu's list.
    private func saved(_ updated: ProjectInfo) {
        repos = updated.repos
        if let index = projects.firstIndex(where: { $0.id == updated.id }) { projects[index] = updated }
    }
}

/// Under an item's or an environment's title (ADR 0032 §2): the
/// repository its project is linked to, with «Repos…» to change them, or
/// «Link repo…» when there is none. Both open `LinkRepoSheet` on it.
struct LinkedRepoLine: View {
    @EnvironmentObject private var model: MacModel
    let projectId: String

    var body: some View {
        if let project = model.projects.first(where: { $0.id == projectId }),
           !project.repos.isEmpty || model.canChangeItems {
            HStack(alignment: .center, spacing: 8) {
                IconView(icon: .cube, size: 12).foregroundStyle(Palette.gris)
                if project.repos.isEmpty {
                    Text("No repository linked").font(.ui(12.5)).foregroundStyle(Palette.gris)
                } else {
                    Text(verbatim: Self.repos(project.repos))
                        .font(.mono(12)).foregroundStyle(Palette.tinta)
                        .lineLimit(1).truncationMode(.middle)
                        .textSelection(.enabled)
                }
                if model.canChangeItems {
                    SmallAction(title: project.repos.isEmpty ? "Link repo…" : "Repos…") {
                        model.linkRepo(projectId: projectId)
                    }
                    .fixedSize()
                }
            }
        }
    }

    /// `owner/repo`, and how many more: `owner/repo +1`.
    static func repos(_ repos: [String]) -> String {
        guard let first = repos.first.map(ProjectInfo.shortRepoName) else { return "" }
        return repos.count > 1 ? "\(first) +\(repos.count - 1)" : first
    }
}

/// A row: the site's tile, the title, the user name, the live code of an
/// item with one (docs/diseno-visual §4.1), and a temporary item's
/// countdown (ADR 0056).
private struct ItemRow: View {
    let item: ItemInfo
    let repoBadge: String?
    var variables: Int?
    let selected: Bool
    /// Plain inputs rather than the observed model: a row draws again only
    /// when what it shows changes, not on every change of the model. The
    /// model only fetches its code (`liveCode`), never observed here.
    let model: MacModel
    /// Rows fetch their own codes: with the presence gate on, only while
    /// the app's window is open (`MacModel.canShowLiveCodes`).
    let liveCodes: Bool
    @State private var noCode = false

    var body: some View {
        HStack(spacing: 12) {
            Tile(title: item.title, site: item.urls.first, size: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: item.title)
                    .font(.ui(13, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                Text(verbatim: subtitle)
                    .font(.ui(12)).foregroundStyle(Palette.gris).lineLimit(1)
            }
            Spacer(minLength: 6)
            // Its own timeline: only the rows that carry one redraw.
            if let expiresAt = item.expiresAtMs {
                ExpiryTag(expiresAtMs: expiresAt)
            }
            if !item.protectedBy.isEmpty {
                IconView(icon: .lock, size: 13).foregroundStyle(Palette.tinta)
                    .help(EnvironmentWords.protectedBy(item.protectedBy))
                    .accessibilityLabel(Text("Protected"))
            }
            // With the presence gate on, a code past the window would ask for
            // Touch ID: rows fetch only while it is open (ADR 0041), never a
            // protected item's, which asks every time (ADR 0032 §3.1). Nor a
            // trashed one: it hands nothing out until restored.
            if (item.kind == .totp || item.kind == .login) && !noCode && item.protectedBy.isEmpty
                && !item.trashed && liveCodes {
                LiveCode(id: item.id, title: item.title, style: .row,
                         fetch: fetchCode, onNone: { noCode = true })
                    .scaleEffect(0.82, anchor: .trailing)
            }
        }
        .padding(.horizontal, 14)
        .frame(height: 54)
        .background(selected ? Palette.niebla : Palette.papel)
        .overlay(alignment: .leading) {
            if selected { Rectangle().fill(Palette.tinta).frame(width: 2) }
        }
        .contentShape(Rectangle())
    }

    private var subtitle: String {
        if item.kind == .environment {
            return EnvironmentWords.row(vault: item.vault, project: item.project, variables: variables)
        }
        if let username = item.username, !username.isEmpty {
            return username
        }
        if let repoBadge {
            return repoBadge
        }
        return item.kind.shortName
    }

    private var fetchCode: @MainActor (String) async throws -> TotpInfo {
        let model = model
        return { try await model.liveCode(id: $0) }
    }
}

/// One item: its fields in a block with cross corners, secrets as noise
/// until shown, the live code, its sites, the `klav://` reference and the
/// notes. A temporary item has its strip on top (ADR 0056); once it
/// expires, only that strip and what isn't secret stay.
struct ItemDetailView: View {
    @EnvironmentObject private var model: MacModel
    let id: String

    @State private var detail: ItemDetail?
    @State private var revealed: [String: String] = [:]
    @State private var notes: String?
    @State private var previous: [PreviousPasswordInfo] = []
    @State private var problem: String?
    /// Confirming or removing the sites an agent added.
    @State private var settlingSites = false
    /// A file picked with «Attach file…», waiting for its field's name.
    @State private var attaching: PickedFile?
    /// «Extend…» or «Make permanent» is being written.
    @State private var settingExpiry = false
    /// Its expiry passed while open, or before it could be read: nothing
    /// of it is readable any more, until it is extended or purged.
    @State private var expired = false

    var body: some View {
        ScrollView {
            if let detail {
                content(detail)
                    .padding(.horizontal, 36)
                    .padding(.vertical, 30)
                    .frame(maxWidth: 680, alignment: .leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else if let problem {
                Notice(text: problem).padding(30)
            }
        }
        .task(id: model.generation) { await load() }
        .task(id: detail?.info.expiresAtMs) { await watchExpiry() }
        .onChange(of: model.phase) { _, phase in if phase != .unlocked { hideAll() } }
        .onDisappear { hideAll() }
        // Opening the editor, or coming back from it, hides what was shown.
        .onChange(of: model.editor) { _, _ in hideAll() }
        .sheet(item: $attaching) { file in
            if let detail { AttachFileSheet(detail: detail, file: file).environmentObject(model) }
        }
    }

    @ViewBuilder
    private func content(_ detail: ItemDetail) -> some View {
        let info = detail.info
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 14) {
                Tile(title: info.title, site: info.confirmedUrls.first, size: 44)
                VStack(alignment: .leading, spacing: 4) {
                    Title(info.title, size: 26)
                    Text(verbatim: "\(info.kind.shortName) · \(info.vault) / \(info.project)")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                    // A developer's key: the repository its project is for.
                    if Kind.developer.contains(info.kind) {
                        LinkedRepoLine(projectId: info.projectId).padding(.top, 2)
                    }
                }
                Spacer(minLength: 12)
                // Read-only after the deletion (ADR 0037 D-C); an expired
                // item can only be extended or made permanent.
                if model.canChangeItems, !expired {
                    HStack(spacing: 8) {
                        if MoveWords.canMove(info) {
                            Button("Move…") { model.moveItem(info) }
                                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                                .help("Move to another project")
                        }
                        Button("Edit") { model.editor = .edit(info.id) }
                            .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                            .help("Edit (⌘E)")
                    }
                    .fixedSize()
                }
            }
            if let problem { Notice(text: problem).padding(.top, 14) }
            // A temporary item (ADR 0056): when Klav deletes it, and the
            // ways to keep it longer.
            if let expiresAt = info.expiresAtMs {
                TemporaryStrip(expiresAtMs: expiresAt, compact: true, busy: settingExpiry,
                               onSet: model.canChangeItems ? { setExpiry($0) } : nil)
                    .padding(.top, 14)
            }
            // Protected by a reference from a protected environment (ADR
            // 0032 §3.1): klavd asks for Touch ID on every Show and Copy.
            if !info.protectedBy.isEmpty {
                ProtectedNotice(text: EnvironmentWords.protectedBy(info.protectedBy)).padding(.top, 14)
            }

            if !expired { readable(detail) }

            // After the deletion the log is gone with the account (D-C).
            if !model.accountDeleted { WhoUsedIt(itemId: id) }

            Text(verbatim: "Updated \(Date(timeIntervalSince1970: Double(info.updatedAt) / 1000).formatted(date: .abbreviated, time: .shortened)) · version \(info.version)")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .padding(.top, 24)

            if model.canChangeItems {
                Button("Move to the trash…") { model.trashing = info }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                    .padding(.top, 12)
            }
        }
        .background {
            // Copy shortcuts of the open item.
            Group {
                Button("") { Task { await copyField(named: "password") } }
                    .keyboardShortcut("c", modifiers: .command)
                Button("") { Task { await copyField(named: "username") } }
                    .keyboardShortcut("c", modifiers: [.command, .shift])
            }
            .opacity(0)
        }
    }

    /// What reading the item shows: its fields, sites, reference, notes,
    /// previous passwords and files. Never once it expired.
    @ViewBuilder
    private func readable(_ detail: ItemDetail) -> some View {
        let info = detail.info
        VStack(alignment: .leading, spacing: 0) {
            // Sites get their own rows below, with «Open».
            let shown = detail.fields.filter { $0.filled && $0.kind != .totp && $0.kind != .file && $0.kind != .url }
            VStack(spacing: 0) {
                ForEach(Array(shown.enumerated()), id: \.element.name) { index, field in
                    if index > 0 { Rule() }
                    fieldRow(field)
                }
                if detail.hasTotp {
                    if !shown.isEmpty { Rule() }
                    // A protected item's code, or any while the presence
                    // window is closed, waits for «Show» (ADR 0032 §3.1, ADR
                    // 0041); otherwise it is live, from item to item.
                    let onDemand = model.codeOnDemand(protectedBy: info.protectedBy)
                    LiveCode(id: id, title: info.title, style: .field,
                             fetch: onDemand ? askCode(opensWindow: info.protectedBy.isEmpty) : liveCode,
                             onError: { error in
                                 if !(error is CancellationError) { problem = describe(error) }
                             },
                             onCopy: { model.copy($0) },
                             onDemand: onDemand)
                        // Anew when the window opens or closes: live, or
                        // hidden behind «Show».
                        .id("\(id)#\(onDemand)")
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                // Only the sites the person confirmed: the ones an agent
                // added go below, apart (ADR 0030 §7).
                ForEach(Array(info.confirmedUrls.enumerated()), id: \.offset) { _, url in
                    Rule()
                    row(label: "Website") {
                        Text(verbatim: url).font(.ui(14)).foregroundStyle(Palette.tinta).textSelection(.enabled)
                    } actions: {
                        if let link = URL(string: url.contains("://") ? url : "https://\(url)") {
                            SmallAction(title: "Open") { NSWorkspace.shared.open(link) }
                        }
                    }
                }
                Rule()
                row(label: "Reference for agents") {
                    Text(verbatim: info.reference).font(.mono(12)).foregroundStyle(Palette.gris)
                        .textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                } actions: {
                    IconButton(icon: .copy, label: "Copy the reference for agents", size: 26) {
                        model.copy(info.reference)
                    }
                }
            }
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            .crossCorners()
            .padding(.top, 24)

            if !info.pendingUrls.isEmpty { agentSites(info) }

            // Whether Sentinel may use it (ADR 0055 §3.2); nothing after
            // the deletion, when there is no account to run it for.
            if !model.accountDeleted { SentinelItemSection(item: info) }

            if detail.hasNotes {
                SectionLabel("Notes").padding(.top, 28).padding(.bottom, 10)
                if let notes {
                    Text(verbatim: notes).font(.ui(14)).foregroundStyle(Palette.tinta)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                } else {
                    Button("Show notes") { Task { await showNotes() } }
                        .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                }
            }

            if !previous.isEmpty {
                SectionLabel("Previous passwords").padding(.top, 28).padding(.bottom, 10)
                VStack(spacing: 0) {
                    ForEach(Array(previous.enumerated()), id: \.element.index) { index, entry in
                        if index > 0 { Rule() }
                        row(label: LocalizedStringKey(previousLabel(entry))) {
                            MaskedValue(value: nil)
                        } actions: {
                            IconButton(icon: .copy, label: "Copy", size: 26) { Task { await copyPrevious(entry) } }
                        }
                    }
                }
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            }

            attachments(detail)
        }
    }

    /// Sites an agent added (ADR 0030 §7): never filled until the person
    /// confirms them. As in `klav item sites`, the extension and the
    /// iPhone, Confirm and Remove act on all of them.
    @ViewBuilder
    private func agentSites(_ info: ItemInfo) -> some View {
        let agent = info.authorAgentId.flatMap { model.knownAgents[$0]?.name }
        Group {
            if let agent {
                SectionLabel(String(localized: "Sites added by \(agent)"))
            } else {
                SectionLabel("Sites added by an agent")
            }
        }
        .padding(.top, 28)
        .padding(.bottom, 10)
        VStack(spacing: 0) {
            ForEach(Array(info.pendingUrls.enumerated()), id: \.offset) { index, url in
                if index > 0 { Rule() }
                row(label: "Not confirmed") {
                    // The whole URL: a look-alike must be readable.
                    Text(verbatim: url).font(.ui(14)).foregroundStyle(Palette.tinta)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                } actions: {
                    EmptyView()
                }
            }
        }
        .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
        Text("Klav doesn’t fill them until you confirm them. Confirm only sites you know are this login’s.")
            .font(.ui(12.5)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 10)
        if model.canChangeItems {
            HStack(spacing: 8) {
                Button("Confirm") { Task { await settleSites(info, remove: false) } }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .accessibilityLabel(Text("Confirm the sites the agent added"))
                Button("Remove") { Task { await settleSites(info, remove: true) } }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                    .accessibilityLabel(Text("Remove the sites the agent added"))
            }
            .disabled(settlingSites)
            .padding(.top, 10)
        }
    }

    /// Attachments (ADR 0055, layer 2): each file field with its file and
    /// «Save…», which hands the bytes out through the presence gate, and
    /// «Attach file…» while items can change.
    @ViewBuilder
    private func attachments(_ detail: ItemDetail) -> some View {
        let files = ItemAttachment.of(detail)
        if !files.isEmpty || model.canChangeItems {
            SectionLabel("Attachments").padding(.top, 28).padding(.bottom, 10)
            if !files.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(files.enumerated()), id: \.element.field.name) { index, file in
                        if index > 0 { Rule() }
                        row(label: LocalizedStringKey(file.field.displayName)) {
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(verbatim: file.attachment.fileName)
                                    .font(.ui(14)).foregroundStyle(Palette.tinta)
                                    .lineLimit(1).truncationMode(.middle)
                                Text(verbatim: Int64(file.attachment.size).formatted(.byteCount(style: .file)))
                                    .font(.ui(12)).foregroundStyle(Palette.gris)
                            }
                        } actions: {
                            SmallAction(title: "Save…", label: String(localized: "Save \(file.attachment.fileName)")) {
                                Task { await save(file) }
                            }
                        }
                    }
                }
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            }
            if model.canChangeItems {
                Button("Attach file…") { Task { await pickAttachment() } }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .padding(.top, files.isEmpty ? 0 : 10)
            }
        }
    }

    /// «Save…»: where first, then the bytes (Touch ID or the master
    /// password, ADR 0041), written for this user only (0600).
    private func save(_ file: ItemAttachment) async {
        guard let url = await FilePanels.saveLocation(suggesting: file.attachment.fileName) else { return }
        let id = id, field = file.field.name
        do {
            let data = try await model.attachmentBytes(itemId: id, field: field)
            try PrivateFile.save(data, to: url)
            model.show(Toast(text: String(localized: "Saved \(url.lastPathComponent).")))
        } catch is CancellationError {
        } catch KlavError.Locked {
            model.refresh()
        } catch let error as KlavError {
            problem = error.macMessage
        } catch {
            problem = String(localized: "Couldn’t save \(url.lastPathComponent): \(error.localizedDescription)")
        }
    }

    private func pickAttachment() async {
        guard let url = await FilePanels.choose(multiple: false, prompt: String(localized: "Attach")).first else { return }
        switch await PickedFile.read(url) {
        case .success(let file): attaching = file
        case .failure(let why): problem = why.message
        }
    }

    private func settleSites(_ info: ItemInfo, remove: Bool) async {
        settlingSites = true
        defer { settlingSites = false }
        problem = nil
        do {
            try await model.settleSites(info, remove: remove)
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }

    private func fieldRow(_ field: FieldInfo) -> some View {
        // The iPhone's name for a known field, in the interface's language.
        row(label: LocalizedStringKey(field.displayName)) {
            if field.secret {
                MaskedValue(value: revealed[field.name])
            } else {
                Text(verbatim: field.value ?? "").font(.ui(14)).foregroundStyle(Palette.tinta)
                    .textSelection(.enabled)
            }
        } actions: {
            if field.secret {
                SmallAction(title: revealed[field.name] == nil ? "Show" : "Hide") {
                    Task { await toggle(field) }
                }
            }
            IconButton(icon: .copy, label: "Copy", size: 26) { Task { await copy(field) } }
                .help(field.kind == .password ? "Copy (⌘C)" : field.kind == .username ? "Copy (⇧⌘C)" : "Copy")
        }
    }

    private func row<Value: View, Actions: View>(label: LocalizedStringKey,
                                                 @ViewBuilder value: () -> Value,
                                                 @ViewBuilder actions: () -> Actions) -> some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(label).font(.ui(12)).foregroundStyle(Palette.gris)
                value()
            }
            Spacer(minLength: 8)
            HStack(spacing: 6) { actions() }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    /// «Show»: the code through the gate (Touch ID or the master password).
    /// An unprotected item's opens the window, and every code goes live.
    private func askCode(opensWindow: Bool) -> @MainActor (String) async throws -> TotpInfo {
        let model = model
        return { id in
            let code = try await model.value({ try $0.totp(id: id) },
                                             withPassword: { try $0.totpWithPassword(id: id, password: $1) })
            if opensWindow { model.notePresenceConfirmed() }
            return code
        }
    }

    /// While the window is open: never a question of its own.
    private var liveCode: @MainActor (String) async throws -> TotpInfo {
        let model = model
        return { try await model.liveCode(id: $0) }
    }

    /// A value of this item came through the gate: unless it is protected
    /// (every time, ADR 0032 §3.1), the window is open now.
    private func confirmed() {
        if detail?.info.protectedBy.isEmpty == true { model.notePresenceConfirmed() }
    }

    private func previousLabel(_ entry: PreviousPasswordInfo) -> String {
        let until = Date(timeIntervalSince1970: Double(entry.toMs) / 1000).formatted(date: .abbreviated, time: .omitted)
        return entry.unconfirmed
            ? String(localized: "Generated, not confirmed · \(until)")
            : String(localized: "Until \(until)")
    }

    // MARK: Loading and values

    private func load() async {
        let id = id
        do {
            detail = try await model.run { try $0.item(id: id) }
            #if DEBUG
            if let detail, Snapshot.takeTrashSheet() { model.trashing = detail.info }
            if Snapshot.takeAttachSheet() { attaching = Snapshot.sampleAttachment }
            #endif
            previous = (try? await model.run { try $0.passwordHistory(id: id) })?.entries ?? []
            problem = nil
            // Its «Sentinel» row reads the account's proxy once, not per item.
            if let detail, SentinelItemState.considers(detail.info.kind) {
                await model.loadCredentialProxy(ifMissing: true)
            }
        } catch KlavError.Locked {
            model.refresh()
        } catch KlavError.NotFound where expiredInfo != nil {
            // klavd reads nothing of an expired item (ADR 0056 §2), yet it
            // waits for its purge: what the list knew stays, with the strip.
            if let info = expiredInfo, detail == nil {
                detail = ItemDetail(info: info, fields: [], hasNotes: false, hasTotp: false, attachments: [])
            }
            expired = true
            hideAll()
            problem = nil
        } catch {
            problem = describe(error)
        }
    }

    /// The item as last seen, if it is temporary and its time is up.
    private var expiredInfo: ItemInfo? {
        let info = detail?.info ?? model.vaultItems?.first { $0.id == id }
        guard let info, ExpiryFormatting.isExpired(info.expiresAtMs, now: ExpiryFormatting.now()) else { return nil }
        return info
    }

    /// Flips to the expired state at the expiry itself, without waiting for
    /// the next read: whatever was shown goes with it.
    private func watchExpiry() async {
        guard let expiresAt = detail?.info.expiresAtMs else {
            expired = false
            return
        }
        let left = expiresAt - ExpiryFormatting.now()
        if left > 0 {
            expired = false
            try? await Task.sleep(for: .milliseconds(left))
            if Task.isCancelled { return }
        }
        expired = true
        hideAll()
    }

    /// «Extend…» or «Make permanent» (nil).
    private func setExpiry(_ expiresAtMs: Int64?) {
        settingExpiry = true
        problem = nil
        Task {
            defer { settingExpiry = false }
            do {
                try await model.setItemExpiry(id, expiresAtMs: expiresAtMs)
            } catch KlavError.Locked {
                model.refresh()
            } catch {
                problem = describe(error)
            }
        }
    }

    private func value(_ name: String) async -> String? {
        let id = id
        do {
            let value = try await model.value({ try $0.fieldValue(id: id, field: name) },
                                              withPassword: { try $0.fieldValueWithPassword(id: id, field: name, password: $1) })
            confirmed()
            return value
        } catch is CancellationError {
            return nil
        } catch {
            problem = describe(error)
            return nil
        }
    }

    private func toggle(_ field: FieldInfo) async {
        if revealed[field.name] != nil {
            revealed[field.name] = nil
        } else if let value = await value(field.name) {
            revealed[field.name] = value
        }
    }

    private func copy(_ field: FieldInfo) async {
        if field.secret || field.value == nil {
            if let value = await value(field.name) { model.copy(value) }
        } else if let value = field.value {
            model.copy(value)
        }
    }

    private func copyField(named name: String) async {
        guard let field = detail?.fields.first(where: { $0.name == name || $0.kind == (name == "password" ? .password : .username) })
        else { return }
        await copy(field)
    }

    private func showNotes() async {
        let id = id
        do {
            notes = try await model.value({ try $0.notes(id: id) },
                                          withPassword: { try $0.notesWithPassword(id: id, password: $1) }) ?? ""
            confirmed()
        } catch is CancellationError {
        } catch {
            problem = describe(error)
        }
    }

    private func copyPrevious(_ entry: PreviousPasswordInfo) async {
        let id = id, index = entry.index
        do {
            let value = try await model.value(
                { try $0.previousPassword(id: id, index: index) },
                withPassword: { try $0.previousPasswordWithPassword(id: id, index: index, password: $1) })
            confirmed()
            model.copy(value)
        } catch is CancellationError {
        } catch {
            problem = describe(error)
        }
    }

    private func hideAll() {
        revealed = [:]
        notes = nil
    }
}

/// A trashed item (ADR 0055, layer 2): what the list knows of it, read
/// only, and «Restore» or «Delete forever…». No value of it is read.
struct TrashedItemView: View {
    @EnvironmentObject private var model: MacModel
    let item: ItemInfo

    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .center, spacing: 14) {
                    Tile(title: item.title, site: item.confirmedUrls.first, size: 44)
                    VStack(alignment: .leading, spacing: 4) {
                        Title(item.title, size: 26)
                        Text(verbatim: "\(item.kind.shortName) · \(item.vault) / \(item.project)")
                            .font(.ui(13)).foregroundStyle(Palette.gris)
                    }
                    Spacer(minLength: 12)
                }
                if let problem { Notice(text: problem).padding(.top, 14) }

                VStack(spacing: 0) {
                    if let username = item.username, !username.isEmpty {
                        line("Username") {
                            Text(verbatim: username).font(.ui(14)).foregroundStyle(Palette.tinta).textSelection(.enabled)
                        }
                        Rule()
                    }
                    ForEach(Array(item.urls.enumerated()), id: \.offset) { _, url in
                        line("Website") {
                            Text(verbatim: url).font(.ui(14)).foregroundStyle(Palette.tinta).textSelection(.enabled)
                        }
                        Rule()
                    }
                    line("Last changed") {
                        Text(verbatim: Date(timeIntervalSince1970: Double(item.updatedAt) / 1000)
                            .formatted(date: .abbreviated, time: .shortened))
                            .font(.ui(14)).foregroundStyle(Palette.tinta)
                    }
                }
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                .crossCorners()
                .padding(.top, 24)

                Text("While it’s in the trash, agents and klav run can’t reach it by its reference. Restore it to use it again.")
                    .font(.ui(12.5)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 10)

                if model.canChangeItems {
                    HStack(spacing: 8) {
                        Button(busy ? "Restoring…" : "Restore") { Task { await restore() } }
                            .buttonStyle(PrimaryButtonStyle(compact: true))
                            .fixedSize()
                        Button("Delete forever…") { model.purging = item }
                            .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                    }
                    .disabled(busy)
                    .padding(.top, 24)
                }
            }
            .padding(.horizontal, 36)
            .padding(.vertical, 30)
            .frame(maxWidth: 680, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func line<Value: View>(_ label: LocalizedStringKey, @ViewBuilder value: () -> Value) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.ui(12)).foregroundStyle(Palette.gris)
            value()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private func restore() async {
        busy = true
        defer { busy = false }
        problem = nil
        do {
            try await model.restore(item)
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }
}

/// «Delete forever», confirmed in a sheet like «Move to the trash»: Return
/// does nothing here, Escape cancels.
struct PurgeSheet: View {
    @EnvironmentObject private var model: MacModel
    let item: ItemInfo
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title("Delete “\(item.title)” forever?", size: 20)
            Text("There’s no undo: it’s deleted from all your devices, and nobody can restore it.")
                .font(.ui(14)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            if let problem { Notice(text: problem) }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { model.purging = nil }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                Button(busy ? "Deleting…" : "Delete forever") { Task { await purge() } }
                    .buttonStyle(SecondaryButtonStyle(compact: true, danger: true, block: false))
                    .disabled(busy)
            }
            .padding(.top, 6)
        }
        .padding(24)
        .frame(width: 400)
        .background(Palette.papel)
    }

    private func purge() async {
        busy = true
        defer { busy = false }
        problem = nil
        do {
            try await model.purge(item)
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }
}
