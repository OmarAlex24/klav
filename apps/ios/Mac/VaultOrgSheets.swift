import SwiftUI

/// What a new vault's or project's name may be before `klavd` sees it:
/// klav-core's `validate_name` (1 to 64 characters, no `/`, no control
/// characters, not an ID) and klav-client's uniqueness, which ignores
/// ASCII case. `klavd` checks the same, so this only says it sooner.
enum VaultNames {
    /// What the sheet says under the field, or nil. An empty name says
    /// nothing: the button is off.
    static func problem(_ name: String, taken: [String]) -> String? {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }
        // klav-core counts characters as Rust does: Unicode scalars.
        if trimmed.unicodeScalars.count > 64 { return String(localized: "Use 64 characters at most.") }
        if trimmed.contains("/") { return String(localized: "A name can’t contain “/”.") }
        if trimmed.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            return String(localized: "A name can’t contain line breaks or tabs.")
        }
        if AttachmentNames.looksLikeId(trimmed) { return String(localized: "That looks like an ID. Choose a name.") }
        if taken.contains(where: { key($0) == key(trimmed) }) {
            return String(localized: "There’s already one called “\(trimmed)”.")
        }
        return nil
    }

    /// Whether `name` can be sent.
    static func isValid(_ name: String, taken: [String]) -> Bool {
        !name.trimmingCharacters(in: .whitespaces).isEmpty && problem(name, taken: taken) == nil
    }

    /// klav-client compares names with `eq_ignore_ascii_case`.
    private static func key(_ text: String) -> String {
        String(text.map { $0.isASCII ? Character($0.lowercased()) : $0 })
    }
}

/// «Where»: a project, with «New project…» and «New vault…» at the end
/// (ADR 0055, layer 2), so the place to save or import into can be made
/// right there. The item editor and the import share it.
struct ProjectMenu: View {
    let projects: [ProjectInfo]
    @Binding var selection: String?
    var accessibility: LocalizedStringKey = "Where to save it"
    /// Nil: no «New …» entries (read-only after the deletion).
    var newProject: (() -> Void)?
    var newVault: (() -> Void)?

    var body: some View {
        MenuField(chosen: projects.first { $0.id == selection }?.displayWithRepo,
                  prompt: "Choose a project…", accessibility: accessibility) {
            ForEach(projects, id: \.id) { project in
                Button(project.displayWithRepo) { selection = project.id }
            }
            if newProject != nil || newVault != nil {
                Divider()
                if let newProject { Button("New project…", action: newProject) }
                if let newVault { Button("New vault…", action: newVault) }
            }
        }
    }

    /// The projects as the pickers list them: by vault, then by name.
    static func sorted(_ projects: [ProjectInfo]) -> [ProjectInfo] {
        projects.sorted { ($0.vault, $0.name) < ($1.vault, $1.name) }
    }

    /// The default place: Personal / General, else the first one.
    static func standard(_ projects: [ProjectInfo]) -> ProjectInfo? {
        projects.first { $0.vault == "Personal" && $0.name == "General" } ?? projects.first
    }

    /// The project a new vault came with: its «General», else its first.
    static func first(in vaultId: String, of projects: [ProjectInfo]) -> ProjectInfo? {
        let own = projects.filter { $0.vaultId == vaultId }
        return own.first { $0.name == "General" } ?? own.first
    }
}

/// A menu drawn as a field: what is chosen (or `prompt`, in grey), «▾»
/// and a line around it. «Where», «Vault» and «Project» are one.
struct MenuField<Items: View>: View {
    /// Shown as is; nil: `prompt`.
    let chosen: String?
    var prompt: LocalizedStringKey = ""
    let accessibility: LocalizedStringKey
    @ViewBuilder var items: Items

    var body: some View {
        Menu {
            items
        } label: {
            HStack {
                if let chosen {
                    Text(verbatim: chosen)
                        .font(.ui(14)).foregroundStyle(Palette.tinta)
                } else {
                    Text(prompt)
                        .font(.ui(14)).foregroundStyle(Palette.gris)
                }
                Spacer()
                Text(verbatim: "▾").font(.ui(10)).foregroundStyle(Palette.gris).accessibilityHidden(true)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 40)
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .accessibilityLabel(accessibility)
    }
}

/// «Vault»: one of the account's vaults, by ID.
struct VaultMenu: View {
    let vaults: [VaultInfo]
    @Binding var selection: String?

    var body: some View {
        MenuField(chosen: vaults.first { $0.id == selection }?.name ?? "", accessibility: "Vault") {
            ForEach(vaults, id: \.id) { vault in
                Button(vault.name) { selection = vault.id }
            }
        }
    }
}

/// File › New Vault…: a name, checked as it is typed. `klavd` makes the
/// vault's key and its «General» project.
struct NewVaultSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    var created: (VaultInfo) -> Void = { _ in }

    @State private var name = ""
    @State private var busy = false
    @State private var problem: String?
    @FocusState private var focused: Bool

    private var taken: [String] { model.vaults.map(\.name) }

    var body: some View {
        OrgSheet(title: "New vault",
                 explanation: "A vault keeps its items apart, under its own key. Klav adds a General project to it.",
                 actionTitle: busy ? "Creating…" : "Create vault",
                 canCreate: !busy && VaultNames.isValid(name, taken: taken),
                 problem: problem ?? VaultNames.problem(name, taken: taken),
                 create: { Task { await create() } }) {
            FieldLabel("Name")
            TextField("", text: $name, prompt: placeholder("Family, Side project…", font: .ui(14)))
                .textFieldStyle(.plain)
                .focused($focused)
                .inputBox(focused: focused, font: .ui(14))
                .onSubmit { Task { await create() } }
                .onChange(of: name) { _, _ in problem = nil }
        }
        .onAppear { focused = true }
    }

    private func create() async {
        guard !busy, VaultNames.isValid(name, taken: taken) else { return }
        busy = true
        defer { busy = false }
        let wanted = name.trimmingCharacters(in: .whitespaces)
        do {
            let vault = try await model.createVault(name: wanted)
            created(vault)
            dismiss()
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }
}

/// File › New Project…: the vault and a name. Agents are granted
/// projects, so a project is also where an agent's access starts.
struct NewProjectSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    /// The vault it opens on; nil: the one the window shows, else Personal.
    var vaultId: String?
    /// The name already typed: «Link a repository» passes the repo's.
    var initialName = ""
    var created: (ProjectInfo) -> Void = { _ in }

    @State private var chosenVault: String?
    @State private var name = ""
    @State private var busy = false
    @State private var problem: String?
    @FocusState private var focused: Bool

    private var taken: [String] {
        model.projects.filter { $0.vaultId == chosenVault }.map(\.name)
    }

    private var canCreate: Bool { !busy && chosenVault != nil && VaultNames.isValid(name, taken: taken) }

    var body: some View {
        OrgSheet(title: "New project",
                 explanation: "Projects group items inside a vault. Agents are granted projects, never a whole vault.",
                 actionTitle: busy ? "Creating…" : "Create project",
                 canCreate: canCreate,
                 problem: problem ?? VaultNames.problem(name, taken: taken),
                 create: { Task { await create() } }) {
            FieldLabel("Vault")
            VaultMenu(vaults: model.vaults, selection: $chosenVault)
            FieldLabel("Name").padding(.top, 6)
            TextField("", text: $name, prompt: placeholder("Backend, Home, Taxes…", font: .ui(14)))
                .textFieldStyle(.plain)
                .focused($focused)
                .inputBox(focused: focused, font: .ui(14))
                .onSubmit { Task { await create() } }
                .onChange(of: name) { _, _ in problem = nil }
        }
        .onAppear {
            chosenVault = vaultId ?? shownVault ?? (model.vaults.first { $0.name == "Personal" } ?? model.vaults.first)?.id
            if name.isEmpty { name = initialName }
            focused = true
        }
        .onChange(of: chosenVault) { _, _ in problem = nil }
    }

    /// The vault the window's list shows, if it shows one.
    private var shownVault: String? {
        if case .vault(.vault(let id)) = model.section { return id }
        return nil
    }

    private func create() async {
        guard canCreate, let vault = chosenVault else { return }
        busy = true
        defer { busy = false }
        let wanted = name.trimmingCharacters(in: .whitespaces)
        do {
            let project = try await model.createProject(vaultId: vault, name: wanted)
            created(project)
            dismiss()
        } catch KlavError.Locked {
            model.refresh()
        } catch {
            problem = describe(error)
        }
    }
}

/// What «Move…» offers and what it says before `klavd` would refuse
/// (`klav item move`, klav-client's `move_item`). On the main actor, as
/// the views whose helpers it uses.
@MainActor
enum MoveWords {
    /// `klavd` moves neither a trashed item (restore it first) nor an
    /// environment, which belongs to its project. Klav's own items never
    /// reach the vault's list.
    static func canMove(_ item: ItemInfo) -> Bool {
        !item.trashed && item.kind != .environment
    }

    /// Where the sheet opens, never the item's own project: another
    /// project of its vault, else Personal / General or the first one
    /// elsewhere. Nil: the item's project is the only one.
    static func defaultDestination(for item: ItemInfo, in projects: [ProjectInfo]) -> ProjectInfo? {
        let others = ProjectMenu.sorted(projects).filter { $0.id != item.projectId }
        return others.first { $0.vaultId == item.vaultId } ?? ProjectMenu.standard(others)
    }

    /// The project a vault chosen in the sheet opens on: its General, else
    /// its first, leaving out the item's own while there is another.
    static func firstProject(in vaultId: String, for item: ItemInfo, of projects: [ProjectInfo]) -> ProjectInfo? {
        let own = ProjectMenu.sorted(projects).filter { $0.vaultId == vaultId }
        let others = own.filter { $0.id != item.projectId }
        return others.first(where: LinkRepoSheet.isGeneral) ?? others.first ?? own.first
    }

    /// Why `project` can't take the item, as klav-client refuses it: the
    /// project it is already in, or a title a live item there has
    /// (`titleTaken`). Nil: it can.
    static func problem(_ item: ItemInfo, to project: ProjectInfo, items: [ItemInfo]) -> String? {
        if project.id == item.projectId {
            return String(localized: "“\(item.title)” is already in \(project.vault) / \(project.name). Choose another project.")
        }
        if titleTaken(item.title, in: project.id, items: items.filter { $0.id != item.id }) {
            return String(localized: "\(project.vault) / \(project.name) already has an item called “\(item.title)”. Rename one of them first.")
        }
        return nil
    }
}

/// «Move…» (`klav item move`): the item and where it is, then a vault and
/// one of its projects. `klavd` makes a copy there under a fresh item key
/// and a new ID, then moves the item to the trash. The sheet says first
/// what `klavd` would refuse, and opens on another project than the
/// item's own.
struct MoveItemSheet: View {
    @EnvironmentObject private var model: MacModel
    let item: ItemInfo

    @State private var vaultId: String?
    @State private var projectId: String?
    @State private var busy = false
    @State private var problem: String?

    private var projects: [ProjectInfo] { ProjectMenu.sorted(model.projects) }
    private var destination: ProjectInfo? { projects.first { $0.id == projectId } }
    private var hint: String? {
        destination.flatMap { MoveWords.problem(item, to: $0, items: model.vaultItems ?? []) }
    }
    private var canMove: Bool { !busy && destination != nil && hint == nil }

    /// A project of the chosen vault: its name, and its repository when it
    /// has one (the vault is in the menu above).
    private static func label(_ project: ProjectInfo) -> String {
        guard let repo = project.primaryRepoShort else { return project.name }
        return "\(project.name) · \(repo)"
    }

    var body: some View {
        OrgSheet(title: "Move to another project",
                 explanation: "Klav creates a fresh copy with a new encryption key in the project you choose, then moves this one to the trash. Its reference for agents changes too.",
                 actionTitle: busy ? "Moving…" : "Move",
                 canCreate: canMove,
                 problem: problem ?? hint,
                 create: { Task { await move() } }) {
            FieldBlock {
                HStack(spacing: 12) {
                    Tile(title: item.title, site: item.confirmedUrls.first, size: 30)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: item.title)
                            .font(.ui(13, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                        Text(verbatim: "\(item.kind.shortName) · \(item.vault) / \(item.project)")
                            .font(.ui(12)).foregroundStyle(Palette.gris).lineLimit(1)
                    }
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .accessibilityElement(children: .combine)
            }
            .padding(.bottom, 10)
            FieldLabel("Vault")
            VaultMenu(vaults: model.vaults, selection: $vaultId)
            FieldLabel("Project").padding(.top, 6)
            MenuField(chosen: destination.map(Self.label), prompt: "Choose a project…", accessibility: "Project") {
                ForEach(projects.filter { $0.vaultId == vaultId }, id: \.id) { project in
                    Button(Self.label(project)) { projectId = project.id }
                }
            }
        }
        .onAppear {
            let start = MoveWords.defaultDestination(for: item, in: projects)
            vaultId = start?.vaultId ?? item.vaultId
            projectId = start?.id ?? item.projectId
        }
        .onChange(of: vaultId) { _, vault in
            problem = nil
            // Another vault: one of its projects, never the item's own.
            guard let vault, destination?.vaultId != vault else { return }
            projectId = MoveWords.firstProject(in: vault, for: item, of: projects)?.id
        }
        .onChange(of: projectId) { _, _ in problem = nil }
    }

    private func move() async {
        guard canMove, let destination else { return }
        busy = true
        defer { busy = false }
        problem = nil
        do {
            // The model closes the sheet and opens the copy.
            _ = try await model.move(item, to: destination)
        } catch KlavError.Locked {
            model.refresh()
        } catch KlavError.NotSupported {
            problem = String(localized: "Klav’s background service is too old to move items. Update Klav, or run klav item move in the terminal.")
        } catch {
            problem = describe(error)
        }
    }
}

/// The frame these sheets share: a title, a line on what it is, the
/// fields, what went wrong, and Cancel with the action. Escape cancels.
private struct OrgSheet<Fields: View>: View {
    @Environment(\.dismiss) private var dismiss
    let title: LocalizedStringKey
    let explanation: LocalizedStringKey
    let actionTitle: LocalizedStringKey
    let canCreate: Bool
    let problem: String?
    let create: () -> Void
    @ViewBuilder var fields: Fields

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Title(title, size: 20)
            Text(explanation)
                .font(.ui(13)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.bottom, 8)
            fields
            if let problem { Notice(text: problem).padding(.top, 4) }
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                Button(action: create) { Text(actionTitle) }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canCreate)
            }
            .padding(.top, 10)
        }
        .padding(24)
        .frame(width: 420)
        .background(Palette.papel)
    }
}
