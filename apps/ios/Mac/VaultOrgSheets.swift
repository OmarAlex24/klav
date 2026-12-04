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
        Menu {
            ForEach(projects, id: \.id) { project in
                Button(project.displayWithRepo) { selection = project.id }
            }
            if newProject != nil || newVault != nil {
                Divider()
                if let newProject { Button("New project…", action: newProject) }
                if let newVault { Button("New vault…", action: newVault) }
            }
        } label: {
            HStack {
                if let chosen = projects.first(where: { $0.id == selection }) {
                    Text(verbatim: chosen.displayWithRepo)
                        .font(.ui(14)).foregroundStyle(Palette.tinta)
                } else {
                    Text("Choose a project…")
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
            Menu {
                ForEach(model.vaults, id: \.id) { vault in
                    Button(vault.name) { chosenVault = vault.id }
                }
            } label: {
                HStack {
                    Text(verbatim: model.vaults.first { $0.id == chosenVault }?.name ?? "")
                        .font(.ui(14)).foregroundStyle(Palette.tinta)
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
            .accessibilityLabel("Vault")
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

/// The frame both sheets share: a title, a line on what it is, the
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
