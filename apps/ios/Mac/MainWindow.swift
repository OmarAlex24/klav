import AppKit
import SwiftUI

/// The window: the lock screen, or the sidebar with the vault and its
/// health, the requests, and, once there is something for them, the
/// developer's keys and the agents with Sentinel (ADR 0055 §3).
struct MainWindow: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        Group {
            // One branch for the setup, whatever the phase under it: a new
            // SetupView would drop the account sheet (and the new account's
            // kit) when klavd goes locked, then unlocked, while it is open.
            if model.showsSetup {
                SetupView()
            } else {
                switch model.phase {
                case .unlocked:
                    HStack(spacing: 0) {
                        Sidebar()
                            .frame(width: 228)
                        Rectangle().fill(Palette.linea).frame(width: 1)
                        VStack(spacing: 0) {
                            // ADR 0037 §7.4: while the deletion is pending.
                            DeletionBand()
                            // §7.6, D-C: after it, the vault read-only.
                            DeletedBand()
                            // An older klav on the PATH (docs/macos.md §3):
                            // shown in the window too, not only the menu bar.
                            OlderCLIsBand(show: {
                                openSettings()
                                NSApp.activate()
                            })
                            content
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        }
                    }
                    .task(id: model.info?.running) { await installer.refresh(info: model.info) }
                case .locked:
                    LockScreen()
                case .starting, .signedOut, .noDaemon:
                    Palette.papel
                }
            }
        }
        .frame(minWidth: 820, minHeight: 540)
        .background(Palette.papel)
        // One paper from the title bar down, whatever scrolls under it.
        .containerBackground(Palette.papel, for: .window)
        .toolbarBackgroundVisibility(.hidden, for: .windowToolbar)
        .overlay(alignment: .bottom) {
            if let toast = model.toast {
                ToastView(toast: toast).frame(maxWidth: 420)
            }
        }
        // While «Change permissions…» is open, it shows the prompt itself:
        // macOS shows no second sheet from the window under a sheet, so
        // signing would wait on a prompt nobody sees.
        .sheet(item: model.passwordPromptHere(inSheet: false)) { prompt in
            PasswordSheet(prompt: prompt)
        }
        .sheet(isPresented: $model.uninstalling) {
            UninstallSheet()
        }
        .sheet(item: $model.editor) { request in
            ItemEditorSheet(request: request)
        }
        .sheet(item: $model.trashing) { item in
            TrashSheet(item: item)
        }
        // «Move…» from an item or its row: another project, maybe of
        // another vault.
        .sheet(item: $model.moving) { item in
            MoveItemSheet(item: item)
        }
        .sheet(isPresented: $model.creatingEnvironment) {
            NewEnvironmentSheet()
        }
        // What the CLI does, in the app too (ADR 0055, layer 2).
        .sheet(item: $model.purging) { item in
            PurgeSheet(item: item)
        }
        .sheet(isPresented: $model.importing) {
            ImportSheet(model: model)
        }
        .sheet(isPresented: $model.creatingVault) {
            NewVaultSheet { vault in model.section = .vault(.vault(vault.id)) }
        }
        .sheet(isPresented: $model.creatingProject) {
            NewProjectSheet()
        }
        // «Link repo…» from the vault's list, an environment or an item.
        .sheet(item: $model.linkingRepo) { request in
            LinkRepoSheet(initialProjectId: request.projectId)
                .frame(width: 460, height: 440)
        }
        // «Allow credential…» from any Sentinel tab, an agent or an item's
        // «Use in Sentinel…»: one sheet, over the window, never two.
        .sheet(isPresented: $model.sharingCredential) {
            ShareCredentialSheet(initialItemId: model.sharingItemId)
                .frame(width: 560, height: 660)
        }
        // Get started and Sentinel share the same draft and confirmation.
        .sheet(isPresented: $model.addingMcpServer) {
            AddMcpServerSheet { await model.loadMcpServers(force: true) }
                .frame(width: 580, height: 700)
        }
        // «Revoke…» on one of Sentinel's credentials.
        .sheet(item: $model.revokingCredential) { row in
            RevokeProxyCredentialSheet(row: row)
        }
        .modifier(DockWhileOpen())
        // Signed in from «Set up this Mac»: its «Agents» step comes next,
        // once (ADR 0033 E2.3). The account sheet sets it when it succeeds
        // (`makeAccount`); this covers an account made elsewhere, the CLI.
        .onChange(of: model.phase) { old, new in
            if old == .signedOut, new == .unlocked, !AgentsStep.decided { model.agentsStepPending = true }
        }
    }

    @ViewBuilder private var content: some View {
        switch model.section {
        case .vault(let filter): VaultPane(filter: filter)
        // Read-only after the deletion (D-C): nothing for the agents.
        case _ where model.accountDeleted: VaultPane(filter: .all)
        case .start: StartPane()
        case .requests: RequestsPane()
        // One branch per pane with tabs: changing tabs keeps the pane.
        case .agents, .clients: AgentsHubPane()
        case .sandboxes, .sentinelCredentials, .mcpServers, .proxies, .map: SentinelPane()
        case .activity: ActivityPane()
        case .health: HealthPane()
        }
    }
}

// MARK: - Older CLI band

/// Above the window's content when an older `klav` is on the PATH
/// (docs/macos.md §3): the same warning as the menu bar panel, so opening
/// the window directly never misses it.
private struct OlderCLIsBand: View {
    @EnvironmentObject private var installer: Installer
    let show: () -> Void

    var body: some View {
        if !installer.shownOlderCLIs.isEmpty {
            VStack(spacing: 0) {
                ForEach(installer.shownOlderCLIs) { cli in
                    let path = shortPath(cli.path)
                    HStack(spacing: 0) {
                        Rectangle().fill(Palette.rojo).frame(width: 2)
                        HStack(spacing: 12) {
                            Text(verbatim: String(localized: "An older klav is at \(path). Your terminal may run it instead of this app’s."))
                                .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 8)
                            Button("Show") { show() }
                                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                                .accessibilityLabel(Text(verbatim: String(localized: "Show the klav at \(path)")))
                            Button("Not now") { installer.leave(cli) }
                                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                                .accessibilityLabel(Text(verbatim: String(localized: "Not now for the klav at \(path)")))
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                    .background(Palette.niebla)
                    Rule()
                }
            }
            .accessibilityElement(children: .contain)
        }
    }
}

// MARK: - Sidebar

/// The sidebar (ADR 0055 §3.1): the personal vault on top, calm by
/// default, then Requests, which is never hidden, and the developer's and
/// the agents' groups once there is something for them, or with «Show
/// developer & agent sections» on (`SidebarDisclosure`).
private struct Sidebar: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer
    @Environment(\.openSettings) private var openSettings
    @AppStorage(DeveloperMode.key) private var developerMode = false
    /// «More» opened by hand; it also opens while one of its kinds is chosen.
    @AppStorage("KlavSidebarMore") private var moreOpen = false

    private var repoProjects: [ProjectInfo] {
        model.projects.filter { !$0.repos.isEmpty }
    }

    /// Under «More»: what a person keeps less often than logins.
    static let moreKinds: [Kind] = [.card, .note, .identity, .file]

    /// The kinds of «More» with something in them, as the iPhone's and the
    /// extension's type tabs, plus the chosen one even if it emptied.
    /// Until the model's snapshot lands (or if it could not be read),
    /// every one shows, without a count: the rows never wait on klavd.
    private var shownMore: [Kind] {
        guard model.vaultLoaded else { return Self.moreKinds }
        return Self.moreKinds.filter { (model.kindCounts[$0] ?? 0) > 0 || model.section == .vault(.kind($0)) }
    }

    private var moreChosen: Bool {
        Self.moreKinds.contains { model.section == .vault(.kind($0)) } || model.section == .vault(.trash)
    }

    private var developerCount: Int {
        Kind.developer.reduce(0) { $0 + (model.kindCounts[$1] ?? 0) }
    }

    var body: some View {
        let shows = model.sidebarDisclosure(developerMode: developerMode)
        return VStack(alignment: .leading, spacing: 0) {
            HStack {
                Wordmark(size: 17)
                Spacer()
            }
            .padding(.horizontal, 16)
            .frame(height: 52)
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    // On every vault, new or full, above it: the default
                    // section stays All items. Not after the deletion (D-C).
                    if !model.accountDeleted {
                        Row(icon: .check, title: "Get started", section: .start)
                            .padding(.bottom, 6)
                    }
                    personal
                    // What asks for a decision stays on its own, above any
                    // group: it is never hidden (ADR 0033, E1). After the
                    // deletion only the vault is left (D-C).
                    if !model.accountDeleted {
                        Rule().padding(.horizontal, 8).padding(.vertical, 10)
                        Row(icon: .inbox, title: "Requests", shortcut: "⌘2", count: model.pendingCount, blue: true,
                            section: .requests)
                    }
                    if shows.development {
                        GroupTitle(title: "Development")
                        Row(icon: .braces, title: "Keys & environments", count: developerCount,
                            section: .vault(.developer))
                        ForEach(repoProjects, id: \.id) { project in
                            Row(icon: .cube,
                                title: LocalizedStringKey(project.primaryRepoShort ?? project.name),
                                count: model.projectCounts[project.id] ?? 0,
                                indent: true,
                                section: .vault(.project(project.id)))
                        }
                    }
                    // The agents have no account after the deletion (D-C).
                    if shows.agentsGroup, !model.accountDeleted {
                        GroupTitle(title: "Agents")
                        Row(icon: .robot, title: "Agents", shortcut: "⌘3", paused: model.everyonePaused != nil,
                            section: .agents)
                        Row(icon: .server, title: "Sentinel", shortcut: "⌘7", section: .sandboxes)
                        Row(icon: .list, title: "Activity", shortcut: "⌘5", section: .activity)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.bottom, 14)
            }
            Rule()
            ActionRow(icon: .gear, title: "This Mac", shortcut: "⌘,", attention: installer.needsSetupAttention) {
                openSettings()
                NSApp.activate()
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .help("Set up this Mac, browsers and Settings (⌘,)")
            Rule()
            account
        }
        .background(Palette.papel)
        // The model keeps the vault's snapshot (`loadVaultSnapshot`): a
        // no-op when this generation's is already read or in flight.
        .onAppear { model.loadVaultSnapshot() }
    }

    /// The personal vault: everything, logins (with their passkeys), the
    /// one-time codes, «More» for the rest, the vault's health, and the
    /// vaults when there are several.
    @ViewBuilder
    private var personal: some View {
        Row(icon: .grid, title: "All items", shortcut: "⌘1", count: model.vaultItems?.count ?? 0, section: .vault(.all))
        Row(icon: Kind.login.icon, title: LocalizedStringKey(Kind.login.plural), count: model.kindCounts[.login] ?? 0,
            section: .vault(.kind(.login)))
        Row(icon: Kind.totp.icon, title: LocalizedStringKey(Kind.totp.plural), count: model.kindCounts[.totp] ?? 0,
            section: .vault(.kind(.totp)))
        let more = shownMore
        let trash = model.showsTrash
        if !more.isEmpty || trash {
            let unfolded = moreOpen || moreChosen
            // Folded, it counts what is kept there; the trash isn't kept.
            MoreRow(unfolded: unfolded, count: unfolded ? 0 : more.reduce(0) { $0 + (model.kindCounts[$1] ?? 0) }) {
                if !moreChosen { moreOpen.toggle() }
            }
            if unfolded {
                ForEach(more, id: \.self) { kind in
                    Row(icon: kind.icon, title: LocalizedStringKey(kind.plural), count: model.kindCounts[kind] ?? 0,
                        indent: true, section: .vault(.kind(kind)))
                }
                if trash {
                    Row(icon: .trash, title: "Trash", count: model.trashItems?.count ?? 0, indent: true,
                        section: .vault(.trash))
                }
            }
        }
        // Health would change items: not after the deletion (D-C).
        if !model.accountDeleted {
            Row(icon: .pulse, title: "Vault health", shortcut: "⌘4", section: .health)
        }
        if model.vaults.count > 1 {
            GroupTitle(title: "Vaults", add: model.canChangeItems ? { model.newVault() } : nil)
            ForEach(model.vaults, id: \.id) { vault in
                Row(icon: .safe, title: LocalizedStringKey(vault.name), count: Int(vault.items),
                    section: .vault(.vault(vault.id)))
            }
        }
    }

    private var account: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: model.info?.email ?? "")
                    .font(.ui(12, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                    .truncationMode(.middle)
                    .help(model.info?.email ?? "")
                Text(model.accountDeleted ? "Read-only" : model.info?.syncing == true ? "Syncing…" : "Unlocked")
                    .font(.ui(11)).foregroundStyle(Palette.gris)
            }
            Spacer()
            Button("Lock") { model.lock() }
                .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                .help("Lock Klav (⌘L): the extension and the CLI lock too")
        }
        .padding(12)
    }

    private struct GroupTitle: View {
        let title: LocalizedStringKey
        /// A quiet «+» at the end: Vaults' «New vault…».
        var add: (() -> Void)?
        @State private var hovering = false

        var body: some View {
            HStack(spacing: 4) {
                Text(title)
                    .font(.ui(11, .medium))
                    .foregroundStyle(Palette.gris)
                    .accessibilityAddTraits(.isHeader)
                if let add {
                    Spacer(minLength: 4)
                    Button(action: add) {
                        IconView(icon: .plus, size: 12)
                            .foregroundStyle(hovering ? Palette.tinta : Palette.gris)
                            .frame(width: 18, height: 18)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .onHover { hovering = $0 }
                    .help("New vault…")
                    .accessibilityLabel(Text("New vault"))
                }
            }
            .padding(.horizontal, 8)
            .padding(.top, 18)
            .padding(.bottom, 4)
        }
    }

    /// «More»: folds the kinds a person keeps less often. Folded, it says
    /// how many items are under it.
    private struct MoreRow: View {
        let unfolded: Bool
        let count: Int
        let toggle: () -> Void
        @State private var hovering = false

        var body: some View {
            Button(action: toggle) {
                HStack(spacing: 8) {
                    IconView(icon: .back, size: 12)
                        .rotationEffect(.degrees(unfolded ? -90 : 180))
                        .frame(width: 16, height: 16)
                        .foregroundStyle(hovering ? Palette.tinta : Palette.gris)
                    Text("More")
                        .font(.ui(13))
                        .foregroundStyle(Palette.tinta)
                    Spacer(minLength: 4)
                    if count > 0 {
                        Text(count, format: .number)
                            .font(.ui(11, .medium)).monospacedDigit()
                            .foregroundStyle(Palette.gris)
                            .padding(.horizontal, 5)
                    }
                }
                .padding(.horizontal, 8)
                .frame(height: 28)
                .background(hovering ? Palette.niebla.opacity(0.5) : Color.clear)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .onHover { hovering = $0 }
            .accessibilityLabel(Text("More kinds"))
            .accessibilityValue(unfolded ? Text("Shown") : Text("Hidden"))
        }
    }

    /// A row: its line icon (grey, ink when chosen or under the cursor),
    /// the name and, at the end, how many there are. Under the cursor the
    /// shortcut takes the count's place, except for the requests waiting.
    private struct Row: View {
        @EnvironmentObject private var model: MacModel
        let icon: Icon
        let title: LocalizedStringKey
        var shortcut: String?
        var count: Int = 0
        var blue = false
        /// Every agent is paused: a cobalt «Paused» tag in place of the count.
        var paused = false
        /// Under the row above it: «More»'s kinds, the repositories.
        var indent = false
        /// Where it goes. It shows as chosen on any of its pane's tabs
        /// (`Section.sidebarRow`), and choosing it again keeps that tab.
        let section: Section
        @State private var hovering = false

        var body: some View {
            let selected = model.section.sidebarRow == section
            Button {
                if !selected { model.section = section }
            } label: {
                HStack(spacing: 8) {
                    IconView(icon: icon, size: 16)
                        .foregroundStyle(selected || hovering ? Palette.tinta : Palette.gris)
                    Text(title)
                        .font(.ui(13, selected ? .medium : .regular))
                        .foregroundStyle(Palette.tinta)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if paused {
                        Text("Paused")
                            .font(.ui(11, .medium))
                            .foregroundStyle(Palette.cobalto)
                            .padding(.horizontal, 5)
                            .frame(minHeight: 18)
                            .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
                    } else if let shortcut, hovering, !(blue && count > 0) {
                        Text(verbatim: shortcut).font(.ui(11)).foregroundStyle(Palette.gris)
                    } else if count > 0 {
                        Text(count, format: .number)
                            .font(.ui(11, .medium))
                            .monospacedDigit()
                            .foregroundStyle(blue ? Palette.botonTexto : Palette.gris)
                            .padding(.horizontal, 5)
                            .frame(minWidth: 18, minHeight: 18)
                            .background(blue ? Palette.cobalto : Color.clear)
                    }
                }
                .padding(.leading, indent ? 22 : 8)
                .padding(.trailing, 8)
                .frame(height: 28)
                .background(selected ? Palette.niebla : hovering ? Palette.niebla.opacity(0.5) : Color.clear)
                .overlay(alignment: .leading) {
                    if selected { Rectangle().fill(Palette.tinta).frame(width: 2) }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .onHover { hovering = $0 }
            .accessibilityAddTraits(selected ? .isSelected : [])
        }
    }

    /// A button row in the sidebar that opens an action (such as Settings ›
    /// This Mac) instead of switching panes, with an optional cobalt mark
    /// when setup items want attention.
    private struct ActionRow: View {
        let icon: Icon
        let title: LocalizedStringKey
        var shortcut: String?
        var attention = false
        let action: () -> Void
        @State private var hovering = false

        var body: some View {
            Button(action: action) {
                HStack(spacing: 8) {
                    IconView(icon: icon, size: 16)
                        .foregroundStyle(hovering ? Palette.tinta : Palette.gris)
                    Text(title)
                        .font(.ui(13))
                        .foregroundStyle(Palette.tinta)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if let shortcut, hovering {
                        Text(verbatim: shortcut).font(.ui(11)).foregroundStyle(Palette.gris)
                    } else if attention {
                        CompactMark().frame(width: 6, height: 6)
                    }
                }
                .padding(.horizontal, 8)
                .frame(height: 28)
                .background(hovering ? Palette.niebla.opacity(0.5) : Color.clear)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .onHover { hovering = $0 }
        }
    }
}

extension Kind {
    /// The sidebar's name of a kind.
    var plural: String {
        switch self {
        case .login: return String(localized: "Logins")
        case .totp: return String(localized: "One-time codes")
        case .card: return String(localized: "Cards")
        case .note: return String(localized: "Secure notes")
        case .apiKey: return String(localized: "API keys")
        case .database: return String(localized: "Databases", comment: "Sidebar: database and cache connections")
        case .sshKey: return String(localized: "SSH keys")
        case .identity: return String(localized: "Addresses")
        case .file: return String(localized: "Files")
        case .environment: return String(localized: "Environments")
        }
    }
}

// MARK: - Lock screen

/// The keyhole of light (docs/diseno-visual §3), Touch ID through
/// `klavd`, and the master password.
struct LockScreen: View {
    @EnvironmentObject private var model: MacModel
    @State private var password = ""
    @State private var problem: String?
    @State private var showPassword = false
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: 0) {
            DitherView(kind: .keyhole(open: model.unlocking ? 0.6 : 0), palette: .blue, pixel: 3)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 14) {
                Spacer()
                Wordmark(size: 19)
                Title("Klav is locked", size: 28)
                if let email = model.info?.email {
                    Text(verbatim: email).font(.ui(14)).foregroundStyle(Palette.gris)
                }
                if model.revokeAfterUnlock != nil {
                    // ADR 0033, amendment of 2026-11-10, P12: revoking
                    // waits for the unlock; pausing works now.
                    VStack(alignment: .leading, spacing: 8) {
                        Text("You were revoking an agent: unlock to go on. Meanwhile, pausing every agent stops them at once.")
                            .font(.ui(13)).foregroundStyle(Palette.tinta)
                            .fixedSize(horizontal: false, vertical: true)
                        Button("Pause every agent now") { Task { problem = await model.pauseEveryAgentNow() } }
                            .buttonStyle(SecondaryButtonStyle(compact: true))
                            .disabled(model.everyonePaused != nil)
                            .fixedSize()
                    }
                }
                if model.accountDeleted {
                    // §7.6, D-C: the copy still opens.
                    Text("Klav deleted your account. This Mac’s copy opens read-only.")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if model.touchIDReady && !showPassword {
                    Button(model.unlocking ? "Waiting for Touch ID…" : "Unlock with Touch ID") {
                        Task { await touchID() }
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.unlocking)
                    .padding(.top, 8)
                    if model.unlocking {
                        Text("macOS asks on behalf of Klav’s background service, the same one the extension and the CLI use.")
                            .font(.ui(12)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Button("Use the master password") { showPassword = true; focused = true }
                        .buttonStyle(LinkButtonStyle())
                } else {
                    if let reason = model.info?.passwordRequired {
                        Text(reason.contains("restart")
                             ? "Touch ID asks for the master password after the Mac restarts."
                             : "Touch ID asks for the master password every 14 days.")
                            .font(.ui(13)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    FieldLabel("Master password").padding(.top, 8)
                    SecureField("", text: $password)
                        .textFieldStyle(.plain)
                        .focused($focused)
                        .inputBox(focused: focused)
                        .onSubmit { Task { await unlock() } }
                    Button(model.unlocking ? "Unlocking…" : "Unlock") { Task { await unlock() } }
                        .buttonStyle(PrimaryButtonStyle())
                        .keyboardShortcut(.defaultAction)
                        .disabled(password.isEmpty || model.unlocking)
                    // ADR 0041 §2.4: what the typed password opens, said
                    // before it is typed; klavd opens only that.
                    if let words = model.unlockQuestion?.words {
                        Text(words)
                            .font(.ui(12)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if let problem { Notice(text: problem) }
                Spacer()
                Text("Unlocking here unlocks the browser extension and the CLI too.")
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                    .padding(.bottom, 24)
            }
            .frame(width: 340)
            .padding(.horizontal, 44)
            .background(Palette.papel)
        }
        .onAppear { focused = !model.touchIDReady }
        .task(id: model.info?.presenceGate == true && (showPassword || !model.touchIDReady)) {
            await model.readUnlockQuestion()
        }
    }

    private func touchID() async {
        problem = nil
        do { try await model.unlockWithTouchID() } catch {
            problem = describe(error)
            if let e = error as? KlavError, e.wantsPassword { showPassword = true; focused = true }
        }
    }

    private func unlock() async {
        problem = nil
        let typed = password
        do {
            try await model.unlock(password: typed)
            password = ""
        } catch {
            problem = describe(error)
        }
    }
}

/// The master password when Touch ID cannot confirm an approval.
struct PasswordSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    let prompt: PasswordPrompt
    @State private var password = ""
    @State private var busy = false
    @State private var problem: String?
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title("Confirm it’s you", size: 22)
            Text(verbatim: prompt.reason).font(.ui(14)).foregroundStyle(Palette.tinta)
            Text("Touch ID isn’t available, so Klav asks for the master password.")
                .font(.ui(13)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("", text: $password)
                .textFieldStyle(.plain)
                .focused($focused)
                .inputBox(focused: focused)
                .onSubmit { Task { await confirm() } }
            if let problem { Notice(text: problem) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true, block: false))
                    .keyboardShortcut(.cancelAction)
                Button(busy ? "Checking…" : "Confirm") { Task { await confirm() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.isEmpty || busy)
            }
        }
        .padding(24)
        .frame(width: 380)
        .background(Palette.papel)
        .onAppear { focused = true }
    }

    private func confirm() async {
        busy = true
        defer { busy = false }
        let typed = password
        do {
            try await prompt.retry(typed)
            dismiss()
        } catch {
            // A task decision whose answer was lost says so in its words.
            problem = describeRequest(error)
        }
    }
}
