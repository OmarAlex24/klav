import SwiftUI

// «Get started»: one place, reachable from the sidebar on any unlocked
// vault, for the three things Klav does without a terminal: keep the
// person's passwords (save a first login or import), and, through
// Sentinel, remote MCP servers and sandboxes. It sets nothing up itself:
// each step says what is known, the next concrete action, and opens the
// existing screen or sheet that does it, where the person reviews and
// confirms (ADR 0055 §2 for the words, §3 for the panes). A step is
// «Done» only from a read that landed after the last change; a read that
// is missing, failed, stale or offline never counts as done.

/// What one read is known to say.
enum StartFact<Value> {
    /// Not read yet, or read again after a change.
    case reading
    /// The last read failed, with why when there is something to say.
    case failed(String?)
    /// A read that landed after the last change.
    case read(Value)
}

/// The vault's counts, from the snapshot the sidebar paints.
struct StartVaultCount: Equatable {
    var logins: Int
    var items: Int
}

/// Everything the guide reads from the model, apart for the tests.
struct StartFacts {
    var vault: StartFact<StartVaultCount> = .reading
    /// The account's credential proxy and Klav Cloud Sentinel's row.
    var proxy: StartFact<CredentialProxyInfo> = .reading
    /// Sentinel › MCP servers.
    var mcp: StartFact<McpServersInfo> = .reading
    /// Sentinel › Sandboxes carries its red square.
    var sandboxesNeedYou = false
    /// Sentinel › Setup carries its red square.
    var setupNeedsYou = false
}

/// What a step's button does. Each opens an existing pane or sheet; none
/// adds, reads a value, allows or grants anything by itself.
enum StartAction: Hashable, CaseIterable {
    /// The item editor on a new login (`MacModel.newItem`).
    case newLogin
    /// File › Import… (`MacModel.startImport`).
    case importPasswords
    case openLogins
    /// Sentinel › Setup, while there is no Sentinel.
    case setUpSentinel
    /// Sentinel › Setup.
    case openSetup
    /// Reads the account's proxy again now.
    case checkSentinel
    case openMcpServers
    /// Reads the MCP servers again now.
    case checkMcpServers
    /// «Allow credential…», the window's one sheet.
    case allowCredential
    case openSandboxes
    /// Agents › Connect apps.
    case connectApps

    var title: LocalizedStringKey {
        switch self {
        case .newLogin: return "Save a first login…"
        case .importPasswords: return "Import from another password manager…"
        case .openLogins: return "Open logins"
        case .setUpSentinel: return "Set up Sentinel"
        case .openSetup: return "Open setup"
        case .checkSentinel, .checkMcpServers: return "Check again"
        case .openMcpServers: return "Open MCP servers"
        case .allowCredential: return "Allow credential…"
        case .openSandboxes: return "Open sandboxes"
        case .connectApps: return "Connect apps"
        }
    }

    /// It opens a sheet over the window: never over another one.
    var opensSheet: Bool {
        [.newLogin, .importPasswords, .allowCredential].contains(self)
    }

    /// Where it lands, for the actions that only move the window.
    var section: Section? {
        switch self {
        case .openLogins: return .vault(.kind(.login))
        case .setUpSentinel, .openSetup: return .proxies
        case .openMcpServers: return .mcpServers
        case .openSandboxes: return .sandboxes
        case .connectApps: return .clients
        case .newLogin, .importPasswords, .checkSentinel, .checkMcpServers, .allowCredential: return nil
        }
    }
}

/// One step: what is known, the next action in words, and its buttons,
/// the first one being that next action.
struct StartStep: Equatable {
    enum Status: Equatable {
        /// A read is on its way.
        case checking
        /// The last read failed or couldn't check: not done, not wrong.
        case unknown
        /// Something needs the person (red, as Sentinel's tabs).
        case attention
        /// Waits for Sentinel.
        case waiting
        /// The account's server can't do it yet.
        case unavailable
        /// There is a next action.
        case next
        case done
    }

    var status: Status
    var line: String
    var next: String?
    var problem: String?
    var actions: [StartAction] = []
}

/// The guide from what the model read.
struct StartGuide {
    var passwords: StartStep
    /// Where Sentinel runs: what MCP servers and sandboxes need first.
    var sentinel: StartStep
    var mcp: StartStep
    var sandboxes: StartStep

    /// The three paths that are done.
    var doneCount: Int { [passwords, mcp, sandboxes].filter { $0.status == .done }.count }

    init(_ facts: StartFacts) {
        passwords = Self.passwords(facts.vault)
        sentinel = Self.sentinel(facts.proxy, setupNeedsYou: facts.setupNeedsYou)
        // MCP servers and sandboxes start only from a Sentinel that can
        // take a credential now.
        if sentinel.status == .done, case .read(let proxy) = facts.proxy {
            mcp = Self.mcp(facts.mcp)
            sandboxes = Self.sandboxes(proxy, needYou: facts.sandboxesNeedYou)
        } else {
            // While there is none, Sentinel comes first; while it is
            // checked or needs the person, these wait for it.
            let waiting: StartStep
            switch sentinel.status {
            case .checking: waiting = StartStep(status: .checking, line: StartWords.checkingSentinel)
            case .next: waiting = StartStep(status: .waiting, line: StartWords.needsSentinel)
            default: waiting = StartStep(status: .waiting, line: StartWords.waitsForSentinel)
            }
            mcp = waiting
            sandboxes = waiting
        }
    }

    static func passwords(_ vault: StartFact<StartVaultCount>) -> StartStep {
        switch vault {
        case .reading:
            return StartStep(status: .checking, line: StartWords.readingVault)
        case .failed(let problem):
            return StartStep(status: .unknown, line: StartWords.vaultUnread, problem: problem)
        case .read(let count) where count.logins > 0:
            return StartStep(status: .done, line: StartWords.logins(count.logins),
                             actions: [.openLogins, .importPasswords])
        case .read(let count):
            return StartStep(status: .next, line: count.items == 0 ? StartWords.emptyVault : StartWords.noLogins,
                             next: StartWords.passwordsNext, actions: [.newLogin, .importPasswords])
        }
    }

    static func sentinel(_ proxy: StartFact<CredentialProxyInfo>, setupNeedsYou: Bool) -> StartStep {
        switch proxy {
        case .reading:
            return StartStep(status: .checking, line: StartWords.checkingSentinel)
        case .failed(let problem):
            return StartStep(status: .unknown, line: StartWords.sentinelUnread, problem: problem,
                             actions: [.checkSentinel, .openSetup])
        case .read(let proxy):
            if proxy.mode == .none {
                return StartStep(status: .next, line: StartWords.noSentinel, next: StartWords.sentinelNext,
                                 actions: [.setUpSentinel])
            }
            let hosted = proxy.mode == .klav ? proxy.hosted : nil
            if hosted?.needsAttention == true || setupNeedsYou {
                return StartStep(status: .attention,
                                 line: hosted.flatMap { CloudProxyWords.headline($0) } ?? StartWords.setupNeedsYou,
                                 next: StartWords.openSetupNext, actions: [.openSetup])
            }
            if let hosted, hosted.state != .verified {
                // Offline, unreachable or not checkable: never «Done».
                return StartStep(status: .unknown,
                                 line: CloudProxyWords.headline(hosted) ?? StartWords.sentinelUnread,
                                 actions: [.checkSentinel, .openSetup])
            }
            guard proxy.canShare else {
                return StartStep(status: .attention, line: StartWords.sentinelCantTake,
                                 next: StartWords.openSetupNext, actions: [.openSetup])
            }
            return StartStep(status: .done, line: StartWords.sentinelReady(proxy),
                             next: proxy.pending ? StartWords.pendingNext : nil, actions: [.openSetup])
        }
    }

    static func mcp(_ mcp: StartFact<McpServersInfo>) -> StartStep {
        switch mcp {
        case .reading:
            return StartStep(status: .checking, line: StartWords.checkingMcp)
        case .failed(let problem):
            return StartStep(status: .unknown, line: StartWords.mcpUnread, problem: problem,
                             actions: [.checkMcpServers, .openMcpServers])
        case .read(let info):
            if let problem = info.problems.first {
                return StartStep(status: .attention, line: AgentText.line(problem, max: 300),
                                 next: StartWords.openMcpNext, actions: [.openMcpServers])
            }
            switch info.gatewayOn {
            case nil:
                return StartStep(status: .unavailable, line: StartWords.mcpUnavailable)
            case false?:
                return StartStep(status: .next, line: StartWords.gatewayOff, next: StartWords.gatewayNext,
                                 actions: [.openMcpServers])
            case true?:
                guard !info.servers.isEmpty else {
                    return StartStep(status: .next, line: StartWords.noMcpServers, next: StartWords.mcpNext,
                                     actions: [.openMcpServers])
                }
                return StartStep(status: .done, line: StartWords.mcpServers(info.servers.count),
                                 actions: [.openMcpServers])
            }
        }
    }

    static func sandboxes(_ proxy: CredentialProxyInfo, needYou: Bool) -> StartStep {
        if needYou {
            return StartStep(status: .attention, line: StartWords.sandboxesNeedYou,
                             next: StartWords.openSandboxesNext, actions: [.openSandboxes])
        }
        // A sandbox's issuer is granted profiles of credentials Sentinel
        // holds: the credential comes first.
        if proxy.credentials.isEmpty {
            return StartStep(status: .next, line: StartWords.noCredentials, next: StartWords.credentialNext,
                             actions: [.allowCredential])
        }
        // Empty also when the grant isn't known: never «Done» from that.
        if proxy.issuers.isEmpty {
            return StartStep(status: .next, line: StartWords.noIssuers, next: StartWords.issuerNext,
                             actions: [.openSetup])
        }
        return StartStep(status: .done, line: StartWords.issuers(proxy.issuers.count),
                         actions: [.openSandboxes, .allowCredential])
    }
}

/// The guide's words, apart for the tests. Sentinel is a name.
enum StartWords {
    static let intro = String(localized: "Start wherever you like. Each step opens the screen that does it, and nothing changes until you confirm it there.")

    static let readingVault = String(localized: "Reading your vault…")
    static let vaultUnread = String(localized: "Klav couldn’t read your vault, so this step isn’t done yet.")
    static let emptyVault = String(localized: "Your vault is empty.")
    static let noLogins = String(localized: "No logins yet.")
    static let passwordsNext = String(localized: "Save the login of a site you use, or bring your passwords from another password manager.")
    static func logins(_ count: Int) -> String {
        count == 1 ? String(localized: "1 login in your vault.")
                   : String(localized: "\(Int64(count)) logins in your vault.")
    }

    static let sentinelAbout = String(localized: "Runs what has to work while your devices sleep: Klav Cloud Sentinel, in an attested enclave, or your own klav-proxy.")
    static let checkingSentinel = String(localized: "Checking Sentinel…")
    static let sentinelUnread = String(localized: "Klav couldn’t check Sentinel, so nothing here counts as set up yet.")
    static let noSentinel = String(localized: "Sentinel isn’t set up yet.")
    static let sentinelNext = String(localized: "In Setup, choose Klav Cloud Sentinel or your own klav-proxy.")
    static let setupNeedsYou = String(localized: "Sentinel’s setup needs you.")
    static let sentinelCantTake = String(localized: "Sentinel can’t take credentials right now.")
    static let openSetupNext = String(localized: "Open Setup to see what it needs.")
    static let pendingNext = String(localized: "It starts working once you allow its first credential.")
    static let needsSentinel = String(localized: "Needs Sentinel first.")
    static let waitsForSentinel = String(localized: "Waits until Sentinel is ready.")
    static func sentinelReady(_ proxy: CredentialProxyInfo) -> String {
        if proxy.mode == .klav { return String(localized: "Klav Cloud Sentinel, attested.") }
        let name = AgentText.line(proxy.agentName ?? "", max: 40)
        return name.isEmpty ? String(localized: "Your own klav-proxy.")
                            : String(localized: "Your own klav-proxy, “\(name)”.")
    }

    static let mcpAbout = String(localized: "Remote MCP servers your agents call through Sentinel, with a rule for each tool.")
    static let checkingMcp = String(localized: "Checking your MCP servers…")
    static let mcpUnread = String(localized: "Klav couldn’t read your MCP servers, so this step isn’t done yet.")
    static let mcpUnavailable = String(localized: "Your Klav server doesn’t offer MCP servers yet.")
    static let gatewayOff = String(localized: "The MCP gateway is off.")
    static let gatewayNext = String(localized: "Turn on the MCP gateway, then add your first server.")
    static let noMcpServers = String(localized: "No MCP servers yet.")
    static let mcpNext = String(localized: "Choose «Add MCP server…», pick the vault item that holds its key, and review what each tool may do.")
    static let openMcpNext = String(localized: "Open MCP servers to see what it needs.")
    static func mcpServers(_ count: Int) -> String {
        count == 1 ? String(localized: "1 MCP server goes through Sentinel.")
                   : String(localized: "\(Int64(count)) MCP servers go through Sentinel.")
    }
    static let connectApps = String(localized: "For an agent on this Mac, Connect apps adds Klav to Claude Code, Codex and others. That works with your vault here, not through Sentinel.")

    static let sandboxesAbout = String(localized: "Throwaway machines where agents work and call APIs through Sentinel, without ever holding a key.")
    static let sandboxesNeedYou = String(localized: "Something in Sandboxes needs you.")
    static let openSandboxesNext = String(localized: "Open Sandboxes to see what happened.")
    static let noCredentials = String(localized: "Sentinel holds no credential yet.")
    static let credentialNext = String(localized: "Allow the credential a sandbox needs. Sentinel gets only that one, after you review it.")
    static let noIssuers = String(localized: "No sandbox issuer yet.")
    static let issuerNext = String(localized: "Add a sandbox issuer: the machine of yours that starts sandboxes. Setup shows how.")
    static func issuers(_ count: Int) -> String {
        count == 1 ? String(localized: "1 sandbox issuer can start sandboxes.")
                   : String(localized: "\(Int64(count)) sandbox issuers can start sandboxes.")
    }

    static func progress(_ done: Int) -> String {
        String(localized: "\(Int64(done)) of 3 done")
    }

    /// A step's tag: its state in words, never in color alone.
    static func status(_ status: StartStep.Status) -> String {
        switch status {
        case .checking: return String(localized: "Checking…")
        case .unknown: return String(localized: "Not confirmed")
        case .attention: return String(localized: "Needs you")
        case .waiting: return String(localized: "Needs Sentinel")
        case .unavailable: return String(localized: "Not available")
        case .next: return String(localized: "To do")
        case .done: return String(localized: "Done")
        }
    }
}

extension MacModel {
    /// What the guide knows now. The vault counts only from a snapshot of
    /// this generation; the proxy and the MCP servers only from a read that
    /// landed after the last change (`PaneCache.landed`).
    var startFacts: StartFacts {
        let vault: StartFact<StartVaultCount>
        if vaultCurrent, let items = vaultItems {
            vault = .read(StartVaultCount(logins: kindCounts[.login] ?? 0, items: items.count))
        } else if !vaultLoaded, let vaultProblem {
            vault = .failed(vaultProblem)
        } else {
            vault = .reading
        }
        return StartFacts(vault: vault,
                          proxy: Self.startFact(credentialProxyCache, problem: cloudProxyProblem),
                          mcp: Self.startFact(mcpServersCache, problem: nil),
                          sandboxesNeedYou: sandboxesNeedYou,
                          setupNeedsYou: sentinelSetupNeedsYou)
    }

    static func startFact<Value>(_ cache: PaneCache<Value>, problem: String?) -> StartFact<Value> {
        if cache.landed, let value = cache.value { return .read(value) }
        // The last read to settle is current and didn't land: it failed.
        if cache.current { return .failed(cache.problem ?? problem) }
        return .reading
    }

    var startGuide: StartGuide { StartGuide(startFacts) }

    /// A step's button. A sheet never opens over another one (the model's
    /// own guards); the rest only move the window.
    func runStart(_ action: StartAction) {
        if let section = action.section {
            self.section = section
            return
        }
        switch action {
        // From the guide, a login; it shows in All items once saved.
        case .newLogin: newItem()
        case .importPasswords: startImport()
        case .allowCredential: allowInSentinel()
        case .checkSentinel: Task { await self.loadCloudProxy() }
        case .checkMcpServers: Task { await self.loadMcpServers(force: true) }
        default: break
        }
    }

    /// Whether a step's button can act now.
    func canRunStart(_ action: StartAction) -> Bool {
        guard !accountDeleted else { return false }
        return !action.opensSheet || (canChangeItems && !sheetOpen)
    }
}

// MARK: - The pane

/// «Get started»: the vault's step, then Sentinel's three, each with what
/// is known and its next action.
struct StartPane: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        let guide = model.startGuide
        VStack(spacing: 0) {
            PaneHeader(title: "Get started", detail: StartWords.progress(guide.doneCount))
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Text(verbatim: StartWords.intro)
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.bottom, 20)
                    SectionLabel("Your vault").padding(.bottom, 12)
                    FieldBlock {
                        StartStepRow(icon: Kind.login.icon, title: "Passwords", step: guide.passwords)
                    }
                    SectionLabel("Sentinel").padding(.top, 28).padding(.bottom, 8)
                    // Why the vault never needs Sentinel, and what it is for.
                    Text(verbatim: SentinelWords.note)
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.bottom, 12)
                    FieldBlock {
                        StartStepRow(icon: .server, title: "Where Sentinel runs", about: StartWords.sentinelAbout,
                                     step: guide.sentinel)
                        Rule()
                        StartStepRow(icon: .plug, title: "MCP servers", about: StartWords.mcpAbout, step: guide.mcp)
                        Rule()
                        StartStepRow(icon: .cube, title: "Sandboxes", about: StartWords.sandboxesAbout,
                                     step: guide.sandboxes)
                    }
                    connectApps.padding(.top, 20)
                }
                .frame(maxWidth: 740, alignment: .leading)
                .padding(.horizontal, 28)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .onAppear { model.loadVaultSnapshot() }
        // The same reads as Sentinel's panes, from the same copies: one
        // that is fresh costs nothing, and the MCP servers wait for a
        // Sentinel (with Klav Cloud Sentinel, each read is an attestation).
        .task(id: model.paneReadKey(.credentialProxy)) { await model.loadCredentialProxy() }
        .task(id: "\(model.paneReadKey(.mcpServers))|\(guide.sentinel.status == .done)") {
            if guide.sentinel.status == .done { await model.loadMcpServers() }
        }
    }

    /// Agents on this Mac work with the vault, not through Sentinel.
    private var connectApps: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(verbatim: StartWords.connectApps)
                .font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            SmallAction(title: StartAction.connectApps.title) { model.runStart(.connectApps) }
                .fixedSize()
        }
    }
}

/// One step: its icon in a 28 pt square, its name and state, what it is,
/// what is known, the next action in words and its buttons.
private struct StartStepRow: View {
    @EnvironmentObject private var model: MacModel
    let icon: Icon
    let title: LocalizedStringKey
    var about: String?
    let step: StartStep

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            IconView(icon: icon, size: 16)
                .foregroundStyle(Palette.tinta)
                .frame(width: 28, height: 28)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(title).font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
                        .accessibilityAddTraits(.isHeader)
                    Tag(text: StartWords.status(step.status), color: tagColor)
                    Spacer(minLength: 0)
                    if step.status == .checking { ProgressView().controlSize(.small).accessibilityHidden(true) }
                }
                if let about {
                    Text(verbatim: about)
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text(verbatim: step.line)
                    .font(.ui(13)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                if let problem = step.problem { Notice(text: problem) }
                if let next = step.next {
                    Text(verbatim: next)
                        .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !step.actions.isEmpty {
                    // Side by side, or one under the other in a narrow window.
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 8) { buttons }
                        VStack(alignment: .leading, spacing: 8) { buttons }
                    }
                    .padding(.top, 4)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(16)
        .accessibilityElement(children: .contain)
    }

    private var tagColor: Color {
        switch step.status {
        case .attention: return Palette.rojo
        case .done, .next: return Palette.tinta
        case .checking, .unknown, .waiting, .unavailable: return Palette.gris
        }
    }

    /// The next action first, filled while there is one to take.
    @ViewBuilder
    private var buttons: some View {
        ForEach(Array(step.actions.enumerated()), id: \.element) { index, action in
            let button = Button(action.title) { model.runStart(action) }
                .disabled(!model.canRunStart(action))
                .fixedSize()
            if index == 0, step.status == .next || step.status == .attention {
                button.buttonStyle(PrimaryButtonStyle(compact: true))
            } else {
                button.buttonStyle(SecondaryButtonStyle(compact: true, block: false))
            }
        }
    }
}
