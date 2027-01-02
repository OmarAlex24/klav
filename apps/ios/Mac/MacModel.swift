import AppKit
import Foundation
import os
import SwiftUI
import UserNotifications

/// Lifecycle messages (never values or names from the vault).
let macLog = Logger(subsystem: "dev.klav.mac", category: "app")

/// Where the window is. Agents and Sentinel are panes with tabs (ADR 0055
/// §3.2): each tab is a section of its own, so the ⌘ shortcuts, the menu
/// bar and every «Open …» land on the right tab.
enum Section: Hashable {
    case vault(VaultFilter)
    /// «Get started» (StartGuide.swift): passwords, MCP servers and
    /// sandboxes in one place, each opening the screen that does it.
    case start
    case requests
    /// Agents › Agents (ADR 0033 E1, ⌘3): the account's agents.
    case agents
    /// Agents › Connect apps (ADR 0033 E1, ⌘6): the clients with Klav's
    /// MCP entry and the skill.
    case clients
    /// Sentinel › Sandboxes (ADR 0036 E4, ⌘7): the sandboxes the account's
    /// credential proxy serves.
    case sandboxes
    /// Sentinel › Credentials (ADR 0055 §3.2): what the person allowed in
    /// Sentinel, the issuers that may use each, and «Allow credential…».
    case sentinelCredentials
    /// Sentinel › MCP servers (ADR 0049 §3, §9, ⌘8): the proxy's MCP
    /// profiles, their tool rules and local clients, and the switch.
    case mcpServers
    /// Sentinel › Setup (ADR 0055 §3.2): the account's proxy, Klav Cloud
    /// Sentinel, this Mac's and the sandbox issuers.
    case proxies
    /// Sentinel › Map (docs/macos.md §13, ⌘9): where the vault's
    /// credentials are held and what uses them, at a glance.
    case map
    case activity
    case health
}

extension Section {
    /// The tabs of Agents, in order.
    static let agentsTabs: [Section] = [.agents, .clients]

    /// The tabs of Sentinel, in order: what runs, what it may use, what it
    /// serves, where it runs, and the whole picture.
    static let sentinelTabs: [Section] = [.sandboxes, .sentinelCredentials, .mcpServers, .proxies, .map]

    /// The sidebar row that shows this section as chosen: a tab chooses
    /// its pane's row (the first tab's section), and a developer kind
    /// chooses «Keys & environments».
    var sidebarRow: Section {
        switch self {
        case .clients: return .agents
        case .sentinelCredentials, .mcpServers, .proxies, .map: return .sandboxes
        case .vault(.kind(let kind)) where Kind.developer.contains(kind): return .vault(.developer)
        default: return self
        }
    }
}

extension Section {
    /// A section by the name `-KlavSection` gives it (screenshots,
    /// Snapshot.swift): a tab opens its pane on that tab.
    init?(launchName: String) {
        switch launchName {
        case "vault": self = .vault(.all)
        case "start": self = .start
        case "keys": self = .vault(.developer)
        case "requests": self = .requests
        case "agents": self = .agents
        case "clients": self = .clients
        case "sentinel", "sandboxes": self = .sandboxes
        case "credentials": self = .sentinelCredentials
        case "mcp": self = .mcpServers
        case "proxies", "setup": self = .proxies
        case "map": self = .map
        case "activity": self = .activity
        case "health": self = .health
        case "trash": self = .vault(.trash)
        default: return nil
        }
    }
}

extension Kind {
    /// «Keys & environments» (ADR 0055 §3.1): the kinds a developer keeps,
    /// in the order of its tabs.
    static let developer: [Kind] = [.apiKey, .database, .environment, .sshKey]
}

/// What the vault list shows.
enum VaultFilter: Hashable {
    case all
    case kind(Kind)
    /// «Keys & environments»: every developer kind (`Kind.developer`).
    case developer
    case vault(String)
    case project(String)
    /// The trash (ADR 0055, layer 2): its items, read with the snapshot
    /// (`MacModel.trashItems`), to restore or delete for good.
    case trash

    /// Whether the list shows `item`.
    func includes(_ item: ItemInfo) -> Bool {
        switch self {
        case .all: return true
        case .kind(let kind): return item.kind == kind
        case .developer: return Kind.developer.contains(item.kind)
        case .vault(let id): return item.vaultId == id
        case .project(let id): return item.projectId == id
        case .trash: return item.trashed
        }
    }

    /// «Keys & environments» or one of its tabs (ADR 0055 §3.1): the list
    /// has the developer kinds' tabs and the repositories' chips.
    var keysAndEnvironments: Bool {
        switch self {
        case .developer: return true
        case .kind(let kind): return Kind.developer.contains(kind)
        default: return false
        }
    }

    /// The «Repositories» bar with «Link repo…» (ADR 0032 §2): on «Keys &
    /// environments», on every one of its tabs, and on a repository's list.
    var showsRepositories: Bool {
        if case .project = self { return true }
        return keysAndEnvironments
    }
}

/// Which of the sidebar's groups beyond the personal vault show (ADR 0055
/// §3.1). A group shows once it has something in it, or with «Show
/// developer & agent sections» on, or while one of its rows is chosen
/// (a shortcut or a link opened it). The switch only ever adds: it never
/// hides what is there, and what asks for a decision (Requests) is
/// outside both groups.
struct SidebarDisclosure: Equatable {
    /// The vault holds an item of a developer kind.
    var developerItems = false
    /// A project has a linked repository.
    var repositories = false
    /// The account has an agent, whatever its state.
    var agents = false
    /// A credential proxy is set or known: Klav Cloud Sentinel, the
    /// account's own, this Mac's, or an MCP server behind one.
    var sentinel = false
    /// Settings › This Mac › «Show developer & agent sections».
    var developerMode = false
    var section: Section = .vault(.all)

    /// Development: «Keys & environments» and the repositories.
    var development: Bool {
        if developerMode || developerItems || repositories { return true }
        switch section.sidebarRow {
        case .vault(.developer), .vault(.project): return true
        default: return false
        }
    }

    /// Agents: Agents, Sentinel and Activity.
    var agentsGroup: Bool {
        developerMode || agents || sentinel
            || [.agents, .sandboxes, .activity].contains(section.sidebarRow)
    }
}

/// The key of «Show developer & agent sections» in `UserDefaults`: on
/// this Mac only, never in the vault, so no agent can turn it.
enum DeveloperMode {
    static let key = "KlavDeveloperMode"
}

extension MacModel {
    /// The sidebar's groups from what the model read last.
    func sidebarDisclosure(developerMode: Bool) -> SidebarDisclosure {
        SidebarDisclosure(
            developerItems: Kind.developer.contains { (kindCounts[$0] ?? 0) > 0 },
            repositories: projects.contains { !$0.repos.isEmpty },
            agents: !knownAgents.isEmpty || !registrations.isEmpty || everyonePaused != nil,
            sentinel: knowsSentinel,
            developerMode: developerMode,
            section: section)
    }

    /// «Trash», last under «More» (ADR 0055, layer 2): only while it holds
    /// something, or is chosen. Not after the deletion: nothing can be
    /// restored then (D-C).
    var showsTrash: Bool {
        guard !accountDeleted else { return false }
        return !(trashItems ?? []).isEmpty || section == .vault(.trash)
    }

    /// A credential proxy is set or known, from whatever was read: the
    /// account's setting, Klav Cloud Sentinel in use, the list's proxy,
    /// the proxy on this Mac, or an MCP server.
    var knowsSentinel: Bool {
        (credentialProxy.map { $0.mode != .none } ?? false)
            || (cloudProxy.map { $0.state != .notUsed } ?? false)
            || sandboxList?.proxy != nil
            || localProxyBoard.registered
            || !(mcpServersCache.value?.servers.isEmpty ?? true)
    }
}

/// The item editor (⌘N, ⌘E): a new item of a kind, or an item's changes.
enum EditorRequest: Identifiable, Equatable {
    case create(Kind)
    case edit(String)

    var id: String {
        switch self {
        case .create(let kind): return "new-\(kind)"
        case .edit(let item): return "edit-\(item)"
        }
    }
}

/// «Link repo…» (ADR 0032 §2): the project the sheet opens on; nil, the
/// first that isn't General (`LinkRepoSheet.defaultProject`).
struct LinkRepoRequest: Identifiable, Equatable {
    let projectId: String?
    var id: String { projectId ?? "" }
}

/// Asks for the master password when Touch ID cannot confirm, then runs
/// the action again with it.
struct PasswordPrompt: Identifiable {
    let id: UUID
    /// What it is for ("Approve the request of deploy-bot").
    private(set) var reason: String
    /// For a value behind the presence gate (ADR 0041 §2.4): what `klavd`
    /// said the password grants. The reason is worded from it.
    private(set) var ask: PresenceAskInfo?
    /// Where it shows; `nil`: over «Change permissions…» while it is open,
    /// otherwise over the window.
    let host: PromptHost?
    let retry: (String) async throws -> Void
    /// Runs once when the prompt goes without an answer (closed, replaced,
    /// Klav locked): the value's caller stops waiting.
    let withdrawn: (@MainActor () -> Void)?

    init(id: UUID = UUID(), reason: String, ask: PresenceAskInfo? = nil, host: PromptHost? = nil,
         withdrawn: (@MainActor () -> Void)? = nil, retry: @escaping (String) async throws -> Void) {
        self.id = id
        self.reason = reason
        self.ask = ask
        self.host = host
        self.withdrawn = withdrawn
        self.retry = retry
    }

    /// `klavd` asked again with other words (the setting changed meanwhile).
    mutating func update(ask: PresenceAskInfo) {
        self.ask = ask
        reason = PresenceWords.reason(ask)
    }
}

/// Where a master-password prompt shows. macOS shows no second sheet from
/// a window under a sheet, so a prompt asked from a sheet shows over it.
enum PromptHost: Equatable {
    case window
    case grantSheet
    case editor
    case settings
    case deleteCopy
    /// «Turn on the MCP gateway?» (ADR 0049 §9).
    case mcpGatewaySheet
    /// «Allow credential…» (ADR 0036 §2, §7).
    case shareCredentialSheet
    /// «Add MCP server…» (ADR 0049 §2.2).
    case addMcpServerSheet
    /// «Manage sandbox profiles…» (ADR 0036 §4).
    case issuerSheet
    /// «Revoke…» on one of Sentinel's credentials.
    case revokeCredentialSheet
    /// «Add a device…» in Settings › Account (ADR 0029 §9).
    case addDeviceSheet
}

/// Resumes a value's caller once, whether the password window answers or
/// goes away.
@MainActor
private final class Waiting<T: Sendable> {
    private var continuation: CheckedContinuation<T, Error>?

    init(_ continuation: CheckedContinuation<T, Error>) { self.continuation = continuation }

    @discardableResult
    func resume(_ result: Result<T, Error>) -> Bool {
        guard let continuation else { return false }
        self.continuation = nil
        continuation.resume(with: result)
        return true
    }
}

/// The app's state: `klavd`'s state, the requests of agents and the
/// window's place. Every engine call runs off the main thread.
@MainActor
final class MacModel: ObservableObject, RequestsModel {
    enum Phase: Equatable {
        case starting
        /// `klavd` does not answer on this home's socket.
        case noDaemon
        case signedOut
        case locked
        case unlocked
    }

    @Published private(set) var phase: Phase = .starting
    @Published private(set) var info: DaemonInfo?
    /// The account's sync server URL, read without unlocking the vault.
    @Published private(set) var serverUrl: String?
    /// Touch ID is up: klavd asked the system (the prompt names «klavd»,
    /// riesgo residual 43), so the app says what it is waiting for.
    @Published private(set) var unlocking = false
    /// Moves when what the reads answer may have changed: views reload.
    @Published private(set) var generation = 0
    @Published private(set) var approvals: [ApprovalItem] = []
    @Published private(set) var registrations: [AgentItem] = []
    /// The account's agents by ID: the pairing words on the cards.
    @Published private(set) var knownAgents: [String: AgentItem] = [:]
    @Published private(set) var tasks: [TaskItem] = []
    @Published private(set) var secretRequests: [SecretRequestItem] = []
    /// What the person changed on each pending task card, by task ID.
    @Published private(set) var taskEdits: [String: TaskEdits] = [:]
    /// The task decisions under way, by task ID. The poll waits for them.
    @Published private(set) var taskDecisions: [String: TaskDecision] = [:]
    @Published private(set) var toast: Toast?
    @Published var section: Section = .vault(.all)
    @Published var selectedItem: String?
    /// The item editor, while it is open. Locking closes it, and with it
    /// whatever the person typed.
    @Published var editor: EditorRequest?
    /// The item waiting for «Move to the trash» to be confirmed.
    @Published var trashing: ItemInfo?
    /// The item «Move…» is open for: its sheet chooses another project.
    @Published var moving: ItemInfo?
    /// «New environment» (ADR 0032 §6): its sheet is open.
    @Published var creatingEnvironment = false
    /// File › Import… (⇧⌘I): the import's sheet is open (ADR 0055, layer 2).
    @Published var importing = false
    /// File › New Vault… and New Project…: their sheets are open.
    @Published var creatingVault = false
    @Published var creatingProject = false
    /// The trashed item waiting for «Delete forever» to be confirmed.
    @Published var purging: ItemInfo?
    @Published var passwordPrompt: PasswordPrompt? {
        didSet {
            // Replaced or closed without an answer: its caller stops
            // waiting (a value's prompt also frees the held connection).
            if let old = oldValue, old.id != passwordPrompt?.id { old.withdrawn?() }
        }
    }
    /// What the lock screen's master password opens (ADR 0041 §2.4), read
    /// on the held connection the password goes to. `nil` with the gate off.
    @Published private(set) var unlockQuestion: UnlockQuestionInfo?
    /// The presence setting as this app last read or set it (ADR 0041): read
    /// once per unlock and again with every `presenceSetting()`; nil while
    /// locked, with the gate off, or before the first read lands.
    @Published private(set) var presenceWindowSetting: PresenceSetting?
    /// Until when this app's own connection reads unprotected values with
    /// no question, as far as the app can be sure (`.distantFuture`: until
    /// Klav locks); nil when it can't. Only an unlock of its own (Q-N1) or
    /// a value it asked for and got opens it, and never past what `klavd`
    /// grants: under «5 minutes», `CodeLife.fiveMinutes`. Live one-time
    /// codes show only while it is open (`canShowLiveCodes`).
    @Published private(set) var presenceWindowUntil: Date?
    /// When the window last opened, kept for `CodeLife.klavdWindow`: `klavd`
    /// doesn't move a 5-minute window on the reads it covers, so a value
    /// got before then may have asked nothing, and opens nothing.
    @Published private(set) var presenceWindowOpenedAt: Date?
    /// The app menu's «Uninstall Klav from this Mac…» opens its sheet.
    @Published var uninstalling = false
    /// What Activity shows when «Open in the log» opened it.
    @Published var activityItem: String?
    @Published var activityAgent: String?
    /// The newest thing an agent did, for the menu bar's line.
    @Published var lastAgentUse: LogEntryInfo?
    var lastAgentUseReadAt = Date.distantPast
    /// Development › Sandboxes (ADR 0036 E2, E4): the last list `klavd`
    /// gave, and why the last read failed. The menu bar's theft signals
    /// come from it, also while locked; signing out forgets it.
    @Published var sandboxList: SandboxListInfo?
    @Published var sandboxProblem: String?
    /// The credential proxy on this Mac, as its local socket last answered
    /// (ADR 0036 E3.5): nil until the first read. Read while locked too.
    @Published var localProxy: LocalProxyState?
    /// Klav Cloud's proxy (ADR 0051), as klavd last checked it; what its
    /// last action said, and why the last read or action failed.
    @Published var cloudProxy: HostedProxyInfo?
    @Published var cloudProxyNotes: [String] = []
    @Published var cloudProxyProblem: String?
    @Published var cloudProxyBusyAction: HostedProxyAction?
    var cloudProxyBusy: Bool { cloudProxyBusyAction != nil }
    /// The account's credential proxy and what it holds, read with Klav
    /// Cloud's row: Sentinel › Credentials and an item's «Sentinel» row.
    /// The enclave limits attestations, so one read stands for
    /// `PaneRead.credentialProxy.maxAge`, whichever pane or item asks
    /// first, until an action changes the proxy (`loadCredentialProxy`).
    var credentialProxy: CredentialProxyInfo? { credentialProxyCache.value }
    /// «Allow credential…» is open over the window, with `sharingItemId`
    /// chosen when an item's page opened it (`allowInSentinel`).
    @Published var sharingCredential = false
    @Published var sharingItemId: String?
    /// «Revoke…» on one of Sentinel's credentials: its sheet is open.
    @Published var revokingCredential: ProxyCredentialRowInfo?
    /// Private bridges (ADR 0058 §5.1, layer 7): the account's, as `klavd`
    /// last listed them, and why they couldn't be read.
    @Published var bridgeList: BridgeListInfo?
    @Published var bridgeProblem: String?
    /// This Mac's own bridge, from its files and `klav-bridge status`;
    /// nil before it is read or where the app can't run its helper.
    @Published var localBridge: LocalBridgeState?
    /// What «Share local services with my sandboxes» is doing now, and
    /// what stopped it.
    @Published var localBridgeBusy = false
    @Published var localBridgeProblem: String?
    /// What to do next after a service added for a credential: the
    /// command that shares one through it.
    @Published var localBridgeNote: String?
    /// The pairing of this Mac's bridge, before Touch ID: its sheet is open.
    @Published var pairingLocalBridge: LocalBridgePairing?
    /// «Add a service…»: its sheet is open on this preset.
    @Published var addingLocalService: LocalServicePreset?
    /// «Link repo…» is open over the window (`linkRepo`).
    @Published var linkingRepo: LinkRepoRequest?
    /// «Manage sandbox profiles…» open on this issuer (ADR 0036 §4).
    @Published var managingIssuer: IssuerProfilesRequest?
    /// When `sandboxList` was read, by this Mac's clock (Unix ms): the
    /// heartbeat's age grows from it, and the footer says it.
    @Published var sandboxListReadMs: Int64 = 0
    /// The last read failed its checks (a log that doesn't verify, a
    /// server rolling back): no list is shown, the problem is, in red.
    @Published var sandboxIntegrity: SandboxIntegrity?
    /// Reads started and finished, in order: a read numbered after a
    /// revocation's answer is the one that can tell whether the server
    /// logged it.
    @Published var sandboxReadsDone = 0
    var sandboxReadsStarted = 0
    var sandboxRead: Task<Void, Never>?
    var sandboxesReadAt = Date.distantPast
    var readingSandboxes: Bool { sandboxRead != nil }
    /// The person's revocations waiting for the next read to show them in
    /// the verified log (ADR 0036 E3.3); `missed` once a read didn't.
    @Published var revocationChecks: [RevocationCheck] = []
    /// What the last action in Sandboxes answered, until the list it speaks
    /// of changes or the next action.
    @Published var sandboxNotice: SandboxNotice?
    /// Moves when the sandboxes are forgotten (signing out, the account
    /// deleted): a read that started before never lands after.
    var sandboxEpoch = 0
    /// The panes' reads (docs/macos.md §14, `PaneReads.swift`): what each
    /// read last, kept here so a pane that opens again paints it at once
    /// and reads again underneath only when it is stale. Names, hosts and
    /// states, never a value; locking and signing out forget them
    /// (`forgetPaneCaches`). The map draws from the same copies.
    @Published var agentsCache = PaneCache<AgentsRead>()
    @Published var mcpServersCache = PaneCache<McpServersInfo>()
    @Published var clientsCache = PaneCache<ClientsRead>()
    @Published var activityCache = PaneCache<ActivityRead>()
    @Published var healthCache = PaneCache<HealthRead>()
    @Published var credentialProxyCache = PaneCache<CredentialProxyInfo>()
    /// The read in flight for each, which later callers wait for.
    var paneReads: [PaneRead: (id: UUID, task: Task<Void, Never>)] = [:]
    /// Moves when the panes' reads are forgotten: nothing read before
    /// lands, and the panes on screen read again (`paneReadKey`).
    @Published var paneEpoch = 0
    /// A new revision came while the proxy's status was fresh: it goes
    /// stale when its age is up (`revisionMoved`).
    var deferredExpiries: [PaneRead: Task<Void, Never>] = [:]
    /// Where «Show developer & agent sections» is read for the prefetch.
    var developerModeDefaults = UserDefaults.standard
    /// The reads after an unlock (`prefetchAfterUnlock`).
    var prefetch: Task<Void, Never>?
    /// `lock()` was asked and `klavd`'s answer isn't applied yet: no pane
    /// starts a read meanwhile.
    var lockAsked = false
    /// The account's agents as the requests' list last said (`noteAgents`).
    var agentsFingerprint: [String]?
    /// The map's first reads settled, or the map stopped waiting for them:
    /// from then on it draws what it has instead of «Reading…».
    @Published var topologyReady = false
    #if DEBUG
    /// Tests: awaited once by the next read after `klavd` answered and
    /// before the list lands (an async suspension, no blocked thread).
    var sandboxReadHold: (@MainActor () async -> Void)?
    /// Tests: awaited by the next read of each pane after `klavd` answered
    /// and before it lands, and by the prefetch between its two steps.
    var paneReadHolds: [PaneRead: @MainActor () async -> Void] = [:]
    var prefetchHold: (@MainActor () async -> Void)?
    #endif
    /// «Revoke all» open in Development › Sandboxes.
    @Published var revokingAllSandboxes = false
    /// «Turn on the MCP gateway?» is open (ADR 0049 §9).
    @Published var turningOnMcpGateway = false
    /// «Add MCP server…» from Get started or Sentinel (ADR 0049 §2.2).
    @Published var addingMcpServer = false
    /// The proxy a «Revoke again» on a «Revoke all» names; nil: the list's.
    @Published var revokeAllFor: String?
    /// «Got it» on a theft signal, by sandbox ID, in memory only (Omar,
    /// 2026-11-17): after a restart it shows again, and nothing outside the
    /// app (its preferences, a launch argument) can mark one as seen.
    @Published var seenThefts: Set<String> = []
    /// Registrations this app launched in this session (ADR 0033 §3.1, P5):
    /// agent ID → its name and the pairing words its own `klav` child
    /// printed. Only in memory, so a restart forgets them and the person
    /// compares by eye.
    @Published var launchedRegistrations: [String: LaunchedRegistration] = [:]
    /// The vault's live items with no values (titles, user names, sites,
    /// tags), read once per `generation` while unlocked together with the
    /// vaults and projects (`loadVaultSnapshot`). The sidebar, the vault
    /// list and the menu bar's quick search (QuickSearch.swift) all paint
    /// from this one copy, so reopening the window shows them at once.
    /// `nil` until the first read after unlocking lands; locking, signing
    /// out and another account forget it.
    @Published private(set) var vaultItems: [ItemInfo]?
    /// The trash, read with the live items: the sidebar shows «Trash» only
    /// when it has something (ADR 0055, layer 2). `nil` until it is read.
    @Published private(set) var trashItems: [ItemInfo]?
    @Published private(set) var vaults: [VaultInfo] = []
    @Published private(set) var projects: [ProjectInfo] = []
    /// How many of `vaultItems` are of each kind and in each project.
    @Published private(set) var kindCounts: [Kind: Int] = [:]
    @Published private(set) var projectCounts: [String: Int] = [:]
    /// The expiry of each temporary item among them (ADR 0056), by ID:
    /// Sentinel › Credentials shows when a shared one ends without looking
    /// through the whole list on every redraw.
    @Published private(set) var itemExpiries: [String: Int64] = [:]
    /// Which of them have a one-time code, read after the list.
    @Published private(set) var quickCodes: Set<String> = []
    /// Why the first read failed, while there is no list to show.
    @Published private(set) var vaultProblem: String?
    /// Moves each time something outside the window (the menu bar) opens
    /// an item in it: the vault list drops its own search so it shows.
    @Published var itemOpenRequests = 0
    /// The generation the last read started for: a second call for it is
    /// a no-op.
    var vaultReadGeneration: Int?
    var vaultReadsStarted = 0
    var vaultReadsLanded = 0
    var vaultEpoch = 0
    /// The generation the snapshot on screen was read for.
    @Published private(set) var vaultLoadedGeneration: Int?
    var vaultLoaded: Bool { vaultItems != nil }
    /// The snapshot is this generation's: nothing changed since it was read.
    var vaultCurrent: Bool { vaultLoaded && vaultLoadedGeneration == generation }
    /// The list read in flight: the requests, which go to the server,
    /// start after it so the sidebar and the vault list paint first.
    private(set) var vaultListRead: Task<Bool, Never>?
    /// The requests' read in flight: the prefetch waits for it, as it reads
    /// the account's agents. Never two at once (`loadRequests`).
    private(set) var requestsRead: Task<Void, Never>?
    /// Another read was asked for while one was in flight: it starts once
    /// that one ends.
    private var requestsAgain = false
    /// Moves when the requests are cleared (locked, another account): a
    /// read or a decision answered after that shows nothing.
    private var requestsEpoch = 0
    /// Moves with each task decided here: a list of tasks read before it
    /// is not shown.
    private var decisionsLanded = 0

    let engine: MacEngine
    /// Signs in or creates the account in this process (ADR 0027 §3).
    let accounts: AccountMaker
    private var timer: Timer?
    /// The person's own input puts off klavd's idle lock (`noteUserInput`).
    private var activityThrottle = ActivityThrottle()
    private var activityMonitor: Any?
    /// An unlock of this app's own that `klavd` said opened its window, and
    /// the window it opened, waiting for the setting to say how long it
    /// lasts: never more than either.
    private var unlockedHere: (at: Date, opened: PresenceSetting)?
    /// Ends the window at its time, then forgets when it opened.
    private var presenceWindowEnd: Task<Void, Never>?
    /// When a live code last read the setting again (`liveCode`).
    private var presenceSettingCheckedAt = Date.distantPast
    private var lastRevision: UInt64?
    /// The account `klavd` last named, to tell another one from it.
    private var lastEmail: String?
    private var lastRequests = Date.distantPast
    /// The requests already notified, kept across launches (never in the
    /// tests or on the sample vault).
    var seenRequests = SeenRequests(defaults: MacModel.mayNotify ? UserDefaults.standard : nil)
    private var notificationsAsked = false
    /// Klav was seen unlocked: notifications are wanted from now on (asked
    /// for once, outside the tests and the sample vault).
    private(set) var notificationsWanted = false
    /// `klav skill update` ran this launch.
    var skillChecked = false
    /// The clients and the skill were checked this launch (ADR 0033 §4, §6).
    var clientsChecked = false
    /// What changed outside Klav in a client's entry or a copy of the
    /// skill (T131, T132): shown in the menu bar and in Clients, also with
    /// Development hidden (E1).
    @Published var clientWarnings: [ClientWarning] = []
    /// «Leave it»: not said again until the app starts again.
    @Published var dismissedWarnings: Set<String> = []
    /// «See»: the client whose summary Clients opens, or the copy of the
    /// skill whose changes it shows.
    @Published var clientToShow: String?
    @Published var skillToShow: String?
    /// The window stays on «Set up this Mac» after signing in, for its
    /// «Agents» step, until the skill is installed or «Not now»
    /// (ADR 0033 E2.3). Only right after setting up: never after an update.
    @Published var agentsStepPending = false
    /// The sheet to sign in or create the account is open: the window
    /// stays on «Set up this Mac» until it closes.
    @Published var accountSheetOpen = false
    /// The deletion this app just asked for, until `klavd` can say: a
    /// locked `klavd` learns it at its next sync (ADR 0037). An unlocked
    /// one synced right after the request, so its word counts from then
    /// on, a cancel from another device included.
    @Published private(set) var askedHere: AccountDeletionInfo?
    private var askedHereAt = Date.distantPast
    /// Touch ID is up for the deletion: `klavd` asked the system.
    @Published private(set) var confirmingDeletion = false
    /// Development › Agents: the agent whose page is open.
    @Published var openAgent: String?
    /// «Revoke…» open on this agent (ADR 0033, amendment of 2026-11-10,
    /// F2). Locking closes it.
    @Published var revoking: RevokeRequest?
    /// «Change permissions…» open on this agent (F3). Locking closes it,
    /// with what was changed in it.
    @Published var changingGrant: GrantChangeRequest?
    /// Revocations started from this app, by agent: «Revoked» at once,
    /// «Done» only once the key change says it is complete.
    @Published var revocationFlows: [String: RevocationFlow] = [:]
    /// «Revoke…» was open, or refused, while Klav locked: it opens again
    /// after unlocking (P12). Never a revocation kept to send later.
    @Published var revokeAfterUnlock: String?

    /// The window shows «Set up this Mac»: without `klavd` or an account,
    /// while the account sheet is open (the phase can pass through
    /// `.locked` and `.unlocked` under it), and then for the «Agents» step.
    var showsSetup: Bool {
        switch phase {
        case .signedOut, .noDaemon: return true
        case .starting: return false
        case .locked: return accountSheetOpen
        case .unlocked: return accountSheetOpen || agentsStepPending
        }
    }

    /// Signs in or creates the account in this process, then has `klavd`
    /// open the vault (ADR 0027 §3): only `klavd` keeps it open. Returns
    /// the new account's emergency kit. Done, the «Agents» step comes next
    /// unless the person already decided it (E2.3): set here, not from the
    /// phase, which may go `.signedOut` → `.locked` → `.unlocked` when the
    /// poll lands between signing in and `klavd`'s unlock.
    func makeAccount(signUp: Bool, server: String, email: String, password: String, secretKey: String,
                     deviceName: String, invite: String? = nil, stepDecided: Bool? = nil) async throws -> String? {
        let stepDecided = stepDecided ?? AgentsStep.decided
        let accounts = accounts, engine = engine
        let kit = try await Task.detached(priority: .userInitiated) { () -> String? in
            var kit: String?
            if signUp {
                kit = try accounts.signUp(server: server, email: email, password: password, deviceName: deviceName,
                                          invite: invite)
            } else {
                try accounts.signIn(server: server, email: email, password: password, secretKey: secretKey,
                                    deviceName: deviceName)
            }
            // klavd opens the vault (and offers Touch ID from now on).
            // The app asked no question about a window, so it opens none.
            _ = try engine.unlock(password: password, shown: nil)
            return kit
        }.value
        signedInHere(server: server, stepDecided: stepDecided)
        return kit
    }

    /// Signs in with a device link's package (ADR 0029 §2) in this process,
    /// as `makeAccount` does with the emergency kit, then has `klavd` open
    /// the vault. The link is used up either way.
    func finishDeviceLink(_ link: any DeviceLinkLoginProtocol, server: String, password: String,
                          deviceName: String, stepDecided: Bool? = nil) async throws {
        let stepDecided = stepDecided ?? AgentsStep.decided
        let accounts = accounts, engine = engine
        try await Task.detached(priority: .userInitiated) {
            try accounts.finishDeviceLink(link, password: password, deviceName: deviceName)
            _ = try engine.unlock(password: password, shown: nil)
        }.value
        signedInHere(server: server, stepDecided: stepDecided)
    }

    /// Signed in from this app: the «Agents» step comes next unless the
    /// person already decided it (E2.3).
    private func signedInHere(server: String, stepDecided: Bool) {
        serverUrl = server
        if !stepDecided { agentsStepPending = true }
        refresh()
    }

    /// Approves a new device after the person compared the words (ADR 0029
    /// §7): `klavd` checks them again and asks for Touch ID; where it
    /// can't, the master password shows over «Add a device…». `done` runs
    /// once it is approved.
    func approveDeviceLink(_ review: DeviceLinkReview, done: @escaping @MainActor () -> Void) async throws {
        guard let words = review.words else { return }
        let qr = review.qrText
        try await withPresence(String(localized: "Add a device to your account"), host: .addDeviceSheet) { engine, password in
            if let password {
                try engine.approveDeviceLinkWithPassword(qrText: qr, words: words, password: password)
            } else {
                try engine.approveDeviceLink(qrText: qr, words: words)
            }
        } done: {
            done()
        }
    }

    /// How `server` takes new accounts (ADR 0048 §1.2), off the main
    /// thread; `nil` when it can't be asked (the sign-up then decides).
    func registrationMode(server: String) async -> RegistrationMode? {
        let accounts = accounts
        return try? await Task.detached(priority: .userInitiated) { try accounts.mode(of: server) }.value
    }

    /// Checks an invite before the master password (ADR 0048 §2).
    func checkInvite(server: String, email: String, invite: String) async throws {
        let accounts = accounts
        try await Task.detached(priority: .userInitiated) {
            try accounts.check(invite: invite, email: email, server: server)
        }.value
    }

    init(engine: MacEngine, accounts: AccountMaker) {
        self.engine = engine
        self.accounts = accounts
        serverUrl = accounts.currentServer()
    }

    /// Waiting for the person: registrations, secret requests, tasks to
    /// decide, approvals. A pending credential proxy is none of them: it
    /// gets credentials one by one from Sentinel › Credentials.
    var pendingCount: Int {
        approvals.count
            + registrations.count
            + tasks.filter { $0.status == "pending" }.count
            + secretRequests.filter { $0.status == "pending" }.count
    }

    // MARK: Engine calls

    /// Runs `body` on an engine queue, never on Swift's cooperative pool
    /// (`EngineQueue`); reads nobody waits on go at `.utility`, on the
    /// background queue.
    func run<T: Sendable>(priority: TaskPriority = .userInitiated,
                          _ body: @escaping @Sendable (MacEngine) throws -> T) async throws -> T {
        let engine = engine
        return try await EngineQueue.run(priority: priority) { try body(engine) }
    }

    // MARK: State

    /// Polls `klavd`: its state every 2 s (a Unix socket, cheap), the
    /// requests every 10 s while unlocked.
    func start() {
        guard timer == nil else { return }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        watchActivity()
    }

    /// A key, a click or a scroll in one of the app's windows or in the
    /// menu bar's panel (`ActivityMonitor`). The poll above never sends
    /// `activity`: only this does (T31).
    private func watchActivity() {
        guard activityMonitor == nil else { return }
        activityMonitor = NSEvent.addLocalMonitorForEvents(matching: ActivityMonitor.events) { [weak self] event in
            // AppKit calls a local monitor on the main thread.
            MainActor.assumeIsolated { self?.noteUserInput(appActive: ActivityMonitor.inFront(event)) }
            return event
        }
    }

    /// The person is using the app: tells klavd, which puts off its idle
    /// lock (T31), at most once every third of that lock (a minute at most)
    /// and only while unlocked and in front. Fire and forget, off the main
    /// thread, on a short connection of its own: never the held one, and
    /// nothing waits on it.
    func noteUserInput(appActive: Bool, at now: Date = Date()) {
        guard activityThrottle.shouldSend(at: now, unlocked: phase == .unlocked, appActive: appActive,
                                          idleLockSecs: info?.idleLockSecs ?? 0) else { return }
        let engine = engine
        EngineQueue.background.async { _ = try? engine.noteActivity() }
    }

    func refresh() {
        Task {
            let asked = Date()
            let info = await EngineQueue.value(priority: .utility) { [engine] in engine.status() }
            apply(info, askedAt: asked)
        }
    }

    private func apply(_ info: DaemonInfo, askedAt: Date) {
        // Another account since the last poll (signed out and in again
        // between two): nothing of the last one stays, and the new one
        // starts as after an unlock.
        let otherAccount = lastEmail != nil && info.email != nil && info.email != lastEmail
        lastEmail = info.email
        if otherAccount {
            clearRequests()
            forgetVaultSnapshot()
            forgetPaneCaches()
            forgetSandboxes()
            lastRequests = .distantPast
            // The map's sync node names this account's server, not the last.
            serverUrl = accounts.currentServer()
        }
        self.info = info
        followKeyChanges(info, askedAt: askedAt)
        if info.accountDeletion != nil || !info.loggedIn || info.accountDeleted
            || (info.unlocked && askedAt > askedHereAt) {
            askedHere = nil
        }
        if info.accountDeleted {
            if sandboxList != nil { forgetSandboxes() }
            if holdsPaneReads { forgetPaneCaches() }
            // Read-only (D-C): only the vault, and nothing for the agents.
            if case .vault = section {} else { section = .vault(.all) }
            if !approvals.isEmpty || !registrations.isEmpty || !tasks.isEmpty { clearRequests() }
            // Nothing can be saved or approved any more: the editor goes,
            // with what was typed, and so does the master password's sheet.
            closeSheets()
        }
        let next: Phase
        if !info.running {
            next = .noDaemon
        } else if !info.loggedIn {
            next = .signedOut
        } else {
            next = info.unlocked ? .unlocked : .locked
        }
        let unlockedNow = next == .unlocked && (phase != .unlocked || otherAccount)
        if next != phase {
            phase = next
            // «Unlock Klav to revoke…» and the like stop being true.
            sandboxNotice = nil
            if next != .unlocked {
                clearRequests()
                forgetVaultSnapshot()
                // Every pane's read, the account's proxy among them: the
                // next unlock reads them again.
                forgetPaneCaches()
            }
            if next == .signedOut {
                serverUrl = nil
                forgetSandboxes()
            } else if serverUrl == nil {
                // Covers a sign-in made by the CLI while the app was open.
                serverUrl = accounts.currentServer()
            }
            if next == .unlocked {
                lockAsked = false
                resumeRevoking()
                // Also when klavd was already unlocked (by the CLI, the
                // extension) as the app started: no unlock here ever runs.
                askForNotifications()
                // How long one confirmation lasts, for the live codes. No
                // window yet: only an unlock here or a confirmation opens it.
                if info.presenceGate { loadPresenceWindowSetting() }
            }
        }
        if lastRevision != info.revision {
            lastRevision = info.revision
            generation += 1
            // A change from here, the CLI or another device: the panes'
            // reads follow it (docs/macos.md §14).
            revisionMoved()
        }
        // Once per generation: a no-op while it is read or already read.
        // Before the requests, which go to the server: the sidebar and the
        // vault list wait on this one.
        loadVaultSnapshot()
        // 10 s after the last read ended, and not while a task decision
        // waits for klavd: on a slow server, reads that pile up there keep
        // the decision from ever getting its turn.
        if phase == .unlocked, !info.accountDeleted, requestsRead == nil, taskDecisions.isEmpty,
           Date().timeIntervalSince(lastRequests) >= 10 {
            loadRequests()
        }
        // After the vault's list and the requests: what the Agents and
        // Sentinel panes show, quietly (docs/macos.md §14).
        if unlockedNow, !info.accountDeleted { prefetchAfterUnlock() }
    }

    private func forgetSandboxes() {
        sandboxList = nil
        sandboxProblem = nil
        sandboxIntegrity = nil
        sandboxListReadMs = 0
        revocationChecks = []
        revokeAllFor = nil
        sandboxNotice = nil
        sandboxEpoch += 1
        sandboxesReadAt = .distantPast
    }

    private func clearRequests() {
        requestsEpoch += 1
        taskDecisions = [:]
        taskEdits = [:]
        approvals = []
        registrations = []
        knownAgents = [:]
        tasks = []
        secretRequests = []
        selectedItem = nil
        lastAgentUse = nil
        lastAgentUseReadAt = .distantPast
        closeSheets()
    }

    /// Closes the window's sheets that need Klav unlocked and an account:
    /// the editor (with what was typed), the trash's confirmation and the
    /// master password. Runs when Klav locks and once the account is
    /// deleted, so none of them stays over the lock screen. A withdrawn
    /// master password prompt can no longer run its action
    /// (`withPresence`).
    private func closeSheets() {
        if editor != nil { editor = nil }
        if trashing != nil { trashing = nil }
        if moving != nil { moving = nil }
        if purging != nil { purging = nil }
        if importing { importing = false }
        if creatingVault { creatingVault = false }
        if creatingProject { creatingProject = false }
        if passwordPrompt != nil { passwordPrompt = nil }
        if changingGrant != nil { changingGrant = nil }
        if revokingAllSandboxes { revokingAllSandboxes = false }
        if sharingCredential { sharingCredential = false }
        if revokingCredential != nil { revokingCredential = nil }
        if linkingRepo != nil { linkingRepo = nil }
        if managingIssuer != nil { managingIssuer = nil }
        if turningOnMcpGateway { turningOnMcpGateway = false }
        if addingMcpServer { addingMcpServer = false }
        revokeAllFor = nil
        if let request = revoking {
            // Not revoked yet: «Revoke…» opens again after unlocking (P12).
            // Once revoked, the agent's page says what is left instead.
            if revocationFlows[request.agentId] == nil { revokeAfterUnlock = request.agentId }
            revoking = nil
        }
    }

    /// Something changed here (an edit, a decision): read again now. The
    /// panes' reads it may have moved are stale, so the panes on screen
    /// read them again while they keep showing what they had.
    func changed() {
        generation += 1
        invalidate(PaneRead.afterChange)
        loadVaultSnapshot()
        loadRequests()
    }

    // MARK: Vault snapshot

    /// Reads the vault's items, vaults and projects once per `generation`
    /// while unlocked, in one background task. A read keeps the last
    /// snapshot until it lands, and a failed one keeps it too (the next
    /// refresh tries again). Then which items have a one-time code, at low
    /// priority: `klavd` opens each item's details the first time it is
    /// asked, so that goes after the list, never before it.
    func loadVaultSnapshot() {
        guard phase == .unlocked, vaultReadGeneration != generation else { return }
        let generation = self.generation
        vaultReadGeneration = generation
        vaultReadsStarted += 1
        let number = vaultReadsStarted, epoch = vaultEpoch
        let read = Task { () -> Bool in
            let snapshot: ([ItemInfo], [VaultInfo]?, [ProjectInfo]?, [ItemInfo]?)
            do {
                snapshot = try await run { engine in
                    (try engine.items(query: QuickSearch.everything), try? engine.vaults(),
                     try? engine.projects(vaultId: nil), try? engine.items(query: QuickSearch.trash))
                }
            } catch {
                guard epoch == vaultEpoch else { return false }
                if vaultReadGeneration == generation { vaultReadGeneration = nil }
                if let error = error as? KlavError, case .Locked = error {
                    refresh()
                } else if vaultItems == nil {
                    vaultProblem = describe(error)
                }
                return false
            }
            let (items, vaults, projects, trash) = snapshot
            // Locked, signed out or overtaken meanwhile: nothing lands.
            guard epoch == vaultEpoch, phase == .unlocked, number > vaultReadsLanded else { return false }
            vaultReadsLanded = number
            vaultLoadedGeneration = generation
            vaultItems = items
            kindCounts = Dictionary(grouping: items, by: \.kind).mapValues(\.count)
            projectCounts = Dictionary(grouping: items, by: \.projectId).mapValues(\.count)
            itemExpiries = Dictionary(items.compactMap { item in item.expiresAtMs.map { (item.id, $0) } },
                                      uniquingKeysWith: { first, _ in first })
            if let vaults { self.vaults = vaults }
            if let projects { self.projects = projects }
            if let trash { trashItems = trash }
            // The items landed without the vaults, the projects or the
            // trash: those keep what they had, and the next refresh asks again.
            if vaults == nil || projects == nil || trash == nil, vaultReadGeneration == generation {
                vaultReadGeneration = nil
            }
            vaultProblem = nil
            return true
        }
        vaultListRead = read
        Task {
            let landed = await read.value
            if vaultReadsStarted == number { vaultListRead = nil }
            guard landed else { return }
            let codes = try? await run(priority: .utility) { try $0.items(query: QuickSearch.withCodes) }
            guard let codes, epoch == vaultEpoch, number == vaultReadsLanded else { return }
            quickCodes = Set(codes.map(\.id))
        }
    }

    /// Locked, signed out or another account: the snapshot goes, so no
    /// title stays in memory, and a read that started before never lands.
    func forgetVaultSnapshot() {
        vaultEpoch += 1
        vaultReadGeneration = nil
        vaultLoadedGeneration = nil
        vaultItems = nil
        trashItems = nil
        vaults = []
        projects = []
        kindCounts = [:]
        projectCounts = [:]
        itemExpiries = [:]
        quickCodes = []
        vaultProblem = nil
        forgetPresenceWindow()
    }

    /// The pending agents «Requests» shows, counts and notifies.
    nonisolated static func registrations(in agents: [AgentItem]) -> [AgentItem] {
        agents.filter { $0.status == "pending" && !$0.credentialProxy }
    }

    func loadRequests() {
        lastRequests = Date()
        // One read at a time: one asked for meanwhile comes after it, once.
        guard requestsRead == nil else {
            requestsAgain = true
            return
        }
        let listRead = vaultListRead, epoch = requestsEpoch, landed = decisionsLanded
        requestsRead = Task {
            defer {
                requestsRead = nil
                lastRequests = Date()
                if requestsAgain {
                    requestsAgain = false
                    if phase == .unlocked { loadRequests() }
                }
            }
            // The vault's own list first: it is local, these are not.
            _ = await listRead?.value
            // No listing once a task decision is under way, even on older
            // daemons: the read after the decision lists them all again.
            guard epoch == requestsEpoch, taskDecisions.isEmpty else { return }
            // The four lists at once, each shown as it lands: a slow one
            // never holds up the others (the slow-network regression of
            // 2026-12-18). Polls nobody waits on: the background queue.
            let engine = engine
            var locked = false, failed = false
            await withTaskGroup(of: RequestsList.self) { group in
                group.addTask { .secretRequests(await RequestsList.read(engine) { try $0.secretRequests() }) }
                group.addTask { .approvals(await RequestsList.read(engine) { try $0.approvals() }) }
                group.addTask { .agents(await RequestsList.read(engine) { try $0.agents() }) }
                group.addTask { .tasks(await RequestsList.read(engine) { try $0.tasks() }) }
                for await list in group {
                    // Locked or another account meanwhile: none of it shows.
                    guard epoch == requestsEpoch else { continue }
                    switch list {
                    case .secretRequests(let read):
                        // An older klavd without secret requests: none.
                        self.secretRequests = ((try? read.get()) ?? []).filter { $0.status == "pending" }
                    case .approvals(.success(let approvals)):
                        self.approvals = approvals
                    case .agents(.success(let agents)):
                        // The account's credential proxy is never approved
                        // with whole projects (klavd refuses it, ADR 0036
                        // §2), and Klav Cloud's has no words to compare:
                        // its first credential, allowed from Sentinel ›
                        // Credentials, approves it. Every other pending
                        // agent is a registration, as before.
                        registrations = Self.registrations(in: agents)
                        knownAgents = Dictionary(agents.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
                        noteAgents(agents)
                    case .tasks(.success(let tasks)):
                        // Read before a task decided here: the read that
                        // follows that decision shows the tasks.
                        if landed == decisionsLanded {
                            self.tasks = tasks
                            let live = Set(tasks.map(\.id))
                            taskEdits = taskEdits.filter { live.contains($0.key) }
                        }
                    case .approvals(.failure(let error)), .agents(.failure(let error)), .tasks(.failure(let error)):
                        if Self.isLocked(error) { locked = true } else { failed = true }
                        continue
                    }
                    notifyNew()
                }
            }
            if locked {
                refresh()
            } else if failed {
                macLog.info("requests failed")
            }
        }
    }

    // MARK: Unlocking

    func unlockWithTouchID() async throws {
        unlocking = true
        defer { unlocking = false }
        let outcome = try await run { try $0.unlock(password: nil, shown: nil) }
        opened(outcome, typed: false)
    }

    /// `shown`: what the lock screen said the password opens, from
    /// `unlockQuestion` (own choice 34): `klavd` opens only that.
    func unlock(password: String) async throws {
        unlocking = true
        defer { unlocking = false }
        let shown = unlockQuestion.flatMap { $0.gate ? $0.lasts?.window : nil }
        let outcome = try await run { try $0.unlock(password: password, shown: shown) }
        opened(outcome, typed: true)
    }

    /// Reads what the lock screen's password opens, with the gate on. It
    /// opens the held connection the password then goes to.
    func readUnlockQuestion() async {
        guard info?.presenceGate == true else {
            unlockQuestion = nil
            return
        }
        unlockQuestion = try? await run { try $0.unlockQuestion() }
    }

    private func opened(_ outcome: UnlockOutcome, typed: Bool) {
        unlockQuestion = nil
        // The window this unlock opened for the app's own connection (ADR
        // 0041 §2.4), only as `klavd` says it: none when it found Klav
        // already unlocked and nothing was typed (Q-N1), when the question
        // said none, or at the first unlock of a `klavd` that just started
        // without its advisory hint (decision A). Taking the unlock alone
        // for a window made the first live code show a second Touch ID
        // dialog nobody asked for.
        if let window = outcome.presenceWindowOpened {
            unlockedHere = (at: Date(), opened: window)
            loadPresenceWindowSetting()
        }
        var said: [String] = []
        if outcome.alreadyUnlocked {
            // ADR 0041 Q-N1.
            said.append(typed
                ? String(localized: "Klav was already unlocked elsewhere. Your master password still counted as this app’s confirmation.")
                : String(localized: "Klav was already unlocked elsewhere; this unlock gave this app nothing. If you didn’t unlock it, lock Klav."))
        }
        if outcome.passkeySettingReset {
            // Q-N3: said once, by the unlock that found the old file.
            said.append(String(localized: "Klav no longer reads your old passkey setting: passkeys now ask every time. Choose again in the extension’s settings."))
        }
        said += outcome.warnings
        if !said.isEmpty { show(Toast(text: said.joined(separator: " "), seconds: 10)) }
        opened()
    }

    private func opened() {
        // The status read that follows starts the vault's snapshot, then
        // the requests (`apply`): never the other way around.
        lastRequests = .distantPast
        refresh()
        askForNotifications()
    }

    /// Locks Klav for everyone. The panes' reads go at once, before
    /// `klavd` answers, and no pane starts another until its state is in.
    /// If Klav is still unlocked then (locking failed, or another app
    /// unlocked it again), the epoch moves once more, so the panes on
    /// screen read again instead of waiting.
    func lock() {
        lockAsked = true
        forgetPaneCaches()
        Task {
            _ = try? await run { try $0.lock() }
            clearRequests()
            forgetVaultSnapshot()
            forgetPaneCaches()
            let asked = Date()
            let info = await EngineQueue.value(priority: .utility) { [engine] in engine.status() }
            apply(info, askedAt: asked)
            lockAsked = false
            if phase == .unlocked { paneEpoch += 1 }
        }
    }

    /// Touch ID can open klavd now.
    var touchIDReady: Bool {
        guard let info else { return false }
        return info.touchIdAvailable && info.touchIdEnrolled && info.passwordRequired == nil
    }

    // MARK: Deleting the account (ADR 0037)

    /// The deletion the person asked for, while it is pending: Settings ›
    /// Account and the band above the window's content (§7.4).
    var accountDeletion: AccountDeletionInfo? {
        accountDeleted ? nil : info?.accountDeletion ?? askedHere
    }

    /// Klav deleted the account (§7.6): the vault stays, read-only, until
    /// the person deletes this Mac's copy (D-C).
    var accountDeleted: Bool { info?.accountDeleted == true }

    /// When it was deleted, as `klavd` knew it.
    var deletedAt: Int64? { accountDeleted ? info?.accountDeletion?.deleteAt : nil }

    /// Whether the server can, asked before Touch ID or the password (§4).
    func deletionSupported() async throws -> Bool {
        try await run { try $0.deletionSupported() }
    }

    /// Asks the server to delete the account in 7 days: Touch ID through
    /// `klavd` where it is set up, then the master password, here.
    func requestAccountDeletion(password: String) async throws {
        confirmingDeletion = true
        defer { confirmingDeletion = false }
        do {
            let asked = try await run { try $0.requestAccountDeletion(password: password) }
            askedHere = asked
            askedHereAt = Date()
        } catch KlavError.DeletionAlreadyScheduled(let message) {
            // Asked from another device, or an answer lost: klavd syncs,
            // and the band shows the date.
            _ = try? await run { try $0.sync() }
            refresh()
            throw KlavError.DeletionAlreadyScheduled(message: message)
        }
        refresh()
    }

    /// «Cancel the deletion»: it brings the agents back, so it asks what
    /// resuming them asks (ADR 0037 A2): Touch ID through `klavd`, or the
    /// master password where Touch ID can't. `done` gets whether there was
    /// one to cancel, once it is over.
    func cancelAccountDeletion(done: @escaping @MainActor (Bool) -> Void = { _ in }) async throws {
        let canceled = Box(false)
        do {
            try await withPresence(String(localized: "Cancel the deletion of your account")) { engine, password in
                canceled.value = try engine.cancelAccountDeletionWithPassword(password: password)
            } done: { [weak self] in
                self?.deletionCanceled(canceled.value)
                done(canceled.value)
            }
        } catch KlavError.AccountDeleted(let deleteAt, let message) {
            // Too late: the server already deleted it. klavd says so next.
            refresh()
            throw KlavError.AccountDeleted(deleteAt: deleteAt, message: message)
        }
    }

    private func deletionCanceled(_ canceled: Bool) {
        askedHere = nil
        // Nothing to cancel: another device did first.
        show(Toast(text: canceled
                   ? String(localized: "The deletion was canceled. Your agents work again.")
                   : String(localized: "The deletion was already canceled.")))
        refresh()
    }

    /// What «Delete this Mac’s copy» would lose: generated passwords that
    /// never went up (ADR 0037 Q3). `.unknown` when Klav couldn't tell.
    func deleteCopyCheck() async -> UnsentLoss {
        UnsentLoss(try? await run { try $0.deleteCopyCheck() })
    }

    /// The generated passwords that never went up, to copy them before the
    /// copy goes. Needs `klavd` unlocked.
    func unsentGenerated() async throws -> [GeneratedEntryInfo] {
        try await run { try $0.generatorHistory() }.filter(\.pending)
    }

    /// «Delete this Mac’s copy»: stops `klavd` and deletes the account's
    /// files here. Then `restart` brings `klavd` back, signed out.
    /// Refused (`Denied`) while generated passwords wait, unless
    /// `discardUnsent`. A refusal after `klavd` stopped brings it back too,
    /// still with the account, so the person can copy them.
    func deleteThisCopy(discardUnsent: Bool, restart: @escaping @Sendable () async -> Void) async throws {
        do {
            try await run { try $0.deleteThisCopy(discardUnsent: discardUnsent) }
        } catch {
            let running = await EngineQueue.value { [engine] in engine.status().running }
            if !running { await restart() }
            refresh()
            throw error
        }
        await restart()
        refresh()
    }

    // MARK: Presence

    /// A value the presence gate may ask for (ADR 0041 §2.4). With Touch ID,
    /// `klavd` shows its own dialog. Without it, `klavd` answers
    /// `PresenceRequired`: the app asks for the master password in its own
    /// sheet, over `host`, and `withPassword` sends it on the connection
    /// that got the ask. This waits for the sheet's answer, and throws
    /// `CancellationError` when the sheet goes without one. `onAsk` runs as
    /// the sheet is set up (the menu bar opens the window it shows in).
    func value<T: Sendable>(host: PromptHost = .window, onAsk: (@MainActor () -> Void)? = nil,
                            _ plain: @escaping @Sendable (MacEngine) throws -> T,
                            withPassword: @escaping @Sendable (MacEngine, String) throws -> T) async throws -> T {
        do {
            return try await run(plain)
        } catch KlavError.PresenceRequired(let ask) {
            let engine = engine
            return try await withCheckedThrowingContinuation { continuation in
                let waiting = Waiting(continuation)
                let id = UUID()
                passwordPrompt = PasswordPrompt(
                    id: id, reason: PresenceWords.reason(ask), ask: ask, host: host,
                    withdrawn: {
                        // Nothing answered: the held connection takes other
                        // values again (off the main thread: it may wait).
                        if waiting.resume(.failure(CancellationError())) {
                            Task.detached { engine.presenceCancel() }
                        }
                    }
                ) { [weak self] password in
                    guard let self else { return }
                    guard self.passwordPrompt?.id == id else { throw CancellationError() }
                    do {
                        let value = try await self.run { try withPassword($0, password) }
                        waiting.resume(.success(value))
                        if self.passwordPrompt?.id == id { self.passwordPrompt = nil }
                    } catch KlavError.PresenceRequired(let next) {
                        // Asked again with other words: the sheet shows them.
                        if self.passwordPrompt?.id == id { self.passwordPrompt?.update(ask: next) }
                        throw KlavError.PresenceRequired(ask: next)
                    }
                }
                onAsk?()
            }
        }
    }

    /// The presence setting, read again whenever Settings shows it. The
    /// model's `presenceWindowSetting` follows every read.
    func presenceSetting() async throws -> PresenceSetting {
        let epoch = vaultEpoch
        let setting = try await run { try $0.presenceWindow() }
        // Locked meanwhile: what it read is no longer this unlock's.
        if epoch == vaultEpoch { notePresenceSetting(setting) }
        return setting
    }

    /// Changes the presence setting: tightening asks nothing, loosening asks
    /// for Touch ID in `klavd`, or the master password over Settings.
    func setPresenceSetting(_ setting: PresenceSetting, done: @escaping @MainActor (PresenceSetting) -> Void) async throws {
        try await withPresenceResult(PresenceWords.loosening(setting), host: .settings) { engine, password in
            try engine.setPresenceWindow(window: setting, password: password)
        } done: { [weak self] now in
            self?.notePresenceSetting(now)
            done(now)
        }
    }

    // MARK: Presence window (live one-time codes)

    /// One-time codes may keep themselves current with no question: the
    /// gate is off, or this app's window is open (ADR 0041).
    func canShowLiveCodes(at now: Date = Date()) -> Bool {
        info?.presenceGate != true || presenceWindowUntil.map { $0 > now } == true
    }

    /// An item's code waits for «Show»: a protected item's always (Touch
    /// ID every time, ADR 0032 §3.1), any other while the window is closed.
    func codeOnDemand(protectedBy: [String], at now: Date = Date()) -> Bool {
        !protectedBy.isEmpty || !canShowLiveCodes(at: now)
    }

    /// A value of an unprotected item came through the gate on this app's
    /// connection: Touch ID or the master password confirmed it, so the
    /// window is open for as long as the setting says. An open window
    /// stays as it is, and within `CodeLife.klavdWindow` of the last
    /// opening the value may have asked nothing, so it opens nothing.
    func notePresenceConfirmed(at now: Date = Date()) {
        guard presenceWindowUntil.map({ $0 <= now }) ?? true, presenceWindowSettled(at: now) else { return }
        openPresenceWindow(at: now)
    }

    /// No value got now can be one `klavd`'s last window covered.
    func presenceWindowSettled(at now: Date = Date()) -> Bool {
        presenceWindowOpenedAt.map { now.timeIntervalSince($0) > CodeLife.klavdWindow } ?? true
    }

    /// Live codes wait for the next confirmation.
    func clearPresenceWindow() {
        if presenceWindowUntil != nil { presenceWindowUntil = nil }
    }

    /// «Show live codes»: one code through the gate (Touch ID or the master
    /// password, once), and the window it opens shows every unprotected
    /// code live. Under «Ask every time» it asks nothing: no window opens.
    func unlockLiveCodes(firstItemId id: String) async throws {
        if presenceWindowSetting == nil { _ = try await presenceSetting() }
        guard presenceWindowSetting != .always else { return }
        _ = try await value({ try $0.totp(id: id) },
                            withPassword: { try $0.totpWithPassword(id: id, password: $1) })
        notePresenceConfirmed()
    }

    /// A one-time code while the window is open, never a question of its
    /// own: refused past the window and under «Ask every time» (read again
    /// first, at most every 2 s: set elsewhere, it drops the held
    /// connection), and any refusal from `klavd` closes the window, so
    /// nothing goes on asking.
    func liveCode(id: String) async throws -> TotpInfo {
        guard canShowLiveCodes() else { throw CancellationError() }
        let gated = info?.presenceGate == true
        if gated, Date().timeIntervalSince(presenceSettingCheckedAt) >= 2 {
            presenceSettingCheckedAt = Date()
            _ = try await presenceSetting()
            guard canShowLiveCodes() else { throw CancellationError() }
        }
        do {
            return try await run { try $0.totp(id: id) }
        } catch let error as KlavError {
            switch error {
            case .NotFound, .Invalid:
                // No code: the row stops asking.
                break
            case .PresenceRequired:
                // Without Touch ID: the window is closed. The ask goes off
                // the held connection, and the next confirmation opens one.
                let engine = engine
                await Task.detached { engine.presenceCancel() }.value
                clearPresenceWindow()
                presenceWindowOpenedAt = nil
                throw CancellationError()
            default:
                // Touch ID refused, a prompt already open, Klav locked: the
                // window can't be trusted.
                if gated { clearPresenceWindow() }
            }
            throw error
        }
    }

    private func loadPresenceWindowSetting() {
        Task { _ = try? await presenceSetting() }
    }

    /// What `klavd` said the setting is. Tighter than before, it applies at
    /// once (§2.4), and the window closes; looser, it opens none.
    private func notePresenceSetting(_ setting: PresenceSetting) {
        if let known = presenceWindowSetting, setting.reach < known.reach { clearPresenceWindow() }
        if presenceWindowSetting != setting { presenceWindowSetting = setting }
        if let here = unlockedHere {
            unlockedHere = nil
            openPresenceWindow(at: here.at, upTo: here.opened)
        }
    }

    /// Opens the window from `now`, for as long as the setting lets one
    /// confirmation last, and never past `upTo` (what `klavd` said it
    /// opened); ends it at its time, then forgets when it opened.
    private func openPresenceWindow(at now: Date, upTo cap: PresenceSetting? = nil) {
        let setting = [presenceWindowSetting, cap].compactMap { $0 }.min { $0.reach < $1.reach }
        guard let life = CodeLife.liveFor(setting) else { return }
        let until = life == .infinity ? Date.distantFuture : now.addingTimeInterval(life)
        presenceWindowUntil = until
        presenceWindowOpenedAt = now
        presenceWindowEnd?.cancel()
        presenceWindowEnd = Task { [weak self] in
            if until != .distantFuture {
                try? await Task.sleep(for: .seconds(max(0, until.timeIntervalSinceNow)))
                guard !Task.isCancelled else { return }
                if self?.presenceWindowUntil == until { self?.presenceWindowUntil = nil }
            }
            let settled = now.addingTimeInterval(CodeLife.klavdWindow).timeIntervalSinceNow
            try? await Task.sleep(for: .seconds(max(0, settled)))
            guard !Task.isCancelled else { return }
            if self?.presenceWindowOpenedAt == now { self?.presenceWindowOpenedAt = nil }
        }
    }

    /// Locked or signed out: `klavd` dropped every window, and the setting
    /// can't be read until the next unlock.
    private func forgetPresenceWindow() {
        presenceWindowEnd?.cancel()
        presenceWindowEnd = nil
        unlockedHere = nil
        clearPresenceWindow()
        if presenceWindowOpenedAt != nil { presenceWindowOpenedAt = nil }
        if presenceWindowSetting != nil { presenceWindowSetting = nil }
    }

    /// Closes a master-password prompt shown over `host` (its window or
    /// sheet went away).
    func withdrawPrompt(over host: PromptHost) {
        if passwordPrompt?.host == host { passwordPrompt = nil }
    }

    /// Runs an action that klavd confirms with Touch ID; when Touch ID
    /// cannot (a Mac without it, or turned off), asks for the master
    /// password and runs it again with it. `done` runs after either.
    /// Nothing waits on the prompt: this returns once it is up, and the
    /// action runs from the sheet. Once the prompt is withdrawn (Klav
    /// locked, the account was deleted, another prompt took its place),
    /// its action throws `CancellationError` instead of running.
    func withPresence(_ reason: String, host: PromptHost? = nil,
                      _ action: @escaping @Sendable (MacEngine, String?) throws -> Void,
                      done: @escaping @MainActor () -> Void) async throws {
        do {
            try await run { try action($0, nil) }
        } catch let error as KlavError where error.wantsPassword {
            let id = UUID()
            passwordPrompt = PasswordPrompt(id: id, reason: reason, host: host) { [weak self] password in
                guard let self else { return }
                guard self.passwordPrompt?.id == id else { throw CancellationError() }
                try await self.run { try action($0, password) }
                // Closed here, before `done` closes the sheet it sits on:
                // nothing is left for the window to show again.
                if self.passwordPrompt?.id == id { self.passwordPrompt = nil }
                done()
                self.changed()
            }
            return
        }
        done()
        changed()
    }

    /// `withPresence` for an action whose answer the caller needs (the
    /// report of a signed grant change): `done` gets it.
    func withPresenceResult<T: Sendable>(_ reason: String, host: PromptHost? = nil,
                                         _ action: @escaping @Sendable (MacEngine, String?) throws -> T,
                                         done: @escaping @MainActor (T) -> Void) async throws {
        let value: T
        do {
            value = try await run { try action($0, nil) }
        } catch let error as KlavError where error.wantsPassword {
            let id = UUID()
            passwordPrompt = PasswordPrompt(id: id, reason: reason, host: host) { [weak self] password in
                guard let self else { return }
                guard self.passwordPrompt?.id == id else { throw CancellationError() }
                let value = try await self.run { try action($0, password) }
                // Closed here, before `done` closes the sheet it sits on:
                // nothing is left for the window to show again.
                if self.passwordPrompt?.id == id { self.passwordPrompt = nil }
                done(value)
                self.changed()
            }
            return
        }
        done(value)
        changed()
    }

    /// `withPresenceResult` for a flow that goes on after the answer (a
    /// private bridge's files, then its grant): Touch ID in klavd, or the
    /// master password over `host`. Throws `CancellationError` when the
    /// password sheet goes without an answer, so the flow never waits on a
    /// prompt nobody sees.
    func presenceResult<T: Sendable>(_ reason: String, host: PromptHost? = nil,
                                     _ action: @escaping @Sendable (MacEngine, String?) throws -> T) async throws -> T {
        let epoch = requestsEpoch
        do {
            let value = try await run { try action($0, nil) }
            changed()
            return value
        } catch let error as KlavError where error.wantsPassword {
            guard epoch == requestsEpoch else { throw CancellationError() }
            return try await withCheckedThrowingContinuation { continuation in
                let waiting = Waiting(continuation)
                let id = UUID()
                passwordPrompt = PasswordPrompt(id: id, reason: reason, host: host,
                                                withdrawn: { waiting.resume(.failure(CancellationError())) }) { [weak self] password in
                    guard let self else { return }
                    guard self.passwordPrompt?.id == id else { throw CancellationError() }
                    let value = try await self.run { try action($0, password) }
                    // Answered before the prompt closes: closing it
                    // withdraws it, which must find nothing left to cancel.
                    waiting.resume(.success(value))
                    if self.passwordPrompt?.id == id { self.passwordPrompt = nil }
                    self.changed()
                }
            }
        }
    }

    var waitingForPresence: String {
        touchIDReady ? String(localized: "Waiting for Touch ID…") : String(localized: "Checking…")
    }

    /// Deny, approve once (`leaseMinutes` 0) or approve for a while.
    func decide(_ approval: ApprovalItem, approve: Bool, leaseMinutes: UInt32) async throws {
        // A security card is never decided (ADR 0049 §5.4): klavd refuses
        // it before Touch ID, and the app never asks.
        guard !approval.security else { throw RequestError.securityCard }
        try PgWords.check(approval, approve: approve, lease: leaseMinutes > 0)
        let id = approval.id, agent = approval.agent, digest = approval.requestDigest
        let gone: @MainActor () -> Void = { [weak self] in
            self?.approvals.removeAll { $0.id == id }
            self?.show(Toast(text: approve ? String(localized: "Approved. \(agent) can go on.") : String(localized: "Denied.")))
        }
        if !approve {
            try await run { try $0.decideApproval(id: id, approve: false, leaseMinutes: 0, requestDigest: digest) }
            gone()
            changed()
            return
        }
        // The password sheet's reason, like klavd's Touch ID prompt: for an
        // MCP tool call, fixed text, profile and tool only (T140).
        let reason = McpWords.isToolCall(approval)
            ? McpWords.presenceReason(approval, lease: leaseMinutes > 0)
            : PgWords.isPg(approval)
            ? PgWords.presenceReason(approval, lease: leaseMinutes > 0)
            : String(localized: "Approve \(agent)’s request")
        try await withPresence(reason) { engine, password in
            try engine.decideApprovalWithPassword(id: id, approve: true, leaseMinutes: leaseMinutes,
                                                  requestDigest: digest, password: password)
        } done: { gone() }
    }

    /// «Add to the task»: the next revision of the running task, same
    /// end, and this request approved once.
    func addToTask(_ approval: ApprovalItem) async throws {
        guard let task = approval.task else { return }
        guard !approval.security else { throw RequestError.securityCard }
        try PgWords.check(approval, approve: true, lease: true)
        let id = approval.id, title = task.task, digest = approval.requestDigest
        try await withPresence(String(localized: "Add to \(approval.agent)’s task")) { engine, password in
            _ = try engine.addToTaskWithPassword(approvalId: id, requestDigest: digest, password: password)
        } done: { [weak self] in
            self?.approvals.removeAll { $0.id == id }
            self?.show(Toast(text: String(localized: "Added to the task “\(title)”.")))
        }
    }

    /// Approves a task with what the person left checked, or denies it.
    /// `klavd` asks for Touch ID and talks to the server in one call, so
    /// the card says it waits for both; where Touch ID can't confirm, the
    /// master password's sheet takes over and the card waits for it.
    func decideTask(_ card: TaskItem, approve: Bool) async throws {
        let id = card.id, agent = card.agent, digest = card.requestDigest
        // One decision per task at a time, whatever the card shows.
        guard taskDecisions[id] == nil else { return }
        let edits = taskEdits[id] ?? TaskEdits()
        if approve, !edits.anyChecked(card) { throw RequestError.nothingChecked }
        let choice = approve ? edits.choice(for: card) : nil
        let epoch = requestsEpoch
        let step: TaskDecision.Step = !approve ? .sending : touchIDReady ? .confirmingAndSending : .checking
        taskDecisions[id] = TaskDecision(approve: approve, step: step)
        defer { if epoch == requestsEpoch { taskDecisions[id] = nil } }
        let send: @Sendable (MacEngine, String?) throws -> TaskDecision.Outcome = { engine, password in
            try TaskDecision.settle(id) {
                try engine.decideTaskWithPassword(id: id, approve: approve, choice: choice, requestDigest: digest,
                                                  password: password)
            } tasks: {
                try engine.tasks()
            }
        }
        let outcome: TaskDecision.Outcome
        do {
            outcome = approve
                ? try await presenceResult(String(localized: "Approve \(agent)’s task"), send)
                : try await run { try send($0, nil) }
        } catch {
            // Locked or another account meanwhile: nothing of it shows.
            guard epoch == requestsEpoch else { return }
            // The master password's sheet went without an answer.
            if error is CancellationError { return }
            throw error
        }
        guard epoch == requestsEpoch else { return }
        // A list read before this answer must not bring the card back.
        decisionsLanded += 1
        taskEdits[id] = nil
        tasks.removeAll { $0.id == id }
        if case .running(let task) = outcome { tasks.append(task) }
        show(Toast(text: TaskDecision.said(outcome, approve: approve, agent: agent)))
        // `presenceResult` read everything again already; the requests'
        // read it started began before this answer.
        if approve { loadRequests() } else { changed() }
    }

    /// «End task»: nothing asked, like denying.
    func endTask(_ card: TaskItem) async throws {
        let id = card.id
        _ = try await run { try $0.endTask(id: id) }
        tasks.removeAll { $0.id == id }
        show(Toast(text: String(localized: "Task ended. \(card.agent) can no longer use it.")))
        changed()
    }

    func editTask(_ card: TaskItem, _ change: (inout TaskEdits) -> Void) {
        var edits = taskEdits[card.id] ?? TaskEdits()
        change(&edits)
        taskEdits[card.id] = edits
    }

    /// What an answer with something the person has would sign (ADR 0068
    /// §8), signing nothing. `klavd` checks the whole answer when it signs
    /// it; until then a profile's rules are the card's, and an item's are
    /// what `klavd` previews for any share.
    func previewAccess(_ card: SecretRequestItem, input: SecretRequestFulfillInput) async throws -> ProxyAccessPreview {
        if let name = input.existingProfile {
            guard let profile = ProxyAccess.profiles(card).first(where: { $0.name == name }) else {
                throw KlavError.NotFound(message: name)
            }
            return ProxyAccess.review(card, profile: profile, input: input)
        }
        guard let id = input.existingItemId, let spec = ProxyAccess.spec(card, input) else {
            throw KlavError.Invalid(message: "this answer names no existing item or profile")
        }
        // `klav-client` suggests only items the person saved for that host.
        let suggested = card.existingItems.contains { $0.itemId == id }
        let (grant, item) = try await run { engine in
            (try engine.proxyGrantPreview(itemId: id, spec: spec), try engine.item(id: id).info)
        }
        guard !grant.replaces else { throw KlavError.Invalid(message: ProxyAccess.alreadyHeld) }
        let site = suggested ? .matches : ProxyAccess.site(of: item, upstream: spec.upstream)
        return ProxyAccess.review(card, grant: grant, site: site, input: input)
    }

    func accessItems() async throws -> [ItemInfo] {
        try await run { try $0.items(query: ItemQuery()) }
    }

    /// Fulfills a pending secret request (ADR 0046). Granting `klav-proxy`
    /// access asks for Touch ID (or master password) through `klavd` (T239),
    /// and so does answering with an item or a profile the person has (ADR
    /// 0068 §8). The master password's window says it in fixed words (T140);
    /// closing it throws `CancellationError`.
    func fulfillSecretRequest(_ card: SecretRequestItem, input: SecretRequestFulfillInput) async throws -> SecretRequestFulfillOutput {
        let id = card.id
        let existing = input.existingItemId != nil || input.existingProfile != nil
        // klavd asks for Touch ID for a proxy grant or an environment link
        // (ADR 0054 §3): with the master password when there is none.
        if input.grantProxy || input.envLink != nil {
            var reason = existing ? ProxyAccess.presenceReason(input) : SandboxRequestWords.grantReason(input)
            if !input.grantProxy, let link = input.envLink {
                reason = DatabaseRequestWords.presenceReason(card, link: link)
            }
            let output = try await presenceResult(reason) { engine, password in
                try engine.fulfillSecretRequestWithPassword(id: id, input: input, password: password)
            }
            // What the proxy holds or its issuers changed: Sentinel reads it again.
            if input.grantProxy { invalidate(PaneRead.proxyStatus) }
            secretRequests.removeAll { $0.id == id }
            show(Toast(text: existing ? ProxyAccess.done(card, output: output, attachAsked: input.attachSandbox)
                                      : SandboxRequestWords.saved(card, output: output, attachAsked: input.attachSandbox)))
            return output
        }
        let output = try await run { try $0.fulfillSecretRequest(id: id, input: input) }
        secretRequests.removeAll { $0.id == id }
        show(Toast(text: SandboxRequestWords.saved(card, output: output, attachAsked: input.attachSandbox)))
        changed()
        return output
    }

    /// The card's «Stop this sandbox» (ADR 0053 §3.3, T297): the person's
    /// revocation of ADR 0036 E2.3, signed by `klavd` without Touch ID. The
    /// proxy is the card's agent.
    func stopSandbox(_ card: SecretRequestItem) async throws -> String {
        guard SandboxRequestWords.canStop(card), let sandboxId = card.sandboxId else {
            throw KlavError.Invalid(message: "this request names no live sandbox")
        }
        let proxyId = card.agentId
        let outcome = try await run { try $0.revokeSandbox(proxyId: proxyId, sandboxId: sandboxId) }
        // The server expires the sandbox's pending requests with it, so the
        // card may leave the list: the outcome goes in a toast.
        let said = SandboxRequestWords.stopped(outcome)
        show(Toast(text: said))
        changed()
        return said
    }

    /// The card's «Don't let <issuer>'s sandboxes ask again» (T297):
    /// `klavd` takes the issuer from the verified log, asks for Touch ID
    /// (or the master password) and signs the proxy's grant again with the
    /// issuer's opt-in off.
    func stopIssuerSecretRequests(_ card: SecretRequestItem) async throws {
        guard SandboxRequestWords.canStopIssuer(card) else {
            throw KlavError.Invalid(message: "this request names no sandbox issuer")
        }
        let id = card.id
        try await withPresenceResult(SandboxRequestWords.stopIssuerReason) { engine, password in
            try engine.stopIssuerSecretRequestsWithPassword(id: id, password: password)
        } done: { [weak self] complete in
            // The proxy's grant names the issuer's opt-in: Setup reads it again.
            self?.invalidate(PaneRead.proxyStatus)
            self?.show(Toast(text: SandboxRequestWords.stoppedIssuer(card, complete: complete)))
        }
    }

    /// Denies a pending secret request with a signed decision.
    func denySecretRequest(_ card: SecretRequestItem) async throws {
        let id = card.id
        let digest = card.proposalDigest
        _ = try await run { try $0.denySecretRequest(id: id, proposalDigest: digest) }
        secretRequests.removeAll { $0.id == id }
        show(Toast(text: card.permissions == nil ? String(localized: "Secret request denied.") : PermissionWords.denied))
        changed()
    }

    /// Gives an agent what the person left checked on its permission
    /// request (ADR 0067): `klavd` always asks for Touch ID, or the master
    /// password where there is none.
    func approvePermissions(_ card: SecretRequestItem, input: PermissionApprovalInput) async throws {
        let id = card.id
        do {
            try await withPresenceResult(PermissionWords.presenceReason) { engine, password in
                try engine.approvePermissionRequestWithPassword(id: id, input: input, password: password)
            } done: { [weak self] report in
                // Agents shows the new permissions the next time it opens.
                self?.invalidate([.agents])
                self?.secretRequests.removeAll { $0.id == id }
                self?.show(Toast(text: PermissionWords.approved(card, input, report)))
            }
        } catch {
            // What the agent has may have changed since the card: show it.
            loadRequests()
            throw error
        }
    }

    /// Signs the agent's grant for these projects (the CLI's default policy).
    func approve(_ agent: AgentItem, projects: [String], expiresInDays: UInt32?) async throws {
        let id = agent.id, words = agent.pairingWords, name = agent.name
        try await withPresence(String(localized: "Approve the agent \(name)")) { engine, password in
            _ = try engine.approveAgentWithPassword(id: id, pairingWords: words, projectIds: projects,
                                                   expiresInDays: expiresInDays, password: password)
        } done: { [weak self] in
            self?.registrations.removeAll { $0.id == id }
            self?.show(Toast(text: String(localized: "\(name) can use Klav now.")))
        }
    }

    func deny(_ agent: AgentItem) async throws {
        let id = agent.id
        try await run { try $0.denyAgent(id: id) }
        registrations.removeAll { $0.id == id }
        show(Toast(text: String(localized: "Denied. \(agent.name) won’t be able to use your account.")))
        changed()
    }

    func agentProjects() async throws -> [ProjectInfo] {
        try await run { try $0.projects(vaultId: nil) }
    }

    func linkEnvironments(projectId: String?, itemId: String?) async throws -> [EnvironmentInfo] {
        try await run { engine -> [EnvironmentInfo] in
            guard let project = try projectId ?? itemId.map({ try engine.item(id: $0).info.projectId }) else { return [] }
            return try engine.environments(projectId: project)
        }
    }

    /// Saves or clears a person-owned label and/or machine host for an agent
    /// (ADR 0047). Stored E2E-encrypted in the personal vault's system project.
    func setAgentLabel(id: String, label: String?, host: String?) async throws {
        try await run { try $0.setAgentLabel(id: id, label: label, host: host) }
        changed()
    }

    /// Replaces the linked Git repositories of a project (ADR 0032 §2).
    @discardableResult
    func setProjectRepos(vaultId: String, projectId: String, repos: [String]) async throws -> ProjectInfo {
        let updated = try await run { try $0.setProjectRepos(vaultId: vaultId, projectId: projectId, repos: repos) }
        changed()
        return updated
    }

    /// The pairing words of an agent this account approved: its signed
    /// grant ties them to the agent's key, unlike the name. Nil for any
    /// other agent.
    func pairingWords(ofAgent id: String) -> String? {
        guard let agent = knownAgents[id], agent.status == "active", !agent.projects.isEmpty else { return nil }
        return agent.pairingWords
    }

    // MARK: Items

    /// Items can be created, edited and trashed: unlocked, with an account
    /// that still exists (read-only after the deletion, ADR 0037 D-C), and
    /// not in the middle of «Set up this Mac».
    var canChangeItems: Bool { phase == .unlocked && !accountDeleted && !showsSetup }

    /// A sheet of the window's is open: the editor (and the generator in
    /// it), the trash's confirmations, «Move…», the master password,
    /// «Uninstall», the import, a new vault or project, or one of
    /// Sentinel's. ⌘N and ⌘E wait for it to close: a new editor would
    /// replace the sheet and throw away what the person typed in it.
    var sheetOpen: Bool {
        editor != nil || trashing != nil || moving != nil || purging != nil || passwordPrompt != nil || uninstalling
            || creatingEnvironment || importing || creatingVault || creatingProject
            || sharingCredential || revokingCredential != nil || linkingRepo != nil || managingIssuer != nil || addingMcpServer
    }

    /// «New item» (⌘N): of the kind the list shows, if the editor makes
    /// that kind, else a login. Nothing while a sheet is open.
    func newItem() {
        guard canChangeItems, !sheetOpen else { return }
        // In Environments, «New item» makes an environment (ADR 0032 §6).
        if section == .vault(.kind(.environment)) {
            creatingEnvironment = true
            return
        }
        var kind: Kind = .login
        if case .vault(.kind(let shown)) = section, ItemDraft.creatable.contains(shown) { kind = shown }
        if section == .vault(.developer) { kind = .apiKey }
        // The trash lists no live item: the new one shows in All items.
        if case .vault = section, section != .vault(.trash) {} else { section = .vault(.all) }
        editor = .create(kind)
    }

    /// «New environment»: its sheet, over the vault's Environments.
    func newEnvironment() {
        guard canChangeItems, !sheetOpen else { return }
        section = .vault(.kind(.environment))
        creatingEnvironment = true
    }

    /// File › Import… (⇧⌘I), the empty vault's button and Settings: the
    /// import's sheet. Nothing while another sheet is open.
    func startImport() {
        guard canChangeItems, !sheetOpen else { return }
        importing = true
    }

    /// File › New Vault… and the sidebar's «+» by Vaults.
    func newVault() {
        guard canChangeItems, !sheetOpen else { return }
        creatingVault = true
    }

    /// File › New Project….
    func newProject() {
        guard canChangeItems, !sheetOpen else { return }
        creatingProject = true
    }

    /// «Link repo…» from the vault's list, an environment or an item (ADR
    /// 0032 §2): one sheet over the window, open on `projectId` (else the
    /// first project that isn't General). Nothing while another sheet is open.
    func linkRepo(projectId: String?) {
        guard canChangeItems, !sheetOpen else { return }
        linkingRepo = LinkRepoRequest(projectId: projectId)
    }

    /// «Move…» from an item or its row in the list: one sheet over the
    /// window. Never for a trashed item or an environment, which klavd
    /// refuses to move, and nothing while another sheet is open.
    func moveItem(_ item: ItemInfo) {
        guard canChangeItems, !sheetOpen, MoveWords.canMove(item) else { return }
        moving = item
    }

    /// «Allow credential…» from Sentinel, the map, an agent or an item's
    /// «Use in Sentinel…» (ADR 0036 §2, §7): one sheet over the window,
    /// with `itemId` chosen. Nothing while another sheet is open, so it
    /// never shows twice.
    func allowInSentinel(itemId: String? = nil) {
        guard canChangeItems, !sheetOpen else { return }
        sharingItemId = itemId
        sharingCredential = true
    }

    /// «Edit» (⌘E): the item open in the vault. Nothing while a sheet is
    /// open.
    func editSelected() {
        guard canEditSelected, let id = selectedItem else { return }
        editor = .edit(id)
    }

    /// ⌘E has an item to open: a live one, in the vault, with no sheet
    /// open. A trashed item is restored first, never edited.
    var canEditSelected: Bool {
        guard canChangeItems, !sheetOpen, selectedItem != nil, case .vault(let filter) = section else { return false }
        return filter != .trash
    }

    /// The editor saved: the item opens in the list (all items if the list
    /// would hide a new one).
    func saved(_ info: ItemInfo, created: Bool) {
        editor = nil
        if created, case .vault(let filter) = section, !filter.includes(info) { section = .vault(.all) }
        selectedItem = info.id
        show(Toast(text: created ? String(localized: "Saved to the vault.") : String(localized: "Changes saved.")))
        changed()
    }

    /// «Move to the trash», once the person confirmed it.
    func trash(_ item: ItemInfo) async throws {
        let id = item.id
        try await run { try $0.trashItem(id: id) }
        trashing = nil
        if selectedItem == id { selectedItem = nil }
        show(Toast(text: String(localized: "Moved to the trash.")))
        changed()
    }

    /// The sites an agent added (ADR 0030 §7). Confirm: an edit of the
    /// person's with no changes, so the new version is theirs and all its
    /// sites count. Remove: that same edit without them.
    func settleSites(_ info: ItemInfo, remove: Bool) async throws {
        let id = info.id
        let edit = ItemEdit(removeUrls: remove ? info.pendingUrls : [])
        _ = try await run { try $0.editItem(id: id, edit: edit) }
        show(Toast(text: remove ? String(localized: "Removed the sites the agent added.")
                                : String(localized: "Confirmed. Klav fills on those sites now.")))
        changed()
    }

    /// A new item may be temporary: `klavd` says the account's server
    /// accepts, enforces and purges temporary items (ADR 0056). False from
    /// an older `klavd` or server, and offline, so the editor never offers
    /// what the server would refuse.
    var temporaryItemsSupported: Bool { info?.temporaryItemsSupported == true }

    /// «Extend…» and «Make permanent» on a temporary item (ADR 0056 §3): a
    /// new version with only its expiry changed (nil: permanent), also for
    /// one that expired and waits for its purge. The vault is read again,
    /// and the open item with it.
    @discardableResult
    func setItemExpiry(_ id: String, expiresAtMs: Int64?) async throws -> ItemInfo {
        let info = try await run { try $0.setItemExpiry(id: id, expiresAtMs: expiresAtMs) }
        show(Toast(text: ExpiryFormatting.toast(expiresAtMs)))
        changed()
        return info
    }

    // MARK: The CLI's operations in the app (ADR 0055, layer 2)

    /// «Restore» on a trashed item: it is live again, where it was.
    func restore(_ item: ItemInfo) async throws {
        let id = item.id
        try await run { try $0.restoreItem(id: id) }
        show(Toast(text: String(localized: "Restored.")))
        changed()
    }

    /// «Delete forever», once the person confirmed it: no undo.
    func purge(_ item: ItemInfo) async throws {
        let id = item.id
        try await run { try $0.purgeItem(id: id) }
        purging = nil
        if selectedItem == id { selectedItem = nil }
        show(Toast(text: String(localized: "Deleted for good.")))
        changed()
    }

    /// «Move», once the person chose where: `klavd` makes the copy in
    /// `project`, then trashes the item. The copy has its own ID, so it
    /// opens in the list (all items if the list would hide it).
    func move(_ item: ItemInfo, to project: ProjectInfo) async throws -> ItemInfo {
        let id = item.id, vaultId = project.vaultId, projectId = project.id
        let moved = try await run { try $0.moveItem(id: id, vaultId: vaultId, projectId: projectId) }
        moving = nil
        if case .vault(let filter) = section, !filter.includes(moved) { section = .vault(.all) }
        selectedItem = moved.id
        show(Toast(text: String(localized: "Moved to \(moved.vault) / \(moved.project).")))
        changed()
        return moved
    }

    /// A new vault; `klavd` makes its «General» project with it.
    func createVault(name: String) async throws -> VaultInfo {
        let vault = try await run { try $0.createVault(name: name) }
        show(Toast(text: String(localized: "Vault “\(vault.name)” created.")))
        changed()
        return vault
    }

    func createProject(vaultId: String, name: String) async throws -> ProjectInfo {
        let project = try await run { try $0.createProject(vaultId: vaultId, name: name) }
        show(Toast(text: String(localized: "Project “\(project.name)” created.")))
        changed()
        return project
    }

    /// Adds or replaces the file field `field` of an item; the item's view
    /// reads it again with the next generation.
    func attach(itemId: String, field: String, filename: String, data: Data) async throws {
        try await run { try $0.attachFile(id: itemId, name: field, filename: filename, data: data) }
        show(Toast(text: String(localized: "Attached.")))
        changed()
    }

    /// An attachment's bytes, through the presence gate (ADR 0041): Touch
    /// ID in `klavd`, or the master password in the window's sheet.
    func attachmentBytes(itemId: String, field: String) async throws -> Data {
        try await value({ try $0.attachmentBytes(id: itemId, field: field) },
                        withPassword: { try $0.attachmentBytesWithPassword(id: itemId, field: field, password: $1) })
    }

    // MARK: Fix my reused passwords (ADR 0022 §6)

    /// The card: the logins that share a password, checked against
    /// `agent`'s grant, and the agents that can take the task.
    func reusedOffer(agent: String?) async throws -> ReusedOfferInfo {
        try await run { try $0.reusedOffer(agent: agent) }
    }

    /// The running fix tasks this person offered, with each site's state.
    /// A failed read leaves a task out: progress is a courtesy here.
    func fixProgress() async -> [TaskProgressInfo] {
        guard let tasks = try? await run({ try $0.tasks() }) else { return [] }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        var list: [TaskProgressInfo] = []
        for task in tasks where HealthWords.isFixTask(task, now: now) {
            let id = task.id
            if let progress = try? await run({ try $0.taskProgress(taskId: id) }) { list.append(progress) }
        }
        return list
    }

    // MARK: Copying

    func copy(_ value: String, what: String? = nil) {
        Clipboard.copy(value)
        show(Toast(text: what ?? "", clears: Clipboard.clearAfter))
    }

    func show(_ toast: Toast) {
        self.toast = toast
        let id = toast.id
        Task {
            try? await Task.sleep(for: .seconds(toast.seconds))
            if self.toast?.id == id { self.toast = nil }
        }
    }

    // MARK: Notifications (local: no APNs on the Mac, ADR 0027 §1)

    /// Not in the tests or on the sample vault: nothing is left behind in
    /// the Mac's notification settings or its defaults.
    nonisolated static var mayNotify: Bool {
        RequestNotices.mayNotify(bundleID: Bundle.main.bundleIdentifier,
                                 environment: ProcessInfo.processInfo.environment,
                                 sample: UserDefaults.standard.bool(forKey: "KlavSample"))
    }

    private func askForNotifications() {
        notificationsWanted = true
        guard !notificationsAsked, Self.mayNotify else { return }
        notificationsAsked = true
        let center = UNUserNotificationCenter.current()
        RequestNotices.register(center)
        center.requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    /// One system notification per request not told before, this launch
    /// or an earlier one: those that came while Klav was closed or locked
    /// are told now, several at once as one summary.
    private func notifyNew() {
        let pending = RequestNotices.pending(approvals: approvals, registrations: registrations, tasks: tasks,
                                             secretRequests: secretRequests)
        let shown = RequestNotices.plan(pending, seen: seenRequests)
        guard !shown.isEmpty, notificationsAsked else { return }
        let center = UNUserNotificationCenter.current()
        for notice in shown {
            center.add(UNNotificationRequest(identifier: notice.id, content: RequestNotices.content(notice), trigger: nil))
        }
    }
}

/// One list of «Requests», as it lands (`MacModel.loadRequests`).
enum RequestsList: Sendable {
    case secretRequests(Result<[SecretRequestItem], Error>)
    case approvals(Result<[ApprovalItem], Error>)
    case agents(Result<[AgentItem], Error>)
    case tasks(Result<[TaskItem], Error>)

    /// One listing on the background queue: nobody waits on a poll.
    static func read<T: Sendable>(_ engine: MacEngine,
                                  _ body: @escaping @Sendable (MacEngine) throws -> T) async -> Result<T, Error> {
        do {
            return .success(try await EngineQueue.run(priority: .utility) { try body(engine) })
        } catch {
            return .failure(error)
        }
    }
}

/// A value set on a background thread and read after it is done.
final class Box<T>: @unchecked Sendable {
    var value: T
    init(_ value: T) { self.value = value }
}

extension MacModel: FixOffering {
    /// Offers the task: `klavd` checks the offer, then asks for Touch ID;
    /// where Touch ID can't, the master password sheet asks and the offer
    /// goes again with it. `offered` gets the task once it is signed.
    func offerFix(_ input: OfferInput, agent: String, offered: @escaping @MainActor (TaskItem) -> Void) async throws {
        let signed = Box<TaskItem?>(nil)
        try await withPresence(String(localized: "Offer \(agent) a task to change passwords")) { engine, password in
            signed.value = try engine.offerTaskWithPassword(offer: input, password: password)
        } done: {
            if let task = signed.value { offered(task) }
        }
    }
}


// MARK: - Adding a device with a QR code (ADR 0029)

extension MacModel: DeviceLinkHost {
    func deviceLink<T: Sendable>(_ body: @escaping @Sendable (any VaultEngine) throws -> T) async throws -> T {
        try await run { try body($0) }
    }

    func deviceLinkProblem(_ error: Error) -> String { describe(error) }
}
