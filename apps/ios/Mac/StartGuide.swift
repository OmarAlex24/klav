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
    /// The proxy's read is younger than its age: only then does the GitHub
    /// check say who may use what.
    var proxyFresh = false
    var mcpFresh = false
    /// The last sandbox list that didn't fail says the account's own proxy
    /// sends no signs (and agents aren't paused).
    var proxyQuiet = false
}

/// What a step's button does. Each opens an existing pane or sheet; none
/// adds, reads a value, allows or grants anything by itself.
enum StartAction: Hashable, CaseIterable {
    /// The item editor on a new login (`MacModel.newItem`).
    case newLogin
    /// File › Import… (`MacModel.startImport`).
    case importPasswords
    case checkVault
    case openLogins
    /// Sentinel › Setup, while there is no Sentinel.
    case setUpSentinel
    /// Sentinel › Setup.
    case openSetup
    /// Reads the account's proxy again now.
    case checkSentinel
    case openMcpServers
    case addMcpServer
    /// Reads the MCP servers again now.
    case checkMcpServers
    /// «Allow credential…», the window's one sheet.
    case allowCredential
    case openSandboxes
    case openCredentials
    /// Agents › Connect apps.
    case connectApps

    var title: LocalizedStringKey {
        switch self {
        case .newLogin: return "Save a password…"
        case .importPasswords: return "Import passwords…"
        case .openLogins: return "Open logins"
        case .setUpSentinel: return "Set up Sentinel"
        case .openSetup: return "Open setup"
        case .checkVault, .checkSentinel, .checkMcpServers: return "Check again"
        case .openMcpServers: return "Open MCP servers"
        case .addMcpServer: return "Add MCP server…"
        case .allowCredential: return "Allow credential…"
        case .openSandboxes: return "Open sandboxes"
        case .openCredentials: return "Open credentials"
        case .connectApps: return "Connect apps"
        }
    }

    /// It opens a sheet over the window: never over another one.
    var opensSheet: Bool {
        [.newLogin, .importPasswords, .allowCredential, .addMcpServer].contains(self)
    }

    /// Where it lands, for the actions that only move the window.
    var section: Section? {
        switch self {
        case .openLogins: return .vault(.kind(.login))
        case .setUpSentinel, .openSetup: return .proxies
        case .openMcpServers: return .mcpServers
        case .openSandboxes: return .sandboxes
        case .openCredentials: return .sentinelCredentials
        case .connectApps: return .clients
        case .newLogin, .importPasswords, .checkVault, .checkSentinel, .checkMcpServers, .allowCredential, .addMcpServer: return nil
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
    /// The tag's words, when the status's own would say more than is known.
    var tag: String? = nil

    /// Without an action that opens the pane it is shown in.
    func without(_ section: Section) -> StartStep {
        var step = self
        step.actions.removeAll { $0.section == section }
        return step
    }
}

/// The guide from what the model read.
struct StartGuide {
    var passwords: StartStep
    /// Where Sentinel runs: what MCP servers and sandboxes need first.
    var sentinel: StartStep
    var mcp: StartStep
    var sandboxes: StartStep
    /// Which issuers may hand their sandboxes a profile on github.com.
    var github: GitHubAccess

    init(_ facts: StartFacts) {
        passwords = Self.passwords(facts.vault)
        sentinel = Self.sentinel(facts.proxy, setupNeedsYou: facts.setupNeedsYou)
        github = GitHubAccess(facts, sentinel: sentinel)
        // MCP servers and sandboxes start only from a Sentinel that can
        // take a credential now.
        if sentinel.status == .done, case .read(let proxy) = facts.proxy {
            mcp = Self.mcp(facts, proxy: proxy)
            sandboxes = Self.sandboxes(proxy, needYou: facts.sandboxesNeedYou)
        } else {
            let status: StartStep.Status = sentinel.status == .checking ? .checking : .waiting
            mcp = StartStep(status: status, line: StartWords.mcpAbout)
            sandboxes = StartStep(status: status, line: StartWords.sandboxesAbout)
        }
    }

    static func passwords(_ vault: StartFact<StartVaultCount>) -> StartStep {
        switch vault {
        case .reading:
            return StartStep(status: .checking, line: StartWords.readingVault)
        case .failed(let problem):
            return StartStep(status: .unknown, line: StartWords.vaultUnread, problem: problem,
                             actions: [.checkVault])
        case .read(let count) where count.logins > 0:
            return StartStep(status: .done, line: StartWords.logins(count.logins),
                             actions: [.openLogins, .importPasswords])
        case .read(let count):
            return StartStep(status: .next, line: count.items == 0 ? StartWords.emptyVault : StartWords.noLogins,
                             actions: [.newLogin, .importPasswords])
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
                return StartStep(status: .next, line: StartWords.sentinelNext,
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

    static func mcp(_ facts: StartFacts, proxy: CredentialProxyInfo) -> StartStep {
        switch facts.mcp {
        case .reading:
            return StartStep(status: .checking, line: StartWords.checkingMcp)
        case .failed(let problem):
            return StartStep(status: .unknown, line: StartWords.mcpUnread, problem: problem,
                             actions: [.checkMcpServers, .openMcpServers])
        case .read(let info):
            guard facts.proxyFresh && facts.mcpFresh else {
                return StartStep(status: .unknown, line: StartWords.stale,
                                 actions: [facts.proxyFresh ? .checkMcpServers : .checkSentinel, .openMcpServers])
            }
            if let problem = info.problems.first {
                return StartStep(status: .attention, line: AgentText.line(problem, max: 300),
                                 next: StartWords.openMcpNext, actions: [.openMcpServers])
            }
            guard McpServersWords.canAdd(info, proxy: proxy) else {
                return StartStep(status: .unavailable, line: StartWords.mcpUnavailable)
            }
            if info.gatewayOn == false || info.servers.isEmpty {
                let off = info.gatewayOn == false
                return StartStep(status: .next, line: off ? StartWords.gatewayOff : StartWords.noMcpServers,
                                 next: off ? StartWords.gatewayNext : StartWords.mcpNext,
                                 actions: [.addMcpServer, .openMcpServers])
            }
            return StartStep(status: .done, line: StartWords.mcpServers(info.servers.count),
                             actions: [.openMcpServers])
        }
    }

    static func sandboxes(_ proxy: CredentialProxyInfo, needYou: Bool) -> StartStep {
        if needYou {
            return StartStep(status: .attention, line: StartWords.sandboxesNeedYou,
                             actions: [.openSandboxes])
        }
        // A sandbox's issuer is granted profiles of credentials Sentinel
        // holds: the credential comes first.
        let profiles = proxy.sandboxProfiles
        if profiles.isEmpty {
            return StartStep(status: .next, line: StartWords.credentialNext, actions: [.allowCredential])
        }
        // Empty also when the grant isn't known: never «Done» from that.
        if proxy.issuers.isEmpty {
            return StartStep(status: .next, line: StartWords.noIssuers, next: StartWords.issuerNext,
                             actions: [.openSetup])
        }
        // A paused issuer that already holds a profile needs attention.
        // Its credential row offers “Manage issuers…”, not a new grant.
        let granted = proxy.issuers.filter { !profiles.isDisjoint(with: $0.profiles) }
        let candidates = granted.isEmpty ? proxy.issuers : granted
        let available = candidates.filter {
            $0.active && !$0.paused && !$0.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        if available.isEmpty {
            return StartStep(status: .attention, line: StartWords.issuerUnavailable, actions: [.openSetup])
        }
        if granted.isEmpty {
            return StartStep(status: .next, line: StartWords.noGrant, actions: [.openCredentials])
        }
        return StartStep(status: .done, line: StartWords.issuers(available.count),
                         actions: [.openSandboxes, .allowCredential])
    }
}

/// The guide's words, apart for the tests. Sentinel is a name.
enum StartWords {
    static let readingVault = String(localized: "Reading your vault…")
    static let vaultUnread = String(localized: "Klav couldn’t read your vault.")
    static let emptyVault = String(localized: "Your vault is empty.")
    static let noLogins = String(localized: "No logins yet.")
    static func logins(_ count: Int) -> String {
        count == 1 ? String(localized: "1 login in your vault.")
                   : String(localized: "\(Int64(count)) logins in your vault.")
    }

    static let sentinelAbout = String(localized: "Your vault stays private. Sentinel uses only the credentials you approve for each connection.")
    static let checkingSentinel = String(localized: "Checking Sentinel…")
    static let sentinelUnread = String(localized: "Klav couldn’t verify Sentinel.")
    static let sentinelNext = String(localized: "Choose Klav Cloud Sentinel or run your own proxy.")
    static let setupNeedsYou = String(localized: "Review your Sentinel setup.")
    static let sentinelCantTake = String(localized: "Sentinel can’t take credentials right now.")
    static let openSetupNext = String(localized: "Open Setup to see what it needs.")
    static let pendingNext = String(localized: "It starts working once you allow its first credential.")
    static func sentinelReady(_ proxy: CredentialProxyInfo) -> String {
        if proxy.mode == .klav { return String(localized: "Klav Cloud Sentinel, attested.") }
        let name = AgentText.line(proxy.agentName ?? "", max: 40)
        return name.isEmpty ? String(localized: "Your own klav-proxy.")
                            : String(localized: "Your own klav-proxy, “\(name)”.")
    }

    static let mcpAbout = String(localized: "Connect a remote server and choose which tools your agents can use.")
    static let checkingMcp = String(localized: "Checking your MCP servers…")
    static let mcpUnread = String(localized: "Klav couldn’t check your MCP servers.")
    static let mcpUnavailable = String(localized: "Your Klav server doesn’t offer MCP servers yet.")
    static let gatewayOff = String(localized: "The MCP gateway is off.")
    static let gatewayNext = String(localized: "Adding your first server also turns on the gateway. Review both changes before confirming.")
    static let stale = String(localized: "Check again to see the latest permissions.")
    static let noMcpServers = String(localized: "No MCP servers yet.")
    static let mcpNext = String(localized: "Choose “Add MCP server…” and review the permissions for each tool.")
    static let openMcpNext = String(localized: "Open MCP servers to see what it needs.")
    static func mcpServers(_ count: Int) -> String {
        count == 1 ? String(localized: "1 MCP server goes through Sentinel.")
                   : String(localized: "\(Int64(count)) MCP servers go through Sentinel.")
    }
    static let connectApps = String(localized: "Connect Claude Code, Codex or another app on this Mac directly to your vault.")

    static let sandboxesAbout = String(localized: "Let a project use a credential without copying its key into the sandbox.")
    static let sandboxesNeedYou = String(localized: "Review the alerts in Sandboxes.")
    static let credentialNext = String(localized: "Choose a credential and review who can use it.")
    static let issuerUnavailable = String(localized: "Check that a sandbox issuer is active, has an address and isn’t paused.")
    static let noGrant = String(localized: "In Credentials, choose “Allow in sandboxes…” next to the credential your project needs.")
    static let noIssuers = String(localized: "No sandbox issuer yet.")
    static let issuerNext = String(localized: "Open Setup to see how to connect the service that starts your sandboxes.")
    static func issuers(_ count: Int) -> String {
        count == 1 ? String(localized: "1 sandbox issuer has access to a credential.")
                   : String(localized: "\(Int64(count)) sandbox issuers have access to a credential.")
    }

    /// A step's tag: its state in words, never in color alone.
    static func status(_ status: StartStep.Status) -> String {
        switch status {
        case .checking: return String(localized: "Checking…")
        case .unknown: return String(localized: "Not confirmed")
        case .attention: return String(localized: "Needs attention")
        case .waiting: return String(localized: "Needs Sentinel")
        case .unavailable: return String(localized: "Not available")
        case .next: return String(localized: "To do")
        case .done: return String(localized: "Done")
        }
    }
}

// MARK: - GitHub in sandboxes

/// One of GitHub's two hosts, from a profile's upstream exactly as Sentinel
/// holds it: `https`, no user, the default port, no path, query or
/// fragment, and the host itself, never one that only looks like it
/// (`github.com.example`, `gist.github.com`, a trailing dot, another port).
enum GitHubHost: Equatable {
    /// `https://github.com`: Git over HTTPS (clone, fetch, push).
    case git
    /// `https://api.github.com`: the GitHub API only.
    case api

    init?(upstream: String?) {
        // URLComponents normalizes full-width letters and can report an
        // overflowing port as absent. Compare the permitted origins directly.
        switch upstream?.lowercased() {
        case "https://github.com", "https://github.com/", "https://github.com:443", "https://github.com:443/":
            self = .git
        case "https://api.github.com", "https://api.github.com/", "https://api.github.com:443", "https://api.github.com:443/":
            self = .api
        default: return nil
        }
    }
}

/// «GitHub in sandboxes» (ADR 0062): which profile Sentinel holds on
/// exactly `https://github.com`, and which issuer, by its ID as well as
/// its name, may hand it to its sandboxes, from the proxy's verified grant
/// only. A profile on `api.github.com` is the GitHub API's and never
/// counts for Git; a profile's or issuer's name never counts at all. Only
/// a fresh read of a Sentinel that can take credentials, with nothing in
/// Sandboxes waiting for the person, lists anyone. Even then it is the
/// configured permission: which repositories a project uses, and whether a
/// clone works, stay the orchestrator's to check when a sandbox starts.
struct GitHubAccess: Equatable {
    enum State: Equatable {
        case checking
        /// The read failed, or Sentinel couldn't be verified.
        case unknown
        /// The read is older than its age.
        case stale
        /// Klav Cloud Sentinel didn't answer, or the own proxy sends no signs.
        case disconnected
        /// Sentinel or Sandboxes need the person first.
        case attention
        case noSentinel
        /// No profile on github.com (maybe one on api.github.com).
        case noProfile
        case noIssuer
        /// Issuers, and none has a github.com profile.
        case notGranted
        /// Each issuer that has one is paused, not active or has no address.
        case unusable
        case configured
    }

    struct Profile: Equatable {
        let profile: String
        /// The item's title; empty when this device no longer sees it.
        let title: String
    }

    struct Issuer: Equatable {
        enum Standing: Equatable { case usable, inactive, paused, noAddress }
        let agentId: String
        let name: String
        /// Its github.com profiles.
        let profiles: [String]
        let standing: Standing
    }

    /// While no issuer has a github.com profile: an issuer of the proxy,
    /// by ID, and whether its own sheet can take one now (`.available`).
    /// Paused, inactive, without an address or at its limit, it is opened
    /// in Agents instead, so nothing changes for it implicitly.
    struct Candidate: Equatable {
        let agentId: String
        let name: String
        let choice: SandboxIssuerChoice
        var canAllow: Bool { choice == .available }
    }

    private(set) var state: State
    private(set) var step: StartStep
    /// Profiles on github.com, by name.
    private(set) var git: [Profile] = []
    /// Profiles on api.github.com: the GitHub API only.
    private(set) var api: [Profile] = []
    /// The issuers with a github.com profile, those that can use it first.
    private(set) var issuers: [Issuer] = []
    /// `.notGranted` only: every issuer, those that can take a profile
    /// first, none of them chosen.
    private(set) var candidates: [Candidate] = []
    /// The proxy this read is of: «Allow…» acts only while it still is.
    private(set) var proxyId: String?

    private init(_ state: State, _ step: StartStep) {
        self.state = state
        self.step = step
    }

    init(_ facts: StartFacts, sentinel: StartStep) {
        let proxy: CredentialProxyInfo
        switch facts.proxy {
        case .reading:
            self.init(.checking, StartStep(status: .checking, line: StartWords.checkingSentinel))
            return
        case .failed(let problem):
            self.init(.unknown, StartStep(status: .unknown, line: StartWords.sentinelUnread, problem: problem,
                                          actions: [.checkSentinel, .openSetup]))
            return
        case .read(let read):
            proxy = read
        }
        guard facts.proxyFresh else {
            self.init(.stale, StartStep(status: .unknown, line: StartWords.stale, actions: [.checkSentinel]))
            return
        }
        if proxy.mode == .none {
            self.init(.noSentinel, StartStep(status: .waiting, line: GitHubWords.about, actions: [.setUpSentinel]))
            return
        }
        if proxy.mode == .klav, proxy.hosted.state == .unreachable {
            self.init(.disconnected, StartStep(status: .unknown, line: GitHubWords.disconnected,
                                               actions: [.checkSentinel, .openSetup]))
            return
        }
        // Sentinel's own step says what it needs.
        if sentinel.status != .done {
            let attention = sentinel.status == .attention
            self.init(attention ? .attention : .unknown,
                      StartStep(status: .waiting, line: GitHubWords.about, actions: [.openSetup]))
            return
        }
        if facts.proxyQuiet {
            self.init(.disconnected, StartStep(status: .unknown, line: GitHubWords.noSigns,
                                               actions: [.openSandboxes, .openSetup]))
            return
        }
        if facts.sandboxesNeedYou {
            self.init(.attention, StartStep(status: .attention, line: StartWords.sandboxesNeedYou,
                                            actions: [.openSandboxes]))
            return
        }

        var git: [String: Profile] = [:], api: [String: Profile] = [:]
        for row in proxy.credentials {
            guard let name = row.profile, !name.isEmpty, let host = GitHubHost(upstream: row.upstream) else { continue }
            let profile = Profile(profile: name, title: row.title)
            switch host {
            case .git: git[name] = profile
            case .api: api[name] = profile
            }
        }
        let names = Set(git.keys)
        let holders: [Issuer] = proxy.issuers.compactMap { row in
            let held = row.profiles.filter(names.contains).sorted()
            guard !held.isEmpty else { return nil }
            let standing: Issuer.Standing = !row.active ? .inactive : row.paused ? .paused
                : row.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? .noAddress : .usable
            return Issuer(agentId: row.agentId, name: row.name, profiles: held, standing: standing)
        }
        let usable = holders.filter { $0.standing == .usable }

        if names.isEmpty {
            self.init(.noProfile, StartStep(status: .next, line: GitHubWords.noProfile,
                                            next: GitHubWords.profileNext, actions: [.allowCredential]))
        } else if proxy.issuers.isEmpty {
            self.init(.noIssuer, StartStep(status: .next, line: StartWords.noIssuers,
                                           next: StartWords.issuerNext, actions: [.openSetup]))
        } else if holders.isEmpty {
            // Every issuer, by ID, in place: the person picks the issuer
            // and the exact profile, then reviews it in the issuer's sheet.
            let all = proxy.issuers.map { row in
                // No issuer has a Git profile, so it's the same for each.
                Candidate(agentId: row.agentId, name: row.name,
                          choice: SandboxIssuerChoice.forNewProfile(row))
            }
            let ready = all.filter(\.canAllow)
            self.init(.notGranted, StartStep(status: .next, line: GitHubWords.notGranted,
                                             next: ready.isEmpty ? GitHubWords.unusableNext : GitHubWords.chooseIssuer))
            candidates = ready + all.filter { !$0.canAllow }
        } else if usable.isEmpty {
            self.init(.unusable, StartStep(status: .attention, line: GitHubWords.unusable,
                                           next: GitHubWords.unusableNext, actions: [.openSetup]))
        } else {
            self.init(.configured, StartStep(status: .done, line: GitHubWords.configured(usable.count),
                                             tag: GitHubWords.configuredTag))
        }
        self.git = git.values.sorted { $0.profile < $1.profile }
        self.api = api.values.sorted { $0.profile < $1.profile }
        issuers = usable + holders.filter { $0.standing != .usable }
        proxyId = proxy.agentId
    }

    /// Whether it lists profiles and issuers: only from a fresh read of a
    /// Sentinel nothing is wrong with.
    var listsAccess: Bool {
        [.noProfile, .noIssuer, .notGranted, .unusable, .configured].contains(state)
    }
}

/// The GitHub check's words, apart for the tests. Hosts, never URLs.
enum GitHubWords {
    static let about = String(localized: "Let sandboxes clone from github.com without holding your GitHub token.")
    static let disconnected = String(localized: "Sentinel isn’t answering, so GitHub access can’t be confirmed.")
    static let noSigns = String(localized: "Your proxy hasn’t checked in. Check its connection.")
    static let noProfile = String(localized: "No Git profile for github.com yet.")
    static let profileNext = String(localized: "To clone over HTTPS, choose “Custom” and use github.com as the destination.")
    static let notGranted = String(localized: "No sandbox issuer has a github.com profile.")
    static let unusable = String(localized: "The issuers with a Git profile need attention.")
    static let unusableNext = String(localized: "Open the issuer to review its status and settings.")
    static let chooseIssuer = String(localized: "Choose the issuer and the Git profile its sandboxes may use. You review the change before it’s signed.")
    static let configuredTag = String(localized: "Configured")
    static func configured(_ count: Int) -> String {
        count == 1 ? String(localized: "1 sandbox issuer may use a github.com profile.")
                   : String(localized: "\(Int64(count)) sandbox issuers may use a github.com profile.")
    }
    /// What the check is not: a clone, or a project's repositories.
    static let checkout = String(localized: "Your orchestrator checks access to the repository when the sandbox starts.")
    static let apiOnly = String(localized: "GitHub API only")

    static func standing(_ standing: GitHubAccess.Issuer.Standing) -> String {
        switch standing {
        case .usable: return String(localized: "May use it")
        case .inactive: return String(localized: "Not active")
        case .paused: return String(localized: "Paused")
        case .noAddress: return String(localized: "No address")
        }
    }

    /// Why a candidate is opened instead of allowed, or nil.
    static func candidate(_ choice: SandboxIssuerChoice) -> String? {
        switch choice {
        case .available, .alreadyAllowed: return nil
        case .paused: return standing(.paused)
        case .unavailable: return standing(.inactive)
        case .noAddress: return standing(.noAddress)
        case .atLimit: return String(localized: "At the 6-profile limit")
        }
    }

    /// «github-git (“GitHub (work)”)»: a profile as the menu offers it.
    static func profile(_ p: GitHubAccess.Profile) -> String {
        let title = AgentText.line(p.title, max: 32)
        let name = AgentText.line(p.profile, max: 32)
        return title.isEmpty ? name : "\(name) (“\(title)”)"
    }

    /// An issuer's name, or «Issuer» and the start of its ID.
    static func name(_ issuer: GitHubAccess.Issuer) -> String { name(issuer.name, agentId: issuer.agentId) }

    static func name(_ name: String, agentId: String) -> String {
        let line = AgentText.line(name, max: 40)
        return line.isEmpty ? String(localized: "Issuer \(AgentText.idPrefix(agentId))") : line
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
                          sandboxesNeedYou: sandboxesNeedYou || everyonePaused != nil || sandboxBoard?.paused == true
                              || sandboxBoard?.security != nil || sandboxProblem != nil,
                          setupNeedsYou: sentinelSetupNeedsYou,
                          proxyFresh: credentialProxyCache.isFresh(maxAge: PaneRead.credentialProxy.maxAge),
                          mcpFresh: mcpServersCache.isFresh(maxAge: PaneRead.mcpServers.maxAge),
                          proxyQuiet: proxyQuiet)
    }

    /// The last sandbox list that didn't fail says the account's own proxy
    /// sends no signs. Paused agents and a rollback say something else.
    private var proxyQuiet: Bool {
        guard let board = sandboxBoard, !board.stale, !board.paused, let shown = board.proxy,
              let proxy = credentialProxy, proxy.mode == .own, shown.agentId == proxy.agentId else { return false }
        return shown.quiet || (shown.noSigns != nil && shown.noSigns != .rollback)
    }

    /// The page in Agents of an issuer the GitHub check lists, where it is
    /// resumed, approved or given its address.
    func openGitHubIssuer(_ agentId: String) {
        let github = startGuide.github
        guard paneReadsAllowed, !sheetOpen,
              github.issuers.contains(where: { $0.agentId == agentId })
                || github.candidates.contains(where: { $0.agentId == agentId }) else { return }
        openAgent = agentId
        section = .agents
    }

    /// «Allow…» in the GitHub check: the issuer's own «Manage sandbox
    /// profiles» with exactly `profile` checked, where the person reviews
    /// klavd's preview and confirms (ADR 0036 §4). Only while a fresh read
    /// of the same proxy still says no issuer has a github.com profile,
    /// `profile` is still on github.com and this issuer can take it now;
    /// otherwise nothing opens and the check shows what changed.
    func allowGitHubProfile(_ profile: String, issuer agentId: String, proxy proxyId: String) {
        guard paneReadsAllowed, canChangeItems, !sheetOpen else { return }
        let github = startGuide.github
        guard github.state == .notGranted, github.proxyId == proxyId,
              github.git.contains(where: { $0.profile == profile }),
              github.candidates.contains(where: { $0.agentId == agentId && $0.canAllow }) else { return }
        managingIssuer = IssuerProfilesRequest(agentId: agentId, adding: profile)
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
        guard canRunStart(action) else { return }
        if let section = action.section {
            self.section = section
            return
        }
        switch action {
        // From the guide, a login; it shows in All items once saved.
        case .newLogin: newItem()
        case .importPasswords: startImport()
        case .allowCredential: allowInSentinel()
        case .addMcpServer:
            // A cached row can age out between rendering and the click.
            let step = startGuide.mcp
            if step.actions.contains(.addMcpServer) {
                addingMcpServer = true
            } else if let retry = step.actions.first, retry == .checkSentinel || retry == .checkMcpServers {
                runStart(retry)
            }
        case .checkVault: loadVaultSnapshot()
        case .checkSentinel: Task { await self.loadCloudProxy() }
        case .checkMcpServers: Task { await self.loadMcpServers(force: true) }
        default: break
        }
    }

    /// Whether a step's button can act now.
    func canRunStart(_ action: StartAction) -> Bool {
        paneReadsAllowed && !sheetOpen && (!action.opensSheet || canChangeItems)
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
            PaneHeader(title: "Get started")
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    SectionLabel("Your vault").padding(.bottom, 12)
                    FieldBlock {
                        StartStepRow(icon: Kind.login.icon, title: "Passwords", step: guide.passwords)
                    }
                    SectionLabel("Sentinel").padding(.top, 28).padding(.bottom, 8)
                    // Why the vault never needs Sentinel, and what it is for.
                    Text(verbatim: StartWords.sentinelAbout)
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.bottom, 12)
                    FieldBlock {
                        StartStepRow(icon: .server, title: "Where Sentinel runs", step: guide.sentinel)
                        Rule()
                        StartStepRow(icon: .plug, title: "MCP servers", step: guide.mcp)
                        Rule()
                        StartStepRow(icon: .cube, title: "Sandboxes", step: guide.sandboxes)
                        if guide.sentinel.status == .done {
                            Rule()
                            GitHubAccessRow()
                        }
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

/// One step: its icon in a 28 pt square, its name and state,
/// what is known, the next action in words, what else it lists and its
/// buttons.
struct StartStepRow<Detail: View>: View {
    @EnvironmentObject private var model: MacModel
    let icon: Icon
    let title: LocalizedStringKey
    let step: StartStep
    private let detail: Detail

    init(icon: Icon, title: LocalizedStringKey, step: StartStep, @ViewBuilder detail: () -> Detail) {
        self.icon = icon
        self.title = title
        self.step = step
        self.detail = detail()
    }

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
                    Tag(text: step.tag ?? StartWords.status(step.status), color: tagColor)
                    Spacer(minLength: 0)
                    if step.status == .checking { ProgressView().controlSize(.small).accessibilityHidden(true) }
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
                detail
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

extension StartStepRow where Detail == EmptyView {
    init(icon: Icon, title: LocalizedStringKey, step: StartStep) {
        self.init(icon: icon, title: title, step: step) { EmptyView() }
    }
}

/// «GitHub in sandboxes», in Get started and in Sentinel › Sandboxes: the
/// step, then, from a fresh read only, the profiles on each GitHub host
/// and each issuer with a github.com profile, by name and the start of its
/// ID, what keeps it from using it and «Open» to its page in Agents. While
/// none has one, every issuer, with «Allow…» to choose the exact profile in
/// its own sheet, or why it can't take one and «Open».
/// Ages count while it is open, so a read that gets old says so.
struct GitHubAccessRow: View {
    @EnvironmentObject private var model: MacModel
    /// The pane it is in: its own tab isn't offered again.
    var inSection: Section? = nil

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { _ in
            let access = model.startGuide.github
            // GitHub is optional. Keep it out of the checklist until the
            // person has a GitHub profile or asks how to set one up.
            if access.state == .noProfile && access.api.isEmpty {
                DisclosureGroup("GitHub in sandboxes") {
                    row(access, title: "Git over HTTPS")
                }
                .font(.ui(13, .medium))
                .padding(16)
            } else {
                row(access)
            }
        }
        // «Allow…» opens the issuer's own sheet, as on a credential's row.
        .proxyIssuerSheet($model.managingIssuer)
    }

    private func row(_ access: GitHubAccess, title: LocalizedStringKey = "GitHub in sandboxes") -> some View {
        StartStepRow(icon: .braces, title: title, step: inSection.map(access.step.without) ?? access.step) {
            if access.listsAccess && (!access.git.isEmpty || !access.api.isEmpty) { details(access) }
        }
    }

    @ViewBuilder
    private func details(_ access: GitHubAccess) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            hostLine(String(localized: "Git over HTTPS"), host: "github.com", profiles: access.git)
            if !access.api.isEmpty {
                hostLine(GitHubWords.apiOnly, host: "api.github.com", profiles: access.api)
            }
            if !access.issuers.isEmpty {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(access.issuers.enumerated()), id: \.element.agentId) { index, issuer in
                        if index > 0 { Rule() }
                        issuerLine(issuer)
                    }
                }
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                .padding(.top, 2)
            }
            if !access.candidates.isEmpty, let proxyId = access.proxyId {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(access.candidates.enumerated()), id: \.element.agentId) { index, candidate in
                        if index > 0 { Rule() }
                        candidateLine(candidate, git: access.git, proxyId: proxyId)
                    }
                }
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                .padding(.top, 2)
            }
            if !access.git.isEmpty {
                Text(verbatim: GitHubWords.checkout)
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.top, 2)
    }

    /// «Git over HTTPS · github.com   github-git (“GitHub token”)».
    private func hostLine(_ label: String, host: String, profiles: [GitHubAccess.Profile]) -> some View {
        let names = profiles.map(GitHubWords.profile)
        return HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(verbatim: "\(label) · \(host)")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .frame(minWidth: 170, alignment: .leading)
            Text(verbatim: names.isEmpty ? String(localized: "None") : names.joined(separator: ", "))
                .font(.mono(11.5)).foregroundStyle(names.isEmpty ? Palette.gris : Palette.tinta)
                .lineLimit(2).truncationMode(.tail)
        }
        .accessibilityElement(children: .combine)
    }

    private func standingColor(_ standing: GitHubAccess.Issuer.Standing) -> Color {
        switch standing {
        case .usable: return Palette.tinta
        case .paused: return Palette.cobalto
        case .inactive, .noAddress: return Palette.rojo
        }
    }

    private func issuerLine(_ issuer: GitHubAccess.Issuer) -> some View {
        let name = GitHubWords.name(issuer)
        let standing = GitHubWords.standing(issuer.standing)
        return HStack(alignment: .firstTextBaseline, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(verbatim: name).font(.ui(12.5, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                    // Two issuers may share a name: the ID tells them apart.
                    if !AgentText.line(issuer.name, max: 40).isEmpty {
                        Text(verbatim: AgentText.idPrefix(issuer.agentId)).font(.mono(11)).foregroundStyle(Palette.gris)
                    }
                }
                Text(verbatim: issuer.profiles.map { AgentText.line($0, max: 24) }.joined(separator: ", "))
                    .font(.mono(11)).foregroundStyle(Palette.gris).lineLimit(1)
            }
            Spacer(minLength: 6)
            Tag(text: standing, color: standingColor(issuer.standing))
            SmallAction(title: "Open",
                        label: String(localized: "Open issuer \(name), \(AgentText.idPrefix(issuer.agentId))")) {
                model.openGitHubIssuer(issuer.agentId)
            }
            .disabled(model.sheetOpen)
            .fixedSize()
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .accessibilityElement(children: .contain)
    }

    /// An issuer while none has a Git profile: its name and ID, then
    /// «Allow…», a menu of each github.com profile by name (never the
    /// API's), or why it can't take one and «Open» to its page.
    private func candidateLine(_ candidate: GitHubAccess.Candidate, git: [GitHubAccess.Profile],
                               proxyId: String) -> some View {
        let name = GitHubWords.name(candidate.name, agentId: candidate.agentId)
        let id = AgentText.idPrefix(candidate.agentId)
        return HStack(alignment: .firstTextBaseline, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(verbatim: name).font(.ui(12.5, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                // Two issuers may share a name: the ID tells them apart.
                if !AgentText.line(candidate.name, max: 40).isEmpty {
                    Text(verbatim: id).font(.mono(11)).foregroundStyle(Palette.gris)
                }
            }
            Spacer(minLength: 6)
            if candidate.canAllow {
                let label = String(localized: "Allow a Git profile for issuer \(name), \(id)")
                Group {
                    if git.count == 1, let profile = git.first {
                        SmallAction(title: "Allow…", label: label) {
                            model.allowGitHubProfile(profile.profile, issuer: candidate.agentId, proxy: proxyId)
                        }
                        .fixedSize()
                    } else {
                        SmallMenu(title: "Allow…", label: label) {
                            ForEach(git, id: \.profile) { profile in
                                Button(GitHubWords.profile(profile)) {
                                    model.allowGitHubProfile(profile.profile, issuer: candidate.agentId, proxy: proxyId)
                                }
                            }
                        }
                    }
                }
                .disabled(model.sheetOpen || !model.canChangeItems)
            } else {
                if let why = GitHubWords.candidate(candidate.choice) {
                    Tag(text: why, color: candidate.choice == .paused ? Palette.cobalto
                        : candidate.choice == .atLimit ? Palette.gris : Palette.rojo)
                }
                SmallAction(title: "Open", label: String(localized: "Open issuer \(name), \(id)")) {
                    model.openGitHubIssuer(candidate.agentId)
                }
                .disabled(model.sheetOpen)
                .fixedSize()
            }
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .accessibilityElement(children: .contain)
    }
}
