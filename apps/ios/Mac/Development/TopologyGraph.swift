import CoreGraphics
import Foundation

// The map of where the vault's credentials go (docs/macos.md §13): this
// Mac's vault and its encrypted sync server, the proxies that hold
// credentials (Klav Cloud's attested enclave, the account's own klav-proxy,
// the one on this Mac), and what uses them (sandboxes, remote MCP servers,
// local clients and agents).
// One graph for three views: Development › Map, and the Map mode of
// › Sandboxes and › MCP servers. It is built only from what the panes
// already read, and holds names, hosts and states: never a value, a token,
// pairing words, PCRs or a channel's address.

/// Which map.
enum TopologyScope: Equatable {
    /// Development › Map: everything, in three columns.
    case overview
    /// Development › Sandboxes: vault, proxies, issuers, sandboxes, upstreams.
    case sandboxes
    /// Development › MCP servers: vault, gateway, servers, local clients.
    case mcpServers
}

/// How a node or a link is doing, as the legend says it.
enum TopologyStatus: Equatable, CaseIterable {
    /// In use: working now.
    case active
    /// Standby: set up, waiting or paused.
    case standby
    /// Offline: off, stopped or not reachable.
    case offline
    /// Needs attention: a check failed, a theft signal.
    case attention

    var word: String {
        switch self {
        case .active: return String(localized: "In use")
        case .standby: return String(localized: "Standby")
        case .offline: return String(localized: "Offline")
        case .attention: return String(localized: "Needs attention")
        }
    }
}

/// What a node stands for (it picks the icon).
enum TopologyKind: Equatable {
    case vault, syncServer, cloudProxy, ownProxy, localProxy, direct, gateway
    case issuer, sandbox, sandboxes, upstream, mcpServer, client, agents, more

    var isProxy: Bool { [.cloudProxy, .ownProxy, .localProxy].contains(self) }
}

extension TopologyKind {
    /// The boundary the map's inspector explains, in plain language. It is
    /// fixed text: no name, host, value, token, pairing words, PCRs or
    /// channel address ever becomes part of it.
    var trustSummary: String? {
        switch self {
        case .vault:
            return String(localized: "While Klav is unlocked, this Mac holds the vault keys and decides what each agent may do. Agents and sandboxes get actions or one-time credentials, not vault values by default.")
        case .syncServer:
            return String(localized: "Stores your vaults end-to-end encrypted, plus the account metadata needed to sync them. It never sees your master password, vault keys, or secret values.")
        case .cloudProxy:
            return String(localized: "When verified, runs in the attested AWS Nitro Enclave and holds only the credential values you share with it. It never sees your master password, vault keys, or items you did not share.")
        case .ownProxy:
            return String(localized: "Runs where you put it and holds only the credential values you share with it. It never sees your master password, vault keys, or items you did not share.")
        case .localProxy:
            return String(localized: "Runs on this Mac and holds only the credentials delegated to the account it belongs to. If it is not your account’s proxy, it holds none of your vault items.")
        case .direct:
            return String(localized: "The local MCP endpoint answers through klavd with actions, not values, unless you explicitly approve a reveal.")
        case .gateway:
            return String(localized: "Takes local MCP clients to the remote servers you configured and adds only each server’s credential. Clients never read that credential or your vault.")
        case .issuer:
            return String(localized: "Can start sandboxes with only the profiles you allowed. It never sees the credential values behind those profiles or anything in your vault.")
        case .sandbox:
            return String(localized: "Runs with one-time credentials limited to the profiles its issuer may use. It never sees your vault or the real credential behind a profile.")
        case .sandboxes:
            return String(localized: "Run with one-time credentials limited to the profiles their issuers may use. They never see your vault or the real credential behind a profile.")
        case .upstream:
            return String(localized: "Receives only the requests sent to it, authenticated with its profile’s credential. It has no access to your vault or the proxy’s other profiles.")
        case .mcpServer:
            return String(localized: "Receives MCP calls through the proxy with only its own credential added. It never sees your vault or other MCP credentials.")
        case .client:
            return String(localized: "Can ask Klav for the actions its permissions allow. It receives no secret value unless you explicitly approve a reveal.")
        case .agents:
            return String(localized: "Agents can use only the permissions you granted. They receive no vault values by default.")
        case .more:
            return nil
        }
    }
}

struct TopologyNode: Identifiable, Equatable {
    let id: String
    let column: Int
    let kind: TopologyKind
    var title: String
    /// The first line under the title: where, or what state.
    var detail: String?
    /// The second line: counts, profiles.
    var note: String?
    var status: TopologyStatus
    /// Where a click goes.
    var opens: Section?
    /// It is the account's credential proxy and can take a credential:
    /// its «+» opens «Allow credential…».
    var shares = false
    /// What the inspector says this layer holds and never sees. Kept out
    /// of `shownText`, so the search never matches this boilerplate.
    var trustSummary: String? = nil
    /// The provider a sandbox's label names (Boat, InstaBox): its icon.
    /// The issuer's word, as the label is (T136).
    var provider: SandboxProvider? = nil
    /// A group of one issuer's sandboxes: its chevron shows each one, or
    /// folds them back (`expanded`).
    var expandable = false
    var expanded = false
    /// The whole title, where the card shows a short one («3 InstaBox
    /// sandboxes» for «3 InstaBox»): the tooltip and VoiceOver say it.
    var fullTitle: String? = nil

    /// The text on the node, the only text search looks at.
    var shownText: String { [title, detail, note].compactMap { $0 }.joined(separator: " ") }

    /// What the tooltip and VoiceOver say: the whole title, the provider
    /// as the issuer's word (T136), then the node's two lines.
    var described: [String] {
        [fullTitle ?? title, provider.map(SandboxWords.provider), detail, note].compactMap { $0 }
    }
}

struct TopologyEdge: Identifiable, Equatable {
    let from: String
    let to: String
    var label: String?
    var status: TopologyStatus
    var id: String { from + ">" + to }
}

/// What the map says when there is nothing, or nothing yet, to draw.
struct TopologyGuide: Equatable {
    let title: String
    let text: String
    var command: String?
}

/// A connected agent client on this Mac (`klav client list`).
struct TopologyClient: Equatable {
    let id: String
    let name: String
}

/// Everything the map is built from: what the panes already read.
struct TopologyInput {
    /// The account's credential proxy (`credential_proxy`).
    var proxy: CredentialProxyInfo?
    /// Klav Cloud's row (ADR 0051).
    var hosted: HostedProxyInfo?
    /// The account's sync server URL, canonicalized when it was saved.
    var serverUrl: String? = nil
    /// The sandboxes' list, as Development › Sandboxes reads it.
    var board: SandboxBoard?
    /// The proxy on this Mac.
    var local = LocalProxyBoard(state: nil, accountProxy: nil)
    /// Development › MCP servers' list.
    var mcp: McpServersInfo?
    /// Agent clients with Klav's MCP entry on this Mac.
    var clients: [TopologyClient] = []
    /// Agents with access, the proxies left out.
    var agents = 0
    /// Every read the overview waits for has answered (or failed): until
    /// then it never says that nothing is connected.
    var settled = true
    /// The sandbox groups the person opened on the map, by node ID: each
    /// of their sandboxes gets its own node.
    var expanded: Set<String> = []
}

struct TopologyGraph: Equatable {
    let scope: TopologyScope
    let columns: [String]
    var nodes: [TopologyNode]
    var edges: [TopologyEdge]
    var guide: TopologyGuide?
    /// «2 proxies, 3 live sandboxes, 2 MCP servers».
    var summary: String

    init(scope: TopologyScope, columns: [String], nodes: [TopologyNode], edges: [TopologyEdge],
         guide: TopologyGuide?, summary: String) {
        self.scope = scope
        self.columns = columns
        self.nodes = nodes.map { node in
            var node = node
            if node.trustSummary == nil { node.trustSummary = node.kind.trustSummary }
            return node
        }
        self.edges = edges
        self.guide = guide
        self.summary = summary
    }

    func node(_ id: String) -> TopologyNode? { nodes.first { $0.id == id } }
    func column(_ index: Int) -> [TopologyNode] { nodes.filter { $0.column == index } }
    var attention: Int { nodes.filter { $0.status == .attention }.count }

    /// «1 needs attention», or nil.
    var attentionLine: String? {
        attention == 0 ? nil : String(localized: "\(Int64(attention)) need attention")
    }

    /// The nodes whose shown text has `query` (case and accents ignored);
    /// nil when there is nothing to look for.
    func matches(_ query: String) -> Set<String>? {
        let words = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !words.isEmpty else { return nil }
        let fold: (String) -> String = { $0.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil) }
        let wanted = fold(words)
        return Set(nodes.filter { fold($0.shownText).contains(wanted) }.map(\.id))
    }

    /// What a node is linked to, for VoiceOver: the wires aren't views.
    func links(of id: String) -> [String] {
        edges.compactMap { edge -> String? in
            let other = edge.from == id ? edge.to : edge.to == id ? edge.from : nil
            guard let other, let node = node(other) else { return nil }
            return edge.label.map { "\(node.title) (\($0))" } ?? node.title
        }
    }
}

// MARK: - Building it

enum TopologyBuilder {
    /// At most this many nodes in a column of sandboxes, servers or
    /// clients; the rest is one «N more» node.
    static let cap = 8

    static func graph(_ scope: TopologyScope, _ input: TopologyInput) -> TopologyGraph {
        switch scope {
        case .overview: return overview(input)
        case .sandboxes: return sandboxes(input)
        case .mcpServers: return mcpServers(input)
        }
    }

    // MARK: Shared parts

    static func vault(_ input: TopologyInput) -> TopologyNode {
        let paused = input.board?.everyonePaused == true
        return TopologyNode(id: "vault", column: 0, kind: .vault, title: String(localized: "Your vault"),
                            detail: String(localized: "klavd on this Mac"),
                            note: paused ? String(localized: "Unlocked · agents paused")
                                         : String(localized: "topology.vault.unlocked"),
                            status: paused ? .standby : .active, opens: .vault(.all))
    }

    /// The account's sync server, in the vault's column: it belongs to the
    /// first trust boundary («vault & sync»), not to the credential proxies.
    /// Nil when the URL is not known; the map never invents one.
    static func syncServer(_ input: TopologyInput) -> (node: TopologyNode, edge: TopologyEdge)? {
        guard let raw = input.serverUrl?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { return nil }
        let hostName = URLComponents(string: raw)?.host ?? raw
        let cloud = hostName.lowercased() == "api.klav.dev"
        let node = TopologyNode(id: "sync.server", column: 0, kind: .syncServer,
                                title: cloud ? String(localized: "Klav Cloud Sync") : String(localized: "Sync server"),
                                detail: cloud ? "api.klav.dev" : host(hostName),
                                note: String(localized: "E2E encrypted · zero-knowledge"),
                                status: .active, opens: nil)
        return (node, TopologyEdge(from: "vault", to: node.id, label: String(localized: "E2E encrypted"),
                                   status: node.status))
    }

    static func vaultColumnTitle(_ input: TopologyInput) -> String {
        syncServer(input) == nil ? String(localized: "Your vault") : String(localized: "Vault & sync")
    }

    /// The proxies, in one column, linked from the vault.
    struct Proxies {
        var nodes: [TopologyNode] = []
        var edges: [TopologyEdge] = []
        var cloud: String?
        var own: String?
        var local: String?
        /// The agent IDs behind the nodes, to match each sandbox strictly.
        var cloudAgent: String?
        var ownAgent: String?
        var localAgent: String?
        /// Klav Cloud's node is only an offer (entitled, not used).
        var cloudOffer = false
        /// The node of the account's proxy, the one sandboxes use.
        var account: String?
        /// How many proxies hold or serve something (the offer left out).
        var count: Int { nodes.count - (cloudOffer ? 1 : 0) }

        func node(_ id: String?) -> TopologyNode? { nodes.first { $0.id == id } }
    }

    static func proxies(_ input: TopologyInput, column: Int, profiles: Bool) -> Proxies {
        var out = Proxies()
        let proxy = input.proxy
        let hosted = input.hosted ?? proxy?.hosted
        let board = input.board
        let localInfo = input.local.info

        // Klav Cloud (ADR 0051).
        if let hosted, var node = cloudNode(hosted, proxy: proxy, column: column) {
            if hosted.state == .notUsed { out.cloudOffer = true }
            if profiles, proxy?.mode == .klav, let list = profileList(proxy) { node.note = list }
            out.nodes.append(node)
            out.cloud = node.id
            if hosted.state != .notUsed { out.cloudAgent = hosted.agentId }
            out.edges.append(TopologyEdge(from: "vault", to: node.id,
                                          label: hosted.state == .verified ? String(localized: "Attested") : nil,
                                          status: node.status))
        }

        // The account's own klav-proxy: the credential proxy's own mode, or
        // a proxy in the list that isn't Klav Cloud's agent.
        let cloudAgent = hosted.flatMap { $0.state == .notUsed ? nil : $0.agentId }
        let listed = board?.proxy.flatMap { $0.agentId == cloudAgent ? nil : $0 }
        if proxy?.mode == .own || listed != nil {
            let ownAgent = proxy?.mode == .own ? proxy?.agentId : listed?.agentId
            let name = (proxy?.mode == .own ? proxy?.agentName : nil) ?? listed?.name
            let onThisMac = localInfo != nil && localInfo?.proxyId == ownAgent
            var node = TopologyNode(
                id: "proxy.own", column: column, kind: .ownProxy,
                title: name.map { AgentText.line($0, max: 40) }.flatMap { $0.isEmpty ? nil : $0 }
                    ?? String(localized: "Your proxy"),
                detail: onThisMac ? localInfo.map { String(localized: "This Mac · port \(String($0.port))") }
                                  : String(localized: "Your own klav-proxy"),
                status: .active, opens: .proxies)
            if proxy?.mode == .own {
                if proxy?.pending == true {
                    node.status = .standby
                    node.note = String(localized: "Waiting for its first credential")
                } else {
                    node.note = profiles ? profileList(proxy) : credentials(proxy?.credentials.count ?? 0)
                }
                node.shares = proxy?.canShare == true
            }
            out.nodes.append(node)
            out.own = node.id
            out.ownAgent = ownAgent
            out.edges.append(TopologyEdge(from: "vault", to: node.id, label: String(localized: "Grant"),
                                          status: node.status))
            if onThisMac {
                out.local = node.id
                out.localAgent = localInfo?.proxyId
            }
        }

        // The proxy on this Mac, when it isn't the account's own (Q5 (a):
        // it serves this Mac's local agents).
        if out.local == nil, input.local.registered || localInfo != nil {
            var node = TopologyNode(id: "proxy.local", column: column, kind: .localProxy,
                                    title: String(localized: "This Mac’s proxy"),
                                    detail: localInfo.map { String(localized: "This Mac · port \(String($0.port))") }
                                        ?? String(localized: "klav-proxy"),
                                    status: .active, opens: .proxies)
            if localInfo == nil {
                node.status = .offline
                node.note = String(localized: "Stopped")
            } else if input.local.otherProxy {
                node.status = .standby
                node.note = String(localized: "Not your account’s proxy")
            } else {
                node.note = String(localized: "For this Mac’s local agents")
            }
            out.nodes.append(node)
            out.local = node.id
            out.localAgent = localInfo?.proxyId
            out.edges.append(TopologyEdge(from: "vault", to: node.id, label: String(localized: "Local"),
                                          status: node.status))
        }

        // Which node is the account's proxy, and what its heartbeat says.
        if proxy?.mode == .klav { out.account = out.cloud } else if out.own != nil { out.account = out.own }
        if let board, board.security != nil,
           let index = out.nodes.firstIndex(where: { $0.id == out.account }) {
            // The list's proxy setting failed its check: nothing it says is
            // trusted (the security block above the map says why).
            out.nodes[index].status = .attention
            out.nodes[index].note = String(localized: "Security problem")
        }
        if let board, let listedProxy = board.proxy {
            let id = listedProxy.agentId == cloudAgent ? out.cloud : out.own
            if let index = out.nodes.firstIndex(where: { $0.id == id }) {
                if listedProxy.noSigns == .rollback {
                    out.nodes[index].status = .attention
                    out.nodes[index].note = String(localized: "Its heartbeat went back")
                } else if board.paused, out.nodes[index].status == .active {
                    out.nodes[index].status = .standby
                    out.nodes[index].note = String(localized: "Paused")
                } else if board.stale, out.nodes[index].status == .active {
                    out.nodes[index].status = .standby
                }
            }
        }
        for i in out.edges.indices {
            if let node = out.node(out.edges[i].to) { out.edges[i].status = node.status }
        }
        return out
    }

    static func cloudNode(_ hosted: HostedProxyInfo, proxy: CredentialProxyInfo?, column: Int) -> TopologyNode? {
        let using = proxy?.mode == .klav
        var node = TopologyNode(id: "proxy.cloud", column: column, kind: .cloudProxy,
                                title: String(localized: "Klav Cloud Sentinel"), detail: nil,
                                note: String(localized: "AWS Nitro Enclave"), status: .active, opens: .proxies)
        switch hosted.state {
        case .verified:
            if using, proxy?.pending == true {
                node.status = .standby
                node.detail = String(localized: "Waiting for its first credential")
            } else {
                node.detail = String(localized: "AWS Nitro Enclave · Attested")
                node.note = credentials(Int(hosted.credentials))
            }
        case .notUsed:
            guard hosted.entitled == true else { return nil }
            node.status = .offline
            node.detail = String(localized: "Not in use")
        case .unverified:
            node.status = .attention
            node.detail = String(localized: "Couldn’t be verified")
        case .lostKeys:
            node.status = .attention
            node.detail = String(localized: "Lost its keys")
        case .revoked:
            node.status = .attention
            node.detail = String(localized: "Its agent is revoked")
        case .notEntitled:
            guard using || hosted.needsAttention else { return nil }
            node.status = .attention
            node.detail = String(localized: "Not entitled any more")
        case .unreachable:
            node.status = .offline
            node.detail = String(localized: "Can’t be checked right now")
        case .unsupported:
            node.status = .attention
            node.detail = String(localized: "Update Klav to check it")
        }
        if hosted.needsAttention { node.status = .attention }
        // The same condition as «Allow credential…» in Credentials.
        node.shares = using && proxy?.canShare == true
        return node
    }

    static func credentials(_ n: Int) -> String {
        String(localized: "\(Int64(n)) credentials")
    }

    /// «northflank, maple»: the profiles the account's proxy holds.
    static func profileList(_ proxy: CredentialProxyInfo?) -> String? {
        guard let proxy, !proxy.credentials.isEmpty else { return nil }
        let names = proxy.credentials.map { AgentText.line($0.profile ?? $0.title, max: 24) }
        return AgentText.line(names.joined(separator: ", "), max: 48)
    }

    /// Which proxy node serves a sandbox: the one whose agent issued it,
    /// never a guess. nil for a proxy the map has no node for.
    static func serving(_ s: SandboxInfo, _ p: Proxies, _ input: TopologyInput) -> String? {
        if let cloud = p.cloud, s.proxyId == p.cloudAgent { return cloud }
        if let own = p.own, s.proxyId == p.ownAgent { return own }
        if let local = p.local, s.proxyId == p.localAgent || input.local.holds(s.sandboxId) { return local }
        return nil
    }

    /// A proxy that isn't any of the account's now (an earlier one, while
    /// the security flag lists every proxy's rows): its own node, by the
    /// start of its ID.
    static func other(_ proxyId: String, column: Int) -> TopologyNode {
        TopologyNode(id: "proxy.other.\(proxyId)", column: column, kind: .ownProxy,
                     title: String(localized: "Another proxy"),
                     detail: String(localized: "ID \(AgentText.idPrefix(proxyId))"),
                     note: String(localized: "Not your account’s proxy now"), status: .standby, opens: .proxies)
    }

    /// The node serving `s`, adding an «Another proxy» node when needed.
    static func servingNode(_ s: SandboxInfo, _ p: Proxies, _ input: TopologyInput, column: Int,
                            nodes: inout [TopologyNode], edges: inout [TopologyEdge]) -> String {
        if let id = serving(s, p, input) { return id }
        let node = other(s.proxyId, column: column)
        if !nodes.contains(where: { $0.id == node.id }) {
            nodes.append(node)
            edges.append(TopologyEdge(from: "vault", to: node.id, label: nil, status: .standby))
        }
        return node.id
    }

    /// What a theft says about the issuer and the API: nothing. Only the
    /// sandbox is red, so one signal counts once.
    static func calm(_ status: TopologyStatus) -> TopologyStatus {
        status == .attention ? .offline : status
    }

    /// The sandboxes the map shows: theft signals first, then the live ones.
    static func shownSandboxes(_ board: SandboxBoard?) -> [SandboxInfo] {
        guard let board else { return [] }
        return board.thefts + board.live
    }

    static func status(_ s: SandboxInfo, board: SandboxBoard) -> TopologyStatus {
        if SandboxBoard.isTheft(s) { return .attention }
        // Paused, an old reading, or a list no proxy speaks for (the
        // security flag): never «in use».
        if board.paused || board.stale || board.security != nil { return .standby }
        switch s.status {
        case .active: return s.connected == false ? .standby : .active
        case .waiting, .revoking, .unknown: return .standby
        case .expired, .ended: return .offline
        }
    }

    static func sandboxDetail(_ s: SandboxInfo, board: SandboxBoard) -> String {
        if SandboxBoard.isTheft(s) { return String(localized: "Theft signal") }
        if board.paused { return String(localized: "Paused") }
        switch s.status {
        case .active:
            switch s.connected {
            case true?: return String(localized: "Connected")
            case false?: return String(localized: "Not connected now")
            case nil: return String(localized: "Claimed")
            }
        case .waiting: return String(localized: "Waiting to be claimed")
        case .revoking: return String(localized: "Revoking")
        case .unknown: return String(localized: "Unknown state")
        case .expired, .ended: return String(localized: "Ended")
        }
    }

    static func profiles(_ s: SandboxInfo) -> String? {
        guard !s.profiles.isEmpty else { return nil }
        return AgentText.line(s.profiles.map { AgentText.line($0, max: 24) }.joined(separator: ", "), max: 48)
    }

    /// The strongest of several: attention, then in use, then standby.
    static func strongest(_ list: [TopologyStatus]) -> TopologyStatus {
        if list.contains(.attention) { return .attention }
        if list.contains(.active) { return .active }
        if list.contains(.standby) { return .standby }
        return .offline
    }

    /// «api.northflank.com» from «https://api.northflank.com/v1».
    static func host(_ url: String) -> String {
        let host = URLComponents(string: url)?.host ?? url
        return AgentText.line(host.isEmpty ? url : host, max: 40)
    }

    static func join(_ parts: [String]) -> String {
        parts.joined(separator: ", ")
    }

    // MARK: Development › Map

    static func overview(_ input: TopologyInput) -> TopologyGraph {
        var nodes = [vault(input)]
        var edges: [TopologyEdge] = []
        if let sync = syncServer(input) {
            nodes.append(sync.node)
            edges.append(sync.edge)
        }
        let p = proxies(input, column: 1, profiles: false)
        nodes += p.nodes
        edges += p.edges

        // Sandboxes, one node per proxy that serves them.
        var sandboxCount = 0
        if let board = input.board {
            let shown = shownSandboxes(board)
            sandboxCount = board.live.count
            var byProxy: [String: [SandboxInfo]] = [:]
            var order: [String] = []
            for s in shown {
                let id = servingNode(s, p, input, column: 1, nodes: &nodes, edges: &edges)
                if byProxy[id] == nil { order.append(id) }
                byProxy[id, default: []].append(s)
            }
            if order.isEmpty, let account = p.account ?? p.own {
                var node = TopologyNode(id: "sandboxes.\(account)", column: 2, kind: .sandboxes,
                                        title: String(localized: "No live sandboxes"),
                                        detail: String(localized: "Start one with klav sandbox start"),
                                        status: .standby, opens: .sandboxes)
                let issuerCount = input.proxy?.issuers.count ?? 0
                if issuerCount > 0 { node.note = String(localized: "\(Int64(issuerCount)) issuers") }
                nodes.append(node)
                edges.append(TopologyEdge(from: account, to: node.id, label: String(localized: "TLS 1.3"), status: .standby))
            }
            for proxyId in order {
                let list = byProxy[proxyId] ?? []
                let live = list.filter(SandboxBoard.isLive)
                let thefts = list.count - live.count
                let labels = list.prefix(3).map { AgentText.line($0.label, max: 20) }
                let status = strongest(list.map { status($0, board: board) })
                var node = TopologyNode(id: "sandboxes.\(proxyId)", column: 2, kind: .sandboxes,
                                        title: String(localized: "\(Int64(live.count)) live sandboxes"),
                                        detail: AgentText.line(labels.joined(separator: ", ") + (list.count > 3 ? "…" : ""), max: 48),
                                        status: status, opens: .sandboxes)
                if thefts > 0 { node.note = String(localized: "\(Int64(thefts)) theft signals") }
                nodes.append(node)
                edges.append(TopologyEdge(from: proxyId, to: node.id, label: String(localized: "TLS 1.3"), status: status))
            }
        }

        // Remote MCP servers, from the proxy on this Mac (the gateway).
        let servers = input.mcp?.servers ?? []
        if !servers.isEmpty {
            var source = p.local ?? p.own ?? p.account
            let gatewayOn = input.mcp?.gatewayOn == true
            if source == nil {
                let gateway = TopologyNode(id: "gateway", column: 1, kind: .gateway, title: String(localized: "MCP gateway"),
                                           detail: String(localized: "klav-proxy"), status: gatewayOn ? .standby : .offline,
                                           opens: .mcpServers)
                nodes.append(gateway)
                edges.append(TopologyEdge(from: "vault", to: gateway.id, label: String(localized: "Grant"),
                                          status: gateway.status))
                source = gateway.id
            }
            let shown = servers.prefix(4)
            for server in shown {
                let node = serverNode(server, column: 2, gatewayOn: gatewayOn, serving: input.local.info != nil)
                nodes.append(node)
                if let source { edges.append(TopologyEdge(from: source, to: node.id, label: String(localized: "MCP"), status: node.status)) }
            }
            if servers.count > shown.count {
                nodes.append(more(id: "more.mcp", column: 2, count: servers.count - shown.count, opens: .mcpServers))
            }
        }

        // Local clients and agents, through klavd.
        if !input.clients.isEmpty || input.agents > 0 {
            let direct = TopologyNode(id: "direct", column: 1, kind: .direct, title: String(localized: "Klav MCP"),
                                      detail: String(localized: "Through klavd"),
                                      note: String(localized: "Actions, not values"), status: .active, opens: .clients)
            nodes.append(direct)
            edges.append(TopologyEdge(from: "vault", to: direct.id, label: String(localized: "Local"), status: .active))
            let clients = input.clients.prefix(5)
            for client in clients {
                let node = TopologyNode(id: "client.\(client.id)", column: 2, kind: .client,
                                        title: AgentText.line(client.name, max: 32),
                                        detail: String(localized: "Agent client on this Mac"),
                                        status: .active, opens: .clients)
                nodes.append(node)
                edges.append(TopologyEdge(from: direct.id, to: node.id, label: String(localized: "MCP"), status: .active))
            }
            if input.clients.count > clients.count {
                nodes.append(more(id: "more.clients", column: 2, count: input.clients.count - clients.count, opens: .clients))
            }
            if input.agents > 0 {
                let node = TopologyNode(id: "agents", column: 2, kind: .agents,
                                        title: String(localized: "\(Int64(input.agents)) agents"),
                                        detail: String(localized: "With access"),
                                        status: input.board?.everyonePaused == true ? .standby : .active, opens: .agents)
                nodes.append(node)
                edges.append(TopologyEdge(from: direct.id, to: node.id, label: String(localized: "klavd"), status: node.status))
            }
        }

        var parts: [String] = []
        if p.count > 0 { parts.append(String(localized: "\(Int64(p.count)) proxies")) }
        let issuerCount = input.proxy?.issuers.count ?? 0
        if issuerCount > 0 { parts.append(String(localized: "\(Int64(issuerCount)) issuers")) }
        if sandboxCount > 0 { parts.append(String(localized: "\(Int64(sandboxCount)) live sandboxes")) }
        if !servers.isEmpty { parts.append(String(localized: "\(Int64(servers.count)) MCP servers")) }
        if !input.clients.isEmpty { parts.append(String(localized: "\(Int64(input.clients.count)) clients")) }
        let structural = 1 + (syncServer(input) == nil ? 0 : 1) + (p.cloudOffer ? 1 : 0)
        let nothing = nodes.count == structural
        let guide = nothing && input.settled
            ? TopologyGuide(title: String(localized: "Nothing uses your vault yet"),
                            text: String(localized: "Connect an agent client in Agents › Connect apps, or set up a credential proxy so sandboxes can use your API keys without holding them."))
            : nil
        return TopologyGraph(scope: .overview,
                             columns: [vaultColumnTitle(input), String(localized: "Where credentials are held"),
                                       String(localized: "What uses them")],
                             nodes: nodes, edges: edges, guide: guide,
                             summary: !parts.isEmpty ? join(parts)
                                 : input.settled ? String(localized: "Nothing connected yet") : String(localized: "Reading…"))
    }

    static func more(id: String, column: Int, count: Int, opens: Section) -> TopologyNode {
        TopologyNode(id: id, column: column, kind: .more, title: String(localized: "\(Int64(count)) more"),
                     detail: String(localized: "Open the list to see them"), status: .standby, opens: opens)
    }

    static func serverNode(_ server: McpServerInfo, column: Int, gatewayOn: Bool, serving: Bool) -> TopologyNode {
        let name = server.title.isEmpty ? server.profile : server.title
        let status: TopologyStatus = !gatewayOn ? .offline : (serving && !server.clients.isEmpty ? .active : .standby)
        return TopologyNode(id: "mcp.\(server.profile)", column: column, kind: .mcpServer,
                            title: AgentText.line(name, max: 32), detail: host(server.upstream),
                            note: rules(server), status: status, opens: .mcpServers)
    }

    /// «6 allow · 4 ask · 2 deny».
    static func rules(_ server: McpServerInfo) -> String {
        String(localized: "\(Int64(server.toolsAllow.count)) allow · \(Int64(server.toolsAsk.count)) ask · \(Int64(server.toolsDeny.count)) deny")
    }

    // MARK: Development › Sandboxes

    /// The live sandboxes of one issuer, on one proxy, whose labels name
    /// one provider (or none).
    struct SandboxGroup {
        let id: String
        let issuerId: String
        let provider: SandboxProvider?
        var members: [SandboxInfo]

        /// Every profile its sandboxes may use, in the order first seen.
        var profiles: [String] {
            var out: [String] = []
            for s in members {
                for profile in s.profiles where !out.contains(profile) { out.append(profile) }
            }
            return out
        }
    }

    /// What the inspector says of a group: fixed text, and the provider is
    /// the issuer's word (T136).
    static let groupTrust = String(localized: "Grouped by how their labels start, which their issuer writes, so the provider is the issuer’s word. They get one-time credentials for their issuer’s profiles, never your vault.")

    /// A group as one node: how many and of which provider, how many are
    /// in use, and the profiles they may use. Its chevron opens it. The
    /// card's lines are short enough for its narrowest width (176 pt): the
    /// column says «Sandboxes», and the whole title is `fullTitle`.
    static func groupNode(_ group: SandboxGroup, board: SandboxBoard, expanded: Bool) -> TopologyNode {
        let statuses = group.members.map { status($0, board: board) }
        let count = Int64(group.members.count)
        let inUse = Int64(statuses.filter { $0 == .active }.count)
        let title: String, fullTitle: String
        switch group.provider {
        case .boat?:
            title = String(localized: "\(count) Boat")
            fullTitle = String(localized: "\(count) Boat sandboxes")
        case .instabox?:
            title = String(localized: "\(count) InstaBox")
            fullTitle = String(localized: "\(count) InstaBox sandboxes")
        case nil:
            title = String(localized: "\(count) sandboxes")
            fullTitle = title
        }
        let detail: String
        if board.paused {
            detail = String(localized: "Paused")
        } else if inUse == count {
            detail = String(localized: "All in use")
        } else if inUse == 0 {
            detail = String(localized: "On standby")
        } else {
            detail = String(localized: "\(inUse) of \(count) in use")
        }
        let names = group.profiles.map { AgentText.line($0, max: 24) }
        var node = TopologyNode(id: group.id, column: 3, kind: .sandboxes, title: title, detail: detail,
                                note: names.isEmpty ? nil : AgentText.line(names.joined(separator: ", "), max: 48),
                                status: strongest(statuses), opens: .sandboxes, trustSummary: groupTrust,
                                provider: group.provider)
        node.expandable = true
        node.expanded = expanded
        node.fullTitle = fullTitle
        return node
    }

    /// A lone sandbox's inspector: the provider as the issuer's word
    /// (T136), then what a sandbox holds and never sees.
    static func sandboxTrust(_ provider: SandboxProvider?) -> String? {
        guard let provider else { return nil }
        return [SandboxWords.provider(provider), TopologyKind.sandbox.trustSummary].compactMap { $0 }.joined(separator: ". ")
    }

    static func sandboxes(_ input: TopologyInput) -> TopologyGraph {
        var nodes = [vault(input)]
        var edges: [TopologyEdge] = []
        if let sync = syncServer(input) {
            nodes.append(sync.node)
            edges.append(sync.edge)
        }
        let p = proxies(input, column: 1, profiles: true)
        nodes += p.nodes
        edges += p.edges

        // profile → upstream, from what the account's proxy holds.
        var upstreams: [String: String] = [:]
        for row in input.proxy?.credentials ?? [] {
            if let profile = row.profile, let upstream = row.upstream { upstreams[profile] = upstream }
        }

        var issuerIds: [String] = []
        var issuerProfiles: [String: [String]] = [:]
        var upstreamIds: [String] = []
        let accountProxy = p.account ?? p.own

        func upsertUpstream(_ profile: String, status: TopologyStatus) -> String {
            let upstream = upstreams[profile]
            let id = "upstream.\(upstream.map(host) ?? profile)"
            if !upstreamIds.contains(id) {
                upstreamIds.append(id)
                nodes.append(TopologyNode(id: id, column: 4, kind: .upstream,
                                          title: upstream.map(host) ?? AgentText.line(profile, max: 32),
                                          detail: upstream == nil ? String(localized: "Profile \(AgentText.line(profile, max: 24))")
                                                                  : String(localized: "API · \(AgentText.line(profile, max: 24))"),
                                          status: status, opens: .sandboxes))
            } else if let index = nodes.firstIndex(where: { $0.id == id }) {
                nodes[index].status = strongest([nodes[index].status, status])
            }
            return id
        }

        func link(_ from: String, _ to: String, label: String? = nil, status: TopologyStatus) {
            if let index = edges.firstIndex(where: { $0.from == from && $0.to == to }) {
                edges[index].status = strongest([edges[index].status, status])
                if edges[index].label == nil { edges[index].label = label }
            } else {
                edges.append(TopologyEdge(from: from, to: to, label: label, status: status))
            }
        }

        // Configured issuers are architecture too: they show before the
        // first sandbox, and a live sandbox later merges into the same node.
        if let accountProxy {
            for row in input.proxy?.issuers ?? [] {
                let issuerId = "issuer.\(accountProxy).\(row.agentId)"
                guard !issuerIds.contains(issuerId) else { continue }
                let name = AgentText.line(row.name, max: 32)
                let note = row.profiles.isEmpty ? nil
                    : AgentText.line(row.profiles.map { AgentText.line($0, max: 24) }.joined(separator: ", "), max: 48)
                nodes.append(TopologyNode(id: issuerId, column: 2, kind: .issuer,
                                          title: name.isEmpty ? String(localized: "Issuer \(AgentText.idPrefix(row.agentId))") : name,
                                          detail: String(localized: "Configured issuer"), note: note,
                                          status: .standby, opens: .sandboxes))
                link(accountProxy, issuerId, label: String(localized: "TLS 1.3"), status: .standby)
                issuerIds.append(issuerId)
                issuerProfiles[issuerId] = row.profiles
            }
        }

        var sandboxCount = 0
        // An issuer's way to an upstream that runs through a node in the
        // sandboxes' column («issuer|profile»): it never also gets a direct
        // wire across that column.
        var routed: Set<String> = []
        if let board = input.board {
            let shown = shownSandboxes(board)
            sandboxCount = board.live.count

            // Each sandbox's issuer, per proxy: the same issuer may start
            // sandboxes on both (Q5).
            var issuerOf: [String: String] = [:]
            for s in shown {
                let proxyId = servingNode(s, p, input, column: 1, nodes: &nodes, edges: &edges)
                let status = status(s, board: board)
                let issuerId = "issuer.\(proxyId).\(s.issuerId)"
                issuerOf[s.sandboxId] = issuerId
                if let index = nodes.firstIndex(where: { $0.id == issuerId }) {
                    nodes[index].status = strongest([nodes[index].status, calm(status)])
                } else {
                    let name = s.issuerName.map { AgentText.line($0, max: 32) }.flatMap { $0.isEmpty ? nil : $0 }
                    nodes.append(TopologyNode(id: issuerId, column: 2, kind: .issuer,
                                              title: name ?? String(localized: "Issuer \(AgentText.idPrefix(s.issuerId))"),
                                              detail: String(localized: "Sandbox issuer"), status: calm(status), opens: .sandboxes))
                    issuerIds.append(issuerId)
                }
                link(proxyId, issuerId, label: String(localized: "TLS 1.3"), status: calm(status))
                // A live use proves the issuer may use those profiles too,
                // even when the configured issuer list is older or partial.
                for profile in s.profiles where !(issuerProfiles[issuerId] ?? []).contains(profile) {
                    issuerProfiles[issuerId, default: []].append(profile)
                }
            }

            // One sandbox, one node, with a wire to each upstream it may use.
            func draw(_ s: SandboxInfo) {
                let issuerId = issuerOf[s.sandboxId] ?? ""
                let status = status(s, board: board)
                let node = TopologyNode(id: "sandbox.\(s.sandboxId)", column: 3, kind: .sandbox,
                                        title: AgentText.line(s.label, max: 32), detail: sandboxDetail(s, board: board),
                                        note: profiles(s), status: status, opens: .sandboxes,
                                        trustSummary: sandboxTrust(SandboxProvider.infer(label: s.label)),
                                        provider: SandboxProvider.infer(label: s.label))
                nodes.append(node)
                edges.append(TopologyEdge(from: issuerId, to: node.id, label: nil, status: status))
                for profile in s.profiles {
                    let id = upsertUpstream(profile, status: calm(status))
                    edges.append(TopologyEdge(from: node.id, to: id, label: nil, status: calm(status)))
                    // A theft signal ended: it never stands in for the
                    // issuer's live (standby) way to that API.
                    if !SandboxBoard.isTheft(s) { routed.insert(issuerId + "|" + profile) }
                }
            }

            // The live ones by issuer and provider, in the list's order.
            var groups: [SandboxGroup] = []
            for s in shown where !SandboxBoard.isTheft(s) {
                let issuerId = issuerOf[s.sandboxId] ?? ""
                let provider = SandboxProvider.infer(label: s.label)
                let id = "sandboxes.\(issuerId).\(provider?.rawValue ?? "other")"
                if let index = groups.firstIndex(where: { $0.id == id }) {
                    groups[index].members.append(s)
                } else {
                    groups.append(SandboxGroup(id: id, issuerId: issuerId, provider: provider, members: [s]))
                }
            }

            // Theft signals each on its own node, in red, whatever the cap:
            // never folded into a group nor into «N more».
            let thefts = shown.filter(SandboxBoard.isTheft)
            for s in thefts { draw(s) }
            // Every group (or lone sandbox) the cap has room for, before
            // any opened group's sandboxes: opening one never hides another.
            var room = cap - thefts.count, hidden = 0
            let listed = groups.prefix(max(room, 0))
            room -= listed.count
            for group in groups.dropFirst(listed.count) { hidden += group.members.count }
            // The room left goes to the opened groups: one sandbox each
            // first, in order, then the rest in order. One that gets none
            // stays folded, and another opens only while there is room for
            // its first sandbox: «Show each» never shows nothing.
            let opened = listed.filter { $0.members.count > 1 && input.expanded.contains($0.id) }
            let granted = opened.prefix(max(room, 0))
            let canOpenMore = opened.count < room
            var slots: [String: Int] = [:]
            for group in granted { slots[group.id] = 1 }
            room -= granted.count
            for group in granted where room > 0 {
                let more = min(room, group.members.count - 1)
                slots[group.id, default: 1] += more
                room -= more
            }
            // One sandbox keeps its node; two or more of one issuer and
            // provider share one, which the person can open on the map.
            for group in listed {
                guard group.members.count > 1 else {
                    draw(group.members[0])
                    continue
                }
                let shownHere = slots[group.id] ?? 0
                var node = groupNode(group, board: board, expanded: shownHere > 0)
                node.expandable = shownHere > 0 || canOpenMore
                nodes.append(node)
                edges.append(TopologyEdge(from: group.issuerId, to: node.id, label: nil, status: node.status))
                // Opened, its first sandboxes under it; the group's own
                // wires carry the ones left folded.
                var folded = group
                if shownHere > 0 {
                    group.members.prefix(shownHere).forEach(draw)
                    folded.members = Array(group.members.dropFirst(shownHere))
                    hidden += folded.members.count
                }
                for profile in folded.profiles {
                    let id = upsertUpstream(profile, status: calm(node.status))
                    edges.append(TopologyEdge(from: node.id, to: id, label: nil, status: calm(node.status)))
                    routed.insert(group.issuerId + "|" + profile)
                }
            }
            if hidden > 0 {
                nodes.append(more(id: "more.sandboxes", column: 3, count: hidden, opens: .sandboxes))
            }
            if shown.isEmpty, let account = accountProxy {
                let node = TopologyNode(id: "sandboxes.none", column: 3, kind: .sandboxes,
                                        title: String(localized: "No live sandboxes"),
                                        detail: String(localized: "Start one with klav sandbox start"),
                                        status: .standby, opens: .sandboxes)
                nodes.append(node)
                if issuerIds.isEmpty {
                    link(account, node.id, label: String(localized: "TLS 1.3"), status: .standby)
                } else {
                    for issuerId in issuerIds { link(issuerId, node.id, status: .standby) }
                }
            }
        }

        // The proxy's configured upstreams are part of the architecture even
        // before a sandbox uses them. A live use merges into the same node.
        if let accountProxy {
            var configured: [String] = []
            for row in (input.proxy?.credentials ?? []).prefix(cap) {
                guard let profile = row.profile, !profile.isEmpty, !configured.contains(profile) else { continue }
                configured.append(profile)
                let upstreamId = upsertUpstream(profile, status: .standby)
                let allowed = issuerProfiles.filter { $0.value.contains(profile) }.map(\.key).sorted()
                if allowed.isEmpty {
                    link(accountProxy, upstreamId, status: .standby)
                } else {
                    // Through the issuer's sandboxes where it has some on
                    // the map for it; straight only while none uses it.
                    for issuerId in allowed where !routed.contains(issuerId + "|" + profile) {
                        link(issuerId, upstreamId, status: .standby)
                    }
                }
            }
        }

        var parts: [String] = []
        if p.count > 0 { parts.append(String(localized: "\(Int64(p.count)) proxies")) }
        if !issuerIds.isEmpty { parts.append(String(localized: "\(Int64(issuerIds.count)) issuers")) }
        // Without a list (a read that failed or didn't pass its checks)
        // the map never says «0 live».
        parts.append(input.board == nil ? String(localized: "no sandbox list")
                                        : String(localized: "\(Int64(sandboxCount)) live sandboxes"))
        let guide = p.count == 0 && input.board?.noProxy == true && shownSandboxes(input.board).isEmpty
            ? TopologyGuide(title: String(localized: "No credential proxy yet"),
                            text: String(localized: "Sandboxes reach your API keys only through a credential proxy: Klav Cloud Sentinel, or your own klav-proxy. The proxy holds the key, and a sandbox gets a one-time credential that stops working when it ends."),
                            command: LocalProxyWords.setUp)
            : nil
        return TopologyGraph(scope: .sandboxes,
                             columns: [vaultColumnTitle(input), String(localized: "Proxies"),
                                       String(localized: "Issuers"), String(localized: "Sandboxes"),
                                       String(localized: "Upstream APIs")],
                             nodes: nodes, edges: edges, guide: guide, summary: join(parts))
    }

    // MARK: Development › MCP servers

    static func mcpServers(_ input: TopologyInput) -> TopologyGraph {
        var nodes = [vault(input)]
        var edges: [TopologyEdge] = []
        let mcp = input.mcp
        let local = input.local.info
        let gatewayOn = mcp?.gatewayOn == true

        var gateway = TopologyNode(id: "gateway", column: 1, kind: .gateway, title: String(localized: "MCP gateway"),
                                   detail: local.map { String(localized: "This Mac · port \(String($0.port))") }
                                       ?? String(localized: "klav-proxy"),
                                   status: .active, opens: .mcpServers)
        switch mcp?.gatewayOn {
        case nil:
            gateway.status = .offline
            gateway.note = String(localized: "The server is older than the gateway")
        case false?:
            gateway.status = .offline
            gateway.note = String(localized: "Off for this account")
        case true?:
            if local == nil {
                gateway.status = .standby
                gateway.note = String(localized: "On · not running on this Mac")
            } else if local?.mcpGateway == false {
                gateway.status = .standby
                gateway.note = String(localized: "On · this Mac’s proxy doesn’t serve MCP")
            } else {
                gateway.note = String(localized: "On")
            }
        }
        nodes.append(gateway)
        edges.append(TopologyEdge(from: "vault", to: gateway.id, label: String(localized: "Grant"), status: gateway.status))

        let servers = mcp?.servers ?? []
        let serving = local != nil && local?.mcpGateway != false
        var clientIds: [String] = []
        for server in servers.prefix(cap) {
            let node = serverNode(server, column: 2, gatewayOn: gatewayOn, serving: serving)
            nodes.append(node)
            edges.append(TopologyEdge(from: gateway.id, to: node.id, label: String(localized: "MCP"), status: node.status))
            for client in server.clients {
                let id = "client.\(client)"
                if !clientIds.contains(id) {
                    clientIds.append(id)
                    nodes.append(TopologyNode(id: id, column: 3, kind: .client, title: McpServersWords.client(client),
                                              detail: String(localized: "On this Mac"), status: node.status, opens: .clients))
                } else if let index = nodes.firstIndex(where: { $0.id == id }) {
                    nodes[index].status = strongest([nodes[index].status, node.status])
                }
                edges.append(TopologyEdge(from: node.id, to: id, label: String(localized: "Local"), status: node.status))
            }
        }
        if servers.count > cap {
            nodes.append(more(id: "more.mcp", column: 2, count: servers.count - cap, opens: .mcpServers))
        }
        // Clients the gateway knows that no server names (yet).
        for client in mcp?.localClients ?? [] where !clientIds.contains("client.\(client.name)") {
            let id = "client.\(client.name)"
            clientIds.append(id)
            nodes.append(TopologyNode(id: id, column: 3, kind: .client, title: McpServersWords.client(client.name),
                                      detail: String(localized: "On this Mac"), status: .standby, opens: .clients))
        }
        for i in nodes.indices where nodes[i].kind == .client {
            let uses = edges.filter { $0.to == nodes[i].id }.compactMap { node($0.from, in: nodes)?.title }
            if !uses.isEmpty { nodes[i].note = String(localized: "Uses \(AgentText.line(uses.joined(separator: ", "), max: 40))") }
        }

        let guide: TopologyGuide?
        switch mcp?.gatewayOn {
        case nil where mcp != nil:
            guide = TopologyGuide(title: String(localized: "This Klav server is older than the MCP gateway"),
                                  text: String(localized: "Update the server to use MCP servers through your proxy."))
        case false?:
            guide = TopologyGuide(title: String(localized: "The MCP gateway is off"),
                                  text: String(localized: "Turn it on, and your proxy takes local clients to remote MCP servers. A client connects to 127.0.0.1 and never sees the server’s key: the proxy adds it, and only for the tools your rules allow."))
        default:
            guide = servers.isEmpty && mcp != nil
                ? TopologyGuide(title: String(localized: "No MCP servers yet"),
                                text: String(localized: "Add a remote MCP server to your proxy. Local clients connect to it at 127.0.0.1 through klav-proxy, and never see its key."),
                                command: "klav proxy grant ITEM --profile NAME --mcp-url https://HOST/mcp")
                : nil
        }
        var parts = [String(localized: "\(Int64(servers.count)) MCP servers")]
        if !clientIds.isEmpty { parts.append(String(localized: "\(Int64(clientIds.count)) clients")) }
        return TopologyGraph(scope: .mcpServers,
                             columns: [String(localized: "Your vault"), String(localized: "MCP gateway"),
                                       String(localized: "MCP servers"), String(localized: "Clients on this Mac")],
                             nodes: nodes, edges: edges, guide: guide, summary: join(parts))
    }

    private static func node(_ id: String, in nodes: [TopologyNode]) -> TopologyNode? {
        nodes.first { $0.id == id }
    }
}

// MARK: - Layout

/// Where each node goes: columns left to right, each centered on the
/// tallest one, the node width from the width there is.
struct TopologyLayout: Equatable {
    static let nodeHeight: CGFloat = 64
    static let rowGap: CGFloat = 14
    /// The row gap of a column with a wire inside it (the vault → sync
    /// one), which holds that wire's label.
    static let verticalRowGap: CGFloat = 34
    static let header: CGFloat = 46
    static let margin: CGFloat = 24

    let frames: [String: CGRect]
    /// The x of each column's left edge.
    let columns: [CGFloat]
    let nodeWidth: CGFloat
    let size: CGSize

    /// Below this the text gets too small: the map scrolls instead.
    static let minimumZoom: CGFloat = 0.6
    /// Room the automatic zoom leaves free on each side of the view, past
    /// the map's own margin: a scroll bar or a rounding never cuts the
    /// vault's column nor the last row.
    static let fitSlack: CGFloat = 12

    /// The zoom that shows the whole map, its width and its height, in a
    /// view of `width` × `height` less `fitSlack` around: never above 1 nor
    /// below `minimumZoom`.
    func autoZoom(width: CGFloat, height: CGFloat) -> CGFloat {
        let room = CGSize(width: max(width - 2 * Self.fitSlack, 1), height: max(height - 2 * Self.fitSlack, 1))
        return min(1, max(Self.minimumZoom, min(room.width / size.width, room.height / size.height)))
    }

    /// `height`: how tall the visible part is. Short columns are centered
    /// in it, so a long column of sandboxes doesn't push the vault out of
    /// view; a column taller than it starts at the top.
    init(_ graph: TopologyGraph, width: CGFloat, height: CGFloat = .infinity) {
        let n = max(graph.columns.count, 1)
        // The gap holds a wire's label; five columns use the shorter one.
        let gap: CGFloat = n >= 5 ? 52 : n == 4 ? 68 : 76
        // The vault's wires carry the longest labels («Attested»).
        let gaps = (0..<max(n - 1, 0)).map { $0 == 0 ? max(gap, 80) : gap }
        let fit = (width - 2 * Self.margin - gaps.reduce(0, +)) / CGFloat(n)
        let nodeWidth = min(max(fit, 176), 240)
        var columns: [CGFloat] = [Self.margin]
        for g in gaps { columns.append(columns[columns.count - 1] + nodeWidth + g) }
        self.nodeWidth = nodeWidth
        self.columns = columns
        // The vault → sync wire is vertical inside the first column; give
        // that column room for its label, and only that one: the others
        // keep their nodes close.
        var vertical: Set<Int> = []
        for edge in graph.edges {
            if let a = graph.node(edge.from), let b = graph.node(edge.to), a.column == b.column { vertical.insert(a.column) }
        }
        let rowGaps = (0..<n).map { vertical.contains($0) ? Self.verticalRowGap : Self.rowGap }
        let talls = (0..<n).map { c in
            CGFloat(graph.column(c).count) * (Self.nodeHeight + rowGaps[c]) - rowGaps[c]
        }
        let body = max(talls.max() ?? 0, Self.nodeHeight)
        let band = min(body, max(height - Self.header - Self.margin, Self.nodeHeight))
        var frames: [String: CGRect] = [:]
        for c in 0..<n {
            let list = graph.column(c)
            let rowGap = rowGaps[c]
            var y = Self.header + max(0, (band - talls[c]) / 2)
            for node in list {
                frames[node.id] = CGRect(x: columns[c], y: y, width: nodeWidth, height: Self.nodeHeight)
                y += Self.nodeHeight + rowGap
            }
        }
        self.frames = frames
        size = CGSize(width: (columns.last ?? 0) + nodeWidth + Self.margin,
                      height: Self.header + body + Self.margin)
    }

    /// The wire from the right edge of one node to the left edge of the
    /// other, as a cubic Bézier curve; and its middle, for the label.
    func wire(_ edge: TopologyEdge) -> (start: CGPoint, c1: CGPoint, c2: CGPoint, end: CGPoint)? {
        guard let a = frames[edge.from], let b = frames[edge.to] else { return nil }
        if a.minX == b.minX {
            // Inside one column (the vault and its sync server): bottom to
            // top, never a backwards horizontal wire.
            let down = b.minY > a.minY
            let start = CGPoint(x: a.midX, y: down ? a.maxY : a.minY)
            let end = CGPoint(x: b.midX, y: down ? b.minY : b.maxY)
            let direction: CGFloat = down ? 1 : -1
            let dy = max(abs(end.y - start.y) / 2, 16) * direction
            return (start, CGPoint(x: start.x, y: start.y + dy), CGPoint(x: end.x, y: end.y - dy), end)
        }
        let start = CGPoint(x: a.maxX, y: a.midY), end = CGPoint(x: b.minX, y: b.midY)
        let dx = max((end.x - start.x) / 2, 24)
        return (start, CGPoint(x: start.x + dx, y: start.y), CGPoint(x: end.x - dx, y: end.y), end)
    }

    func middle(_ edge: TopologyEdge) -> CGPoint? {
        guard let w = wire(edge) else { return nil }
        // B(½) of a cubic.
        return CGPoint(x: (w.start.x + 3 * w.c1.x + 3 * w.c2.x + w.end.x) / 8,
                       y: (w.start.y + 3 * w.c1.y + 3 * w.c2.y + w.end.y) / 8)
    }
}
