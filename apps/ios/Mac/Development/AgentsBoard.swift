import Foundation

/// Development › Agents in groups (ADR 0033 E1): what waits for the person
/// on top, then the agents they work with, then the infrastructure that
/// serves them (credential proxies and sandbox issuers, ADR 0036), and the
/// denied or revoked ones folded at the bottom.
///
/// Only presentation: every one of them is still an agent of the account
/// (ADR 0002, 0033, 0036), with the same page, pause and revocation.
struct AgentsBoard {
    /// `pending`: the person decides whether to trust them, so their rows
    /// keep every identifying detail.
    let waiting: [DevAgentInfo]
    /// Active agents with a standard role (CLI agents, MCP clients).
    let agents: [DevAgentInfo]
    /// Active credential proxies and sandbox issuers.
    let infrastructure: [DevAgentInfo]
    /// Denied or revoked with nothing left to do: folded by default.
    let ended: [DevAgentInfo]
    /// Revoked ones whose revocation still has work (keys left to change,
    /// or a record that can't be read): never folded.
    let unfinished: [DevAgentInfo]
    /// The names, as the rows show them, that two or more agents share.
    private let sharedNames: Set<String>

    /// `unfinished` tells whether a denied or revoked agent's revocation
    /// still has work, by its ID.
    init(_ list: [DevAgentInfo], unfinished isUnfinished: (String) -> Bool = { _ in false }) {
        waiting = list.filter { $0.agent.status == "pending" }
        let active = list.filter { $0.agent.status == "active" }
        agents = active.filter { $0.role == .standard }
        infrastructure = active.filter { $0.role != .standard }
        let closed = list.filter { $0.agent.status == "denied" || $0.agent.status == "revoked" }
        unfinished = closed.filter { isUnfinished($0.agent.id) }
        ended = closed.filter { !isUnfinished($0.agent.id) }
        var seen: [String: Int] = [:]
        for item in list { seen[Self.nameKey(item.agent.name), default: 0] += 1 }
        sharedNames = Set(seen.filter { $0.value > 1 }.keys)
    }

    var isEmpty: Bool { waiting.isEmpty && agents.isEmpty && infrastructure.isEmpty && closedCount == 0 }

    /// With access: the agents and the infrastructure.
    var activeCount: Int { agents.count + infrastructure.count }

    /// Denied or revoked, folded or not.
    var closedCount: Int { ended.count + unfinished.count }

    /// Another agent of the account shows the same name: the row adds the
    /// start of the ID so the two can be told apart. Compared as shown (one
    /// line, cut at 64, trimmed) and without case, so look-alikes count too.
    func sharesName(_ item: DevAgentInfo) -> Bool { sharedNames.contains(Self.nameKey(item.agent.name)) }

    private static func nameKey(_ name: String) -> String {
        AgentText.line(name, max: 64).trimmingCharacters(in: .whitespaces).lowercased()
    }
}

/// The words of a decluttered row (active, denied or revoked). A row that
/// waits for the person uses the full ones (`ActivityWords.originSummary`
/// and the note «according to the agent»); the agent's page always does.
enum AgentRowWords {
    /// Whether the badge says something the group doesn't: the role of a
    /// proxy or issuer, or anything on a row waiting for the person.
    static func showsBadge(_ item: DevAgentInfo) -> Bool {
        item.role != .standard || item.agent.status == "pending"
    }

    /// The line under the name: the person's own label, else a short
    /// summary of where a proxy or issuer runs. Never the raw host of Klav
    /// Cloud (`a<hex>.proxy.klav.dev`) nor an IP address; the agent's page
    /// keeps both, and the note.
    ///
    /// `cloud` is Klav Cloud's proxy as last read (nil before any read):
    /// «attested» only when that read verified this agent.
    static func subtitle(_ item: DevAgentInfo, cloud: HostedProxyInfo?) -> String? {
        if let label = ActivityWords.personLabelSummary(item) { return label }
        switch item.role {
        case .standard:
            return nil
        case .proxy:
            if isKlavCloud(item, cloud: cloud) {
                guard let cloud, cloud.agentId == item.agent.id else { return String(localized: "Klav Cloud Sentinel") }
                switch cloud.state {
                case .verified: return String(localized: "Klav Cloud Sentinel · attested")
                case .notUsed, .unreachable: return String(localized: "Klav Cloud Sentinel")
                default: return String(localized: "Klav Cloud Sentinel · not verified")
                }
            }
            var parts: [String] = []
            if let place = shortHost(item.proxyHost) {
                parts.append(String(localized: "Self-hosted on \(place)"))
            } else {
                parts.append(String(localized: "Self-hosted"))
            }
            if !item.proxyProfiles.isEmpty {
                let shown = item.proxyProfiles.prefix(2).map { AgentText.line($0, max: 32) }.joined(separator: ", ")
                let more = item.proxyProfiles.count > 2 ? " +\(item.proxyProfiles.count - 2)" : ""
                parts.append(shown + more)
            }
            if item.issuerCount > 0 {
                parts.append(item.issuerCount == 1
                             ? String(localized: "1 issuer")
                             : String(localized: "\(Int64(item.issuerCount)) issuers"))
            }
            return parts.joined(separator: " · ")
        case .sandboxIssuer:
            if isKlavCloud(item, cloud: cloud) { return String(localized: "Starts sandboxes via Klav Cloud Sentinel") }
            if let proxy = item.targetProxyName.map({ AgentText.line($0, max: 40) }), !proxy.isEmpty {
                return String(localized: "Starts sandboxes via \(proxy)")
            }
            if let place = shortHost(item.proxyHost) { return String(localized: "Starts sandboxes via \(place)") }
            return String(localized: "Starts sandboxes")
        }
    }

    /// The last line: its projects, then when it was last used, muted.
    static func meta(_ item: DevAgentInfo, now: Date = Date()) -> String {
        let seen = ActivityWords.seen(item, now: now)
        guard !item.agent.projects.isEmpty else { return seen }
        let projects = item.agent.projects.map { AgentText.line($0, max: 40) }.joined(separator: ", ")
        return "\(projects) · \(seen)"
    }

    /// A proxy or issuer that points at Klav Cloud's hosted proxy (ADR
    /// 0051): its agent, its channel's host, or a host under
    /// `proxy.klav.dev`.
    static func isKlavCloud(_ item: DevAgentInfo, cloud: HostedProxyInfo?) -> Bool {
        if item.role == .proxy, let cloud, cloud.state != .notUsed, cloud.agentId == item.agent.id { return true }
        guard let host = item.proxyHost?.lowercased(), !host.isEmpty else { return false }
        if host == "proxy.klav.dev" || host.hasSuffix(".proxy.klav.dev") { return true }
        if let channel = cloud?.channel, let cloudHost = URLComponents(string: channel)?.host?.lowercased() {
            return host == cloudHost
        }
        return false
    }

    /// «pve-home» from `pve-home.tail1234.ts.net`: the first label of a
    /// name. Nil for an IP address or an empty host, which say nothing at
    /// a glance (the page shows them whole).
    static func shortHost(_ host: String?) -> String? {
        guard let host = host?.trimmingCharacters(in: .whitespaces), !host.isEmpty else { return nil }
        if isIPAddress(host) { return nil }
        let first = host.split(separator: ".", maxSplits: 1).first.map(String.init) ?? host
        let line = AgentText.line(first, max: 32)
        return line.isEmpty ? nil : line
    }

    private static func isIPAddress(_ host: String) -> Bool {
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        if bare.contains(":") { return true } // IPv6
        let parts = bare.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            !part.isEmpty && part.count <= 3 && part.allSatisfy(\.isASCII) && part.allSatisfy(\.isNumber)
        }
    }
}
