import Foundation

/// The words of the pane, apart for the tests.
enum McpServersWords {
    static func headerDetail(_ info: McpServersInfo) -> String? {
        switch info.gatewayOn {
        case true?:
            return info.servers.count == 1 ? String(localized: "1 server")
                                           : String(localized: "\(Int64(info.servers.count)) servers")
        case false?: return String(localized: "Gateway off")
        case nil: return nil
        }
    }

    /// «Claude Code» for a known client, its own name otherwise.
    static func client(_ name: String) -> String {
        ActivityWords.knownClientNames[name] ?? AgentText.line(name, max: 32)
    }

    static func clients(_ server: McpServerInfo) -> String? {
        guard !server.clients.isEmpty else { return nil }
        return ListFormatter.localizedString(byJoining: server.clients.map(client))
    }

    /// One effect of a server's tool rules, with its patterns as signed.
    struct Lane: Equatable {
        enum Effect: Hashable { case allowed, ask, denied }
        let effect: Effect
        let patterns: [String]

        var name: String {
            switch effect {
            case .allowed: return String(localized: "mcp.lane.allowed")
            case .ask: return String(localized: "mcp.lane.ask")
            case .denied: return String(localized: "mcp.lane.denied")
            }
        }
    }

    /// The lanes that have patterns, allowed first: an empty one says
    /// nothing (every tool no pattern names is denied and hidden anyway).
    static func lanes(_ server: McpServerInfo) -> [Lane] {
        [Lane(effect: .allowed, patterns: server.toolsAllow), Lane(effect: .ask, patterns: server.toolsAsk),
         Lane(effect: .denied, patterns: server.toolsDeny)].filter { !$0.patterns.isEmpty }
    }

    /// A lane's patterns on a pill: the first `shown`, then «+N».
    static func pill(_ patterns: [String], shown: Int = 3) -> String {
        let head = patterns.prefix(shown).map { AgentText.line($0, max: 40) }.joined(separator: ", ")
        return patterns.count > shown ? "\(head) +\(patterns.count - shown)" : head
    }

    /// «api.maple.dev/mcp»: where the server lives, without the scheme.
    static func endpoint(_ server: McpServerInfo) -> String {
        AgentText.line((server.upstream + server.endpoint).replacingOccurrences(of: "https://", with: ""), max: 80)
    }

    /// Whether «Add MCP server…» shows: the account's proxy, once read, can
    /// take a credential; before that, the list names a proxy.
    static func canAdd(_ info: McpServersInfo, proxy: CredentialProxyInfo?) -> Bool {
        guard info.gatewayOn != nil else { return false }
        if let proxy { return proxy.canShare }
        return info.proxy != nil
    }
}
