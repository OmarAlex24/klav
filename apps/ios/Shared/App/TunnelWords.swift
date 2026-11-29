import Foundation

/// WebSocket tunnels in words (ADR 0052, layer 7), on the iPhone and the
/// Mac: the line of an approval card for a tunnel's handshake, its Face ID
/// reason, and Activity's «opened a tunnel» row.
///
/// The host and the path are the proxy's word of what the sandbox asked
/// for (the server matched the host against the rules the person signed).
/// They are shown as plain text in one line (T136), never as a format or a
/// localization key, and the path never reaches a Face ID reason.
enum TunnelWords {
    /// The approval is a tunnel's handshake the card can show.
    static func isTunnel(_ approval: ApprovalItem) -> Bool {
        approval.tunnelHost != nil && !approval.security
    }

    /// `tunnel.example.net/tunnel/projects/p`.
    static func target(host: String, path: String?) -> String {
        AgentText.line(host, max: 128) + AgentText.line(path ?? "", max: 160)
    }

    /// «WebSocket tunnel to host/path (according to the proxy)».
    static func line(_ approval: ApprovalItem) -> String? {
        guard isTunnel(approval), let host = approval.tunnelHost else { return nil }
        let target = target(host: host, path: approval.tunnelPath)
        return String(localized: "WebSocket tunnel to \(target) (according to the proxy)")
    }

    /// What each approval covers.
    static var onceNote: String {
        String(localized: "Approve once opens this one tunnel. Approve 15 min lets tunnels to this host open for 15 minutes.")
    }

    /// The Face ID reason: fixed text and the host, never the path.
    static func presenceReason(_ approval: ApprovalItem, lease: Bool) -> String {
        let host = AgentText.line(approval.tunnelHost ?? "", max: 128)
        return lease ? String(localized: "Let WebSocket tunnels to \(host) open for 15 minutes")
                     : String(localized: "Open one WebSocket tunnel to \(host)")
    }

    /// Activity: «opened a WebSocket tunnel to host/path».
    static func did(_ e: LogEntryInfo) -> String? {
        guard let host = e.tunnelHost else { return nil }
        let target = target(host: host, path: e.tunnelPath)
        return String(localized: "opened a WebSocket tunnel to \(target)")
    }

    // MARK: Hosts on the sheet (ADR 0052 §2, T287)

    /// A typed host is a wildcard: `*.base`.
    static func isWildcard(_ host: String) -> Bool { host.hasPrefix("*.") }

    /// What a wildcard means, in red next to it.
    static var wildcardWarning: String {
        String(localized: "A wildcard gives the token to any name one level under it. If anyone else can get such a name, like an app on a shared domain, the token reaches them. Use exact hosts unless only the provider’s own servers live there.")
    }

    /// «Go through» or «Ask first», for the review.
    static func use(ask: Bool) -> String {
        ask ? String(localized: "Each one asks you first") : String(localized: "Each one goes through")
    }
}
