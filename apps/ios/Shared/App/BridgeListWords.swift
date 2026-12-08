import Foundation

/// A private bridge in words (ADR 0058 §5.1, layer 7), the same on the Mac
/// (Sentinel › Setup) and on the iPhone (Agents): its state, where it
/// attaches, the services its proxy's grant lists, and revoking it. Names
/// only: an address never leaves the machine the bridge runs on.
enum BridgeListWords {
    static func state(_ state: BridgeStateInfo) -> String {
        switch state {
        case .active: return String(localized: "Active")
        case .paused: return String(localized: "Paused")
        case .revoked: return String(localized: "Revoked")
        case .pending: return String(localized: "Waiting")
        case .denied: return String(localized: "Denied")
        }
    }

    /// Where a bridge attaches, in a line.
    static func proxy(_ bridge: BridgeInfo) -> String {
        guard let proxy = bridge.proxy ?? bridge.proxyId.map(AgentText.idPrefix) else {
            return String(localized: "Not attached to a Sentinel yet")
        }
        return String(localized: "Through \(AgentText.line(proxy, max: 40))")
    }

    /// The services a bridge's grant lets it serve, in a line.
    static func targets(_ bridge: BridgeInfo) -> String {
        bridge.targets.isEmpty ? String(localized: "No service in the proxy’s grant")
                               : bridge.targets.joined(separator: ", ")
    }

    /// «Revoke…»'s question.
    static func revokeTitle(_ name: String) -> String {
        String(localized: "Revoke the bridge “\(AgentText.line(name, max: 40))”?")
    }

    /// What revoking does, before the person confirms: nothing asks, and a
    /// credential behind it keeps its key.
    static let revokeMessage = String(localized: "It stops at once: Sentinel cuts it within 35 seconds and sandboxes reach none of its services. Credentials that went through it keep their keys, since the bridge never saw them. To share that machine’s services again, set up a new bridge.")

    /// What revoking did: the grant's failure, or why the grant was left
    /// as it was on purpose (`grantNote`: it held only this bridge's
    /// profiles, and an empty grant is never signed).
    static func revoked(_ report: BridgeRevokeInfo, name: String) -> String {
        let shown = AgentText.line(name, max: 40)
        if let error = report.grantError {
            return String(localized: "Revoked “\(shown)”. The proxy’s grant still lists it: \(error)")
        }
        if let note = report.grantNote {
            return String(localized: "Revoked “\(shown)”. Sentinel cuts it within 35 seconds. \(note)")
        }
        return String(localized: "Revoked “\(shown)”. Sentinel cuts it within 35 seconds.")
    }

    /// Pausing and revoking ask nothing; resuming asks for Face ID or
    /// Touch ID, as resuming any agent.
    static let note = String(localized: "Pausing or revoking a bridge asks nothing. Resuming one asks, as resuming any agent.")
}
