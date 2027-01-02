import Foundation

extension ProxyCredentialRowInfo: Identifiable {
    public var id: String { itemId }
}

/// What «Revoke…» in Sentinel › Credentials says (`klav proxy revoke`).
enum RevokeCredentialWords {
    /// The credential: its title, or the start of its ID when this device no
    /// longer sees the item (Klav still finds it by ID in the grant).
    static func name(_ row: ProxyCredentialRowInfo) -> String {
        row.title.isEmpty ? String(localized: "item \(AgentText.idPrefix(row.itemId))") : AgentText.line(row.title, max: 64)
    }

    /// What a revocation that didn't finish left, and what finishes it:
    /// running it again re-issues the grants that still name the item.
    static func unfinished(_ report: ProxyGrantReportInfo) -> String {
        var parts: [String] = []
        if let failed = report.failed { parts.append(AgentText.line(failed, max: 300)) }
        parts.append(contentsOf: report.notRegranted.map { AgentText.line($0, max: 200) })
        let why = parts.joined(separator: " ")
        return report.granted
            ? String(localized: "Revoked, but not finished: \(why) Revoke it again to finish.")
            : String(localized: "Not revoked: \(why) Nothing changed. Try again.")
    }
}
