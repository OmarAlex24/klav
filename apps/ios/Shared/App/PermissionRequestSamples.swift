import Foundation

#if DEBUG
/// An agent's requests for more access (ADR 0067), as `klav-ffi` compares
/// them with what it has: a project the person doesn't have, with `reveal`,
/// which starts unchecked; a project they do have, with sites, hours and an
/// end; and one the agent already has whole.
enum PermissionRequestSamples {
    static let missing = "sr-perm-missing"
    static let known = "sr-perm-known"
    static let already = "sr-perm-already"

    static func card(_ id: String, reason: String, ask: PermissionRequestInfo, now: Int64) -> SecretRequestItem {
        SecretRequestItem(
            id: id, status: "pending", agentId: "ag1", agent: "claude-code", mode: "create",
            targetItemId: nil, targetReference: nil, targetTitle: nil, targetKind: nil, reason: reason,
            createdAt: now - 60_000, expiresAt: now + 59 * 60_000, decidedAt: nil,
            proposalDigest: "d-\(id)", proposalError: "this asks for permissions, not for a secret", kind: nil, title: nil,
            vaultId: nil, projectId: nil, field: nil, placeholder: nil, setupUrl: nil, baseUrl: nil, urls: [],
            notes: nil, proxyProposal: nil, envLink: nil, agentProjects: [], fromSandbox: false,
            sandboxId: nil, sandboxLabel: nil, sandboxIssuerId: nil, sandboxIssuer: nil, sandboxLive: false,
            sandboxExpiresAt: nil, proxyProfileTaken: false, proxyProfileSuggested: nil, proxyIssuersKeeping: [],
            attachAvailable: false, permissions: ask)
    }

    static func ask(projects: [PermissionProjectAsk] = [], choices: [PermissionProjectChoice] = [],
                    permissions: [PermissionAskItem] = [], sites: PermissionSitesAsk? = nil,
                    hours: PermissionHoursAsk? = nil, end: PermissionEndAsk? = nil,
                    hasItAll: Bool = false, blocked: ReadOnlyKind? = nil) -> PermissionRequestInfo {
        PermissionRequestInfo(grantVersion: 3, blocked: blocked, canApprove: !hasItAll && blocked == nil, hasItAll: hasItAll,
                              currentProjects: ["Trabajo/Infra"], projects: projects, choices: choices,
                              permissions: permissions, sites: sites, hours: hours, end: end)
    }

    static func cards(_ which: String?, now: Int64) -> [SecretRequestItem] {
        guard let which else { return [] }
        let offset = Int16(TimeZone.current.secondsFromGMT() / 60)
        let weekdays = TimeWindowInfo(days: ["mon", "tue", "wed", "thu", "fri"], startMinutes: 8 * 60,
                                      endMinutes: 20 * 60, utcOffsetMinutes: offset)
        let secs = UInt64(now / 1000)
        let all = [
            card(missing, reason: "I need Atlas’s keys to run its migrations and check the deploy.",
                 ask: ask(projects: [PermissionProjectAsk(wanted: "Atlas", state: .missing, project: nil, vaultId: "v2",
                                                          name: "Atlas")],
                          choices: [PermissionProjectChoice(id: "p1", name: "Personal/General"),
                                    PermissionProjectChoice(id: "p2", name: "Trabajo/Backend")],
                          permissions: [
                              PermissionAskItem(permission: "update", wanted: "allow", before: "ask", state: .changes, sensitive: false),
                              PermissionAskItem(permission: "reveal", wanted: "allow", before: "deny", state: .changes, sensitive: true),
                              PermissionAskItem(permission: "inject", wanted: "allow", before: "allow", state: .already, sensitive: false),
                          ]), now: now),
            card(known, reason: "The nightly job signs in to the staging console to rotate its test users.",
                 ask: ask(projects: [PermissionProjectAsk(wanted: "Backend", state: .changes,
                                                          project: PermissionProjectChoice(id: "p2", name: "Trabajo/Backend"),
                                                          vaultId: nil, name: "Backend")],
                          sites: PermissionSitesAsk(wanted: ["staging.example.com"], before: ["signin.aws.amazon.com"], state: .changes),
                          hours: PermissionHoursAsk(before: [weekdays], state: .changes),
                          end: PermissionEndAsk(days: 90, beforeSecs: secs + 30 * 86_400, afterSecs: secs + 90 * 86_400,
                                                state: .changes)), now: now),
            card(already, reason: "I need the infrastructure keys for the deploy.",
                 ask: ask(projects: [PermissionProjectAsk(wanted: "Infra", state: .already,
                                                          project: PermissionProjectChoice(id: "p3", name: "Trabajo/Infra"),
                                                          vaultId: nil, name: "Infra")], hasItAll: true), now: now),
        ]
        return which == "YES" ? all : all.filter { $0.id == which }
    }
}
#endif
