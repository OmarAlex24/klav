import Foundation

#if DEBUG
/// Secret requests a credential proxy raised for its sandboxes (ADR 0053
/// §3.3), as `klav-ffi` hands them to the card: from the Mac sample's own
/// sandboxes (`SandboxSamples`), so «Stop this sandbox» finds them. And the
/// ones the person can answer with something they have (ADR 0068 §8), over
/// what the sample's proxy and vault hold.
enum SandboxRequestSamples {
    static let proxy = "7c1e2f90-4b3d-4a8e-9f21-3d5e6a7b8c9d"
    static let t3code = "a41c9e07-58b2-4d36-9e1f-0c7b3a5d2e84"
    static let runner = "5be2d1f4-9a07-4c8e-b3d6-1e2f4a6c8b90"
    static let writer = "e0f3a2b1-7c64-4d59-a8e2-9b1c3d5f7a06"

    static let live = "ad1e2f3a-4b5c-4d6e-7f8a-9b0c1d2e3f4a"      // chat-123, t3code
    static let runnerSandbox = "8b9c0d1e-2f3a-4b4c-5d6e-7f8a9b0c1d2e"  // fix-flaky-tests, boat-runner
    static let ended = "5e6f7a8b-9c0d-4e1f-2a3b-4c5d6e7f8a9b"     // chat-109, stopped by the person
    static let nightly = "be2f3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b"   // nightly-deps, boat-runner

    /// Answered with a profile the proxy has, an item of the vault, and, for
    /// a local agent, with a profile for the issuers the person picks.
    static let profile = "sr-access-profile"
    static let item = "sr-access-item"
    static let local = "sr-access-local"
    /// The version of the sample's own proxy grant.
    static let baseVersion: UInt64 = 2

    static func proposal(_ profile: String, upstream: String, methods: [String] = ["GET", "POST"],
                         paths: [String] = ["/v1/"]) -> SecretRequestProxyProposalItem {
        SecretRequestProxyProposalItem(preset: nil, profile: profile, upstream: upstream, header: "Authorization",
                                       prefix: "Bearer ", methods: methods, askMethods: ["DELETE"],
                                       pathPrefixes: paths, ratePerMinute: 60)
    }

    static func card(_ id: String, sandbox: String, label: String, issuer: String, issuerName: String,
                     live: Bool, title: String, reason: String, proxy proposal: SecretRequestProxyProposalItem,
                     taken: Bool = false, suggested: String? = nil, keeping: [String] = [],
                     attach: Bool, version: UInt64? = nil, profiles: [ExistingProxyProfileItem] = [],
                     items: [ExistingVaultItem] = [], now: Int64) -> SecretRequestItem {
        SecretRequestItem(
            id: id, status: "pending", agentId: proxy, agent: "proxy-fly", mode: "create",
            targetItemId: nil, targetReference: nil, targetTitle: nil, targetKind: nil, reason: reason,
            createdAt: now - 2 * 60_000, expiresAt: now + 13 * 60_000, decidedAt: nil,
            proposalDigest: "d-\(id)", proposalError: nil, kind: "api_key", title: title, vaultId: nil, projectId: nil,
            field: "api_key", placeholder: "sk-…", setupUrl: nil, baseUrl: nil, urls: [], notes: nil,
            proxyProposal: proposal, envLink: nil, agentProjects: [], fromSandbox: true, sandboxId: sandbox, sandboxLabel: label,
            sandboxIssuerId: issuer, sandboxIssuer: issuerName, sandboxLive: live,
            sandboxExpiresAt: now + 5 * 3_600_000, proxyProfileTaken: taken, proxyProfileSuggested: suggested,
            proxyIssuersKeeping: keeping, attachAvailable: attach, futureAvailable: attach,
            proxyBaseVersion: version, existingProfiles: profiles, existingItems: items)
    }

    static func cards(now: Int64) -> [SecretRequestItem] {
        [
            card("sr-sandbox-openai", sandbox: live, label: "chat-123", issuer: t3code,
                 issuerName: "t3code", live: true, title: "OpenAI",
                 reason: "The eval script needs an OpenAI key and this sandbox has none.",
                 proxy: proposal("openai", upstream: "api.openai.com"), attach: true, now: now),
            card("sr-sandbox-railway", sandbox: runnerSandbox, label: "fix-flaky-tests", issuer: runner,
                 issuerName: "boat-runner", live: true, title: "Railway (staging)",
                 reason: "Deploying the fix to staging needs a Railway token.",
                 proxy: proposal("railway", upstream: "backboard.railway.com"), taken: true,
                 suggested: "railway-2", keeping: ["boat-runner"], attach: true, now: now),
            card("sr-sandbox-ended", sandbox: ended, label: "chat-109", issuer: t3code,
                 issuerName: "t3code", live: false, title: "Northflank",
                 reason: "The deploy step needs a Northflank token.",
                 proxy: proposal("northflank-ci", upstream: "api.northflank.com"), attach: false, now: now),
        ] + access(now: now)
    }

    /// `-KlavSampleSandboxRequest YES`, or `<id>` for only that one.
    static func cards(_ which: String?, now: Int64) -> [SecretRequestItem] {
        guard let which, which != "NO" else { return [] }
        let all = cards(now: now)
        return which == "YES" ? all : all.filter { $0.id == which }
    }

    /// Requests made with `request_proxy_access` (ADR 0068 §8).
    static func access(now: Int64) -> [SecretRequestItem] {
        [
            card(profile, sandbox: nightly, label: "nightly-deps", issuer: runner, issuerName: "boat-runner", live: true,
                 title: "Northflank", reason: "I need to read the build logs of the staging service.",
                 proxy: proposal("northflank", upstream: "https://api.northflank.com"), taken: true,
                 suggested: "northflank-2", keeping: ["t3code"], attach: true, version: baseVersion,
                 profiles: [ExistingProxyProfileItem(
                    name: "northflank", itemId: "i-nf", title: "Northflank", upstream: "https://api.northflank.com",
                    allowedMethods: ["GET", "PATCH", "POST"], askMethods: ["DELETE"], pathPrefixes: ["/"],
                    attachable: true, futureAvailable: true, issuerHas: false)], now: now),
            card(item, sandbox: live, label: "chat-123", issuer: t3code, issuerName: "t3code", live: true,
                 title: "GitHub", reason: "Opening the pull request needs the GitHub API.",
                 proxy: proposal("github", upstream: "https://api.github.com", paths: ["/repos", "/user"]),
                 attach: true, version: baseVersion,
                 items: [ExistingVaultItem(itemId: "i-gh", title: "GitHub", place: "Trabajo/Backend", kind: "login")], now: now),
            localCard(now: now),
        ]
    }

    /// A local agent's: nobody's sandbox asked, so the person picks whose
    /// sandboxes get it. Two issuers share a name, and one has no room.
    private static func localCard(now: Int64) -> SecretRequestItem {
        SecretRequestItem(
            id: local, status: "pending", agentId: "ag1", agent: "claude-code", mode: "create",
            targetItemId: nil, targetReference: nil, targetTitle: nil, targetKind: nil,
            reason: "The sandboxes I start need Maple to read the traces.",
            createdAt: now - 60_000, expiresAt: now + 14 * 60_000, decidedAt: nil, proposalDigest: "d-\(local)",
            proposalError: nil, kind: "api_key", title: "Maple", vaultId: nil, projectId: nil, field: "api_key",
            placeholder: nil, setupUrl: nil, baseUrl: nil, urls: [], notes: nil,
            proxyProposal: proposal("maple", upstream: "https://api.maple.dev", methods: ["POST"], paths: ["/mcp"]),
            envLink: nil, agentProjects: [], fromSandbox: false, sandboxId: nil, sandboxLabel: nil, sandboxIssuerId: nil,
            sandboxIssuer: nil, sandboxLive: false, sandboxExpiresAt: nil, proxyProfileTaken: false,
            proxyProfileSuggested: nil, proxyIssuersKeeping: [], attachAvailable: false,
            proxyBaseVersion: baseVersion,
            existingProfiles: [ExistingProxyProfileItem(
                name: "maple", itemId: "i-maple", title: "Maple", upstream: "https://api.maple.dev",
                allowedMethods: ["POST"], askMethods: [], pathPrefixes: ["/mcp"], attachable: false,
                futureAvailable: false, issuerHas: false)],
            proxyIssuers: [
                ProxyIssuerChoiceItem(agentId: t3code, name: "t3code", asking: false, room: true, profiles: ["northflank"]),
                ProxyIssuerChoiceItem(agentId: runner, name: "boat-runner", asking: false, room: true, profiles: ["railway"]),
                ProxyIssuerChoiceItem(agentId: writer, name: "t3code", asking: false, room: false,
                                      profiles: ["a", "b", "c", "d", "e", "f"]),
            ])
    }
}
#endif
