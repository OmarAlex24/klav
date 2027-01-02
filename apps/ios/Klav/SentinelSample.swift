#if DEBUG
import SwiftUI

// Sentinel and the access cards without a vault, a server or Face ID, for
// screenshots and the tests (debug builds only):
//
//   -KlavSampleSandboxRequest YES|<id>   the secret requests of
//                                        `SandboxRequestSamples`; `<id>`
//                                        only that one (`sr-access-profile`,
//                                        `sr-access-item`, `sr-access-local`)
//   -KlavSampleSentinel home|sandboxes|credentials|issuers|issuer|mcp|
//                       allow|add-issuer|add-mcp
//                                        that screen over `SampleSentinel`
//   -KlavSampleSentinelProxy pending|none   its proxy waits for its first
//                                        credential, or there is none
//   -KlavSampleSentinelReading YES       its list of sandboxes never lands
//
// Nothing here is a secret, and nothing leaves the iPhone.

/// The proxy, its issuers, its sandboxes and its MCP servers, made up.
/// Changes change them, and every call that signs is recorded.
final class SampleSentinel: SentinelEngine, @unchecked Sendable {
    private let mutex = NSLock()
    private var proxyInfo: CredentialProxyInfo
    private var version: UInt64 = 2
    private var list: [SandboxInfo]
    private var servers: [McpServerInfo]
    private var gateway: Bool
    private var recorded: [String] = []

    /// Every change asked for, in order.
    var calls: [String] { mutex.withLock { recorded } }
    /// Tests: what the next call fails with, once.
    var failsOnce: KlavError?
    /// Tests: the log never shows a revocation.
    var hidesRevocations = false
    /// Tests: the whole answer of the next sandbox reads.
    var sandboxAnswer: SandboxListCheckedInfo?
    /// Tests: each sandbox read waits here for a signal before it answers.
    var sandboxGate: DispatchSemaphore?
    private var listReads = 0
    /// How many sandbox reads started.
    var sandboxReads: Int { mutex.withLock { listReads } }
    /// Tests: turning something on needs «update every device first».
    var needsUpdateWarning = false

    static let proxyId = SandboxRequestSamples.proxy
    static let words = "orbit lantern maple quartz ember tide"
    static let candidate = "c4d5e6f7-1a2b-4c3d-9e8f-7a6b5c4d3e2f"

    init(pending: Bool = false, none: Bool = false, gateway: Bool = true) {
        let now = SentinelModel.now
        self.gateway = gateway
        proxyInfo = CredentialProxyInfo(
            mode: none ? .none : .own, agentId: none ? nil : Self.proxyId, agentName: none ? nil : "proxy-fly",
            pending: pending, canShare: !none, credentials: pending || none ? [] : Self.credentials,
            issuers: pending || none ? [] : Self.issuers, hosted: Self.hosted)
        list = pending || none ? [] : Self.sandboxes(now: now)
        servers = pending || none ? [] : [McpServerInfo(
            profile: "maple", itemId: "i-maple", title: "Maple", upstream: "https://api.maple.dev", endpoint: "/mcp",
            localUrl: "", toolsAllow: ["get_*", "list_*", "query_*"], toolsAsk: ["create_*"], toolsDeny: ["delete_*"],
            clients: [])]
    }

    static let credentials = [
        ProxyCredentialRowInfo(itemId: "i-nf", title: "Northflank", profile: "northflank", upstream: "https://api.northflank.com"),
        ProxyCredentialRowInfo(itemId: "i-gh-api", title: "GitHub API token", profile: "github", upstream: "https://api.github.com"),
        ProxyCredentialRowInfo(itemId: "i-maple", title: "Maple", profile: "maple", upstream: "https://api.maple.dev"),
    ]

    static let issuers = [
        ProxyIssuerRowInfo(agentId: SandboxRequestSamples.t3code, name: "t3code", profiles: ["github", "northflank"],
                           url: "tls://proxy-fly.example:9443", maxTtlSecs: 8 * 3_600, maxLive: 3, active: true,
                           secretRequests: true),
        ProxyIssuerRowInfo(agentId: SandboxRequestSamples.runner, name: "boat-runner", profiles: ["github"],
                           url: "tls://proxy-fly.example:9443", maxTtlSecs: 3_600, maxLive: 10, active: true),
    ]

    static let hosted = HostedProxyInfo(
        state: .notUsed, needsAttention: false, entitled: false, replacesOwn: false, reason: nil, message: "",
        agentId: nil, version: nil, commit: nil, arch: nil, imageStatus: nil, pcr0: nil, pcr1: nil, pcr2: nil,
        manifestSeq: nil, channel: nil, checkedAtMs: 0, credentials: 0, traffic: nil)

    static let vault = [
        item("i-gh", "GitHub", .login, ["https://github.com"], user: "ana-dev"),
        item("i-nf", "Northflank", .apiKey, []),
        item("i-openai", "OpenAI", .apiKey, ["https://platform.openai.com"]),
        item("i-stripe", "Stripe", .apiKey, ["https://dashboard.stripe.com"]),
        item("i-db", "Postgres (staging)", .database, []),
    ]

    static func item(_ id: String, _ title: String, _ kind: Kind, _ urls: [String], user: String? = nil) -> ItemInfo {
        ItemInfo(id: id, reference: "klav://Work/Backend/\(title)", vaultId: "v2", vault: "Work", projectId: "p2",
                 project: "Backend", kind: kind, title: title, username: user, urls: urls, tags: [], version: 1,
                 updatedAt: 0, trashed: false, confirmedUrls: urls)
    }

    /// One that lives, one waiting, a theft signal and one that ended.
    static func sandboxes(now: Int64) -> [SandboxInfo] {
        let m: Int64 = 60_000, h: Int64 = 3_600_000
        func row(_ id: String, _ label: String, issuer: String = SandboxRequestSamples.t3code, name: String = "t3code",
                 issued: Int64, expires: Int64, status: SandboxStatusInfo, end: SandboxEndInfo? = nil,
                 ended: Int64? = nil, connected: Bool? = nil, attached: [String] = []) -> SandboxInfo {
            SandboxInfo(sandboxId: id, proxyId: proxyId, issuerId: issuer, issuerName: name, label: label,
                        profiles: ["github", "northflank"], issuedMs: issued, expiresMs: expires, claimedMs: issued + m,
                        status: status, endReason: end, endedMs: ended, revokedByPersonMs: nil, connected: connected,
                        lastSeenMs: connected == nil ? nil : now - m, attachedProfiles: attached)
        }
        return [
            row("5e6f7a8b-9c0d-4e1f-2a3b-4c5d6e7f8a9b", "chat-109", issued: now - 6 * h, expires: now, status: .ended,
                end: .stop, ended: now - 5 * h),
            row("6f7a8b9c-0d1e-4f2a-3b4c-5d6e7f8a9b0c", "chat-118", issued: now - 3 * h, expires: now + 3 * h,
                status: .ended, end: .theft, ended: now - 22 * m),
            row(SandboxRequestSamples.nightly, "instabox-nightly", issuer: SandboxRequestSamples.runner, name: "boat-runner",
                issued: now - 4 * m, expires: now + h, status: .waiting),
            row(SandboxRequestSamples.live, "chat-123", issued: now - 48 * m, expires: now + 5 * h, status: .active,
                connected: true, attached: ["maple"]),
        ]
    }

    static func agents(now: Int64) -> [DevAgentInfo] {
        func agent(_ id: String, _ name: String, _ status: String, role: AgentRole, proxy: Bool = false) -> DevAgentInfo {
            DevAgentInfo(agent: AgentItem(id: id, name: name, note: nil, status: status, pairingWords: words,
                                          createdAt: now - 60_000, expiresAt: now + 600_000, projects: [], credentialProxy: proxy),
                         role: role, proxyProfiles: [], proxyHost: role == .standard ? nil : "proxy-fly.example",
                         targetProxyName: role == .sandboxIssuer ? "proxy-fly" : nil, issuerCount: 0, itemCount: 0,
                         personLabel: nil, personHost: nil, lastSeenMs: nil, approvedMs: nil, paused: nil)
        }
        return [
            agent(proxyId, "proxy-fly", "active", role: .proxy, proxy: true),
            agent(SandboxRequestSamples.t3code, "t3code", "active", role: .sandboxIssuer),
            agent(SandboxRequestSamples.runner, "boat-runner", "active", role: .sandboxIssuer),
            agent(candidate, "home-orchestrator", "pending", role: .standard),
        ]
    }

    private func locked<T>(_ call: String? = nil, _ body: () throws -> T) throws -> T {
        try mutex.withLock {
            if let call { recorded.append(call) }
            if let error = failsOnce {
                failsOnce = nil
                throw error
            }
            return try body()
        }
    }

    func items(query: ItemQuery) throws -> [ItemInfo] { try locked { Self.vault } }
    func credentialProxy() throws -> CredentialProxyInfo { try locked { proxyInfo } }

    func proxyGrantPreview(itemId: String, spec: ProxyGrantSpecInput) throws -> ProxyGrantPreviewInfo {
        try locked {
            let item = Self.vault.first { $0.id == itemId }
            let names = proxyInfo.issuers.filter { spec.grantToIssuers.contains($0.agentId) }.map(\.name)
            return ProxyGrantPreviewInfo(
                agentId: Self.proxyId, agent: "proxy-fly", first: proxyInfo.pending, pairingWords: Self.words,
                baseVersion: version, itemId: itemId, title: item?.title ?? "", place: "Work/Backend", site: nil,
                profile: spec.profile, upstream: spec.upstream, header: spec.header, prefix: spec.prefix, field: spec.field,
                hosts: [spec.upstream.replacingOccurrences(of: "https://", with: "")], allowedMethods: spec.methods,
                askMethods: spec.askMethods, pathPrefixes: spec.pathPrefixes,
                replaces: proxyInfo.credentials.contains { $0.itemId == itemId },
                needsEveryDeviceUpdated: needsUpdateWarning || proxyInfo.pending, mcpEndpoint: spec.mcp?.endpoint,
                toolsAllow: spec.mcp?.toolsAllow ?? [], toolsAsk: spec.mcp?.toolsAsk ?? [], toolsDeny: spec.mcp?.toolsDeny ?? [],
                turnsMcpGatewayOn: spec.mcp != nil && !gateway, issuersAdding: names,
                issuersKeeping: proxyInfo.issuers.filter { $0.profiles.contains(spec.profile) }.map(\.name), warnings: [])
        }
    }

    func proxyGrant(itemId: String, spec: ProxyGrantSpecInput, baseVersion: UInt64, shownWords: String?,
                    everyDeviceUpdated: Bool) throws -> ProxyGrantReportInfo {
        try locked("grant \(itemId) \(spec.profile) to=\(spec.grantToIssuers.count) words=\(shownWords != nil) updated=\(everyDeviceUpdated)") {
            guard baseVersion == version else { throw KlavError.Invalid(message: "the grant of the proxy changed since it was shown; run it again") }
            version += 1
            proxyInfo.pending = false
            proxyInfo.credentials.removeAll { $0.itemId == itemId }
            proxyInfo.credentials.append(ProxyCredentialRowInfo(
                itemId: itemId, title: Self.vault.first { $0.id == itemId }?.title ?? "", profile: spec.profile, upstream: spec.upstream))
            for i in proxyInfo.issuers.indices where spec.grantToIssuers.contains(proxyInfo.issuers[i].agentId) {
                proxyInfo.issuers[i].profiles.append(spec.profile)
            }
            if let mcp = spec.mcp {
                gateway = true
                servers.append(McpServerInfo(profile: spec.profile, itemId: itemId, title: spec.profile, upstream: spec.upstream,
                                             endpoint: mcp.endpoint, localUrl: "", toolsAllow: mcp.toolsAllow,
                                             toolsAsk: mcp.toolsAsk, toolsDeny: mcp.toolsDeny, clients: []))
            }
            return ProxyGrantReportInfo(granted: true, complete: true, grantVersion: version, failed: nil, notRegranted: [])
        }
    }

    func proxyRevoke(itemId: String) throws -> ProxyGrantReportInfo {
        try locked("revoke \(itemId)") {
            version += 1
            let gone = proxyInfo.credentials.first { $0.itemId == itemId }?.profile
            proxyInfo.credentials.removeAll { $0.itemId == itemId }
            servers.removeAll { $0.itemId == itemId }
            for i in proxyInfo.issuers.indices { proxyInfo.issuers[i].profiles.removeAll { $0 == gone } }
            return ProxyGrantReportInfo(granted: true, complete: true, grantVersion: version, failed: nil, notRegranted: [])
        }
    }

    private func issuerPreview(_ agent: String, _ profiles: [String], url: String, ttl: UInt64, live: UInt32,
                               injectAsk: Bool = false) -> ProxyIssuerPreviewInfo {
        let listed = proxyInfo.issuers.first { $0.agentId == agent }
        return ProxyIssuerPreviewInfo(
            issuerId: agent, issuer: listed?.name ?? "home-orchestrator", pending: listed == nil, pairingWords: Self.words,
            proxyId: Self.proxyId, proxy: "proxy-fly", remove: false, url: url, profiles: profiles.sorted(), maxTtlSecs: ttl,
            maxLive: live, injectAllowed: false, injectAsk: injectAsk, firstOnAccount: false, proxyBaseVersion: version,
            issuerBaseVersion: 1, issuerChanges: listed == nil, proxyChanges: true, warnings: [])
    }

    private func report(_ agent: String) -> ProxyIssuerReportInfo {
        ProxyIssuerReportInfo(
            issuer: AgentItem(id: agent, name: "home-orchestrator", note: nil, status: "active", pairingWords: Self.words,
                              createdAt: 0, expiresAt: 0, projects: []),
            issuerDone: true, proxyDone: true, complete: true, failed: nil)
    }

    func proxyIssuerProfilesPreview(agent: String, profiles: [String]) throws -> ProxyIssuerPreviewInfo {
        try locked {
            guard let row = proxyInfo.issuers.first(where: { $0.agentId == agent }) else { throw KlavError.NotFound(message: agent) }
            return issuerPreview(agent, profiles, url: row.url, ttl: row.maxTtlSecs, live: row.maxLive)
        }
    }

    func setProxyIssuerProfiles(agent: String, profiles: [String], proxyBaseVersion: UInt64) throws -> ProxyIssuerReportInfo {
        try locked("profiles \(agent.prefix(8)) \(profiles.joined(separator: ","))") {
            guard proxyBaseVersion == version else { throw KlavError.Invalid(message: "the proxy's grant changed since it was shown; run it again") }
            version += 1
            for i in proxyInfo.issuers.indices where proxyInfo.issuers[i].agentId == agent { proxyInfo.issuers[i].profiles = profiles }
            return report(agent)
        }
    }

    func sandboxSecretRequests() throws -> SandboxSecretRequestsInfo {
        try locked { SandboxSecretRequestsInfo(on: !needsUpdateWarning, needsUpdateWarning: needsUpdateWarning) }
    }

    func setProxyIssuerSecretRequests(agent: String, on: Bool, everyDeviceUpdated: Bool) throws -> ProxyIssuerReportInfo {
        try locked("asking \(agent.prefix(8)) \(on) updated=\(everyDeviceUpdated)") {
            version += 1
            for i in proxyInfo.issuers.indices where proxyInfo.issuers[i].agentId == agent { proxyInfo.issuers[i].secretRequests = on }
            return report(agent)
        }
    }

    func proxyIssuerPreview(agent: String, spec: ProxyIssuerSpecInput) throws -> ProxyIssuerPreviewInfo {
        try locked {
            issuerPreview(agent, spec.profiles, url: spec.url, ttl: spec.maxTtlSecs ?? 28_800, live: spec.maxLive ?? 3,
                          injectAsk: spec.injectAsk)
        }
    }

    func proxyIssuerAdd(agent: String, spec: ProxyIssuerSpecInput, proxyBaseVersion: UInt64, issuerBaseVersion: UInt64,
                        shownIssuer: String, shownProxy: String, everyDeviceUpdated: Bool,
                        shownWords: String?) throws -> ProxyIssuerReportInfo {
        try locked("add \(agent.prefix(8)) \(spec.profiles.joined(separator: ",")) words=\(shownWords != nil) updated=\(everyDeviceUpdated)") {
            guard shownWords == Self.words, shownIssuer == agent, shownProxy == Self.proxyId else {
                throw KlavError.Security(message: "the agent's key is not the one whose words were shown")
            }
            version += 1
            proxyInfo.issuers.append(ProxyIssuerRowInfo(
                agentId: agent, name: "home-orchestrator", profiles: spec.profiles, url: spec.url,
                maxTtlSecs: spec.maxTtlSecs ?? 28_800, maxLive: spec.maxLive ?? 3, active: true))
            return report(agent)
        }
    }

    func proxyIssuerRemove(agent: String) throws -> ProxyIssuerReportInfo {
        try locked("remove \(agent.prefix(8))") {
            version += 1
            proxyInfo.issuers.removeAll { $0.agentId == agent }
            return report(agent)
        }
    }

    func sandboxListChecked(allProxies: Bool) throws -> SandboxListCheckedInfo {
        mutex.withLock { listReads += 1 }
        sandboxGate?.wait()
        return try locked {
            if let sandboxAnswer { return sandboxAnswer }
            let proxy = proxyInfo.mode == .none ? nil : SandboxProxyInfo(
                agentId: Self.proxyId, name: "proxy-fly", paused: false, heartbeatSentMs: SentinelModel.now - 120_000,
                heartbeatAgeMs: 120_000, quiet: false, noSigns: nil)
            return .listed(list: SandboxListInfo(proxy: proxy, sandboxes: list, verifiedEvents: 214, warnings: [],
                                                 marksUnreadable: false, security: nil))
        }
    }

    private func revoke(_ ids: [String], at: Int64) {
        guard !hidesRevocations else { return }
        for i in list.indices where ids.contains(list[i].sandboxId) {
            list[i].status = .revoking
            list[i].revokedByPersonMs = at
        }
    }

    func revokeSandbox(proxyId: String, sandboxId: String) throws -> SandboxRevokeInfo {
        try locked("stop \(sandboxId.prefix(8))") {
            let at = SentinelModel.now
            revoke([sandboxId], at: at)
            return .revoked(scope: sandboxId, atMs: at, sandboxIds: [sandboxId])
        }
    }

    func revokeAllSandboxes(proxyId: String) throws -> SandboxRevokeInfo {
        try locked("stop all") {
            let at = SentinelModel.now, ids = list.filter(SandboxBoard.revocable).map(\.sandboxId)
            revoke(ids, at: at)
            return .revoked(scope: "all", atMs: at, sandboxIds: ids)
        }
    }

    func mcpServers() throws -> McpServersInfo {
        try locked {
            McpServersInfo(gatewayOn: gateway, needsUpdateWarning: needsUpdateWarning, proxy: "proxy-fly", servers: servers,
                           localClients: [], problems: [])
        }
    }

    func turnMcpGatewayOn(everyDeviceUpdated: Bool) throws -> Bool {
        try locked("gateway updated=\(everyDeviceUpdated)") {
            gateway = true
            return true
        }
    }
}

/// The screen the launch arguments ask for, in place of the app.
enum SampleScreen: Equatable {
    case requests(String)
    case sentinel(String)

    static var asked: SampleScreen? {
        let defaults = UserDefaults.standard
        if let which = defaults.string(forKey: "KlavSampleSandboxRequest"), which != "NO" { return .requests(which) }
        return defaults.string(forKey: "KlavSampleSentinel").map { .sentinel($0) }
    }
}

struct SampleScreenView: View {
    let screen: SampleScreen
    @StateObject private var model = AppModel()
    @StateObject private var sentinel: SentinelModel = {
        let proxy = UserDefaults.standard.string(forKey: "KlavSampleSentinelProxy")
        let engine = SampleSentinel(pending: proxy == "pending", none: proxy == "none")
        if UserDefaults.standard.bool(forKey: "KlavSampleSentinelReading") { engine.sandboxGate = DispatchSemaphore(value: 0) }
        return SentinelModel(engine: engine, confirm: { _ in true })
    }()

    var body: some View {
        Group {
            switch screen {
            case .requests(let which): requests(which)
            case .sentinel(let which): self.sentinel(which)
            }
        }
        .background(Palette.papel)
        .environmentObject(model)
        .environmentObject(sentinel)
        .task {
            model.received(agents: SampleSentinel.agents(now: SentinelModel.now), pauses: [])
            await sentinel.loadProxy()
        }
    }

    private func requests(_ which: String) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                ForEach(SandboxRequestSamples.cards(which, now: SentinelModel.now), id: \.decisionKey) { card in
                    AgentAskCard<AppModel>(card: card)
                }
            }
            .padding(20)
        }
        .onAppear {
            // What the answer would sign, from the card alone; nothing is
            // sent.
            model.previewSample = { card, input in
                if let profile = card.existingProfiles.first(where: { $0.name == input.existingProfile }) {
                    return ProxyAccess.review(card, profile: profile, input: input)
                }
                guard let spec = ProxyAccess.spec(card, input),
                      let item = SampleSentinel.vault.first(where: { $0.id == input.existingItemId }) else {
                    throw KlavError.NotFound(message: "sample")
                }
                let grant = try SampleSentinel().proxyGrantPreview(itemId: item.id, spec: spec)
                return ProxyAccess.review(card, grant: grant, site: ProxyAccess.site(of: item, upstream: spec.upstream), input: input)
            }
            model.itemsSample = { SampleSentinel.vault }
        }
    }

    @ViewBuilder
    private func sentinel(_ which: String) -> some View {
        switch which {
        case "allow": AllowCredentialSheet()
        case "add-issuer": AddIssuerSheet()
        case "add-mcp": AddMcpServerSheet()
        default:
            SideStack {
                Group {
                    switch which {
                    case "sandboxes": SentinelSandboxesView().backBar("Sentinel")
                    case "credentials": SentinelCredentialsView().backBar("Sentinel")
                    case "issuers": SentinelIssuersView().backBar("Sentinel")
                    case "issuer": SentinelIssuerView(agentId: SandboxRequestSamples.t3code).backBar("Sandbox issuers")
                    case "mcp": SentinelMcpView().backBar("Sentinel")
                    default: SentinelHome().backBar("Agents")
                    }
                }
                .sentinelDestinations()
            }
        }
    }
}
#endif
