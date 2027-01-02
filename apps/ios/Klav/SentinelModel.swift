import Foundation
import SwiftUI

// Sentinel on the iPhone (ADR 0068 §9): what the account's credential proxy
// holds, its sandbox issuers, the sandboxes alive and the remote MCP
// servers, read and changed through `KlavCore`. The Mac does the same
// through `klavd`, with the same records and the same checks in
// `klav-client`; the drafts and the words are shared (`Shared/App`).
//
// Nothing in `KlavCore` asks for presence, so every change that signs a
// grant goes through `signed`, which asks for Face ID first with fixed words
// (T140). Stopping a sandbox only takes access away and asks nothing (ADR
// 0036 E2.3), as on the Mac.

/// What Sentinel's screens need from the engine. `KlavCore` has it as it is;
/// the tests and the sample screens bring their own.
protocol SentinelEngine: AnyObject, Sendable {
    func items(query: ItemQuery) throws -> [ItemInfo]
    func credentialProxy() throws -> CredentialProxyInfo
    func proxyGrantPreview(itemId: String, spec: ProxyGrantSpecInput) throws -> ProxyGrantPreviewInfo
    func proxyGrant(itemId: String, spec: ProxyGrantSpecInput, baseVersion: UInt64, shownWords: String?,
                    everyDeviceUpdated: Bool) throws -> ProxyGrantReportInfo
    func proxyRevoke(itemId: String) throws -> ProxyGrantReportInfo
    func proxyIssuerProfilesPreview(agent: String, profiles: [String]) throws -> ProxyIssuerPreviewInfo
    func setProxyIssuerProfiles(agent: String, profiles: [String], proxyBaseVersion: UInt64) throws -> ProxyIssuerReportInfo
    func sandboxSecretRequests() throws -> SandboxSecretRequestsInfo
    func setProxyIssuerSecretRequests(agent: String, on: Bool, everyDeviceUpdated: Bool) throws -> ProxyIssuerReportInfo
    func proxyIssuerPreview(agent: String, spec: ProxyIssuerSpecInput) throws -> ProxyIssuerPreviewInfo
    func proxyIssuerAdd(agent: String, spec: ProxyIssuerSpecInput, proxyBaseVersion: UInt64, issuerBaseVersion: UInt64,
                        shownIssuer: String, shownProxy: String, everyDeviceUpdated: Bool,
                        shownWords: String?) throws -> ProxyIssuerReportInfo
    func proxyIssuerRemove(agent: String) throws -> ProxyIssuerReportInfo
    func sandboxListChecked(allProxies: Bool) throws -> SandboxListCheckedInfo
    func revokeSandbox(proxyId: String, sandboxId: String) throws -> SandboxRevokeInfo
    func revokeAllSandboxes(proxyId: String) throws -> SandboxRevokeInfo
    func mcpServers() throws -> McpServersInfo
    func turnMcpGatewayOn(everyDeviceUpdated: Bool) throws -> Bool
}

extension KlavCore: SentinelEngine {}

/// What Face ID says before each change: fixed words, never the name of an
/// agent, an item or a profile (T140).
enum SentinelReason {
    static var allow: String { String(localized: "Allow a credential in Sentinel") }
    static var revoke: String { String(localized: "Revoke a credential from Sentinel") }
    static var addMcp: String { String(localized: "Add an MCP server to Sentinel") }
    static var removeMcp: String { String(localized: "Remove an MCP server from Sentinel") }
    static var gateway: String { String(localized: "Turn on the MCP gateway for your account") }
    static var issuerProfiles: String { String(localized: "Change what an issuer’s sandboxes can use") }
    static var issuerAdd: String { String(localized: "Let an agent start sandboxes") }
    static var issuerRemove: String { String(localized: "Stop an agent from starting sandboxes") }
    static func asking(_ on: Bool) -> String {
        on ? String(localized: "Let these sandboxes ask you for secrets") : SandboxRequestWords.stopIssuerReason
    }
}

/// Whether the iPhone shows Sentinel at all.
enum SentinelVisibility {
    /// Only an account that has a credential proxy, or an agent that starts
    /// sandboxes, sees it: everyone else's Agents and Settings stay as they
    /// were. Read from the agents the app already has, without asking the
    /// server again.
    static func shows(_ agents: [DevAgentInfo]) -> Bool {
        agents.contains { item in
            (item.agent.status == "active" || item.agent.status == "pending")
                && (item.agent.credentialProxy || item.role == .proxy || item.role == .sandboxIssuer)
        }
    }
}

@MainActor
final class SentinelModel: ObservableObject {
    /// The account's proxy, what it holds and its issuers.
    @Published private(set) var proxy: CredentialProxyInfo?
    @Published private(set) var proxyProblem: String?
    @Published private(set) var readingProxy = false
    /// The account's switch for sandboxes that ask for secrets.
    @Published private(set) var asking: SandboxSecretRequestsInfo?
    @Published private(set) var mcp: McpServersInfo?
    @Published private(set) var mcpProblem: String?
    /// The verified list of sandboxes, when it was read, and why the last
    /// read failed. A read that fails its checks drops the list.
    @Published private(set) var sandboxes: SandboxListInfo?
    @Published private(set) var sandboxesReadMs: Int64 = 0
    @Published private(set) var sandboxProblem: String?
    @Published private(set) var sandboxIntegrity: SandboxIntegrity?
    var readingSandboxes: Bool { sandboxRead != nil }
    /// Revocations waiting for the log to show them (ADR 0036 E3.3). They
    /// outlive a lock: a red one must not go away with the screen.
    @Published private(set) var revocationChecks: [RevocationCheck] = []
    @Published private(set) var sandboxNotice: SandboxNotice?
    /// Theft signals the person answered «Got it», until the app closes.
    @Published private(set) var seenThefts: Set<String> = []

    private weak var app: AppModel?
    private let engine: (any SentinelEngine)?
    private let confirm: (@MainActor (String) async -> Bool)?
    /// Moves when everything is forgotten: an answer that comes back after
    /// it shows nothing.
    private var epoch = 0
    /// The sandbox read in flight, which every screen shares, and the
    /// reads started and finished, in order: one numbered after a
    /// revocation's answer can tell whether the server logged it.
    @Published private var sandboxRead: Task<Void, Never>?
    private var sandboxReadsStarted = 0
    private var sandboxReadsDone = 0
    private var sandboxesReadAt = Date.distantPast
    private var proxyReads = 0
    private var proxyReadAt = Date.distantPast
    /// How old the proxy may be when a screen opens, in seconds.
    static let proxyAge: TimeInterval = 300
    /// The same for the list of sandboxes, as on the Mac.
    static let sandboxAge: TimeInterval = 30

    /// `engine` and `confirm` replace the app's core and Face ID, for the
    /// tests and the sample screens.
    init(app: AppModel? = nil, engine: (any SentinelEngine)? = nil, confirm: (@MainActor (String) async -> Bool)? = nil) {
        self.app = app
        self.engine = engine
        self.confirm = confirm
    }

    nonisolated static var now: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// Locked: nothing of it stays on screen, but what the server didn't
    /// register does. Signed out: nothing stays.
    func forget(signedOut: Bool = false) {
        epoch += 1
        proxy = nil
        proxyProblem = nil
        readingProxy = false
        asking = nil
        mcp = nil
        mcpProblem = nil
        sandboxes = nil
        sandboxProblem = nil
        sandboxIntegrity = nil
        sandboxNotice = nil
        sandboxRead = nil
        sandboxReadsDone = sandboxReadsStarted
        sandboxesReadAt = .distantPast
        if signedOut {
            revocationChecks = []
            seenThefts = []
        }
    }

    private func run<T: Sendable>(_ body: @escaping @Sendable (any SentinelEngine) throws -> T) async throws -> T {
        do {
            if let engine { return try await EngineQueue.run(priority: .userInitiated) { try body(engine) } }
            guard let service = app?.service else { throw KlavError.Locked }
            return try await service.run { core, _ in try body(core) }
        } catch KlavError.Locked {
            app?.lock()
            throw KlavError.Locked
        }
    }

    /// Face ID first, always: nothing that signs a grant runs without it.
    private func signed<T: Sendable>(_ reason: String,
                                     _ body: @escaping @Sendable (any SentinelEngine) throws -> T) async throws -> T {
        let confirmed: Bool
        if let confirm { confirmed = await confirm(reason) } else { confirmed = await app?.confirmPresence(reason) ?? false }
        guard confirmed else { throw RequestError.notConfirmed }
        return try await run(body)
    }

    private func say(toast text: String) { app?.show(Toast(text: text, seconds: 5)) }

    // MARK: The proxy, its credentials and its issuers

    /// Reads the proxy, unless it was read less than `maxAge` seconds ago.
    /// Klav Cloud's is attested again with each read, so a screen that
    /// opens takes a recent one; a change and a pull read it now. The last
    /// read started wins: one from before a change never lands after it.
    func loadProxy(maxAge: TimeInterval = 0) async {
        if maxAge > 0, readingProxy || (proxy != nil && Date().timeIntervalSince(proxyReadAt) < maxAge) { return }
        let epoch = epoch
        proxyReads += 1
        let number = proxyReads
        var current: Bool { epoch == self.epoch && number == proxyReads }
        readingProxy = true
        defer { if current { readingProxy = false } }
        do {
            let read = try await run { try $0.credentialProxy() }
            guard current else { return }
            proxy = read
            proxyProblem = nil
            proxyReadAt = Date()
        } catch {
            guard current else { return }
            proxyProblem = describe(error)
        }
    }

    /// Whether sandboxes may ask at all on this server.
    func loadAsking() async {
        let epoch = epoch
        let read = try? await run { try $0.sandboxSecretRequests() }
        guard epoch == self.epoch, let read else { return }
        asking = read
    }

    func items() async throws -> [ItemInfo] {
        try await run { try $0.items(query: ItemQuery()) }
    }

    func previewGrant(itemId: String, spec: ProxyGrantSpecInput) async throws -> ProxyGrantPreviewInfo {
        try await run { try $0.proxyGrantPreview(itemId: itemId, spec: spec) }
    }

    /// Shares what the preview showed, with the same spec: refused if the
    /// grant, the item or a pending proxy's words changed since.
    func grant(_ preview: ProxyGrantPreviewInfo, spec: ProxyGrantSpecInput,
               everyDeviceUpdated: Bool) async throws -> ProxyGrantReportInfo {
        let item = preview.itemId, version = preview.baseVersion
        let words = preview.first ? preview.pairingWords : nil
        let report = try await signed(spec.mcp == nil ? SentinelReason.allow : SentinelReason.addMcp) {
            try $0.proxyGrant(itemId: item, spec: spec, baseVersion: version, shownWords: words,
                              everyDeviceUpdated: everyDeviceUpdated)
        }
        if report.complete {
            let name = AgentText.line(spec.mcp == nil ? preview.title : spec.profile, max: 64)
            say(toast: spec.mcp == nil ? String(localized: "Allowed “\(name)” in Sentinel.")
                                       : String(localized: "Added the MCP server \(name)."))
        }
        await reload(mcp: spec.mcp != nil)
        return report
    }

    /// Takes a credential, or a remote MCP server, back.
    func revoke(_ row: ProxyCredentialRowInfo, mcp: Bool = false) async throws -> ProxyGrantReportInfo {
        let item = row.itemId, name = RevokeCredentialWords.name(row)
        let report = try await signed(mcp ? SentinelReason.removeMcp : SentinelReason.revoke) {
            try $0.proxyRevoke(itemId: item)
        }
        if report.complete { say(toast: String(localized: "Revoked “\(name)” from Sentinel.")) }
        await reload(mcp: mcp || self.mcp != nil)
        return report
    }

    func previewProfiles(of agentId: String, _ profiles: [String]) async throws -> ProxyIssuerPreviewInfo {
        try await run { try $0.proxyIssuerProfilesPreview(agent: agentId, profiles: profiles) }
    }

    /// Signs the profiles the preview showed. Its limits, its address and
    /// whether it may ask stay as they are.
    func setProfiles(_ preview: ProxyIssuerPreviewInfo) async throws -> ProxyIssuerReportInfo {
        let agent = preview.issuerId, profiles = preview.profiles, version = preview.proxyBaseVersion
        let report = try await signed(SentinelReason.issuerProfiles) {
            try $0.setProxyIssuerProfiles(agent: agent, profiles: profiles, proxyBaseVersion: version)
        }
        if report.complete { say(toast: String(localized: "Changed. New sandboxes get these profiles.")) }
        await reload()
        return report
    }

    /// Lets an issuer's sandboxes ask the person for a secret, or stops them.
    func setAsking(_ row: ProxyIssuerRowInfo, on: Bool, everyDeviceUpdated: Bool) async throws -> ProxyIssuerReportInfo {
        let agent = row.agentId, name = SandboxIssuerWords.name(row)
        let report = try await signed(SentinelReason.asking(on)) {
            try $0.setProxyIssuerSecretRequests(agent: agent, on: on, everyDeviceUpdated: everyDeviceUpdated)
        }
        if report.complete {
            say(toast: on ? String(localized: "\(name)’s sandboxes can ask you for secrets now.")
                          : String(localized: "\(name)’s sandboxes can no longer ask you for secrets."))
        }
        await reload()
        await loadAsking()
        return report
    }

    func previewIssuer(agentId: String, spec: ProxyIssuerSpecInput) async throws -> ProxyIssuerPreviewInfo {
        try await run { try $0.proxyIssuerPreview(agent: agentId, spec: spec) }
    }

    /// Lets the agent of the preview start sandboxes, as it showed it.
    func addIssuer(_ preview: ProxyIssuerPreviewInfo, spec: ProxyIssuerSpecInput,
                   everyDeviceUpdated: Bool) async throws -> ProxyIssuerReportInfo {
        let words = preview.pending ? preview.pairingWords : nil
        let issuer = preview.issuerId, proxy = preview.proxyId
        let versions = (proxy: preview.proxyBaseVersion, issuer: preview.issuerBaseVersion)
        let report = try await signed(SentinelReason.issuerAdd) {
            try $0.proxyIssuerAdd(agent: issuer, spec: spec, proxyBaseVersion: versions.proxy,
                                  issuerBaseVersion: versions.issuer, shownIssuer: issuer, shownProxy: proxy,
                                  everyDeviceUpdated: everyDeviceUpdated, shownWords: words)
        }
        if report.complete {
            say(toast: String(localized: "\(AgentText.line(preview.issuer, max: 40)) can start sandboxes now."))
        }
        await reload()
        await app?.loadRequests()
        return report
    }

    func removeIssuer(_ row: ProxyIssuerRowInfo) async throws -> ProxyIssuerReportInfo {
        let agent = row.agentId, name = SandboxIssuerWords.name(row)
        let report = try await signed(SentinelReason.issuerRemove) { try $0.proxyIssuerRemove(agent: agent) }
        if report.complete { say(toast: String(localized: "\(name) can no longer start sandboxes.")) }
        await reload()
        await loadSandboxes()
        await app?.loadRequests()
        return report
    }

    /// After a change: what the proxy holds, read from the server.
    private func reload(mcp: Bool = false) async {
        await loadProxy()
        if mcp { await loadMcp() }
    }

    // MARK: MCP servers

    func loadMcp() async {
        let epoch = epoch
        do {
            let read = try await run { try $0.mcpServers() }
            guard epoch == self.epoch else { return }
            mcp = read
            mcpProblem = nil
        } catch {
            guard epoch == self.epoch else { return }
            mcpProblem = describe(error)
        }
    }

    /// Nothing turns the gateway off again, so the screen says it first.
    func turnGatewayOn(everyDeviceUpdated: Bool) async throws {
        _ = try await signed(SentinelReason.gateway) { try $0.turnMcpGatewayOn(everyDeviceUpdated: everyDeviceUpdated) }
        say(toast: String(localized: "The MCP gateway is on."))
        await loadMcp()
    }

    // MARK: Sandboxes

    /// The list as the screen reads it; nil before the first read and after
    /// one that failed its checks.
    func board(now: Int64) -> SandboxBoard? {
        sandboxes.map {
            SandboxBoard(list: $0, now: now, readMs: sandboxesReadMs, everyonePaused: app?.everyonePaused != nil,
                         seenThefts: seenThefts, stale: sandboxProblem != nil)
        }
    }

    /// Revocations a read after the answer didn't find in the log.
    var unregistered: [RevocationCheck] { revocationChecks.filter(\.missed) }

    /// Something about the sandboxes can't wait.
    var needsYou: Bool {
        sandboxIntegrity != nil || !unregistered.isEmpty || !(board(now: Self.now)?.thefts.isEmpty ?? true)
            || sandboxes?.security != nil || sandboxes?.proxy?.noSigns == .rollback
    }

    /// Reads the list, unless it was read less than `maxAge` seconds ago.
    /// Each read syncs and verifies the whole log, and the first one on an
    /// iPhone downloads it, so the screens share the one in flight.
    ///
    /// With `maxAge` 0 the caller needs a read that starts now: if one is
    /// running (it may have the list from before a revocation), it waits
    /// for it and reads again, as on the Mac.
    func loadSandboxes(maxAge: TimeInterval = 0) async {
        let epoch = epoch, wanted = sandboxReadsStarted + 1
        while epoch == self.epoch, sandboxReadsDone < wanted {
            if let running = sandboxRead {
                await running.value
                if maxAge > 0 { return }
                continue
            }
            if maxAge > 0, Date().timeIntervalSince(sandboxesReadAt) < maxAge { return }
            sandboxReadsStarted += 1
            let number = sandboxReadsStarted
            let read = Task { @MainActor in
                await self.readSandboxes(number: number, epoch: epoch)
                // Locked meanwhile: the read in flight may be another one.
                guard epoch == self.epoch else { return }
                self.sandboxReadsDone = number
                self.sandboxRead = nil
            }
            sandboxRead = read
            await read.value
            return
        }
    }

    /// One read. A plain failure keeps the last list and says why; one that
    /// failed its checks drops it, so nothing old reads as current.
    private func readSandboxes(number: Int, epoch: Int) async {
        let started = Self.now
        do {
            let answer = try await run { try $0.sandboxListChecked(allProxies: false) }
            guard epoch == self.epoch else { return }
            switch answer {
            case .listed(let list): show(list, started: started, read: number)
            case .refused(let check, let message): drop(SandboxWords.integrity(check, message: message))
            }
            sandboxesReadAt = Date()
        } catch {
            guard epoch == self.epoch else { return }
            if let integrity = SandboxWords.integrity(error) { drop(integrity) } else { sandboxProblem = describe(error) }
        }
    }

    private func show(_ list: SandboxListInfo, started: Int64, read: Int) {
        if let notice = sandboxNotice, notice.fingerprint != SandboxNotice.fingerprint(list) { sandboxNotice = nil }
        sandboxes = list
        sandboxesReadMs = started
        sandboxProblem = nil
        sandboxIntegrity = nil
        revocationChecks = revocationChecks.judged(by: list, read: read)
        seenThefts.formIntersection(list.sandboxes.filter(SandboxBoard.isTheft).map(\.sandboxId))
    }

    private func drop(_ integrity: SandboxIntegrity) {
        sandboxes = nil
        sandboxProblem = nil
        sandboxNotice = nil
        sandboxIntegrity = integrity
    }

    /// «Revoke»: signed with the account and without Face ID, since it only
    /// takes access away (ADR 0036 E2.3).
    func revokeSandbox(proxyId: String, sandboxId: String, label: String) async throws {
        sandboxNotice = nil
        let outcome = try await run { try $0.revokeSandbox(proxyId: proxyId, sandboxId: sandboxId) }
        await revoked(outcome, proxyId: proxyId, label: label)
    }

    /// «Revoke all»: every sandbox of the proxy issued so far.
    func revokeAll(proxyId: String) async throws {
        sandboxNotice = nil
        let outcome = try await run { try $0.revokeAllSandboxes(proxyId: proxyId) }
        await revoked(outcome, proxyId: proxyId, label: "")
    }

    /// «Revoke again» on one the log didn't show: it stays red until a read
    /// shows the new one.
    func revokeAgain(_ check: RevocationCheck) async throws {
        if check.scope == RevocationCheck.all {
            try await revokeAll(proxyId: check.proxyId)
        } else {
            try await revokeSandbox(proxyId: check.proxyId, sandboxId: check.scope, label: check.label)
        }
    }

    private func revoked(_ outcome: SandboxRevokeInfo, proxyId: String, label: String) async {
        let check = revocationChecks.expect(outcome, proxyId: proxyId, label: label, afterRead: sandboxReadsStarted)
        await loadSandboxes()
        say(SandboxWords.revoked(outcome), about: check)
    }

    /// The answer, kept until the list it speaks of changes; about a
    /// revocation, it goes once that one turns red.
    func say(_ text: String, error: Bool = false, about check: RevocationCheck? = nil) {
        sandboxNotice = SandboxNotice(text: text, error: error, check: check?.id,
                                      fingerprint: sandboxes.map(SandboxNotice.fingerprint) ?? [])
    }

    var shownNotice: SandboxNotice? {
        guard let notice = sandboxNotice else { return nil }
        if let id = notice.check, unregistered.contains(where: { $0.id == id }) { return nil }
        return notice
    }

    /// «Got it» on a theft signal: the row moves to those that ended.
    func gotIt(theft id: String) {
        sandboxNotice = nil
        seenThefts.insert(id)
    }
}

// MARK: - Issuers to add

/// The agents that can become a sandbox issuer of the account's proxy, as
/// the Mac offers them: waiting or active, not a proxy, not an issuer of
/// this proxy yet, and not paused. An issuer a reset left without a proxy
/// counts too (ADR 0051 Q5).
enum IssuerCandidates {
    static func list(_ agents: [DevAgentInfo], proxy: CredentialProxyInfo?, now: Int64) -> [DevAgentInfo] {
        let listed = Set(proxy?.issuers.map(\.agentId) ?? [])
        return agents.filter { item in
            let agent = item.agent
            guard agent.status == "active" || (agent.status == "pending" && agent.expiresAt > now) else { return false }
            guard !agent.credentialProxy, item.role != .proxy, agent.id != proxy?.agentId,
                  !listed.contains(agent.id), item.paused == nil, item.itemCount == 0 else { return false }
            return item.role == .standard || (item.proxyHost == nil && item.targetProxyName == nil)
        }.sorted { a, b in
            // Waiting first: it is the one just registered.
            (a.agent.status != "pending" ? 1 : 0, a.agent.name.lowercased(), a.agent.id)
                < (b.agent.status != "pending" ? 1 : 0, b.agent.name.lowercased(), b.agent.id)
        }
    }
}
