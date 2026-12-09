import Foundation

/// The reads the panes keep on `MacModel` (docs/macos.md §14), so a pane
/// that opens again paints what it read last at once, and reads again
/// underneath only once that is older than `maxAge` or a change here made
/// it stale. Each keeps names, hosts, states and counts, never a value of
/// the vault; locking and signing out forget them all
/// (`forgetPaneCaches`), and nothing of them is written to disk.
enum PaneRead: Hashable, CaseIterable {
    /// Agents › Agents: `dev_agents` and what is left of revocations.
    case agents
    /// Sentinel › MCP servers and the map: `mcp_servers`.
    case mcpServers
    /// Agents › Connect apps and the map: `klav client list` and `klav
    /// skill status`, from the bundle's `klav`.
    case clients
    /// Activity's first page with no filter, and the chain's state.
    case activity
    /// Vault health's report and the breach check's setting.
    case health
    /// The account's credential proxy and Klav Cloud's row: each read asks
    /// the enclave for a fresh attestation, which it limits.
    case credentialProxy

    /// How long a read stands before a pane that opens reads it again.
    var maxAge: TimeInterval {
        switch self {
        case .agents, .activity: return 20
        case .mcpServers: return 30
        case .clients, .health: return 60
        case .credentialProxy: return 90
        }
    }

    /// What a change made in this app (`changed()`) may have moved. The
    /// account's proxy is not among them: the actions that change it say
    /// so themselves, so editing an item never asks for an attestation.
    static let afterChange: Set<PaneRead> = [.agents, .mcpServers, .activity, .health]

    /// A read that failed is tried again after this long at most.
    static let retryAfterFailure: TimeInterval = 5
}

/// One pane's read: the last answer that landed, when that read started,
/// why the last read failed (the answer stays), and a mark that moves with
/// each invalidation, so a read that started before it never counts as
/// current.
struct PaneCache<Value> {
    private struct Settled {
        let mark: Int
        let at: Date
        let failed: Bool
    }

    private(set) var value: Value?
    /// When the read on screen started; nil until one lands.
    private(set) var fetchedAt: Date?
    /// Why the last read failed, while `value` keeps the last answer.
    private(set) var problem: String?
    /// Moves with each invalidation. Panes key their reads on it, so a
    /// change made elsewhere reloads the pane on screen.
    private(set) var mark = 0
    private var settled: Settled?

    /// A read landed or failed at least once: the pane stops waiting.
    var settledOnce: Bool { settled != nil }

    /// The last read to settle started after the last invalidation.
    var current: Bool { settled?.mark == mark }

    /// Current and younger than `maxAge`; a failure counts for
    /// `PaneRead.retryAfterFailure` at most.
    func isFresh(maxAge: TimeInterval, now: Date = Date()) -> Bool {
        guard let settled, settled.mark == mark else { return false }
        let window = settled.failed ? min(maxAge, PaneRead.retryAfterFailure) : maxAge
        return now.timeIntervalSince(settled.at) < window
    }

    mutating func invalidate() { mark += 1 }

    /// A read's answer. One that started before the last invalidation shows
    /// only while there is nothing else to show. Whether it landed.
    @discardableResult
    mutating func land(_ value: Value, mark: Int, at: Date) -> Bool {
        settled = Settled(mark: mark, at: at, failed: false)
        guard mark == self.mark || self.value == nil else { return false }
        self.value = value
        fetchedAt = at
        problem = nil
        return true
    }

    /// A read failed: the last answer stays, with why.
    mutating func fail(_ problem: String?, mark: Int, at: Date) {
        settled = Settled(mark: mark, at: at, failed: true)
        if mark == self.mark { self.problem = problem }
    }

    /// What an action answered, without a read (and the tests).
    mutating func replace(_ value: Value?) { self.value = value }
}

/// Agents › Agents, as `klavd` listed them.
struct AgentsRead: Sendable {
    let agents: [DevAgentInfo]
    /// What is left of each revocation; empty when it can't be read.
    let revocations: [RevocationInfo]

    /// The agents, and what is left of their revocations. The second never
    /// fails the first: without it, the pages only say less (a `klavd` that
    /// could not answer, or an older one).
    static func read(_ engine: MacEngine) throws -> AgentsRead {
        let agents = try engine.devAgents()
        return AgentsRead(agents: agents, revocations: (try? engine.agentRevocations()) ?? [])
    }
}

/// Agents › Connect apps, from the bundle's `klav`.
struct ClientsRead: Sendable {
    let list: ClientList
    let skill: SkillStatus?
}

/// Activity's first page with no filter, newest first.
struct ActivityRead: Sendable {
    let lines: [LogEntryInfo]
    let status: AuditStatusInfo?
}

/// Vault health: the report, and whether the breach check is on.
struct HealthRead: Sendable {
    let report: VaultHealthInfo
    let breachCheck: Bool?
}

extension MacModel {
    // MARK: Reading

    /// Reads `read` into `cache` unless what it holds is current and
    /// younger than `maxAge`. Callers that come while a read runs wait for
    /// it instead of asking `klavd` again; one that started before an
    /// invalidation is waited for, then read again. `force` invalidates
    /// first: the caller needs a read that starts now (after a change).
    /// Nothing lands after locking, signing out or another account.
    func revalidate<Value: Sendable>(_ read: PaneRead, _ cache: ReferenceWritableKeyPath<MacModel, PaneCache<Value>>,
                                     maxAge: TimeInterval, force: Bool = false,
                                     priority: TaskPriority = .userInitiated,
                                     fetch: @escaping @Sendable () throws -> Value,
                                     landed: (@MainActor (Value) -> Void)? = nil,
                                     failed: (@MainActor (Error) -> Void)? = nil) async {
        if force { self[keyPath: cache].invalidate() }
        let epoch = paneEpoch
        while epoch == paneEpoch, paneReadsAllowed {
            if self[keyPath: cache].isFresh(maxAge: maxAge) { return }
            if let running = paneReads[read] {
                await running.task.value
                // That read started after the last invalidation: it is this
                // caller's answer too, landed or failed.
                if self[keyPath: cache].current { return }
                continue
            }
            let id = UUID(), mark = self[keyPath: cache].mark, started = Date()
            let task = Task { @MainActor [weak self] in
                let result = await Task.detached(priority: priority) { Result { try fetch() } }.value
                guard let self else { return }
                // Before the callers waiting on it resume: they see it done.
                defer { if self.paneReads[read]?.id == id { self.paneReads[read] = nil } }
                #if DEBUG
                if let hold = self.paneReadHolds.removeValue(forKey: read) { await hold() }
                #endif
                guard epoch == self.paneEpoch else { return }
                switch result {
                case .success(let value):
                    if self[keyPath: cache].land(value, mark: mark, at: started) { landed?(value) }
                case .failure(let error):
                    let locked = MacModel.isLocked(error)
                    self[keyPath: cache].fail(locked ? nil : describe(error), mark: mark, at: started)
                    if locked { self.refresh() } else if mark == self[keyPath: cache].mark { failed?(error) }
                }
            }
            paneReads[read] = (id: id, task: task)
            await task.value
            return
        }
    }

    /// Reads run unlocked, with an account that still exists, and not
    /// while this app is locking Klav.
    var paneReadsAllowed: Bool { phase == .unlocked && !accountDeleted && !lockAsked }

    nonisolated static func isLocked(_ error: Error) -> Bool {
        guard let error = error as? KlavError, case .Locked = error else { return false }
        return true
    }

    /// What a pane keys its read on (`.task(id:)`): a new generation asks
    /// again, which costs nothing while the read is fresh, and an
    /// invalidation reads again.
    func paneReadKey(_ read: PaneRead) -> String {
        let mark: Int
        switch read {
        case .agents: mark = agentsCache.mark
        case .mcpServers: mark = mcpServersCache.mark
        case .clients: mark = clientsCache.mark
        case .activity: mark = activityCache.mark
        case .health: mark = healthCache.mark
        case .credentialProxy: mark = credentialProxyCache.mark
        }
        return "\(generation)|\(mark)"
    }

    /// A change here may have moved these: the panes that show them read
    /// again (they key their reads on each cache's mark), and keep showing
    /// what they had meanwhile.
    func invalidate(_ reads: Set<PaneRead>) {
        for read in reads {
            switch read {
            case .agents: agentsCache.invalidate()
            case .mcpServers: mcpServersCache.invalidate()
            case .clients: clientsCache.invalidate()
            case .activity: activityCache.invalidate()
            case .health: healthCache.invalidate()
            case .credentialProxy: credentialProxyCache.invalidate()
            }
        }
    }

    // MARK: Each pane's read

    func loadAgents(maxAge: TimeInterval = PaneRead.agents.maxAge, force: Bool = false,
                    priority: TaskPriority = .userInitiated) async {
        let engine = engine
        await revalidate(.agents, \.agentsCache, maxAge: maxAge, force: force, priority: priority) {
            try AgentsRead.read(engine)
        }
    }

    func loadMcpServers(maxAge: TimeInterval = PaneRead.mcpServers.maxAge, force: Bool = false,
                        priority: TaskPriority = .userInitiated) async {
        let engine = engine
        await revalidate(.mcpServers, \.mcpServersCache, maxAge: maxAge, force: force, priority: priority) {
            try engine.mcpServers()
        }
    }

    /// `klav client list` and `klav skill status`: what changed outside
    /// Klav in a client or a copy of the skill (T131, T132) follows each
    /// read.
    func loadClients(_ tools: ClientTools, maxAge: TimeInterval = PaneRead.clients.maxAge,
                     force: Bool = false) async {
        guard tools.available else { return }
        await revalidate(.clients, \.clientsCache, maxAge: maxAge, force: force) {
            ClientsRead(list: try tools.clientList(), skill: try? tools.skillStatus())
        } landed: { [weak self] read in
            self?.setClientWarnings(clients: read.list.clients, skill: read.skill)
        }
    }

    /// Activity's first page with no filter, and the chain's state.
    func loadActivity(maxAge: TimeInterval = PaneRead.activity.maxAge, force: Bool = false) async {
        let engine = engine
        let filter = LogFilterInput.all(limit: ActivityPane.pageSize)
        await revalidate(.activity, \.activityCache, maxAge: maxAge, force: force) {
            ActivityRead(lines: try engine.auditLog(filter: filter), status: try? engine.auditStatus())
        }
    }

    func loadHealth(maxAge: TimeInterval = PaneRead.health.maxAge, force: Bool = false) async {
        let engine = engine
        await revalidate(.health, \.healthCache, maxAge: maxAge, force: force) {
            let settings = try? engine.healthSettings()
            return HealthRead(report: try engine.vaultHealth(), breachCheck: settings?.breachCheck)
        }
    }

    /// The account's credential proxy and Klav Cloud's row, in one read:
    /// `klavd` checks the manifest and a fresh attestation (the enclave
    /// limits attestations per address), so it takes a moment. Sandboxes,
    /// Credentials, Setup, the map and an item's «Sentinel» row all ask
    /// here, and one read answers them all while it is younger than
    /// `maxAge`. `ifMissing`: only while nothing was read.
    func loadCredentialProxy(ifMissing: Bool = false, maxAge: TimeInterval = PaneRead.credentialProxy.maxAge,
                             force: Bool = false, priority: TaskPriority = .userInitiated) async {
        if ifMissing, credentialProxy != nil { return }
        let engine = engine
        await revalidate(.credentialProxy, \.credentialProxyCache, maxAge: maxAge, force: force, priority: priority) {
            try engine.credentialProxy()
        } landed: { [weak self] info in
            self?.cloudProxy = info.hosted
            self?.cloudProxyProblem = nil
        } failed: { [weak self] error in
            self?.cloudProxyProblem = describe(error)
        }
    }

    /// `loadCredentialProxy` with a read that starts now: after an action
    /// that changed the account's proxy, and «Check again».
    func loadCloudProxy() async {
        await loadCredentialProxy(force: true)
    }

    // MARK: After unlocking

    /// How long after the vault's list lands the prefetch starts: the
    /// window paints first, and the requests go to `klavd` before it.
    static let prefetchDelay: Duration = .milliseconds(250)

    /// Right after an unlock settles and the vault's list landed, reads
    /// quietly at low priority what the Agents and Sentinel panes show, so
    /// opening one paints at once: the agents, then, for an account that
    /// shows Agents or Sentinel at all (`prefetchesSentinel`), the
    /// account's proxy with Klav Cloud's attestation, the MCP servers and
    /// the sandboxes, together. Locking or signing out cancels it, and
    /// nothing it read lands after that.
    func prefetchAfterUnlock() {
        prefetch?.cancel()
        let epoch = paneEpoch, listRead = vaultListRead
        prefetch = Task { @MainActor [weak self] in
            _ = await listRead?.value
            try? await Task.sleep(for: MacModel.prefetchDelay)
            guard let self, !Task.isCancelled, epoch == self.paneEpoch, self.paneReadsAllowed else { return }
            await self.loadAgents(priority: .utility)
            #if DEBUG
            if let hold = self.prefetchHold {
                self.prefetchHold = nil
                await hold()
            }
            #endif
            guard !Task.isCancelled, epoch == self.paneEpoch, self.paneReadsAllowed,
                  self.prefetchesSentinel else { return }
            await withTaskGroup(of: Void.self) { group in
                group.addTask { await self.loadCredentialProxy(priority: .utility) }
                group.addTask { await self.loadMcpServers(priority: .utility) }
                group.addTask { await self.loadSandboxes(maxAge: 30) }
            }
        }
    }

    /// The prefetch reads Sentinel's (an attestation, the verified log)
    /// only for an account with agents, or one that shows the Agents group
    /// anyway (ADR 0055 §3.1): a personal vault never asks for them until
    /// the person opens one.
    var prefetchesSentinel: Bool {
        if !(agentsCache.value?.agents.isEmpty ?? true) { return true }
        return sidebarDisclosure(developerMode: UserDefaults.standard.bool(forKey: DeveloperMode.key)).agentsGroup
    }

    // MARK: Forgetting

    /// Something is kept that locking forgets.
    var holdsPaneReads: Bool {
        agentsCache.settledOnce || mcpServersCache.settledOnce || clientsCache.settledOnce
            || activityCache.settledOnce || healthCache.settledOnce || credentialProxyCache.settledOnce
            || credentialProxy != nil || cloudProxy != nil || !paneReads.isEmpty || prefetch != nil
    }

    /// Locked, signed out or the account deleted: every pane's read goes,
    /// the prefetch and the reads in flight stop, and nothing they read
    /// lands after. The sandboxes' list is not among them: the menu bar
    /// shows its theft signals also while locked (ADR 0036 E4), and only
    /// signing out forgets it.
    func forgetPaneCaches() {
        paneEpoch += 1
        prefetch?.cancel()
        prefetch = nil
        for read in paneReads.values { read.task.cancel() }
        paneReads = [:]
        agentsCache = PaneCache()
        mcpServersCache = PaneCache()
        clientsCache = PaneCache()
        activityCache = PaneCache()
        healthCache = PaneCache()
        credentialProxyCache = PaneCache()
        cloudProxy = nil
        cloudProxyNotes = []
        cloudProxyProblem = nil
        agentsFingerprint = nil
        topologyReady = false
    }

    /// What the requests' list says of the agents, without what moves on
    /// every use: a change means the account's agents or its proxy changed
    /// (a registration, an approval, a revocation), so Agents and the
    /// proxy's read are stale.
    func noteAgents(_ agents: [AgentItem]) {
        // A list that lands after locking says nothing of the next unlock.
        guard paneReadsAllowed else { return }
        let fingerprint = agents.map { "\($0.id) \($0.status) \($0.credentialProxy) \($0.projects.joined(separator: ","))" }
            .sorted()
        if let known = agentsFingerprint, known != fingerprint { invalidate([.agents, .credentialProxy]) }
        agentsFingerprint = fingerprint
    }
}
