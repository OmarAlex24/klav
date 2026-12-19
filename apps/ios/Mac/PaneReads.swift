import Foundation

/// The reads the panes keep on `MacModel` (docs/macos.md §14), so a pane
/// that opens again paints what it read last at once, and reads again
/// underneath only once that is older than `maxAge` or a change made it
/// stale. Each keeps names, hosts, states and counts, never a value of
/// the vault; locking and signing out forget them all
/// (`forgetPaneCaches`), and nothing of them is written to disk.
///
/// `proxy_status`, in `klavd`, checks Klav Cloud's signed manifest and a
/// fresh attestation whenever the account uses Klav Cloud Sentinel (the
/// enclave limits attestations). `.credentialProxy` and `.mcpServers` are
/// built from it, so each of their reads costs one; `.activity` reads it
/// only to name the MCP calls on its page.
enum PaneRead: Hashable, CaseIterable {
    /// Agents › Agents: `dev_agents` and what is left of revocations.
    case agents
    /// Sentinel › MCP servers and the map: `mcp_servers`, from the
    /// proxy's status.
    case mcpServers
    /// Agents › Connect apps and the map: `klav client list` and `klav
    /// skill status`, from the bundle's `klav`.
    case clients
    /// Activity's first page with no filter, and the chain's state. With
    /// MCP calls on it, naming them reads the proxy's status too.
    case activity
    /// Vault health's report and the breach check's setting.
    case health
    /// The account's credential proxy and Klav Cloud's row, from the
    /// proxy's status.
    case credentialProxy

    /// How long a read stands before a pane that opens reads it again.
    var maxAge: TimeInterval {
        switch self {
        case .agents, .activity: return 20
        case .clients, .health: return 60
        case .mcpServers, .credentialProxy: return 90
        }
    }

    /// What a change made in this app (`changed()`), or a new revision (a
    /// change from the CLI or another device), may have moved: stale at
    /// once.
    static let afterChange: Set<PaneRead> = [.agents, .activity, .health]

    /// The reads built from the proxy's status. Neither a change here nor a
    /// new revision makes them stale at once: the actions that change the
    /// proxy and a change in the account's agents do, and a new revision
    /// does once their age is up (`revisionMoved`).
    static let proxyStatus: Set<PaneRead> = [.credentialProxy, .mcpServers]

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

    /// When the last read to settle started: another value means another
    /// read settled.
    var settledAt: Date? { settled?.at }

    /// Current, and it landed: what is shown is that read's answer.
    var landed: Bool { settled.map { $0.mark == mark && !$0.failed } ?? false }

    /// Current and younger than `maxAge`; a failure counts for
    /// `PaneRead.retryAfterFailure` at most.
    func isFresh(maxAge: TimeInterval, now: Date = Date()) -> Bool {
        freshFor(maxAge: maxAge, now: now) != nil
    }

    /// How much longer it is fresh; nil when it isn't.
    func freshFor(maxAge: TimeInterval, now: Date = Date()) -> TimeInterval? {
        guard let settled, settled.mark == mark else { return nil }
        let window = settled.failed ? min(maxAge, PaneRead.retryAfterFailure) : maxAge
        let left = window - now.timeIntervalSince(settled.at)
        return left > 0 ? left : nil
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
}

/// Why a pane's own action failed: shown until a read of that pane that
/// started after it lands, as the pane's next load cleared it before.
struct ActionProblem {
    private(set) var text: String?
    private var at = Date.distantPast

    mutating func set(_ text: String?) {
        self.text = text
        at = Date()
    }

    mutating func clear<Value>(after cache: PaneCache<Value>) {
        guard text != nil, cache.landed, let read = cache.fetchedAt, read > at else { return }
        text = nil
    }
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
    /// No caller returns until the last read to settle started after the
    /// last invalidation, its own read included: another caller's
    /// invalidation while it read (two actions back to back) has it wait
    /// for, or start, one more. Nothing lands after locking, signing out or
    /// another account.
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
                let result = await EngineQueue.value(priority: priority) { Result { try fetch() } }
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
            // Invalidated while it read: that read doesn't answer for the
            // invalidation, and neither returns this caller.
            if self[keyPath: cache].current { return }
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
    /// again, which costs nothing while the read is fresh; an invalidation
    /// reads again; and so does forgetting them (the epoch), so a pane left
    /// on screen when locking failed reads again instead of waiting.
    func paneReadKey(_ read: PaneRead) -> String {
        "\(paneEpoch)|\(generation)|\(paneState(read).mark)"
    }

    /// A cache's mark, how much longer its read is fresh, and when the last
    /// read to settle started.
    func paneState(_ read: PaneRead) -> (mark: Int, freshFor: TimeInterval?, settledAt: Date?) {
        func state<Value>(_ cache: PaneCache<Value>) -> (mark: Int, freshFor: TimeInterval?, settledAt: Date?) {
            (mark: cache.mark, freshFor: cache.freshFor(maxAge: read.maxAge), settledAt: cache.settledAt)
        }
        switch read {
        case .agents: return state(agentsCache)
        case .mcpServers: return state(mcpServersCache)
        case .clients: return state(clientsCache)
        case .activity: return state(activityCache)
        case .health: return state(healthCache)
        case .credentialProxy: return state(credentialProxyCache)
        }
    }

    /// A new revision: something changed in the account, here, in the CLI
    /// or on another device. The reads `afterChange` names are stale at
    /// once, so the panes on screen read them again. The proxy's status
    /// (with Klav Cloud, an attestation) stays while it is fresh, then
    /// goes stale, so a pane left open never keeps one from before.
    func revisionMoved() {
        invalidate(PaneRead.afterChange)
        for read in PaneRead.proxyStatus { expireWhenOld(read) }
    }

    /// Makes `read` stale once its age is up, unless a read starts since.
    /// A read in flight may have started before the change: it lands (its
    /// attestation isn't thrown away) and then goes stale with its age,
    /// like any other, so revisions that keep coming never cost one more.
    private func expireWhenOld(_ read: PaneRead) {
        deferredExpiries.removeValue(forKey: read)?.cancel()
        let running = paneReads[read]?.task
        // Not fresh and nothing in flight: the generation that moved with
        // the revision already has the panes on screen read it again.
        guard running != nil || paneState(read).freshFor != nil else { return }
        let epoch = paneEpoch
        deferredExpiries[read] = Task(priority: .utility) { @MainActor [weak self] in
            _ = await running?.value
            guard let self, !Task.isCancelled, epoch == self.paneEpoch else { return }
            let since = self.paneState(read)
            guard let freshFor = since.freshFor else {
                // Stale already: the panes on screen read it again.
                self.deferredExpiries[read] = nil
                return
            }
            try? await Task.sleep(for: .seconds(freshFor))
            guard !Task.isCancelled, epoch == self.paneEpoch else { return }
            self.deferredExpiries[read] = nil
            // A read in flight now, or one that settled since, started
            // after the change: it answers for it.
            let now = self.paneState(read)
            guard self.paneReads[read] == nil, now.mark == since.mark, now.settledAt == since.settledAt else { return }
            self.invalidate([read])
        }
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
    /// that changed the account's proxy, and «Check again». The MCP servers
    /// come from the same status: the pane on screen reads them again.
    func loadCloudProxy() async {
        invalidate([.mcpServers])
        await loadCredentialProxy(force: true)
    }

    // MARK: After unlocking

    /// How long after the vault's list lands the prefetch starts: the
    /// window paints first, and the requests go to `klavd` before it.
    static let prefetchDelay: Duration = .milliseconds(250)

    /// Right after an unlock settles, once the vault's list and the
    /// requests' list landed, reads quietly at low priority what Sentinel
    /// shows, so opening it paints at once: for an account that shows
    /// Agents or Sentinel at all (`prefetchesSentinel`), the account's
    /// proxy, the MCP servers and the sandboxes, together. With Klav Cloud
    /// Sentinel that is two attestations, the proxy's and the MCP servers'
    /// (both read the proxy's status). The requests' list already read the
    /// account's agents, so the Agents pane's own read (the same request,
    /// with labels and roles) waits for the pane, unless that list couldn't
    /// be read. Locking or signing out cancels it, and nothing it read lands
    /// after that.
    func prefetchAfterUnlock() {
        prefetch?.cancel()
        let epoch = paneEpoch, listRead = vaultListRead, requests = requestsRead
        prefetch = Task(priority: .utility) { @MainActor [weak self] in
            _ = await listRead?.value
            _ = await requests?.value
            try? await Task.sleep(for: MacModel.prefetchDelay)
            guard let self, !Task.isCancelled, epoch == self.paneEpoch, self.paneReadsAllowed else { return }
            if self.agentsFingerprint == nil { await self.loadAgents(priority: .utility) }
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

    /// The prefetch reads Sentinel's (the proxy's status, the verified
    /// log) only for an account with agents, or one that shows the Agents
    /// group anyway (ADR 0055 §3.1): a personal vault never asks for them
    /// until the person opens one.
    var prefetchesSentinel: Bool {
        if !(agentsCache.value?.agents.isEmpty ?? true) { return true }
        return sidebarDisclosure(developerMode: developerModeDefaults.bool(forKey: DeveloperMode.key)).agentsGroup
    }

    // MARK: Forgetting

    /// Something is kept that locking forgets.
    var holdsPaneReads: Bool {
        agentsCache.settledOnce || mcpServersCache.settledOnce || clientsCache.settledOnce
            || activityCache.settledOnce || healthCache.settledOnce || credentialProxyCache.settledOnce
            || credentialProxy != nil || cloudProxy != nil || !paneReads.isEmpty || prefetch != nil
            || !deferredExpiries.isEmpty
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
        for expiry in deferredExpiries.values { expiry.cancel() }
        deferredExpiries = [:]
        agentsCache = PaneCache()
        mcpServersCache = PaneCache()
        clientsCache = PaneCache()
        activityCache = PaneCache()
        healthCache = PaneCache()
        credentialProxyCache = PaneCache()
        cloudProxy = nil
        cloudProxyNotes = []
        cloudProxyProblem = nil
        cloudProxyBusyAction = nil
        agentsFingerprint = nil
        topologyReady = false
    }

    /// What the requests' list says of the agents, without what moves on
    /// every use: a change means the account's agents or its proxy changed
    /// (a registration, an approval, a revocation), so Agents and the
    /// proxy's status are stale.
    func noteAgents(_ agents: [AgentItem]) {
        // A list that lands after locking says nothing of the next unlock.
        guard paneReadsAllowed else { return }
        let fingerprint = agents.map { "\($0.id) \($0.status) \($0.credentialProxy) \($0.projects.joined(separator: ","))" }
            .sorted()
        if let known = agentsFingerprint, known != fingerprint {
            invalidate(PaneRead.proxyStatus.union([.agents]))
        }
        agentsFingerprint = fingerprint
    }
}
