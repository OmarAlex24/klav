import XCTest
@testable import Klav

/// The topology map (docs/macos.md §13): one graph for Development › Map
/// and the Map mode of › Sandboxes and › MCP servers, built from what the
/// panes read. Omar asked where the MCP servers, the credentials and the
/// proxies run; these check that the map answers it in every state, and
/// that it never shows anything secret.
final class TopologyMapTests: XCTestCase {
    private let now: Int64 = 1_800_000_000_000
    private let cloudAgent = "6f1c"
    private let localId = "4e0d9c1b-2a3f-4b5c-8d6e-7f8091a2b3c4"

    // MARK: Inputs

    private func board(_ list: SandboxListInfo, paused: Bool = false, stale: Bool = false) -> SandboxBoard {
        SandboxBoard(list: list, now: now, everyonePaused: paused, seenThefts: [], stale: stale)
    }

    private func board(_ scenario: String) -> SandboxBoard {
        board(SandboxSamples.list(scenario, now: now))
    }

    private func own(pending: Bool = false, credentials: [ProxyCredentialRowInfo]? = nil,
                     issuers: [ProxyIssuerRowInfo] = []) -> CredentialProxyInfo {
        CredentialProxyInfo(mode: .own, agentId: SandboxSamples.proxy, agentName: "proxy-fly", pending: pending,
                            canShare: true,
                            credentials: credentials ?? [SampleCredentialProxy.northflank, SampleCredentialProxy.maple],
                            issuers: issuers, hosted: SampleCloud.notUsed())
    }

    private func cloud(_ hosted: HostedProxyInfo, pending: Bool = false, canShare: Bool = true) -> CredentialProxyInfo {
        CredentialProxyInfo(mode: .klav, agentId: cloudAgent, agentName: "klav-cloud-proxy", pending: pending,
                            canShare: canShare, credentials: pending ? [] : [SampleCredentialProxy.northflank],
                            hosted: hosted)
    }

    private func localInfo(id: String, port: UInt16 = 8790, mcp: Bool = true) -> LocalProxyInfo {
        LocalProxyInfo(proxyId: id, port: port, localCalls: true, channel: true, mcpGateway: mcp,
                       mcpProfiles: ["maple"], sandboxes: [], unsentEnds: 0)
    }

    private func row(_ id: String, _ label: String, proxy: String, issuer: String = SandboxSamples.t3code,
                     issuerName: String? = "t3code", profiles: [String] = ["northflank"],
                     status: SandboxStatusInfo = .active, connected: Bool? = true,
                     end: SandboxEndInfo? = nil) -> SandboxInfo {
        SandboxSamples.row(id, label, proxy: proxy, issuer: issuer, issuerName: issuerName, profiles: profiles,
                           issued: now - 60_000, expires: now + 3_600_000, claimed: now - 50_000, status: status,
                           end: end, ended: end == nil ? nil : now - 1_000, connected: connected,
                           seen: connected == true ? now - 1_000 : nil)
    }

    private func list(proxy: String?, _ rows: [SandboxInfo], noSigns: ProxyNoSigns? = nil) -> SandboxListInfo {
        SandboxListInfo(proxy: proxy.map {
                            SandboxProxyInfo(agentId: $0, name: $0 == cloudAgent ? "klav-cloud-proxy" : "proxy-fly",
                                             paused: false, heartbeatSentMs: now - 60_000, heartbeatAgeMs: 60_000,
                                             quiet: false, noSigns: noSigns)
                        },
                        sandboxes: rows, verifiedEvents: 10, warnings: [], marksUnreadable: false, security: nil)
    }

    private var maple: McpServerInfo {
        McpServerInfo(profile: "maple", itemId: "i-maple", title: "Maple", upstream: "https://api.maple.dev",
                      endpoint: "/mcp", localUrl: "http://127.0.0.1:8790/maple/mcp",
                      toolsAllow: ["get_*", "list_*", "query_*", "search_*", "find_*", "inspect_*"],
                      toolsAsk: ["create_*", "update_*", "delete_*", "manage_*"],
                      toolsDeny: ["create_api_key", "update_role"], clients: ["claude-code", "codex"])
    }

    private var cloudflare: McpServerInfo {
        McpServerInfo(profile: "cloudflare", itemId: "i-cf", title: "Cloudflare", upstream: "https://mcp.cloudflare.com",
                      endpoint: "/mcp", localUrl: "http://127.0.0.1:8790/cloudflare/mcp",
                      toolsAllow: ["list_*", "get_*"], toolsAsk: ["purge_*"], toolsDeny: [], clients: [])
    }

    private func mcp(on: Bool?, servers: [McpServerInfo]? = nil) -> McpServersInfo {
        let servers = servers ?? (on == true ? [maple, cloudflare] : [])
        return McpServersInfo(gatewayOn: on, needsUpdateWarning: false, proxy: nil, servers: servers,
                              localClients: on == true ? [McpLocalClientInfo(name: "claude-code", profiles: ["maple"]),
                                                          McpLocalClientInfo(name: "cursor", profiles: [])] : [],
                              problems: [])
    }

    private func running(_ info: LocalProxyInfo, account: String?, cloud: Bool = false) -> LocalProxyBoard {
        LocalProxyBoard(state: .running(info: info), accountProxy: account, cloud: cloud)
    }

    // MARK: Development › Map

    func testOverviewWithKlavCloudAttested() throws {
        let hosted = SampleCloud.verified(agent: cloudAgent, credentials: 1)
        let graph = TopologyBuilder.graph(.overview, TopologyInput(proxy: cloud(hosted), hosted: hosted))
        XCTAssertEqual(graph.columns.count, 3)
        let node = try XCTUnwrap(graph.node("proxy.cloud"))
        XCTAssertEqual(node.column, 1)
        XCTAssertEqual(node.status, .active)
        XCTAssertEqual(node.detail, "AWS Nitro Enclave · Attested")
        XCTAssertEqual(node.note, "1 credential")
        XCTAssertTrue(node.shares, "«+» opens «Allow credential…» on the account's proxy")
        XCTAssertEqual(node.opens, .proxies, "a proxy opens Sentinel › Setup")
        let wire = try XCTUnwrap(graph.edges.first { $0.from == "vault" && $0.to == "proxy.cloud" })
        XCTAssertEqual(wire.label, "Attested")
        XCTAssertEqual(wire.status, .active)
        XCTAssertEqual(graph.attention, 0)
        XCTAssertNil(graph.attentionLine)
    }

    func testKlavCloudSyncServerShowsTheZeroKnowledgeBoundary() throws {
        let hosted = SampleCloud.verified(agent: cloudAgent, credentials: 1)
        let input = TopologyInput(proxy: cloud(hosted), hosted: hosted, serverUrl: "https://api.klav.dev")
        let graph = TopologyBuilder.graph(.overview, input)
        XCTAssertEqual(graph.columns.first, "Vault & sync")
        let sync = try XCTUnwrap(graph.node("sync.server"))
        XCTAssertEqual(sync.column, 0)
        XCTAssertEqual(sync.title, "Klav Cloud Sync")
        XCTAssertEqual(sync.detail, "api.klav.dev")
        XCTAssertEqual(sync.note, "E2E encrypted · zero-knowledge")
        XCTAssertEqual(sync.status, .active)
        XCTAssertNotNil(sync.trustSummary)
        let wire = try XCTUnwrap(graph.edges.first { $0.from == "vault" && $0.to == "sync.server" })
        XCTAssertEqual(wire.label, "E2E encrypted")
        XCTAssertEqual(wire.status, .active)
    }

    func testSelfHostedSyncServerUsesItsHostAndStaysOptional() throws {
        let graph = TopologyBuilder.graph(.overview, TopologyInput(serverUrl: "https://sync.example.com"))
        let sync = try XCTUnwrap(graph.node("sync.server"))
        XCTAssertEqual(sync.title, "Sync server")
        XCTAssertEqual(sync.detail, "sync.example.com")
        XCTAssertEqual(sync.note, "E2E encrypted · zero-knowledge")
        XCTAssertNil(TopologyBuilder.graph(.overview, TopologyInput()).node("sync.server"),
                     "the map never invents a host")
    }

    func testOverviewWithKlavCloudPendingItsFirstCredential() throws {
        let hosted = SampleCloud.verified(agent: cloudAgent, credentials: 0)
        let graph = TopologyBuilder.graph(.overview, TopologyInput(proxy: cloud(hosted, pending: true), hosted: hosted))
        let node = try XCTUnwrap(graph.node("proxy.cloud"))
        XCTAssertEqual(node.status, .standby)
        XCTAssertEqual(node.detail, "Waiting for its first credential")
        XCTAssertTrue(node.shares, "the first credential is shared from the map too")
    }

    func testOverviewWithKlavCloudUnverifiedNeedsAttentionAndTakesNothing() throws {
        let hosted = SampleCloud.failing(.unverified, reason: "image_revoked")
        let graph = TopologyBuilder.graph(.overview, TopologyInput(proxy: cloud(hosted, canShare: false), hosted: hosted))
        let node = try XCTUnwrap(graph.node("proxy.cloud"))
        XCTAssertEqual(node.status, .attention)
        XCTAssertEqual(node.detail, "Couldn’t be verified")
        XCTAssertFalse(node.shares)
        XCTAssertNil(graph.edges.first { $0.to == "proxy.cloud" }?.label, "not «Attested»")
        XCTAssertEqual(graph.attentionLine, "1 needs attention")

        let lost = SampleCloud.failing(.lostKeys, reason: "lost_keys")
        XCTAssertEqual(TopologyBuilder.graph(.overview, TopologyInput(proxy: cloud(lost), hosted: lost))
            .node("proxy.cloud")?.status, .attention)
    }

    func testKlavCloudIsAnOfferOnlyWhenEntitled() throws {
        let offer = TopologyBuilder.graph(.overview, TopologyInput(proxy: own(), hosted: SampleCloud.notUsed()))
        let node = try XCTUnwrap(offer.node("proxy.cloud"))
        XCTAssertEqual(node.status, .offline)
        XCTAssertEqual(node.detail, "Not in use")
        XCTAssertFalse(node.shares)
        XCTAssertTrue(offer.summary.hasPrefix("1 proxy"), "the offer isn't counted: \(offer.summary)")

        let none = TopologyBuilder.graph(.overview, TopologyInput(proxy: own(), hosted: SampleCloud.notUsed(entitled: false)))
        XCTAssertNil(none.node("proxy.cloud"))
    }

    func testOverviewWithTheOwnProxyOnThisMac() throws {
        let b = board(list(proxy: SandboxSamples.proxy, [row("s1", "chat-1", proxy: SandboxSamples.proxy),
                                                         row("s2", "chat-2", proxy: SandboxSamples.proxy, status: .waiting,
                                                             connected: nil)]))
        let input = TopologyInput(proxy: own(), hosted: SampleCloud.notUsed(entitled: false), board: b,
                                  local: running(localInfo(id: SandboxSamples.proxy, port: 8791), account: SandboxSamples.proxy))
        let graph = TopologyBuilder.graph(.overview, input)
        let node = try XCTUnwrap(graph.node("proxy.own"))
        XCTAssertEqual(node.title, "proxy-fly")
        XCTAssertEqual(node.detail, "This Mac · port 8791")
        XCTAssertEqual(node.note, "2 credentials")
        XCTAssertTrue(node.shares)
        XCTAssertNil(graph.node("proxy.local"), "the own proxy on this Mac is one node, not two")
        let sandboxes = try XCTUnwrap(graph.node("sandboxes.proxy.own"))
        XCTAssertEqual(sandboxes.title, "2 live sandboxes")
        XCTAssertEqual(sandboxes.status, .active)
        XCTAssertEqual(graph.edges.first { $0.to == sandboxes.id }?.label, "TLS 1.3")
        XCTAssertEqual(graph.summary, "1 proxy, 2 live sandboxes")
    }

    func testOverviewLinksMcpServersClientsAndAgents() throws {
        let input = TopologyInput(proxy: own(), hosted: SampleCloud.notUsed(entitled: false),
                                  local: running(localInfo(id: SandboxSamples.proxy), account: SandboxSamples.proxy),
                                  mcp: mcp(on: true),
                                  clients: [TopologyClient(id: "claude-code", name: "Claude Code"),
                                            TopologyClient(id: "codex", name: "Codex")],
                                  agents: 3)
        let graph = TopologyBuilder.graph(.overview, input)
        XCTAssertEqual(graph.edges.first { $0.to == "mcp.maple" }?.from, "proxy.own")
        XCTAssertEqual(graph.edges.first { $0.to == "mcp.maple" }?.label, "MCP")
        XCTAssertEqual(graph.node("mcp.maple")?.note, "6 allow · 4 ask · 2 deny")
        XCTAssertEqual(graph.node("mcp.maple")?.detail, "api.maple.dev")
        XCTAssertEqual(graph.node("direct")?.column, 1)
        XCTAssertEqual(graph.edges.first { $0.to == "client.claude-code" }?.from, "direct")
        XCTAssertEqual(graph.node("client.claude-code")?.opens, .clients)
        XCTAssertEqual(graph.node("agents")?.title, "3 agents")
        XCTAssertEqual(graph.node("agents")?.opens, .agents)
        XCTAssertEqual(graph.summary, "1 proxy, 2 MCP servers, 2 clients")
    }

    func testAnEmptyAccountGetsAGuide() {
        let graph = TopologyBuilder.graph(.overview, TopologyInput(hosted: SampleCloud.notUsed()))
        XCTAssertEqual(graph.nodes.map(\.id), ["vault", "proxy.cloud"])
        XCTAssertEqual(graph.guide?.title, "Nothing uses your vault yet")
        XCTAssertEqual(graph.summary, "Nothing connected yet")
    }

    // MARK: Development › Sandboxes

    func testSandboxesFlowFromVaultToUpstream() throws {
        let b = board(list(proxy: SandboxSamples.proxy, [
            row("s1", "chat-1", proxy: SandboxSamples.proxy, profiles: ["northflank", "maple"]),
            row("s2", "lint", proxy: SandboxSamples.proxy, issuer: SandboxSamples.runner, issuerName: "boat-runner",
                profiles: ["railway"], status: .waiting, connected: nil),
        ]))
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b))
        XCTAssertEqual(graph.columns, ["Your vault", "Proxies", "Issuers", "Sandboxes", "Upstream APIs"])
        XCTAssertEqual(graph.node("proxy.own")?.note, "northflank, maple", "the profiles it holds")
        let issuer = try XCTUnwrap(graph.node("issuer.proxy.own.\(SandboxSamples.t3code)"))
        XCTAssertEqual(issuer.title, "t3code")
        XCTAssertEqual(graph.node("issuer.proxy.own.\(SandboxSamples.runner)")?.title, "boat-runner")
        XCTAssertEqual(graph.node("sandbox.s1")?.detail, "Connected")
        XCTAssertEqual(graph.node("sandbox.s1")?.status, .active)
        XCTAssertEqual(graph.node("sandbox.s2")?.detail, "Waiting to be claimed")
        XCTAssertEqual(graph.node("sandbox.s2")?.status, .standby)
        // Upstreams come from the proxy's profiles; one it doesn't hold
        // keeps its profile name.
        XCTAssertEqual(graph.node("upstream.api.northflank.com")?.title, "api.northflank.com")
        XCTAssertEqual(graph.node("upstream.api.maple.dev")?.detail, "API · maple")
        XCTAssertEqual(graph.node("upstream.railway")?.detail, "Profile railway")
        XCTAssertTrue(graph.edges.contains { $0.from == "sandbox.s1" && $0.to == "upstream.api.maple.dev" })
        XCTAssertEqual(graph.summary, "1 proxy, 2 issuers, 2 live sandboxes")
        XCTAssertNil(graph.guide)
    }

    /// Q5 (a): Klav Cloud serves the account's sandboxes while a proxy on
    /// this Mac serves its local agents. Each sandbox hangs from the proxy
    /// that holds it.
    func testKlavCloudAndThisMacsProxySideBySide() throws {
        let hosted = SampleCloud.verified(agent: cloudAgent, credentials: 1)
        let b = board(list(proxy: cloudAgent, [
            row("c1", "cloud-job", proxy: cloudAgent),
            row("l1", "mac-job", proxy: localId, issuer: SandboxSamples.writer, issuerName: "writer"),
        ]))
        let input = TopologyInput(proxy: cloud(hosted), hosted: hosted, board: b,
                                  local: running(localInfo(id: localId), account: cloudAgent, cloud: true))
        let graph = TopologyBuilder.graph(.sandboxes, input)
        XCTAssertNotNil(graph.node("proxy.cloud"))
        let local = try XCTUnwrap(graph.node("proxy.local"))
        XCTAssertEqual(local.note, "For this Mac’s local agents")
        XCTAssertNil(graph.node("proxy.own"), "the cloud agent isn't an own proxy")
        XCTAssertTrue(graph.node("proxy.cloud")?.shares == true)
        XCTAssertFalse(local.shares, "«Allow credential…» goes to the account's proxy only")
        XCTAssertTrue(graph.edges.contains { $0.from == "proxy.cloud" && $0.to == "issuer.proxy.cloud.\(SandboxSamples.t3code)" })
        XCTAssertTrue(graph.edges.contains { $0.from == "proxy.local" && $0.to == "issuer.proxy.local.\(SandboxSamples.writer)" })
        XCTAssertTrue(graph.edges.contains { $0.from == "issuer.proxy.cloud.\(SandboxSamples.t3code)" && $0.to == "sandbox.c1" })
        XCTAssertTrue(graph.edges.contains { $0.from == "issuer.proxy.local.\(SandboxSamples.writer)" && $0.to == "sandbox.l1" })
        XCTAssertEqual(graph.summary, "2 proxies, 2 issuers, 2 live sandboxes")

        // The overview splits them the same way.
        let overview = TopologyBuilder.graph(.overview, input)
        XCTAssertEqual(overview.node("sandboxes.proxy.cloud")?.title, "1 live sandbox")
        XCTAssertEqual(overview.node("sandboxes.proxy.local")?.title, "1 live sandbox")
    }

    func testATheftSignalIsRedOnTheMap() throws {
        let b = board(list(proxy: SandboxSamples.proxy, [
            row("t1", "chat-118", proxy: SandboxSamples.proxy, status: .ended, connected: nil, end: .theft),
            row("s1", "chat-1", proxy: SandboxSamples.proxy),
        ]))
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b))
        XCTAssertEqual(graph.node("sandbox.t1")?.status, .attention)
        XCTAssertEqual(graph.node("sandbox.t1")?.detail, "Theft signal")
        XCTAssertEqual(graph.attentionLine, "1 needs attention", "one signal counts once")
        XCTAssertEqual(graph.node("issuer.proxy.own.\(SandboxSamples.t3code)")?.status, .active,
                       "its issuer and API aren't red: only the sandbox is")
        XCTAssertEqual(graph.node("upstream.api.northflank.com")?.status, .active)
        let overview = TopologyBuilder.graph(.overview, TopologyInput(proxy: own(), board: b))
        XCTAssertEqual(overview.node("sandboxes.proxy.own")?.status, .attention)
        XCTAssertEqual(overview.node("sandboxes.proxy.own")?.note, "1 theft signal")
        XCTAssertEqual(overview.node("sandboxes.proxy.own")?.title, "1 live sandbox")
    }

    func testPausedStaleAndRollbackAreNeverInUse() throws {
        let rows = [row("s1", "chat-1", proxy: SandboxSamples.proxy)]
        let paused = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: board(list(proxy: SandboxSamples.proxy, rows), paused: true)))
        XCTAssertEqual(paused.node("proxy.own")?.status, .standby)
        XCTAssertEqual(paused.node("proxy.own")?.note, "Paused")
        XCTAssertEqual(paused.node("sandbox.s1")?.status, .standby)
        XCTAssertEqual(paused.node("vault")?.note, "Unlocked · agents paused")

        let stale = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: board(list(proxy: SandboxSamples.proxy, rows), stale: true)))
        XCTAssertEqual(stale.node("proxy.own")?.status, .standby)
        XCTAssertEqual(stale.node("sandbox.s1")?.status, .standby)

        let rollback = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: board(list(proxy: SandboxSamples.proxy, rows, noSigns: .rollback))))
        XCTAssertEqual(rollback.node("proxy.own")?.status, .attention)
        XCTAssertEqual(rollback.node("proxy.own")?.note, "Its heartbeat went back")
        XCTAssertEqual(rollback.edges.first { $0.to == "proxy.own" }?.status, .attention)
    }

    /// The security flag (an agent wrote the proxy setting): the rows are
    /// every proxy's and no proxy speaks for them, so nothing is «in use»,
    /// and a row of an earlier proxy hangs from its own node, never from
    /// the account's.
    func testTheSecurityFlagIsNeverDrawnAsHealthy() throws {
        let b = board("flagged")
        XCTAssertNotNil(b.security)
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b))
        XCTAssertEqual(graph.node("proxy.own")?.status, .attention)
        XCTAssertEqual(graph.node("proxy.own")?.note, "Security problem")
        XCTAssertFalse(graph.nodes.contains { $0.kind == .sandbox && $0.status == .active })
        let other = try XCTUnwrap(graph.node("proxy.other.\(SandboxSamples.oldProxy)"))
        XCTAssertEqual(other.title, "Another proxy")
        XCTAssertEqual(other.detail, "ID \(AgentText.idPrefix(SandboxSamples.oldProxy))")
        XCTAssertTrue(graph.edges.contains { $0.from == other.id && $0.to.hasPrefix("issuer.\(other.id).") })
        XCTAssertNil(graph.guide)
    }

    func testASandboxOfAnUnknownProxyIsNeverPutUnderKlavCloud() throws {
        let hosted = SampleCloud.verified(agent: cloudAgent, credentials: 1)
        let b = board(list(proxy: cloudAgent, [row("x1", "leftover", proxy: "0ld0ld00-aaaa-bbbb-cccc-dddddddddddd")]))
        let graph = TopologyBuilder.graph(.overview, TopologyInput(proxy: cloud(hosted), hosted: hosted, board: b))
        XCTAssertNil(graph.node("sandboxes.proxy.cloud"), "Klav Cloud serves none of them")
        XCTAssertNotNil(graph.node("proxy.other.0ld0ld00-aaaa-bbbb-cccc-dddddddddddd"))
        XCTAssertEqual(graph.node("sandboxes.proxy.other.0ld0ld00-aaaa-bbbb-cccc-dddddddddddd")?.title, "1 live sandbox")
    }

    func testWithoutAListTheMapNeverSaysNone() {
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own()))
        XCTAssertEqual(graph.summary, "1 proxy, no sandbox list")
        XCTAssertNil(graph.guide)
        let reading = TopologyBuilder.graph(.overview, TopologyInput(settled: false))
        XCTAssertNil(reading.guide, "nothing has answered yet")
        XCTAssertEqual(reading.summary, "Reading…")
    }

    func testOwnProxyWaitingForItsFirstCredential() {
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(pending: true, credentials: []),
                                                                    board: board("empty")))
        XCTAssertEqual(graph.node("proxy.own")?.status, .standby)
        XCTAssertEqual(graph.node("proxy.own")?.note, "Waiting for its first credential")
        XCTAssertEqual(graph.node("sandboxes.none")?.title, "No live sandboxes")
        XCTAssertEqual(graph.node("sandboxes.none")?.detail, "Start one in your app")
        XCTAssertEqual(graph.summary, "1 proxy, 0 live sandboxes")
    }

    func testWithoutAProxyTheSandboxesMapSaysHowToSetOneUp() {
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(board: board("none")))
        XCTAssertEqual(graph.guide?.title, "No credential proxy yet")
        XCTAssertEqual(graph.guide?.command, LocalProxyWords.setUp)
        XCTAssertEqual(graph.nodes.map(\.id), ["vault"])
    }

    /// One issuer's sandboxes are one node, which the person opens to see
    /// each of them, up to the cap, the rest in «N more».
    func testManySandboxesOfOneIssuerFoldIntoOneGroup() throws {
        let rows = (0..<11).map { row("s\($0)", "job-\($0)", proxy: SandboxSamples.proxy) }
        var input = TopologyInput(proxy: own(), board: board(list(proxy: SandboxSamples.proxy, rows)))
        let graph = TopologyBuilder.graph(.sandboxes, input)
        let id = "sandboxes.issuer.proxy.own.\(SandboxSamples.t3code).other"
        let group = try XCTUnwrap(graph.node(id))
        XCTAssertEqual(group.kind, .sandboxes)
        XCTAssertEqual(group.title, "11 sandboxes")
        XCTAssertEqual(group.fullTitle, "11 sandboxes")
        XCTAssertEqual(group.detail, "All in use")
        XCTAssertEqual(group.note, "northflank")
        XCTAssertEqual(group.status, .active)
        XCTAssertTrue(group.expandable)
        XCTAssertFalse(group.expanded)
        XCTAssertNil(group.provider)
        XCTAssertEqual(graph.column(3).map(\.id), [id], "one node, not eleven")
        XCTAssertNil(graph.node("more.sandboxes"))
        XCTAssertTrue(graph.edges.contains { $0.from == id && $0.to == "upstream.api.northflank.com" })
        XCTAssertEqual(graph.summary, "1 proxy, 1 issuer, 11 live sandboxes")

        input.expanded = [id]
        let opened = TopologyBuilder.graph(.sandboxes, input)
        XCTAssertEqual(opened.node(id)?.expanded, true)
        XCTAssertEqual(opened.column(3).first?.id, id, "the group heads its sandboxes")
        XCTAssertEqual(opened.column(3).filter { $0.kind == .sandbox }.count, TopologyBuilder.cap - 1)
        XCTAssertEqual(opened.node("more.sandboxes")?.title, "4 more")
        XCTAssertTrue(opened.edges.contains { $0.from == id && $0.to == "upstream.api.northflank.com" },
                      "the group still wires the ones left folded")
    }

    func testTheSampleSandboxesBuild() throws {
        // Every state of the sample list, with a theft signal: no sandbox
        // is dropped and every node has a frame. The theft signal stays a
        // node of its own; each issuer's live ones are one group.
        let b = board("all")
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b))
        XCTAssertEqual(graph.nodes.filter { $0.kind == .sandbox }.map(\.id), b.thefts.map { "sandbox.\($0.sandboxId)" })
        let t3code = try XCTUnwrap(graph.node("sandboxes.issuer.proxy.own.\(SandboxSamples.t3code).other"))
        let runner = try XCTUnwrap(graph.node("sandboxes.issuer.proxy.own.\(SandboxSamples.runner).other"))
        XCTAssertEqual(t3code.title, "4 sandboxes")
        XCTAssertEqual(runner.title, "2 sandboxes")
        XCTAssertEqual(b.live.count, 6)
        let layout = TopologyLayout(graph, width: 800, height: 500)
        XCTAssertEqual(Set(layout.frames.keys), Set(graph.nodes.map(\.id)))
    }

    /// Omar's Boat and InstaBox sandboxes (t3-boat-sentinel's labels): one
    /// node per issuer and provider, with its icon, how many are in use and
    /// the profiles; a theft signal stays apart, in red; and no wire from
    /// an issuer to an API crosses the sandboxes' column when sandboxes
    /// carry it.
    func testSandboxesGroupByIssuerAndProvider() throws {
        let b = board(list(proxy: SandboxSamples.proxy, SandboxSamples.providerRows(now: now)))
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b))
        let issuer = "issuer.proxy.own.\(SandboxSamples.t3code)"
        let boat = try XCTUnwrap(graph.node("sandboxes.\(issuer).boat"))
        // Short on the card, under the column's «Sandboxes»; whole in the
        // tooltip and VoiceOver, with the provider as the issuer's word.
        XCTAssertEqual(boat.title, "11 Boat")
        XCTAssertEqual(boat.fullTitle, "11 Boat sandboxes")
        XCTAssertEqual(boat.detail, "8 of 11 in use")
        XCTAssertEqual(boat.described, ["11 Boat sandboxes", "Boat, from the issuer’s label", "8 of 11 in use", "northflank"])
        XCTAssertEqual(boat.provider, .boat)
        XCTAssertEqual(boat.status, .active)
        XCTAssertNotNil(boat.trustSummary)
        XCTAssertEqual(boat.trustSummary, TopologyBuilder.groupTrust, "the provider is the issuer's word")
        let instabox = try XCTUnwrap(graph.node("sandboxes.\(issuer).instabox"))
        XCTAssertEqual(instabox.title, "3 InstaBox")
        XCTAssertEqual(instabox.fullTitle, "3 InstaBox sandboxes")
        XCTAssertEqual(instabox.detail, "2 of 3 in use")
        XCTAssertEqual(instabox.note, "northflank, maple")
        XCTAssertEqual(instabox.provider, .instabox)

        let theft = try XCTUnwrap(graph.nodes.first { $0.kind == .sandbox })
        XCTAssertEqual(theft.title, "t3-bx_e5j3ru")
        XCTAssertEqual(theft.status, .attention)
        XCTAssertEqual(theft.provider, .boat, "its label's provider, never its group")
        XCTAssertTrue(theft.described.contains("Boat, from the issuer’s label"))
        XCTAssertEqual(theft.trustSummary, "Boat, from the issuer’s label. " + (TopologyKind.sandbox.trustSummary ?? ""),
                       "a lone sandbox's inspector says whose word the provider is")
        XCTAssertEqual(graph.attentionLine, "1 needs attention")
        XCTAssertEqual(graph.column(3).map(\.id), [theft.id, boat.id, instabox.id])

        XCTAssertTrue(graph.edges.contains { $0.from == issuer && $0.to == boat.id })
        XCTAssertTrue(graph.edges.contains { $0.from == boat.id && $0.to == "upstream.api.northflank.com" })
        XCTAssertTrue(graph.edges.contains { $0.from == instabox.id && $0.to == "upstream.api.maple.dev" })
        XCTAssertFalse(graph.edges.contains { $0.from.hasPrefix("issuer.") && $0.to.hasPrefix("upstream.") },
                       "no wire across the sandboxes' column")
        XCTAssertEqual(graph.summary, "1 proxy, 1 issuer, 14 live sandboxes")
        XCTAssertEqual(graph.matches("boat"), [boat.id], "the group's title is searchable, the labels inside aren't drawn")

        // Opening Boat leaves InstaBox's node where it is.
        let opened = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b, expanded: [boat.id]))
        XCTAssertEqual(opened.column(3).first?.id, theft.id)
        XCTAssertNotNil(opened.node(instabox.id))
        XCTAssertEqual(opened.column(3).filter { $0.kind == .sandbox && $0.provider == .boat }.count, 1 + 5)
        XCTAssertEqual(opened.node("more.sandboxes")?.title, "6 more")
        let layout = TopologyLayout(opened, width: 1000, height: 600)
        XCTAssertEqual(Set(layout.frames.keys), Set(opened.nodes.map(\.id)))
    }

    /// A group's two lines, whatever its counts: all, none or some in use.
    func testAGroupSaysHowManyAreInUse() throws {
        func detail(_ connected: [Bool?]) throws -> String? {
            let rows = connected.enumerated().map { i, c in
                row("s\(i)", "t3-m_\(i)", proxy: SandboxSamples.proxy, status: c == nil ? .waiting : .active, connected: c)
            }
            let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: board(list(proxy: SandboxSamples.proxy, rows))))
            return try XCTUnwrap(graph.node("sandboxes.issuer.proxy.own.\(SandboxSamples.t3code).instabox")).detail
        }
        XCTAssertEqual(try detail([true, true]), "All in use")
        XCTAssertEqual(try detail([nil, false]), "On standby")
        XCTAssertEqual(try detail([true, nil, false]), "1 of 3 in use")
    }

    /// An ended theft signal never stands in for its issuer's live way to
    /// an API: the issuer keeps its standby wire to it.
    func testATheftSignalNeverHidesItsIssuersStandbyWire() throws {
        let theft = row("t1", "t3-bx_e5j3ru", proxy: SandboxSamples.proxy, status: .ended, connected: nil, end: .theft)
        let input = TopologyInput(proxy: own(issuers: [issuerRow(profiles: ["northflank"])]),
                                  board: board(list(proxy: SandboxSamples.proxy, [theft])))
        let graph = TopologyBuilder.graph(.sandboxes, input)
        let issuer = "issuer.proxy.own.\(SandboxSamples.t3code)"
        XCTAssertEqual(graph.node("sandbox.t1")?.status, .attention)
        XCTAssertTrue(graph.edges.contains { $0.from == "sandbox.t1" && $0.to == "upstream.api.northflank.com" })
        let wire = try XCTUnwrap(graph.edges.first { $0.from == issuer && $0.to == "upstream.api.northflank.com" })
        XCTAssertEqual(wire.status, .standby)
    }

    /// Each opened group shows at least one of its sandboxes, the room left
    /// going to them in order; when there is none, a group stays folded
    /// and offers no «Show each», so it never opens to nothing.
    func testEveryOpenedGroupShowsAtLeastOneSandbox() throws {
        let b = board(list(proxy: SandboxSamples.proxy, SandboxSamples.providerRows(now: now)))
        let issuer = "issuer.proxy.own.\(SandboxSamples.t3code)"
        let boat = "sandboxes.\(issuer).boat", instabox = "sandboxes.\(issuer).instabox"
        let both = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b, expanded: [boat, instabox]))
        XCTAssertEqual(both.node(boat)?.expanded, true)
        XCTAssertEqual(both.node(instabox)?.expanded, true)
        let drawn = both.nodes.filter { $0.kind == .sandbox }
        XCTAssertEqual(drawn.filter { $0.provider == .instabox }.count, 1, "its one slot")
        XCTAssertEqual(drawn.filter { $0.provider == .boat }.count, 1 + 4, "the theft signal, and the room left")
        XCTAssertEqual(both.node("more.sandboxes")?.title, "\(11 - 4 + 3 - 1) more")

        // Seven issuers, two sandboxes each: room for one opened group.
        let rows = (0..<7).flatMap { i in
            (0..<2).map { j in
                row("g\(i)-\(j)", "job-\(i)-\(j)", proxy: SandboxSamples.proxy, issuer: "issuer-\(i)", issuerName: "issuer-\(i)")
            }
        }
        let crowded = board(list(proxy: SandboxSamples.proxy, rows))
        let group = { (i: Int) in "sandboxes.issuer.proxy.own.issuer-\(i).other" }
        let one = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: crowded, expanded: [group(0)]))
        XCTAssertEqual(one.node(group(0))?.expanded, true)
        XCTAssertEqual(one.nodes.filter { $0.kind == .sandbox }.count, 1)
        XCTAssertEqual(one.node(group(1))?.expandable, false, "no room for another group's first sandbox")
        let two = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: crowded, expanded: [group(0), group(1)]))
        let pair = [group(0), group(1)].compactMap { two.node($0) }
        XCTAssertEqual(pair.filter(\.expanded).count, 1, "the first in the list gets the one slot")
        let left = try XCTUnwrap(pair.first { !$0.expanded })
        XCTAssertFalse(left.expandable, "never «Group them» over nothing")
        for node in two.nodes where node.expanded {
            let issuerId = try XCTUnwrap(two.edges.first { $0.to == node.id }?.from)
            XCTAssertTrue(two.edges.contains { $0.from == issuerId && $0.to.hasPrefix("sandbox.") }, node.id)
        }
        XCTAssertEqual(Set(TopologyLayout(two, width: 1000, height: 600).frames.keys), Set(two.nodes.map(\.id)))
    }

    /// Paused, a group says so and is never in use.
    func testAPausedGroupIsOnStandby() throws {
        let b = board(list(proxy: SandboxSamples.proxy, SandboxSamples.providerRows(now: now)), paused: true)
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b))
        let boat = try XCTUnwrap(graph.node("sandboxes.issuer.proxy.own.\(SandboxSamples.t3code).boat"))
        XCTAssertEqual(boat.detail, "Paused")
        XCTAssertEqual(boat.status, .standby)
    }

    private func issuerRow(profiles: [String], name: String = "t3code", agentId: String = SandboxSamples.t3code) -> ProxyIssuerRowInfo {
        ProxyIssuerRowInfo(agentId: agentId, name: name, profiles: profiles,
                           url: "tls://proxy.example:9443", maxTtlSecs: 28_800, maxLive: 3, active: true)
    }

    func testConfiguredIssuersAndUpstreamsRenderWithoutLiveSandboxes() throws {
        let input = TopologyInput(proxy: own(issuers: [issuerRow(profiles: ["northflank"])]), board: board("empty"))
        let graph = TopologyBuilder.graph(.sandboxes, input)
        let issuerId = "issuer.proxy.own.\(SandboxSamples.t3code)"
        let issuer = try XCTUnwrap(graph.node(issuerId))
        XCTAssertEqual(issuer.title, "t3code")
        XCTAssertEqual(issuer.detail, "Configured issuer")
        XCTAssertEqual(issuer.note, "northflank")
        XCTAssertEqual(issuer.status, .standby)
        XCTAssertEqual(graph.edges.first { $0.from == "proxy.own" && $0.to == issuerId }?.status, .standby)
        XCTAssertEqual(graph.node("sandboxes.none")?.status, .standby)
        XCTAssertTrue(graph.edges.contains { $0.from == issuerId && $0.to == "sandboxes.none" })

        let upstream = try XCTUnwrap(graph.node("upstream.api.northflank.com"))
        XCTAssertEqual(upstream.status, .standby)
        XCTAssertEqual(graph.node("upstream.api.maple.dev")?.status, .standby)
        XCTAssertTrue(graph.edges.contains { $0.from == issuerId && $0.to == upstream.id },
                      "the issuer that may use the profile owns the standby path")
        XCTAssertTrue(graph.edges.contains { $0.from == "proxy.own" && $0.to == "upstream.api.maple.dev" },
                      "a profile no issuer may use yet still hangs from the account proxy")
        XCTAssertEqual(graph.summary, "1 proxy, 1 issuer, 0 live sandboxes")
    }

    func testConfiguredUpstreamsFallBackToTheProxyWhenNoIssuerMayUseThem() throws {
        let hosted = SampleCloud.verified(agent: cloudAgent, credentials: 1)
        var proxy = cloud(hosted)
        proxy.issuers = []
        let graph = TopologyBuilder.sandboxes(TopologyInput(proxy: proxy, hosted: hosted, board: board(list(proxy: cloudAgent, []))))
        let upstream = try XCTUnwrap(graph.nodes.first { $0.kind == .upstream })
        XCTAssertEqual(upstream.status, .standby)
        XCTAssertTrue(graph.edges.contains { $0.from == "proxy.cloud" && $0.to == upstream.id })
    }

    func testLiveSandboxesMergeIntoConfiguredIssuersAndUpstreams() throws {
        let live = row("s1", "chat-1", proxy: SandboxSamples.proxy, profiles: ["northflank"])
        let input = TopologyInput(proxy: own(issuers: [issuerRow(profiles: ["northflank"])]),
                                  board: board(list(proxy: SandboxSamples.proxy, [live])))
        let graph = TopologyBuilder.graph(.sandboxes, input)
        let issuerId = "issuer.proxy.own.\(SandboxSamples.t3code)"
        XCTAssertEqual(graph.nodes.filter { $0.id == issuerId }.count, 1)
        XCTAssertEqual(graph.node(issuerId)?.status, .active)
        XCTAssertEqual(graph.nodes.filter { $0.id == "upstream.api.northflank.com" }.count, 1)
        XCTAssertEqual(graph.node("upstream.api.northflank.com")?.status, .active)
        XCTAssertTrue(graph.edges.contains { $0.from == issuerId && $0.to == "sandbox.s1" })
        XCTAssertTrue(graph.edges.contains { $0.from == "sandbox.s1" && $0.to == "upstream.api.northflank.com" })
        XCTAssertFalse(graph.edges.contains { $0.from == issuerId && $0.to == "upstream.api.northflank.com" },
                       "its sandbox carries the wire, so none crosses the sandboxes' column")
    }

    func testTrustSummariesCoverTheMapAndStayOutOfSearch() throws {
        let hosted = SampleCloud.verified(agent: cloudAgent, credentials: 1)
        let live = row("s1", "chat-1", proxy: cloudAgent, profiles: ["northflank"])
        let input = TopologyInput(proxy: cloud(hosted), hosted: hosted, serverUrl: "https://api.klav.dev",
                                  board: board(list(proxy: cloudAgent, [live])),
                                  local: running(localInfo(id: localId), account: cloudAgent, cloud: true),
                                  mcp: mcp(on: true),
                                  clients: [TopologyClient(id: "claude-code", name: "Claude Code")], agents: 2)
        var kinds: [TopologyKind] = []
        for scope in [TopologyScope.overview, .sandboxes, .mcpServers] {
            let graph = TopologyBuilder.graph(scope, input)
            for node in graph.nodes where node.kind != .more {
                XCTAssertNotNil(node.trustSummary, "\(scope) \(node.id)")
                if !kinds.contains(node.kind) { kinds.append(node.kind) }
            }
            XCTAssertEqual(graph.matches("master password"), [],
                           "the inspector's boilerplate is not part of search")
        }
        for node in TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(issuers: [issuerRow(profiles: ["northflank"])]),
                                                                     serverUrl: "https://api.klav.dev", board: board("empty"))).nodes {
            if node.kind != .more, !kinds.contains(node.kind) { kinds.append(node.kind) }
            XCTAssertNotNil(node.trustSummary, node.id)
        }
        for kind in [TopologyKind.vault, .syncServer, .cloudProxy, .ownProxy, .localProxy, .direct, .gateway, .issuer,
                     .sandbox, .sandboxes, .upstream, .mcpServer, .client, .agents] {
            XCTAssertTrue(kinds.contains(kind), "\(kind) was never rendered")
        }
    }

    // MARK: Development › MCP servers

    func testMcpGatewayOnWiresServersToTheirClients() throws {
        let input = TopologyInput(local: running(localInfo(id: SandboxSamples.proxy, port: 8792), account: nil),
                                  mcp: mcp(on: true))
        let graph = TopologyBuilder.graph(.mcpServers, input)
        XCTAssertEqual(graph.columns, ["Your vault", "MCP gateway", "MCP servers", "Clients on this Mac"])
        let gateway = try XCTUnwrap(graph.node("gateway"))
        XCTAssertEqual(gateway.status, .active)
        XCTAssertEqual(gateway.detail, "This Mac · port 8792")
        XCTAssertEqual(gateway.note, "On")
        XCTAssertEqual(graph.node("mcp.maple")?.status, .active)
        XCTAssertEqual(graph.node("mcp.cloudflare")?.status, .standby, "no client uses it yet")
        XCTAssertEqual(graph.node("mcp.cloudflare")?.note, "2 allow · 1 ask · 0 deny")
        XCTAssertEqual(graph.node("client.claude-code")?.title, "Claude Code")
        XCTAssertEqual(graph.node("client.claude-code")?.note, "Uses Maple")
        XCTAssertEqual(graph.edges.first { $0.to == "client.codex" }?.from, "mcp.maple")
        XCTAssertEqual(graph.edges.first { $0.to == "client.codex" }?.label, "Local")
        XCTAssertEqual(graph.node("client.cursor")?.status, .standby, "known to the gateway, on no server")
        XCTAssertEqual(graph.summary, "2 MCP servers, 3 clients")
        XCTAssertNil(graph.guide)
    }

    func testMcpGatewayOnButNotRunningHere() {
        let graph = TopologyBuilder.graph(.mcpServers, TopologyInput(mcp: mcp(on: true)))
        XCTAssertEqual(graph.node("gateway")?.status, .standby)
        XCTAssertEqual(graph.node("gateway")?.note, "On · not running on this Mac")
        XCTAssertEqual(graph.node("mcp.maple")?.status, .standby)
    }

    func testMcpGatewayOffShowsTheGuide() {
        let graph = TopologyBuilder.graph(.mcpServers, TopologyInput(mcp: mcp(on: false)))
        XCTAssertEqual(graph.node("gateway")?.status, .offline)
        XCTAssertEqual(graph.node("gateway")?.note, "Off for this account")
        XCTAssertEqual(graph.guide?.title, "The MCP gateway is off")
        XCTAssertTrue(graph.guide?.text.contains("never sees the server’s key") == true)
        XCTAssertEqual(graph.edges.first { $0.to == "gateway" }?.status, .offline)
        XCTAssertEqual(graph.summary, "0 MCP servers")
    }

    func testMcpGatewayOnWithoutServersShowsHowToAddOne() {
        let graph = TopologyBuilder.graph(.mcpServers, TopologyInput(mcp: mcp(on: true, servers: [])))
        XCTAssertEqual(graph.guide?.title, "No MCP servers yet")
        XCTAssertEqual(graph.guide?.command?.hasPrefix("klav proxy grant"), true)
    }

    func testAnOlderServerSaysSo() {
        let graph = TopologyBuilder.graph(.mcpServers, TopologyInput(mcp: mcp(on: nil)))
        XCTAssertEqual(graph.node("gateway")?.status, .offline)
        XCTAssertEqual(graph.guide?.title, "This Klav server is older than the MCP gateway")
        // Before the list is read: no guide yet.
        XCTAssertNil(TopologyBuilder.graph(.mcpServers, TopologyInput()).guide)
    }

    // MARK: Search

    func testSearchLooksAtWhatTheNodesShow() throws {
        let graph = TopologyBuilder.graph(.mcpServers, TopologyInput(mcp: mcp(on: true)))
        XCTAssertNil(graph.matches(""))
        XCTAssertNil(graph.matches("   "))
        let maple = try XCTUnwrap(graph.matches("maple"))
        XCTAssertTrue(maple.contains("mcp.maple"))
        XCTAssertTrue(maple.contains("client.claude-code"), "«Uses Maple»")
        XCTAssertFalse(maple.contains("mcp.cloudflare"))
        XCTAssertEqual(graph.matches("CLAUDE"), ["client.claude-code"])
        XCTAssertEqual(graph.matches("mäple"), maple, "accents are ignored")
        XCTAssertEqual(graph.matches("i-maple"), [], "the item's ID isn't shown, so it isn't searched")
        XCTAssertEqual(graph.matches("zzz"), [])
    }

    func testEveryNodeTellsVoiceOverWhatItIsLinkedTo() {
        let graph = TopologyBuilder.graph(.mcpServers, TopologyInput(mcp: mcp(on: true)))
        XCTAssertEqual(graph.links(of: "client.codex"), ["Maple (Local)"])
        XCTAssertEqual(Set(graph.links(of: "gateway")), ["Your vault (Grant)", "Maple (MCP)", "Cloudflare (MCP)"])
    }

    // MARK: Nothing secret

    /// Pairing words, PCRs, commits, channels, item IDs, local URLs and
    /// messages from klavd never reach a node, a wire or VoiceOver.
    func testNoSecretOrInternalFieldReachesTheMap() {
        let s = "SENTINEL"
        let hosted = HostedProxyInfo(state: .verified, needsAttention: false, entitled: true, replacesOwn: false,
                                     reason: "\(s)-reason", message: "\(s)-message", agentId: cloudAgent,
                                     version: "\(s)-version", commit: "\(s)-commit", arch: "\(s)-arch",
                                     imageStatus: "\(s)-image", pcr0: "\(s)-pcr0", pcr1: "\(s)-pcr1", pcr2: "\(s)-pcr2",
                                     manifestSeq: 7, channel: "tls://\(s).proxy.klav.dev:443", checkedAtMs: 0, credentials: 1, traffic: nil)
        let proxy = CredentialProxyInfo(mode: .klav, agentId: cloudAgent, agentName: "klav-cloud-proxy", pending: false,
                                        canShare: true,
                                        credentials: [ProxyCredentialRowInfo(itemId: "\(s)-item", title: "Northflank",
                                                                             profile: "northflank",
                                                                             upstream: "https://api.northflank.com")],
                                        hosted: hosted)
        var server = maple
        server.itemId = "\(s)-item"
        server.localUrl = "http://127.0.0.1:8790/\(s)/mcp"
        server.endpoint = "/\(s)"
        let b = board(list(proxy: cloudAgent, [row("\(s)-sandbox-id", "chat-1", proxy: cloudAgent)]))
        let input = TopologyInput(proxy: proxy, hosted: hosted, board: b,
                                  local: running(localInfo(id: "\(s)-local-id"), account: cloudAgent, cloud: true),
                                  mcp: mcp(on: true, servers: [server]))
        for scope in [TopologyScope.overview, .sandboxes, .mcpServers] {
            let graph = TopologyBuilder.graph(scope, input)
            var shown = graph.nodes.flatMap { [$0.title, $0.detail, $0.note, $0.status.word, $0.trustSummary].compactMap { $0 } }
            shown += graph.edges.compactMap(\.label)
            shown += graph.nodes.flatMap { graph.links(of: $0.id) }
            shown += [graph.summary, graph.attentionLine, graph.guide?.title, graph.guide?.text, graph.guide?.command]
                .compactMap { $0 }
            shown += graph.columns
            for text in shown {
                XCTAssertFalse(text.contains(s), "\(scope): \(text)")
            }
        }
    }

    // MARK: Layout

    func testLayoutKeepsColumnsApartAndNodesInside() {
        let b = board("all")
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: b))
        let layout = TopologyLayout(graph, width: 780, height: 420)
        XCTAssertEqual(layout.columns.count, 5)
        XCTAssertTrue(zip(layout.columns, layout.columns.dropFirst()).allSatisfy { $0 + layout.nodeWidth < $1 })
        XCTAssertGreaterThanOrEqual(layout.nodeWidth, 176)
        for (id, frame) in layout.frames {
            XCTAssertGreaterThanOrEqual(frame.minY, TopologyLayout.header, id)
            XCTAssertLessThanOrEqual(frame.maxX, layout.size.width, id)
            XCTAssertLessThanOrEqual(frame.maxY, layout.size.height, id)
        }
        for c in 0..<5 {
            let frames = graph.column(c).compactMap { layout.frames[$0.id] }.sorted { $0.minY < $1.minY }
            XCTAssertTrue(zip(frames, frames.dropFirst()).allSatisfy { $0.maxY <= $1.minY }, "column \(c) overlaps")
        }
        // Too wide and too tall for 780 × 420: zooms out to fit, never below
        // the minimum when squeezed further, and never past 1 with room to spare.
        let fitted = layout.autoZoom(width: 780, height: 420)
        XCTAssertLessThan(fitted, 1)
        XCTAssertGreaterThanOrEqual(fitted, TopologyLayout.minimumZoom)
        XCTAssertEqual(layout.autoZoom(width: 400, height: 200), TopologyLayout.minimumZoom)
        XCTAssertEqual(layout.autoZoom(width: 4000, height: 4000), 1)
        // The vault stays in view, centered on what is visible, while the
        // long column of sandboxes starts at the top.
        let vault = layout.frames["vault"]!
        XCTAssertLessThan(vault.maxY, 420)
        let top = graph.column(3).compactMap { layout.frames[$0.id]?.minY }.min()
        XCTAssertEqual(top, TopologyLayout.header)
    }

    func testTheAutomaticZoomFitsBothWidthAndHeight() {
        let graph = TopologyBuilder.graph(.sandboxes, TopologyInput(proxy: own(), board: board("all")))
        let layout = TopologyLayout(graph, width: 1000)
        let slack = 2 * TopologyLayout.fitSlack
        let w = layout.size.width, h = layout.size.height
        // Wide enough, not tall enough: the height decides, with room left.
        XCTAssertEqual(layout.autoZoom(width: 4000, height: h * 0.75), (h * 0.75 - slack) / h, accuracy: 0.0001)
        // Tall enough, not wide enough: the width decides.
        XCTAssertEqual(layout.autoZoom(width: w * 0.7, height: 4000), (w * 0.7 - slack) / w, accuracy: 0.0001)
        // Both short: the tighter one, so the whole map shows.
        let both = layout.autoZoom(width: w * 0.9, height: h * 0.8)
        XCTAssertEqual(both, (h * 0.8 - slack) / h, accuracy: 0.0001)
        // What it opens with never touches the edges: the vault's column
        // and the last row stay in view, a scroll bar or not.
        XCTAssertLessThanOrEqual(w * both, w * 0.9 - slack + 0.001)
        XCTAssertLessThanOrEqual(h * both, h * 0.8 - slack + 0.001)
        // Exactly the map's size: a little under 1, never past the edges.
        XCTAssertLessThan(layout.autoZoom(width: w, height: h), 1)
    }

    func testAMapThatFitsDoesNotScroll() {
        let viewport = CGSize(width: 900, height: 500)
        let map = CGSize(width: 1200, height: 700)
        let zoom = min(viewport.width / map.width, viewport.height / map.height)
        // Fitted exactly, rounding included: the content is the viewport.
        XCTAssertEqual(TopologyMapView.scrollContent(map, zoom: zoom, in: viewport), viewport)
        XCTAssertEqual(TopologyMapView.scrollContent(CGSize(width: 300, height: 200), zoom: 1, in: viewport), viewport)
        // Past it, it scrolls along that side only.
        XCTAssertEqual(TopologyMapView.scrollContent(map, zoom: 1, in: CGSize(width: 1300, height: 500)),
                       CGSize(width: 1300, height: 700))
    }

    func testOnlyTheColumnWithAVerticalWireSpreadsOut() throws {
        let input = TopologyInput(serverUrl: "https://api.klav.dev",
                                  clients: [TopologyClient(id: "claude-code", name: "Claude Code"),
                                            TopologyClient(id: "codex", name: "Codex")], agents: 2)
        let graph = TopologyBuilder.graph(.overview, input)
        let layout = TopologyLayout(graph, width: 1000)
        let vault = try XCTUnwrap(layout.frames["vault"]), sync = try XCTUnwrap(layout.frames["sync.server"])
        XCTAssertEqual(sync.minY - vault.maxY, TopologyLayout.verticalRowGap, accuracy: 0.001)
        let users = graph.column(2).compactMap { layout.frames[$0.id] }.sorted { $0.minY < $1.minY }
        XCTAssertGreaterThanOrEqual(users.count, 3)
        for (a, b) in zip(users, users.dropFirst()) {
            XCTAssertEqual(b.minY - a.maxY, TopologyLayout.rowGap, accuracy: 0.001)
        }
    }

    func testWiresGoFromRightEdgeToLeftEdge() throws {
        let graph = TopologyBuilder.graph(.mcpServers, TopologyInput(mcp: mcp(on: true)))
        let layout = TopologyLayout(graph, width: 1000)
        let edge = try XCTUnwrap(graph.edges.first { $0.to == "mcp.maple" })
        let wire = try XCTUnwrap(layout.wire(edge))
        XCTAssertEqual(wire.start.x, layout.frames["gateway"]!.maxX)
        XCTAssertEqual(wire.end.x, layout.frames["mcp.maple"]!.minX)
        let middle = try XCTUnwrap(layout.middle(edge))
        XCTAssertEqual(middle.x, (wire.start.x + wire.end.x) / 2, accuracy: 0.001)
    }

    func testTheVaultToSyncWireRunsDownTheSameColumn() throws {
        let graph = TopologyBuilder.graph(.overview, TopologyInput(serverUrl: "https://api.klav.dev"))
        let layout = TopologyLayout(graph, width: 1000)
        let edge = try XCTUnwrap(graph.edges.first { $0.from == "vault" && $0.to == "sync.server" })
        let wire = try XCTUnwrap(layout.wire(edge))
        XCTAssertEqual(wire.start.x, wire.end.x, accuracy: 0.001)
        XCTAssertEqual(wire.start.y, layout.frames["vault"]!.maxY)
        XCTAssertEqual(wire.end.y, layout.frames["sync.server"]!.minY)
    }

    // MARK: Spanish

    func testSpanishCountsAndWords() throws {
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        func say(_ key: String, _ n: Int) -> String {
            String.localizedStringWithFormat(es.localizedString(forKey: key, value: "∅", table: nil), n)
        }
        XCTAssertEqual(say("%lld live sandboxes", 1), "1 sandbox vivo")
        XCTAssertEqual(say("%lld live sandboxes", 3), "3 sandboxes vivos")
        XCTAssertEqual(say("%lld need attention", 1), "1 requiere atención")
        XCTAssertEqual(say("%lld need attention", 2), "2 requieren atención")
        XCTAssertEqual(say("%lld credentials", 1), "1 credencial")
        XCTAssertEqual(es.localizedString(forKey: "Map", value: "∅", table: nil), "Mapa")
        XCTAssertEqual(es.localizedString(forKey: "pane.list", value: "∅", table: nil), "Lista")
        XCTAssertEqual(es.localizedString(forKey: "List", value: "∅", table: nil), "Listar")
        XCTAssertEqual(es.localizedString(forKey: "In use", value: "∅", table: nil), "En uso")
        XCTAssertEqual(es.localizedString(forKey: "Klav Cloud Sync", value: "∅", table: nil), "Sincronización de Klav Cloud")
        XCTAssertEqual(es.localizedString(forKey: "Configured issuer", value: "∅", table: nil), "Emisor configurado")
        XCTAssertNotEqual(es.localizedString(forKey: "While Klav is unlocked, this Mac holds the vault keys and decides what each agent may do. Agents and sandboxes get actions or one-time credentials, not vault values by default.", value: "∅", table: nil), "∅")
        XCTAssertNotEqual(es.localizedString(forKey: "When verified, runs in the attested AWS Nitro Enclave and holds only the credential values you share with it. It never sees your master password, vault keys, or items you did not share.", value: "∅", table: nil), "∅")
    }
}
