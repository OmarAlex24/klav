import SwiftUI

extension MacModel {
    /// What the map is built from, as the panes last read it.
    /// `expanded`: the sandbox groups the person opened on the map.
    func topologyInput(mcp: McpServersInfo?, clients: [TopologyClient] = [],
                       expanded: Set<String> = []) -> TopologyInput {
        TopologyInput(proxy: credentialProxy, hosted: cloudProxy ?? credentialProxy?.hosted, serverUrl: serverUrl,
                      board: sandboxBoard, local: localProxyBoard, mcp: mcp, clients: clients,
                      agents: knownAgents.values.filter { $0.status == "active" && !$0.credentialProxy }.count,
                      expanded: expanded)
    }

    /// The overview's input from what the model keeps: the panes' reads,
    /// the MCP servers' and the clients' among them (docs/macos.md §14).
    var overviewInput: TopologyInput {
        var input = topologyInput(mcp: mcpServersCache.value, clients: topologyClients)
        input.settled = mcpServersCache.settledOnce
            && (sandboxList != nil || sandboxProblem != nil || sandboxIntegrity != nil)
        return input
    }

    /// The agent clients with Klav's MCP entry, from Connect apps' read.
    var topologyClients: [TopologyClient] {
        (clientsCache.value?.list.clients ?? []).filter { $0.state == "connected" }
            .map { TopologyClient(id: $0.id, name: $0.name) }
    }

    /// What the map keys its reads on: a new generation, or one of its
    /// reads made stale by a change.
    var topologyReadKey: String {
        [paneReadKey(.credentialProxy), paneReadKey(.mcpServers), paneReadKey(.clients)].joined(separator: " ")
    }

    /// A click on a node: its section, or the share sheet.
    func openTopologyNode(_ node: TopologyNode) {
        if let section = node.opens { self.section = section }
    }

    /// The first time, how long the map waits for its reads before drawing
    /// what it has: enough for the local reads, so the last column doesn't
    /// fill in node by node, but a slow attestation doesn't hold it.
    static let topologyFirstWait: Duration = .milliseconds(700)

    /// Every read the map is built from, together. The first time (nothing
    /// kept yet) the map says «Reading…» until they settle or
    /// `topologyFirstWait` runs out, then draws once; afterwards it draws
    /// what it kept at once and these refresh it.
    func loadTopology(_ tools: ClientTools) async {
        guard topologyReady else {
            let reveal = Task { @MainActor [weak self] in
                try? await Task.sleep(for: MacModel.topologyFirstWait)
                guard !Task.isCancelled else { return }
                self?.topologyReady = true
            }
            await readTopology(tools)
            reveal.cancel()
            topologyReady = true
            return
        }
        await readTopology(tools)
    }

    /// The same reads, from the same copies, as the panes they come from
    /// (docs/macos.md §14): the proxy and the MCP servers at most every 90 s
    /// (with Klav Cloud, each is an attestation, which the enclave limits),
    /// the sandboxes' list at most every 30 s. A failed read keeps the last
    /// answer, so a hiccup doesn't empty a column.
    private func readTopology(_ tools: ClientTools) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await self.loadCredentialProxy() }
            group.addTask { await self.loadSandboxes(maxAge: 30) }
            group.addTask { await self.loadLocalProxy() }
            group.addTask { await self.loadMcpServers() }
            group.addTask { await self.loadClients(tools) }
        }
    }
}

/// Sentinel › Map (docs/macos.md §13): the whole topology at a glance —
/// this Mac's vault, where credentials are held (Klav Cloud Sentinel's
/// enclave, the account's own proxy, the one on this Mac, klavd itself),
/// and what uses them. Each node opens its section; «+» on the account's
/// proxy opens «Allow credential…» (the window's sheet).
struct TopologyPane: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer

    var body: some View {
        VStack(spacing: 0) {
            PaneHeader(title: "Map")
            VStack(alignment: .leading, spacing: 12) {
                Text("Where your vault’s credentials are held, and what uses them. Agents and sandboxes get actions and one-time credentials, never the values.")
                    .font(.ui(12.5)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                if let problem = model.cloudProxyProblem { Notice(text: problem) }
                if let integrity = model.sandboxIntegrity { Notice(text: integrity.text) }
                TopologyMapView(graph: TopologyBuilder.graph(.overview, model.overviewInput),
                                open: model.openTopologyNode, share: { model.allowInSentinel() },
                                loading: !model.topologyReady)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 18)
        }
        // The reads live in the model: leaving the map and coming back
        // draws what they last answered, and refreshes it underneath.
        .task(id: model.topologyReadKey) { await load() }
    }

    private func load() async {
        await model.loadTopology(ClientTools(installer))
    }
}
