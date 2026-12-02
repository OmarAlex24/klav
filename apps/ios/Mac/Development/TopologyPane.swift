import SwiftUI

extension MacModel {
    /// What the map is built from, as the panes last read it.
    func topologyInput(mcp: McpServersInfo?, clients: [TopologyClient] = []) -> TopologyInput {
        TopologyInput(proxy: credentialProxy, hosted: cloudProxy ?? credentialProxy?.hosted, serverUrl: serverUrl,
                      board: sandboxBoard, local: localProxyBoard, mcp: mcp, clients: clients,
                      agents: knownAgents.values.filter { $0.status == "active" && !$0.credentialProxy }.count)
    }

    /// The overview's input from what the model keeps: the panes' reads and
    /// the map's own (`topologyMcp`, `topologyClients`).
    var overviewInput: TopologyInput {
        var input = topologyInput(mcp: topologyMcp, clients: topologyClients)
        input.settled = topologyMcpRead && (sandboxList != nil || sandboxProblem != nil || sandboxIntegrity != nil)
        return input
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

    /// The same reads, and the same cadence, as the panes they come from:
    /// Klav Cloud's attestation once per generation (the enclave limits
    /// them), the sandboxes' list at most every 30 s.
    private func readTopology(_ tools: ClientTools) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await self.loadCloudProxy() }
            group.addTask { await self.loadSandboxes(maxAge: 30) }
            group.addTask { await self.loadLocalProxy() }
            group.addTask { await self.loadTopologyMcp() }
            group.addTask { await self.loadTopologyClients(tools) }
        }
    }

    /// Development › MCP servers' list, for the map. A failed read keeps
    /// the last answer, so a hiccup doesn't empty the last column.
    func loadTopologyMcp() async {
        if let info = try? await run({ try $0.mcpServers() }) {
            topologyMcp = info
        }
        if !topologyMcpRead { topologyMcpRead = true }
    }

    /// The agent clients with Klav's MCP entry, from the bundle's `klav`.
    /// A failed read keeps the last answer.
    func loadTopologyClients(_ tools: ClientTools) async {
        guard tools.available else {
            if !topologyClients.isEmpty { topologyClients = [] }
            return
        }
        guard let rows = try? await Task.detached(priority: .utility, operation: { try tools.clients() }).value else { return }
        let clients = rows.filter { $0.state == "connected" }.map { TopologyClient(id: $0.id, name: $0.name) }
        if clients != topologyClients { topologyClients = clients }
    }
}

/// Development › Map (docs/macos.md §13): the whole topology at a glance —
/// this Mac's vault, where credentials are held (Klav Cloud's enclave, the
/// account's own proxy, the one on this Mac, klavd itself), and what uses
/// them. Each node opens its section; «+» on the account's proxy opens
/// «Share a credential…».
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
                                open: model.openTopologyNode, share: { model.sharingCredential = true },
                                loading: !model.topologyReady)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 18)
        }
        // The reads live in the model: leaving the map and coming back
        // draws what they last answered, and refreshes it underneath.
        .task(id: model.generation) { await load() }
        .sheet(isPresented: $model.sharingCredential) {
            ShareCredentialSheet()
                .environmentObject(model)
                .frame(width: 560, height: 660)
        }
    }

    private func load() async {
        await model.loadTopology(ClientTools(installer))
    }
}
