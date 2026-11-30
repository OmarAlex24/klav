import SwiftUI

extension MacModel {
    /// What the map is built from, as the panes last read it.
    func topologyInput(mcp: McpServersInfo?, clients: [TopologyClient] = []) -> TopologyInput {
        TopologyInput(proxy: credentialProxy, hosted: cloudProxy ?? credentialProxy?.hosted, serverUrl: serverUrl,
                      board: sandboxBoard, local: localProxyBoard, mcp: mcp, clients: clients,
                      agents: knownAgents.values.filter { $0.status == "active" && !$0.credentialProxy }.count)
    }

    /// A click on a node: its section, or the share sheet.
    func openTopologyNode(_ node: TopologyNode) {
        if let section = node.opens { self.section = section }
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
    @State private var mcp: McpServersInfo?
    @State private var clients: [TopologyClient] = []
    /// The MCP servers' read answered or failed.
    @State private var mcpRead = false

    private var graph: TopologyGraph {
        var input = model.topologyInput(mcp: mcp, clients: clients)
        input.settled = mcpRead && (model.sandboxList != nil || model.sandboxProblem != nil || model.sandboxIntegrity != nil)
        return TopologyBuilder.graph(.overview, input)
    }

    var body: some View {
        VStack(spacing: 0) {
            PaneHeader(title: "Map")
            VStack(alignment: .leading, spacing: 12) {
                Text("Where your vault’s credentials are held, and what uses them. Agents and sandboxes get actions and one-time credentials, never the values.")
                    .font(.ui(12.5)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                if let problem = model.cloudProxyProblem { Notice(text: problem) }
                if let integrity = model.sandboxIntegrity { Notice(text: integrity.text) }
                TopologyMapView(graph: graph, open: model.openTopologyNode, share: { model.sharingCredential = true })
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 18)
        }
        // The same reads, and the same cadence, as the panes they come
        // from: Klav Cloud's attestation once per generation (the enclave
        // limits them), the sandboxes' list at most every 30 s.
        .task(id: model.generation) { await model.loadCloudProxy() }
        .task(id: model.generation) { await model.loadSandboxes(maxAge: 30) }
        .task(id: model.generation) { await model.loadLocalProxy() }
        .task(id: model.generation) {
            mcp = try? await model.run { try $0.mcpServers() }
            mcpRead = true
        }
        .task(id: model.generation) { await loadClients() }
        .sheet(isPresented: $model.sharingCredential) {
            ShareCredentialSheet()
                .environmentObject(model)
                .frame(width: 560, height: 660)
        }
    }

    /// The agent clients with Klav's MCP entry, from the bundle's `klav`.
    private func loadClients() async {
        let tools = ClientTools(installer)
        guard tools.available else { return }
        let rows = (try? await Task.detached(priority: .utility) { try tools.clients() }.value) ?? []
        clients = rows.filter { $0.state == "connected" }.map { TopologyClient(id: $0.id, name: $0.name) }
    }
}
