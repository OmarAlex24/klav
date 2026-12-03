import SwiftUI

/// Sentinel (ADR 0055 §3.2, ⌘7): the one layer outside the person's
/// devices that uses a shared credential, Klav Cloud Sentinel or their own
/// `klav-proxy`, and what it serves. Four tabs, each a pane of its own, so
/// nothing stacks: the sandboxes, the MCP servers, the proxies with their
/// issuers, and the map. Each tab is a `Section`, so ⌘7–⌘9, the menu bar
/// and every link land on the right one.
struct SentinelPane: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        Group {
            switch model.section {
            case .mcpServers: McpServersPane()
            case .proxies: ProxiesPane()
            case .map: TopologyPane()
            default: SandboxesPane()
            }
        }
        .paneTabs("Sentinel", tabs, selected: model.section) { model.section = $0 }
        // «Share a credential…» from any tab: the sandboxes' line, the
        // shared credentials, «+» on the map's proxy.
        .sheet(isPresented: $model.sharingCredential) {
            ShareCredentialSheet()
                .environmentObject(model)
                .frame(width: 560, height: 660)
        }
    }

    private var tabs: [PaneTab<Section>] {
        let board = model.sandboxBoard
        return [
            PaneTab(value: .sandboxes, title: Text("Sandboxes"), count: board?.live.count,
                    alert: model.sandboxIntegrity != nil || !(board?.thefts.isEmpty ?? true)
                        || !model.unregisteredRevocations.isEmpty),
            PaneTab(value: .mcpServers, title: Text("MCP servers")),
            PaneTab(value: .proxies, title: Text("Proxy & issuers"),
                    alert: model.cloudProxy?.needsAttention == true || board?.proxy?.noSigns == .rollback),
            PaneTab(value: .map, title: Text("Map")),
        ]
    }
}

/// The words of Sentinel, apart for the tests.
enum SentinelWords {
    /// Why a person's own passwords never need Sentinel, and what it is
    /// for (ADR 0055 §2), in one sentence above the proxies.
    static let note = String(localized: "Your vault stays end-to-end encrypted on your devices; Sentinel, Klav Cloud’s attested enclave or your own klav-proxy, uses only the credentials you share with it, so sandboxes and remote MCP servers never hold them.")
}

/// Sentinel › Proxy & issuers (ADR 0055 §3.2): where a shared credential
/// is used. The account's credential proxy with its heartbeat or what is
/// lost without one, Klav Cloud Sentinel, what the proxy holds with «Share
/// a credential…», the proxy on this Mac, and the sandbox issuers with the
/// profiles each may use. Names and hosts only, never a value.
struct ProxiesPane: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        // The heartbeat's age grows while the pane is open, without reading.
        TimelineView(.periodic(from: .now, by: 30)) { context in
            let now = Int64(context.date.timeIntervalSince1970 * 1000)
            let board = model.sandboxBoard(now: now)
            VStack(spacing: 0) {
                PaneHeader(title: "Proxy & issuers")
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(verbatim: SentinelWords.note)
                            .font(.ui(12.5)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.bottom, 20)
                        if let integrity = model.sandboxIntegrity {
                            // Sandboxes has the whole block, with «Read again».
                            Notice(text: integrity.text).padding(.bottom, 16)
                        }
                        if let board {
                            ProxyBlock(board: board, onThisMac: model.localProxyBoard.onThisMac)
                        } else if let problem = model.sandboxProblem {
                            Notice(text: problem)
                        } else if model.sandboxIntegrity == nil {
                            ProgressView().controlSize(.small).padding(.vertical, 20).frame(maxWidth: .infinity)
                        }
                        CloudProxyRow()
                        SharedCredentialsBlock()
                        LocalProxyRow().padding(.top, 20)
                        IssuersBlock()
                    }
                    .frame(maxWidth: 740, alignment: .leading)
                    .padding(.horizontal, 28)
                    .padding(.vertical, 24)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .sandboxReads()
    }
}

/// The sandbox issuers of the account's proxy (ADR 0036 §4): each with the
/// profiles its sandboxes may use and its limits. Its page changes them
/// («Manage sandbox profiles…»), with the exact change before signing.
private struct IssuersBlock: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        if let proxy = model.credentialProxy, proxy.mode != .none {
            VStack(alignment: .leading, spacing: 8) {
                SectionLabel("Sandbox issuers")
                if proxy.issuers.isEmpty {
                    Text("No agent may start sandboxes through this proxy yet. An agent’s page lets one, once the proxy holds a profile.")
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    FieldBlock {
                        ForEach(Array(proxy.issuers.enumerated()), id: \.element.agentId) { index, row in
                            if index > 0 { Rule() }
                            IssuerRow(row: row)
                        }
                    }
                }
            }
            .padding(.top, 28)
        }
    }
}

/// One issuer: its name (its own words, on one line), the profiles it may
/// use and its limits, and «Open», which opens its page in Agents.
private struct IssuerRow: View {
    @EnvironmentObject private var model: MacModel
    let row: ProxyIssuerRowInfo

    private var name: String {
        let line = AgentText.line(row.name, max: 40)
        return line.isEmpty ? String(localized: "Issuer \(AgentText.idPrefix(row.agentId))") : line
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: name).font(.ui(13, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                Text(verbatim: IssuerDraft.limits(maxLive: row.maxLive, maxTtlSecs: row.maxTtlSecs))
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                if !row.profiles.isEmpty {
                    Text(verbatim: row.profiles.map { AgentText.line($0, max: 24) }.joined(separator: ", "))
                        .font(.mono(11)).foregroundStyle(Palette.gris)
                        .lineLimit(1).truncationMode(.tail)
                }
            }
            Spacer(minLength: 8)
            SmallAction(title: "Open", label: String(localized: "Open \(name)")) {
                model.openAgent = row.agentId
                model.section = .agents
            }
            .fixedSize()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }
}
