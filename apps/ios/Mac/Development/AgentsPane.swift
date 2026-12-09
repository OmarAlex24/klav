import SwiftUI

/// Agents (ADR 0055 §3.2, ⌘3): the account's agents and «Connect apps»
/// (the clients with Klav's MCP entry and the skill, ⌘6) as tabs of one
/// pane. Each tab is a `Section`, so the shortcuts and every link land on
/// the right one; an agent's page drills down from the first.
struct AgentsHubPane: View {
    @EnvironmentObject private var model: MacModel

    var body: some View {
        Group {
            switch model.section {
            case .clients: ClientsPane()
            default: AgentsPane()
            }
        }
        .paneTabs("Agents", tabs, selected: model.section) { model.section = $0 }
    }

    private var tabs: [PaneTab<Section>] {
        [PaneTab(value: .agents, title: Text("Agents")),
         // What changed outside Klav in a client (T131, T132) is in red.
         PaneTab(value: .clients, title: Text("Connect apps"), alert: !model.shownWarnings.isEmpty)]
    }
}

/// Agents › Agents (ADR 0033 E1, §7.5): «Pause agents» above the
/// list, then the account's agents in groups (`AgentsBoard`): «Waiting for
/// you» with every identifying detail, «Agents», «Infrastructure» (the
/// credential proxies and sandbox issuers) and «Denied or revoked», folded.
/// An agent opens its page, with its full origin, «Permissions» and
/// «Revoke…» (amendment of 2026-11-10, F5).
struct AgentsPane: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer
    @State private var localIds: Set<String> = []
    @State private var showEnded = false

    // The list lives on the model (docs/macos.md §14): coming back paints
    // the last one at once, and a stale one is read again underneath.
    private var agents: [DevAgentInfo] { model.agentsCache.value?.agents ?? [] }
    private var revocations: [RevocationInfo] { model.agentsCache.value?.revocations ?? [] }
    private var problem: String? { model.agentsCache.problem }
    private var loaded: Bool { model.agentsCache.settledOnce }

    var body: some View {
        Group {
            if let id = model.openAgent {
                AgentPage(agentId: id).id(id)
            } else {
                list
            }
        }
        .sheet(item: $model.revoking) { request in
            RevokeSheet(agentId: request.agentId)
                .environmentObject(model)
                .frame(width: 540, height: 660)
        }
        .sheet(item: $model.changingGrant) { request in
            GrantSheet(agentId: request.agentId)
                .environmentObject(model)
                .frame(width: 580, height: 640)
        }
    }

    private var list: some View {
        let board = AgentsBoard(agents) { revocationText(of: $0) != nil }
        return VStack(spacing: 0) {
            PaneHeader(title: "Agents", detail: loaded ? detail(board) : nil)
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    PauseBar()
                    if let problem { Notice(text: problem).padding(.top, 16) }
                    if loaded && agents.isEmpty { empty.padding(.top, 28) }
                    group("Waiting for you", board.waiting, board: board)
                    group("Agents", board.agents, board: board)
                    group("Infrastructure", board.infrastructure, board: board)
                    if board.closedCount > 0 { closed(board) }
                }
                .frame(maxWidth: 740, alignment: .leading)
                .padding(.horizontal, 28)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .task(id: model.paneReadKey(.agents)) { await load() }
    }

    private func detail(_ board: AgentsBoard) -> String {
        board.waiting.isEmpty
            ? String(localized: "\(Int64(board.activeCount)) with access")
            : String(localized: "\(Int64(board.activeCount)) with access · \(Int64(board.waiting.count)) waiting")
    }

    @ViewBuilder
    private func group(_ title: LocalizedStringKey, _ list: [DevAgentInfo], board: AgentsBoard) -> some View {
        if !list.isEmpty {
            SectionLabel(title).padding(.top, 28).padding(.bottom, 10)
            rows(list, board: board)
        }
    }

    private func rows(_ list: [DevAgentInfo], board: AgentsBoard) -> some View {
        FieldBlock {
            ForEach(Array(list.enumerated()), id: \.element.agent.id) { index, item in
                if index > 0 { Rule() }
                DevAgentRow(item: item, pause: pause(of: item),
                            isLocal: localIds.contains(item.agent.id),
                            sharesName: board.sharesName(item),
                            cloud: model.cloudProxy,
                            revocation: revocationText(of: item.agent.id))
            }
        }
    }

    /// «Denied or revoked (N)», folded like the ended sandboxes. A
    /// revocation with work left (keys to change, a record that can't be
    /// read) stays in sight, folded or not.
    @ViewBuilder
    private func closed(_ board: AgentsBoard) -> some View {
        Button { showEnded.toggle() } label: {
            HStack(spacing: 8) {
                IconView(icon: .back, size: 12)
                    .rotationEffect(.degrees(showEnded ? -90 : 180))
                    .foregroundStyle(Palette.gris)
                SectionLabel("Denied or revoked (\(Int64(board.closedCount)))")
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityValue(showEnded ? Text("Shown") : Text("Hidden"))
        .padding(.top, 28)
        .padding(.bottom, 10)
        if !board.unfinished.isEmpty {
            rows(board.unfinished, board: board)
        }
        if showEnded && !board.ended.isEmpty {
            rows(board.ended, board: board)
                .padding(.top, board.unfinished.isEmpty ? 0 : 10)
        }
    }

    /// What is left of an agent's revocation, as its page says it: the
    /// record that can't be read for a revoked agent, or the key change.
    private func revocationText(of id: String) -> String? {
        let flow = model.revocationFlows[id]
        if model.info?.revocationsUnreadable == true, flow == nil,
           agents.contains(where: { $0.agent.id == id && $0.agent.status == "revoked" }) {
            return model.info?.revocationsNewer == true ? RevokeWords.newerRecord : RevokeWords.unreadableRecord(id)
        }
        return RevokeWords.state(flow, left: model.keysLeft(of: id, listed: revocations))
    }

    /// What stops the agent now: `klavd`'s status first (a pause made a
    /// moment ago, or one only on this Mac), then the server's list.
    private func pause(of item: DevAgentInfo) -> AgentPauseInfo? { Pauses(model.pauses).stopping(item) }

    private var empty: some View {
        HStack(alignment: .top, spacing: 18) {
            DitherView(kind: .band, palette: .blue, pixel: 3)
                .frame(width: 40, height: 88)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text("No agent yet").font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                Text("Connect Claude Code, Codex or Cursor in Connect apps, and approve it here with Touch ID. For anything else, in the agent’s terminal: klav agent register --name <name>")
                    .font(.ui(13)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                Button("Connect an app") { model.section = .clients }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .fixedSize()
                    .padding(.top, 6)
            }
        }
    }

    private func load() async {
        if installer.system.refusal(for: installer.paths) == nil {
            localIds = LocalAgents.ids(in: installer.paths.klavHome)
        }
        await model.loadAgents()
        // «Klav Cloud · attested» needs Klav Cloud's row: read it once if
        // no other pane has (the enclave limits attestations, so never
        // again while there is an answer).
        if model.cloudProxy == nil,
           agents.contains(where: { $0.agent.status == "active" && AgentRowWords.isKlavCloud($0, cloud: nil) }) {
            await model.loadCredentialProxy(ifMissing: true)
        }
    }
}

/// One agent. Waiting for the person, the row keeps every identifying
/// detail (the start of the ID, the origin with its host, the note
/// «according to the agent») for the decision to trust it. Otherwise it
/// reads in three lines: the name with a role badge where it helps and the
/// start of the ID only when another agent has the same name; the person's
/// label or where it runs («Klav Cloud · attested»); its projects and when
/// it was last used. The page keeps the full host, the ID and the note.
private struct DevAgentRow: View {
    @EnvironmentObject private var model: MacModel
    let item: DevAgentInfo
    let pause: AgentPauseInfo?
    /// This agent's local config (`agents/<name>.json`) lives on this Mac.
    let isLocal: Bool
    /// Another agent of the account shows the same name.
    let sharesName: Bool
    /// Klav Cloud's proxy as last read, for «attested».
    let cloud: HostedProxyInfo?
    /// «Revoked. Keys left to change (3 of 5)», while a revocation's key
    /// change is not finished.
    let revocation: String?
    @State private var problem: String?
    @State private var busy = false
    @State private var hovered = false

    private var agent: AgentItem { item.agent }
    private var waiting: Bool { agent.status == "pending" }

    /// The row reads as a link to the agent's page: the summary (to the
    /// buttons) and the chevron (to the edge) open it, and the whole row
    /// tints on hover, like Vault health's rows. «Pause», «Resume» and
    /// «Activity» keep their own hit areas between the two.
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 0) {
                Button(action: open) {
                    summary
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                        .padding(.leading, 14)
                        .padding(.trailing, 12)
                        .padding(.vertical, 12)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityHint(Text("Opens the agent’s page"))
                VStack(alignment: .trailing, spacing: 8) {
                    state
                    HStack(spacing: 6) { actions }
                }
                .fixedSize()
                .padding(.vertical, 12)
                Button(action: open) {
                    IconView(icon: .back, size: 12)
                        .rotationEffect(.degrees(180))
                        .foregroundStyle(hovered ? Palette.tinta : Palette.gris)
                        .frame(maxHeight: .infinity)
                        .padding(.leading, 12)
                        .padding(.trailing, 14)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityHidden(true)
            }
            .fixedSize(horizontal: false, vertical: true)
            if revocation != nil || problem != nil {
                VStack(alignment: .leading, spacing: 8) {
                    if let revocation {
                        HStack(spacing: 8) {
                            Rectangle().fill(Palette.rojo).frame(width: 7, height: 7)
                            Text(verbatim: revocation).font(.ui(12, .medium)).foregroundStyle(Palette.tinta)
                        }
                    }
                    if let problem { Notice(text: problem) }
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 12)
            }
        }
        .background(hovered ? Palette.niebla.opacity(0.6) : Color.clear)
        .onHover { hovered = $0 }
        .disabled(busy)
    }

    private func open() { model.openAgent = agent.id }

    private var roleColor: Color {
        switch item.role {
        case .proxy: return Palette.cobalto
        case .sandboxIssuer: return Palette.tinta
        case .standard: return Palette.gris
        }
    }

    private var summary: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 8) {
                Text(verbatim: AgentText.line(agent.name, max: 64))
                    .font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
                if AgentRowWords.showsBadge(item) {
                    Text(verbatim: ActivityWords.roleBadge(item))
                        .font(.ui(11, .medium)).foregroundStyle(roleColor)
                        .padding(.horizontal, 6).frame(height: 19)
                        .overlay(Rectangle().strokeBorder(roleColor.opacity(item.role == .standard ? 0.5 : 1), lineWidth: 1))
                }
                if isLocal {
                    Text("On this Mac")
                        .font(.ui(11, .medium)).foregroundStyle(Palette.tinta)
                        .padding(.horizontal, 6).frame(height: 19)
                        .background(Palette.niebla)
                }
                if waiting || sharesName {
                    Text(verbatim: AgentText.idPrefix(agent.id))
                        .font(.mono(11)).foregroundStyle(Palette.gris)
                }
            }
            if waiting { identity } else if let subtitle = AgentRowWords.subtitle(item, cloud: cloud) {
                Text(verbatim: subtitle)
                    .font(.ui(12.5, .medium))
                    .foregroundStyle(ActivityWords.personLabelSummary(item) != nil ? Palette.cobalto : Palette.tinta)
                    .lineLimit(1)
            }
            Text(verbatim: AgentRowWords.meta(item))
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Everything that tells who is asking, for the decision to trust it:
    /// the person's label, the origin from the signed grants with its host,
    /// and the note, in the agent's words.
    @ViewBuilder
    private var identity: some View {
        if let personLabel = ActivityWords.personLabelSummary(item) {
            Text(verbatim: personLabel)
                .font(.ui(12.5, .medium)).foregroundStyle(Palette.cobalto)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let origin = ActivityWords.originSummary(item) {
            Text(verbatim: origin)
                .font(.ui(12.5, .medium)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let note = agent.note, !note.isEmpty {
            Text("\("“\(AgentText.line(note, max: 120))”") (according to the agent)")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .lineLimit(1)
        }
    }

    @ViewBuilder
    private var state: some View {
        if let pause {
            VStack(alignment: .trailing, spacing: 3) {
                Text("Paused")
                    .font(.ui(11, .medium)).foregroundStyle(Palette.cobalto)
                    .padding(.horizontal, 6).frame(height: 20)
                    .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
                Text(verbatim: PauseWords.agentState(pause))
                    .font(.ui(12)).foregroundStyle(Palette.gris)
            }
        } else {
            Text(verbatim: status)
                .font(.ui(12, .medium))
                .foregroundStyle(agent.status == "active" ? Palette.cobalto : Palette.gris)
        }
    }

    private var status: String {
        switch agent.status {
        case "active": return String(localized: "Has access")
        case "denied": return String(localized: "Denied")
        case "revoked": return String(localized: "Revoked")
        default: return String(localized: "Waiting")
        }
    }

    @ViewBuilder
    private var actions: some View {
        switch agent.status {
        case "pending" where agent.credentialProxy:
            // The account's proxy gets credentials one by one: its first
            // one, allowed here or in Sentinel › Credentials, approves it
            // (ADR 0036 §2).
            SmallAction(title: "Allow credential…") { model.allowInSentinel() }
        case "pending":
            SmallAction(title: "Review in Requests") { model.section = .requests }
        case "active":
            if let pause, !pause.everyone {
                SmallAction(title: busy ? "Waiting…" : "Resume") { Task { await resume() } }
            } else if pause == nil {
                Menu {
                    ForEach(PauseLength.allCases) { length in
                        Button(length.label) { Task { await self.pause(length.minutes) } }
                    }
                } label: {
                    Text("Pause")
                        .font(.ui(11, .medium)).foregroundStyle(Palette.tinta)
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .menuIndicator(.hidden)
                .padding(.horizontal, 7)
                .frame(height: 22)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                .fixedSize()
            }
            SmallAction(title: "Activity") { model.openActivity(agent: agent.id) }
        default:
            SmallAction(title: "Activity") { model.openActivity(agent: agent.id) }
        }
    }

    private func pause(_ minutes: Int?) async {
        busy = true
        problem = nil
        do { try await model.pauseAgents(agentId: agent.id, minutes: minutes) } catch { problem = describe(error) }
        busy = false
    }

    private func resume() async {
        busy = true
        problem = nil
        do { try await model.resumeAgents(agentId: agent.id) } catch { problem = describe(error) }
        busy = false
    }
}
