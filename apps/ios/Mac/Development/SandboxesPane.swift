import SwiftUI

/// Sentinel › Sandboxes (ADR 0036 E2, E4; ADR 0055 §3.2): what runs. A
/// security problem apart from the warnings, a red line only when Setup
/// needs the person, the theft signals in red, «Active sandboxes» with
/// «Revoke all» and «Revoke» on each row, and «Ended in the last 24 h»,
/// folded. Revoking asks nothing (E2.3). Without Sentinel, the agent's
/// setup prompt. The proxies, Klav Cloud Sentinel and the issuers are in
/// Setup; what Sentinel holds, in Credentials.
struct SandboxesPane: View {
    @EnvironmentObject private var model: MacModel
    @State private var showEnded = false
    /// «List» or «Map» (docs/macos.md §13); the list by default.
    @AppStorage("KlavSandboxesView") private var mode: PaneMode = .list
    /// The map's groups of sandboxes the person opened, by node ID.
    @State private var expandedGroups: Set<String> = []

    var body: some View {
        // Ages grow while the pane is open, without reading again.
        TimelineView(.periodic(from: .now, by: 30)) { context in
            let now = Int64(context.date.timeIntervalSince1970 * 1000)
            let board = model.sandboxBoard(now: now)
            VStack(spacing: 0) {
                PaneHeader(title: "Sandboxes", detail: detail(board), accessory: AnyView(PaneModeToggle(mode: $mode)))
                if mode == .map {
                    map(board)
                } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        if let integrity = model.sandboxIntegrity {
                            SecurityBlock(text: integrity.text, detail: integrity.detail, command: integrity.command) {
                                SmallAction(title: "Read again") { Task { await model.loadSandboxes(maxAge: 0) } }
                                    .fixedSize()
                            }
                            .padding(.bottom, 16)
                        }
                        // In every state of the pane: without a list, after
                        // a failed read, while the first one runs (E3.3).
                        ForEach(model.unregisteredRevocations) { check in
                            UnregisteredRevocationBlock(check: check).padding(.bottom, 16)
                        }
                        if let board {
                            content(board)
                        } else if let problem = model.sandboxProblem {
                            Notice(text: problem)
                        }
                        // Without a list, what the last action answered
                        // (a failed «Revoke again») still shows.
                        if board == nil, let notice = model.shownSandboxNotice {
                            Notice(text: notice.text, tone: notice.error ? .error : .info).padding(.top, 12)
                        }
                        if board == nil, model.sandboxProblem == nil, model.sandboxIntegrity == nil {
                            ProgressView().controlSize(.small).padding(.top, 40).frame(maxWidth: .infinity)
                        }
                    }
                    .frame(maxWidth: 740, alignment: .leading)
                    .padding(.horizontal, 28)
                    .padding(.vertical, 24)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                }
            }
        }
        .sandboxReads()
        // The map draws Klav Cloud Sentinel, and its red line shows here:
        // its row, read once for a while by whichever pane asks first (the
        // enclave limits attestations).
        .task(id: model.paneReadKey(.credentialProxy)) { await model.loadCredentialProxy() }
        .sheet(isPresented: $model.revokingAllSandboxes, onDismiss: { model.revokeAllFor = nil }) {
            RevokeAllSandboxesSheet()
                .environmentObject(model)
                .frame(width: 520, height: 520)
        }
    }

    /// The map: the vault, the proxies, the issuers, the live sandboxes and
    /// the APIs they reach. What can't wait (a security problem, a theft
    /// signal, the pause, a revocation the log didn't show) stays above it,
    /// as in the list.
    private func map(_ board: SandboxBoard?) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if let integrity = model.sandboxIntegrity {
                SecurityBlock(text: integrity.text, detail: integrity.detail, command: integrity.command) {
                    SmallAction(title: "Read again") { Task { await model.loadSandboxes(maxAge: 0) } }
                        .fixedSize()
                }
            }
            ForEach(model.unregisteredRevocations) { check in UnregisteredRevocationBlock(check: check) }
            if let board {
                if let security = board.security {
                    SecurityBlock(text: SandboxWords.security(security, everyProxy: board.everyProxysRows),
                                  command: { if case .preferencesByAgent = security { true } else { false } }())
                }
                if board.paused { PausedLine() }
                // One red line each: the map shows the sandbox in red, and the
                // list has the whole block with its actions.
                ForEach(board.thefts, id: \.sandboxId) { theft in
                    AlertLine(text: String(localized: "Theft signal in “\(AgentText.line(theft.label, max: 40))”")) { mode = .list }
                }
                ForEach(board.warnings, id: \.self) { warning in
                    Notice(text: AgentText.line(warning, max: 300), tone: .info)
                }
            }
            if let problem = model.sandboxProblem { Notice(text: problem) }
            if let problem = model.cloudProxyProblem { Notice(text: problem) }
            if let notice = model.shownSandboxNotice {
                Notice(text: notice.text, tone: notice.error ? .error : .info)
            }
            if board == nil, model.sandboxProblem == nil, model.sandboxIntegrity == nil {
                ProgressView().controlSize(.small).padding(.top, 40).frame(maxWidth: .infinity)
            } else {
                TopologyMapView(graph: TopologyBuilder.graph(.sandboxes, model.topologyInput(mcp: nil, expanded: expandedGroups)),
                                open: { node in
                                    if node.opens == .sandboxes { mode = .list } else { model.openTopologyNode(node) }
                                },
                                share: { model.allowInSentinel() },
                                toggle: { node in expandedGroups.formSymmetricDifference([node.id]) })
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 18)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    /// What in Setup needs the person, one line each: a heartbeat the
    /// server held back, Klav Cloud Sentinel failing its check. A quiet or
    /// healthy proxy says nothing here.
    private func setupAlerts(_ board: SandboxBoard) -> [String] {
        var lines: [String] = []
        if board.proxy?.noSigns == .rollback {
            lines.append(String(localized: "Security warning: the server held your proxy’s latest heartbeat back."))
        }
        if let cloud = model.cloudProxy, cloud.needsAttention, let line = CloudProxyWords.headline(cloud) {
            lines.append(line)
        }
        return lines
    }

    private func detail(_ board: SandboxBoard?) -> String? {
        guard let board, !board.noProxy || !board.live.isEmpty else { return nil }
        return String(localized: "\(Int64(board.live.count)) live")
    }

    @ViewBuilder
    private func content(_ board: SandboxBoard) -> some View {
        if let security = board.security {
            SecurityBlock(text: SandboxWords.security(security, everyProxy: board.everyProxysRows),
                          command: { if case .preferencesByAgent = security { true } else { false } }())
                .padding(.bottom, 16)
        }
        if board.paused {
            PausedLine().padding(.bottom, 16)
        }
        if board.noProxy {
            // No Sentinel yet: how to set it up, with an agent's help.
            SentinelAgentPromptCard(openSetup: { model.section = .proxies })
        } else {
            CloudTrafficRow().padding(.bottom, 12)
            // Which issuers may hand their sandboxes a github.com profile.
            FieldBlock { GitHubAccessRow(inSection: .sandboxes) }.padding(.bottom, 12)
        }
        // Setup's state shows here only when it needs the person.
        ForEach(setupAlerts(board), id: \.self) { line in
            AlertLine(text: line, actionTitle: "Open setup") { model.section = .proxies }
                .padding(.bottom, 12)
        }
        ForEach(board.warnings, id: \.self) { warning in
            Notice(text: AgentText.line(warning, max: 300), tone: .info).padding(.top, 12)
        }
        if let problem = model.sandboxProblem { Notice(text: problem).padding(.top, 12) }
        if let notice = model.shownSandboxNotice {
            Notice(text: notice.text, tone: notice.error ? .error : .info).padding(.top, 12)
        }

        if board.showsList {
            if !board.thefts.isEmpty {
                SectionLabel("Theft signals").padding(.top, 28).padding(.bottom, 10)
                VStack(spacing: 10) {
                    ForEach(board.thefts, id: \.sandboxId) { theft in TheftBlock(sandbox: theft, board: board) }
                }
            }
            activeHeader(board).padding(.top, 28).padding(.bottom, 10)
            if board.live.isEmpty {
                Text("No sandbox is connected. Start one in the app where you open your projects.")
                    .font(.ui(13)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                rows(board.live, board: board)
            }
            if !board.ended.isEmpty { ended(board) }
            source(board).padding(.top, 24)
        }
    }

    private func activeHeader(_ board: SandboxBoard) -> some View {
        HStack(spacing: 10) {
            if board.everyProxysRows {
                SectionLabel("Active sandboxes (all proxies)")
            } else {
                SectionLabel("Active sandboxes")
            }
            if !board.revokeAll.isEmpty {
                SmallAction(title: "Revoke all…") {
                    model.revokeAllFor = nil
                    model.revokingAllSandboxes = true
                }
                    .fixedSize()
            }
        }
    }

    private func rows(_ list: [SandboxInfo], board: SandboxBoard) -> some View {
        FieldBlock {
            ForEach(Array(list.enumerated()), id: \.element.sandboxId) { index, sandbox in
                if index > 0 { Rule() }
                SandboxRow(sandbox: sandbox, board: board)
            }
        }
    }

    @ViewBuilder
    private func ended(_ board: SandboxBoard) -> some View {
        Button { showEnded.toggle() } label: {
            HStack(spacing: 8) {
                IconView(icon: .back, size: 12)
                    .rotationEffect(.degrees(showEnded ? -90 : 180))
                    .foregroundStyle(Palette.gris)
                SectionLabel("Ended in the last 24 h (\(Int64(board.ended.count)))")
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityValue(showEnded ? Text("Shown") : Text("Hidden"))
        .padding(.top, 28)
        .padding(.bottom, 10)
        if showEnded { rows(board.ended, board: board) }
    }

    /// Where the list comes from, and «Read again» (each read syncs and
    /// verifies the log).
    private func source(_ board: SandboxBoard) -> some View {
        HStack(spacing: 10) {
            Text(verbatim: String(localized: "From the verified log, up to event #\(Int64(board.list.verifiedEvents)).")
                 + " " + SandboxWords.read(board.readMs, now: board.now))
                .font(.ui(12)).foregroundStyle(Palette.gris)
            Spacer(minLength: 8)
            SmallAction(title: "Read again") {
                Task {
                    await model.loadSandboxes(maxAge: 0)
                    await model.loadCredentialProxy(force: true)
                }
            }
            .disabled(model.readingSandboxes)
        }
    }
}

extension View {
    /// The reads a pane about sandboxes keeps going while it is open: the
    /// list every minute, so the proxy's quiet is judged again by
    /// `klav-client` (each read syncs and verifies the log, so not more
    /// often), and the proxy on this Mac (E3.5), its live connections,
    /// every 10 s through its local socket.
    func sandboxReads() -> some View { modifier(SandboxReads()) }
}

private struct SandboxReads: ViewModifier {
    @EnvironmentObject private var model: MacModel

    func body(content: Content) -> some View {
        content
            .task(id: model.generation) {
                while !Task.isCancelled {
                    await model.loadSandboxes(maxAge: 30)
                    try? await Task.sleep(for: .seconds(60))
                }
            }
            .task(id: model.generation) {
                while !Task.isCancelled {
                    await model.loadLocalProxy()
                    try? await Task.sleep(for: .seconds(10))
                }
            }
    }
}

/// A red line with its way out: «Open the list» above the map, «Open
/// setup» above the list.
private struct AlertLine: View {
    let text: String
    var actionTitle: LocalizedStringKey = "Open the list"
    let open: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Rectangle().fill(Palette.rojo).frame(width: 7, height: 7)
            Text(verbatim: text).font(.ui(13, .medium)).foregroundStyle(Palette.rojo)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            SmallAction(title: actionTitle, action: open).fixedSize()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .overlay(Rectangle().strokeBorder(Palette.rojo, lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

// MARK: - The proxy

/// The header (ADR 0036 §13, E4): the account's proxy with its short ID,
/// paused or not, the age of its heartbeat or why there are no signs. A
/// heartbeat that went back is a security warning, in red. Without a
/// proxy: what is lost and how to set one, in the terminal. It heads
/// Sentinel › Setup (ADR 0055 §3.2).
struct ProxyBlock: View {
    let board: SandboxBoard
    /// The account's proxy runs on this Mac (E4).
    var onThisMac = false

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            IconView(icon: .cube, size: 16)
                .foregroundStyle(Palette.tinta)
                .frame(width: 28, height: 28)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            VStack(alignment: .leading, spacing: 6) {
                if let proxy = board.proxy { withProxy(proxy) } else { withoutProxy }
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .overlay(Rectangle().strokeBorder(rollback ? Palette.rojo : Palette.linea, lineWidth: 1))
        .crossCorners()
    }

    private var rollback: Bool { board.proxy?.noSigns == .rollback }

    @ViewBuilder
    private func withProxy(_ proxy: SandboxProxyInfo) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("Credential proxy").font(.ui(12)).foregroundStyle(Palette.gris)
            Spacer(minLength: 8)
            if onThisMac {
                Text(verbatim: LocalProxyWords.onThisMac)
                    .font(.ui(11, .medium)).foregroundStyle(Palette.tinta)
                    .padding(.horizontal, 6).frame(height: 20)
                    .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            }
            if board.paused {
                Text("Paused")
                    .font(.ui(11, .medium)).foregroundStyle(Palette.cobalto)
                    .padding(.horizontal, 6).frame(height: 20)
                    .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
            }
        }
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(verbatim: SandboxWords.proxyName(proxy))
                .font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
            Text(verbatim: "ID \(SandboxWords.idPrefix(proxy.agentId))")
                .font(.mono(11)).foregroundStyle(Palette.gris)
                .textSelection(.enabled)
        }
        let (text, tone) = SandboxWords.heartbeat(proxy, paused: board.paused, now: board.now, readMs: board.readMs,
                                                  stale: board.stale)
        if tone == .alert {
            HStack(alignment: .top, spacing: 8) {
                Rectangle().fill(Palette.rojo).frame(width: 7, height: 7).padding(.top, 5)
                Text(verbatim: text)
                    .font(.ui(13, .medium)).foregroundStyle(Palette.rojo)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        } else {
            Text(verbatim: text)
                .font(.ui(12.5)).foregroundStyle(tone == .agent ? Palette.cobalto : Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
        // Without live sandboxes the proxy beats every 30 minutes (E3.3).
        if board.live.isEmpty, tone != .alert, !board.paused, !board.stale {
            Text("Without live sandboxes it checks in every 30 minutes.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
        }
    }

    /// Setup shows the block only with a proxy or a security problem
    /// (without one, it offers the two ways to set Sentinel up): no proxy
    /// here means none is trusted, and Sandboxes says why.
    private var withoutProxy: some View {
        Text("No proxy trusted").font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
    }
}

/// A security problem, above everything, in red: the list's flag, or a
/// read that failed its checks. With the flag, or a proxy setting the
/// server doesn't list, the terminal's command (the app can't set the
/// proxy). A check this build has no words for shows `klav-client`'s own,
/// apart, under their label.
private struct SecurityBlock<Actions: View>: View {
    let text: String
    var detail: String?
    var command = false
    @ViewBuilder var actions: () -> Actions

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            Rectangle().fill(Palette.rojo).frame(width: 2)
            VStack(alignment: .leading, spacing: 6) {
                Text("Security problem").font(.ui(15, .semibold)).foregroundStyle(Palette.rojo)
                Text(verbatim: text)
                    .font(.ui(13)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                if let detail {
                    Text("What the check said (in English):")
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .padding(.top, 2)
                    Text(verbatim: detail)
                        .font(.mono(12)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                if command {
                    Text("The terminal changes it, with Touch ID:")
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .padding(.top, 2)
                    Text(verbatim: SandboxWords.chooseProxy)
                        .font(.mono(12)).foregroundStyle(Palette.tinta)
                        .textSelection(.enabled)
                }
                actions().padding(.top, 4)
            }
            .padding(14)
            Spacer(minLength: 0)
        }
        .background(Palette.niebla)
        .overlay(Rectangle().strokeBorder(Palette.rojo, lineWidth: 1))
        .crossCorners()
    }
}

extension SecurityBlock where Actions == EmptyView {
    init(text: String, command: Bool = false) {
        self.init(text: text, detail: nil, command: command) { EmptyView() }
    }
}

/// «The server didn’t register your revocation» (ADR 0036 E3.3): a read
/// after the server's answer doesn't show it in the verified log. Klav
/// checks again on every read; the person can revoke again, pause agents
/// or open the proxy's page to revoke it.
private struct UnregisteredRevocationBlock: View {
    @EnvironmentObject private var model: MacModel
    let check: RevocationCheck
    @State private var busy = false

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            Rectangle().fill(Palette.rojo).frame(width: 2)
            VStack(alignment: .leading, spacing: 6) {
                Text("The server didn’t register your revocation")
                    .font(.ui(15, .semibold)).foregroundStyle(Palette.rojo)
                Text(verbatim: SandboxWords.unregistered(check))
                    .font(.ui(13)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 6) {
                    SmallAction(title: busy ? "Revoking…" : "Revoke again") { Task { await again() } }
                        .disabled(busy)
                    SmallAction(title: "Pause agents…") { model.section = .agents }
                    SmallAction(title: "Open the proxy") {
                        model.openAgent = check.proxyId
                        model.section = .agents
                    }
                }
                .padding(.top, 4)
            }
            .padding(14)
            Spacer(minLength: 0)
        }
        .overlay(Rectangle().strokeBorder(Palette.rojo, lineWidth: 1))
        .crossCorners()
        .accessibilityElement(children: .contain)
    }

    private func again() async {
        busy = true
        do { _ = try await model.revokeAgain(check) } catch { model.say(SandboxWords.failure(error), error: true) }
        busy = false
    }
}

/// «Agents are paused: no sandbox can use the proxy» (E4), with the mark
/// of the pause.
private struct PausedLine: View {
    var body: some View {
        HStack(spacing: 10) {
            CompactMark().frame(width: 6, height: 22)
            Text("Agents are paused: no sandbox can use the proxy.")
                .font(.ui(13, .medium)).foregroundStyle(Palette.cobalto)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
    }
}

// MARK: - Rows

/// The label in quotes, marked as the issuer's (T136), with the start of
/// the sandbox's ID. The provider its start names goes first, inside what
/// the marker covers: it is the issuer's word too. Only the label gives way
/// when the row is narrow, never the marker.
private struct SandboxLabel: View {
    let sandbox: SandboxInfo
    var color: Color = Palette.tinta

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            if let provider = SandboxProvider.infer(label: sandbox.label) {
                ProviderBadge(provider: provider)
            }
            Text(verbatim: SandboxWords.quoted(sandbox.label))
                .font(.ui(14, .medium)).foregroundStyle(color)
                .lineLimit(1).truncationMode(.tail)
            Text("according to the issuer").font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize()
            Text(verbatim: SandboxWords.idPrefix(sandbox.sandboxId))
                .font(.mono(11)).foregroundStyle(Palette.gris)
                .fixedSize()
        }
    }
}

/// The provider a sandbox's label names: its line icon and name, small and
/// grey, said as the issuer's word (T136).
struct ProviderBadge: View {
    let provider: SandboxProvider

    var body: some View {
        HStack(spacing: 4) {
            IconView(icon: provider.icon, size: 12)
            Text(verbatim: provider.name).font(.ui(11, .medium))
        }
        .foregroundStyle(Palette.gris)
        .padding(.horizontal, 5)
        .frame(height: 18)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .fixedSize()
        .help(Text(verbatim: SandboxWords.provider(provider)))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: SandboxWords.provider(provider)))
    }
}

/// The issuer, which opens its page in Agents.
private struct IssuerLink: View {
    @EnvironmentObject private var model: MacModel
    let sandbox: SandboxInfo

    var body: some View {
        Button {
            model.openAgent = sandbox.issuerId
            model.section = .agents
        } label: {
            Text(verbatim: SandboxWords.issuer(sandbox))
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .underline(true, color: Palette.linea)
        }
        .buttonStyle(.plain)
        .accessibilityHint(Text("Opens the issuer’s page"))
    }
}

private struct SandboxRow: View {
    @EnvironmentObject private var model: MacModel
    let sandbox: SandboxInfo
    let board: SandboxBoard
    @State private var busy = false

    /// Two lines: the label with its state and «Revoke», then its profiles,
    /// issuer and expiry. What it was given by hand, its connection and a
    /// note only when there is one.
    var body: some View {
        let (state, note, tone) = SandboxWords.state(sandbox, paused: board.paused, now: board.now)
        let live = SandboxBoard.isLive(sandbox)
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                SandboxLabel(sandbox: sandbox)
                Spacer(minLength: 8)
                if live && board.paused {
                    Text("Paused")
                        .font(.ui(11, .medium)).foregroundStyle(Palette.cobalto)
                        .padding(.horizontal, 6).frame(height: 20)
                        .overlay(Rectangle().strokeBorder(Palette.cobalto, lineWidth: 1))
                        .fixedSize()
                }
                Text(verbatim: state)
                    .font(.ui(12, .medium))
                    .foregroundStyle(tone == .agent ? Palette.cobalto : tone == .alert ? Palette.rojo : Palette.gris)
                    .fixedSize()
                if SandboxBoard.revocable(sandbox) {
                    SmallAction(title: busy ? "Revoking…" : "Revoke",
                                label: String(localized: "Revoke \(SandboxWords.quoted(sandbox.label))")) {
                        Task { await revoke() }
                    }
                    .disabled(busy)
                    .fixedSize()
                }
            }
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(verbatim: SandboxWords.profiles(sandbox))
                    .font(.ui(12.5)).foregroundStyle(Palette.tinta)
                    .lineLimit(1).truncationMode(.tail)
                Text(verbatim: "·").font(.ui(12)).foregroundStyle(Palette.gris)
                IssuerLink(sandbox: sandbox).fixedSize()
                if live {
                    Text(verbatim: "·").font(.ui(12)).foregroundStyle(Palette.gris)
                    Text(verbatim: SandboxWords.expiry(sandbox, now: board.now))
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                        .fixedSize()
                }
                Spacer(minLength: 0)
            }
            if let attached = SandboxWords.attached(sandbox) {
                Text(verbatim: attached)
                    .font(.ui(12)).foregroundStyle(Palette.cobalto)
            }
            if live, !board.paused, let now = model.localProxyBoard.connected(sandbox.sandboxId) {
                // The proxy on this Mac says it now (E3.5).
                Text(verbatim: LocalProxyWords.connection(now))
                    .font(.ui(12)).foregroundStyle(now ? Palette.cobalto : Palette.gris)
            } else if let connection = SandboxWords.connection(sandbox, proxy: board.proxy,
                                                                paused: board.paused, now: board.now,
                                                                readMs: board.readMs, stale: board.stale) {
                Text(verbatim: connection).font(.ui(12)).foregroundStyle(Palette.gris)
            }
            if let note {
                Text(verbatim: note).font(.ui(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }

    private func revoke() async {
        busy = true
        do {
            _ = try await model.revokeSandbox(sandbox)
        } catch KlavError.Locked where model.localProxyBoard.onThisMac
                                        && model.localProxyBoard.holds(sandbox.sandboxId) {
            // Klav locked meanwhile: the proxy on this Mac revokes it with
            // no signature (E2.3).
            do {
                model.say(try await model.revokeLocally(sandbox.sandboxId))
            } catch {
                model.say(SandboxWords.failure(error), error: true)
            }
        } catch {
            model.say(SandboxWords.failure(error), error: true)
        }
        busy = false
    }
}

/// A theft signal (E2.1), in red until «Got it»: never hidden.
private struct TheftBlock: View {
    @EnvironmentObject private var model: MacModel
    let sandbox: SandboxInfo
    let board: SandboxBoard
    @State private var problem: String?
    @State private var pausing = false

    var body: some View {
        HStack(alignment: .top, spacing: 0) {
            Rectangle().fill(Palette.rojo).frame(width: 2)
            VStack(alignment: .leading, spacing: 6) {
                Text("Theft signal").font(.ui(12, .medium)).foregroundStyle(Palette.rojo)
                SandboxLabel(sandbox: sandbox)
                HStack(spacing: 6) {
                    IssuerLink(sandbox: sandbox)
                    if let ended = sandbox.endedMs {
                        Text(verbatim: "·").font(.ui(12)).foregroundStyle(Palette.gris)
                        Text(verbatim: String(localized: "Ended \(SandboxWords.ago(board.now - ended))"))
                            .font(.ui(12)).foregroundStyle(Palette.gris)
                    }
                }
                Text(verbatim: SandboxWords.theft)
                    .font(.ui(13)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 2)
                HStack(spacing: 6) {
                    SmallAction(title: "See activity") { model.openActivity(agent: sandbox.proxyId) }
                    SmallAction(title: pausing ? "Pausing…" : "Pause the issuer") { Task { await pauseIssuer() } }
                        .disabled(pausing)
                    Spacer(minLength: 6)
                    SmallAction(title: "Got it") {
                        model.sandboxNotice = nil
                        model.gotIt(theft: sandbox.sandboxId)
                    }
                }
                .padding(.top, 4)
                if let problem { Notice(text: problem) }
            }
            .padding(14)
            Spacer(minLength: 0)
        }
        .overlay(Rectangle().strokeBorder(Palette.rojo, lineWidth: 1))
        .crossCorners()
    }

    /// Pausing the issuer cuts its other sandboxes too (E2.2), asking nothing.
    private func pauseIssuer() async {
        pausing = true
        problem = nil
        model.sandboxNotice = nil
        do { try await model.pauseAgents(agentId: sandbox.issuerId, minutes: nil) } catch { problem = describe(error) }
        pausing = false
    }
}

// MARK: - «Revoke all»

/// One confirmation in a sheet, without Touch ID (E2.2): how many, that it
/// cuts the work of those conversations, and that issuers can start others,
/// with «Pause agents» and each issuer's page to stop that.
private struct RevokeAllSandboxesSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    @State private var busy = false
    @State private var problem: String?

    /// The proxy it signs for, and how many if the list can say: from
    /// «Revoke again» it may be another proxy, or there may be no list.
    private var scope: RevokeAllScope? { model.revokeAllScope }
    private var covered: [SandboxInfo] { scope?.covered ?? [] }

    /// Each issuer once, in the list's order.
    private var issuers: [SandboxInfo] {
        var seen = Set<String>()
        return covered.filter { seen.insert($0.issuerId).inserted }
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let scope, scope.covered == nil {
                        unknownCount(scope)
                    } else {
                        knownCount
                    }
                    if let problem { Notice(text: problem).padding(.top, 16) }
                }
                .padding(28)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            footer
        }
        .background(Palette.papel)
    }

    /// The list on screen is that proxy's: how many, and each issuer.
    @ViewBuilder
    private var knownCount: some View {
        Title(covered.count == 1 ? String(localized: "Revoke 1 sandbox?")
                                 : String(localized: "Revoke \(Int64(covered.count)) sandboxes?"),
              size: 22)
        Text("Every sandbox of your proxy issued so far gets no access from its next call: the conversations working in them stop. Nothing asks for Touch ID, and there is no undo.")
            .font(.ui(13)).foregroundStyle(Palette.tinta)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 10)
        Text("Their issuers can start others. To stop that, pause agents, or pause, remove or revoke each issuer:")
            .font(.ui(13)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 14)
        FieldBlock {
            ForEach(Array(issuers.enumerated()), id: \.element.issuerId) { index, sandbox in
                if index > 0 { Rule() }
                HStack {
                    Text(verbatim: SandboxWords.issuer(sandbox))
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                    Spacer()
                    SmallAction(title: "Open") {
                        model.openAgent = sandbox.issuerId
                        model.section = .agents
                        dismiss()
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
            }
        }
        .padding(.top, 10)
    }

    /// No list, or not that proxy's: it can't say how many, and still
    /// revokes them all.
    @ViewBuilder
    private func unknownCount(_ scope: RevokeAllScope) -> some View {
        Title(String(localized: "Revoke every sandbox of this proxy?"), size: 22)
        Text(verbatim: String(localized: "Klav can’t tell right now how many sandboxes this covers. Every sandbox the proxy with ID \(SandboxWords.idPrefix(scope.proxyId)) has issued so far gets no access from its next call, and the conversations working in them stop. Their issuers can start others; to stop that, pause agents. Nothing asks for Touch ID, and there is no undo."))
            .font(.ui(13)).foregroundStyle(Palette.tinta)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 10)
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Button("Pause agents…") {
                model.section = .agents
                dismiss()
            }
            .buttonStyle(SecondaryButtonStyle(compact: true))
            .fixedSize()
            Spacer()
            Button("Cancel") { dismiss() }
                .buttonStyle(SecondaryButtonStyle(compact: true))
                .keyboardShortcut(.cancelAction)
                .fixedSize()
            Button(busy ? String(localized: "Revoking…") : String(localized: "Revoke all")) {
                Task { await revoke() }
            }
            .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
            .disabled(busy || scope == nil || scope?.covered?.isEmpty == true)
            .fixedSize()
        }
        .padding(.horizontal, 20)
        .frame(height: 64)
        .overlay(alignment: .top) { Rule() }
    }

    private func revoke() async {
        guard scope != nil else { return }
        busy = true
        problem = nil
        do {
            _ = try await model.confirmRevokeAll()
            dismiss()
        } catch {
            problem = SandboxWords.failure(error)
        }
        busy = false
    }
}

// MARK: - The menu bar

/// The theft signals in the menu bar's panel (ADR 0036 E4), in red beside
/// the other red notices, whatever else the panel shows. «See» opens
/// Development › Sandboxes.
struct SandboxTheftsView: View {
    @EnvironmentObject private var model: MacModel
    var open: (() -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            // A read that failed its checks drops the list, theft signals
            // included: say so here, in red, instead of going quiet.
            if model.sandboxIntegrity != nil {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("The sandbox list failed its security checks")
                        .font(.ui(12.5, .medium)).foregroundStyle(Palette.rojo)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 6)
                    SmallAction(title: "See") {
                        model.openSandboxes()
                        open?()
                    }
                }
            }
            ForEach(model.shownThefts, id: \.sandboxId) { theft in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(verbatim: String(localized: "Theft signal in \(SandboxWords.quoted(theft.label)) (according to the issuer)"))
                        .font(.ui(12.5, .medium)).foregroundStyle(Palette.rojo)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 6)
                    SmallAction(title: "See", label: String(localized: "See the theft signal in \(SandboxWords.quoted(theft.label))")) {
                        model.openSandboxes()
                        open?()
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
}
