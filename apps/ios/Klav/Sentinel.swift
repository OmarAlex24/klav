import SwiftUI

/// Where Sentinel leads, from Agents or from Settings.
enum SentinelRoute: Hashable {
    case home, sandboxes, credentials, issuers, mcp
    case issuer(String)
}

extension View {
    /// Sentinel's screens, for a stack that links to them.
    func sentinelDestinations() -> some View {
        navigationDestination(for: SentinelRoute.self) { route in
            switch route {
            case .home: SentinelHome().backBar("Agents")
            case .sandboxes: SentinelSandboxesView().backBar("Sentinel")
            case .credentials: SentinelCredentialsView().backBar("Sentinel")
            case .issuers: SentinelIssuersView().backBar("Sentinel")
            case .mcp: SentinelMcpView().backBar("Sentinel")
            case .issuer(let id): SentinelIssuerView(agentId: id).backBar("Sandbox issuers")
            }
        }
    }
}

/// Sentinel over Settings, in its own sheet.
struct SentinelSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        SheetScreen(title: "Sentinel", action: { dismiss() }) {
            SentinelHome(titled: false).sentinelDestinations()
        }
        .environmentObject(model.sentinel)
        .toastHost(model)
    }
}

/// The way into Sentinel, in Agents: only for an account that has one
/// (`SentinelVisibility`).
struct SentinelLink: View {
    var body: some View {
        NavigationLink(value: SentinelRoute.home) {
            LinkRow(icon: .cube, title: Text("Sentinel"),
                    detail: Text("What your sandboxes and MCP servers may use"))
        }
        .buttonStyle(RowButtonStyle())
        .accessibilityIdentifier("agents-sentinel")
    }
}

/// Sentinel (ADR 0068 §9): which one the account uses and how it is, then
/// what runs, what it may use, who starts sandboxes and what it serves.
struct SentinelHome: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var sentinel: SentinelModel
    /// The sheet over Settings has the title in its bar.
    var titled = true

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                if titled { Title("Sentinel").padding(.bottom, 6) }
                Text("Sentinel uses the credentials you allow in it, so your sandboxes and remote MCP servers never hold them.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                if let problem = sentinel.proxyProblem { Notice(text: problem).padding(.top, 16) }
                if let proxy = sentinel.proxy {
                    if proxy.mode == .none { notSetUp.padding(.top, 20) } else { content(proxy) }
                } else if sentinel.proxyProblem == nil {
                    ProgressView().frame(maxWidth: .infinity).padding(.top, 40)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 40)
        }
        .refreshable { await load() }
        .task { await load(proxyAge: SentinelModel.proxyAge, sandboxAge: SentinelModel.sandboxAge) }
    }

    private func load(proxyAge: TimeInterval = 0, sandboxAge: TimeInterval = 0) async {
        async let proxy: Void = sentinel.loadProxy(maxAge: proxyAge)
        async let sandboxes: Void = sentinel.loadSandboxes(maxAge: sandboxAge)
        _ = await (proxy, sandboxes)
    }

    @ViewBuilder
    private func content(_ proxy: CredentialProxyInfo) -> some View {
        TimelineView(.periodic(from: .now, by: 30)) { tick in
            let board = sentinel.board(now: Int64(tick.date.timeIntervalSince1970 * 1000))
            VStack(alignment: .leading, spacing: 0) {
                SentinelHeader(proxy: proxy, board: board).padding(.top, 20)
                if sentinel.needsYou {
                    NavigationLink(value: SentinelRoute.sandboxes) {
                        AlertRow(text: String(localized: "Something in your sandboxes needs you. Open them to see it."))
                    }
                    .buttonStyle(.plain)
                    .padding(.top, 12)
                    .accessibilityIdentifier("sentinel-alert")
                }
                FieldBlock {
                    link(.sandboxes, .cube, Text("Sandboxes"), board.map(SentinelCounts.sandboxes))
                    Rule()
                    link(.credentials, .braces, Text("Credentials"), SentinelCounts.credentials(proxy))
                    Rule()
                    link(.issuers, .robot, Text("Sandbox issuers"), SentinelCounts.issuers(proxy))
                    Rule()
                    link(.mcp, .server, Text("MCP servers"), sentinel.mcp.flatMap(McpServersWords.headerDetail))
                }
                .padding(.top, 24)
            }
        }
    }

    private func link(_ route: SentinelRoute, _ icon: Icon, _ title: Text, _ detail: String?) -> some View {
        NavigationLink(value: route) {
            LinkRow(icon: icon, title: title, detail: detail.map { Text(verbatim: $0) })
                .padding(.horizontal, 12)
        }
        .buttonStyle(RowButtonStyle())
    }

    /// No Sentinel: what sets one up, which the iPhone can only do for an
    /// account with Klav Cloud Sentinel.
    private var notSetUp: some View {
        HStack(alignment: .top, spacing: 16) {
            DitherView(kind: .band, palette: .blue, pixel: 3)
                .frame(width: 32, height: 96)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text("Sentinel isn’t set up yet").font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                Text("If your account has Klav Cloud Sentinel, turn it on in Settings › Credential proxy. To run your own, use klav-proxy init and klav proxy use own in the terminal.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
    }
}

/// How much there is behind each row of Sentinel.
enum SentinelCounts {
    static func sandboxes(_ board: SandboxBoard) -> String {
        board.live.isEmpty ? String(localized: "None right now") : String(localized: "\(Int64(board.live.count)) live")
    }

    static func credentials(_ proxy: CredentialProxyInfo) -> String {
        proxy.credentials.isEmpty ? String(localized: "None allowed yet")
                                  : String(localized: "\(Int64(proxy.credentials.count)) allowed")
    }

    static func issuers(_ proxy: CredentialProxyInfo) -> String {
        let count = proxy.issuers.count
        if count == 0 { return String(localized: "None yet") }
        return count == 1 ? String(localized: "1 issuer") : String(localized: "\(Int64(count)) issuers")
    }
}

/// Which Sentinel it is, and how its heartbeat is. One that went back is a
/// security warning, in red (ADR 0036 E3.3).
private struct SentinelHeader: View {
    let proxy: CredentialProxyInfo
    let board: SandboxBoard?

    private var heartbeat: (text: String, tone: SandboxTone)? {
        guard let board, let info = board.proxy else { return nil }
        let (text, tone) = SandboxWords.heartbeat(info, paused: board.paused, now: board.now, readMs: board.readMs,
                                                  stale: board.stale)
        return (text, tone)
    }

    var body: some View {
        let heartbeat = heartbeat
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(verbatim: ShareWords.who(proxy))
                    .font(.ui(16, .semibold)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                if board?.paused == true { Tag(text: String(localized: "Paused"), color: Palette.cobalto) }
            }
            if let id = proxy.agentId {
                Text(verbatim: "ID " + AgentText.idPrefix(id)).font(.mono(12)).foregroundStyle(Palette.gris)
            }
            if let line = ShareWords.status(proxy) {
                Text(verbatim: line)
                    .font(.ui(14, relativeTo: .subheadline))
                    .foregroundStyle(proxy.pending ? Palette.cobalto : Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            } else if !proxy.canShare {
                Text("Sentinel can’t take a credential right now.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let heartbeat {
                Text(verbatim: heartbeat.text)
                    .font(.ui(14, heartbeat.tone == .alert ? .medium : .regular, relativeTo: .subheadline))
                    .foregroundStyle(heartbeat.tone.color)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(Rectangle().strokeBorder(heartbeat?.tone == .alert ? Palette.rojo : Palette.linea, lineWidth: 1))
        .crossCorners()
    }
}
