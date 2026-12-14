import SwiftUI

/// Sentinel › MCP servers (ADR 0049 §3, §9): the MCP profiles the
/// account's proxy holds, one compact row each that opens on a click: its
/// endpoint, its tool rules as pills (allowed, asks you, denied; only the
/// lanes that have patterns), and the sandbox issuers that may hand it to
/// their sandboxes (or «Allow in sandboxes…» when the account has issuers
/// and none does); opened, the URL a client on this Mac connects to, each
/// lane whole and the local clients that may use it. Above them, the
/// account's gateway switch, which a one-time sheet turns on after «update
/// every device first» when the account has another device or its own
/// proxy, and Touch ID alone turns on when this Mac is all there is (ADR
/// 0049, amendment of 2026-11-27). «Add MCP server…», in the header and
/// when there is none, adds one from a vault item (ADR 0049 §2.2). Names,
/// hosts and patterns only: never a key or a client's token.
struct McpServersPane: View {
    @EnvironmentObject private var model: MacModel
    /// Why turning the gateway on failed, until the next read lands.
    @State private var actionProblem = ActionProblem()
    /// «List» or «Map» (docs/macos.md §13); the list by default.
    @AppStorage("KlavMcpView") private var mode: PaneMode = .list
    /// The servers opened to their details, by profile.
    @State private var expanded: Set<String> = []

    // The list lives on the model with the map's (docs/macos.md §14):
    // coming back paints it at once, and a stale one is read underneath.
    private var info: McpServersInfo? { model.mcpServersCache.value }
    private var problem: String? { actionProblem.text ?? model.mcpServersCache.problem }

    var body: some View {
        VStack(spacing: 0) {
            PaneHeader(title: "MCP servers", detail: info.flatMap { McpServersWords.headerDetail($0) },
                       accessory: AnyView(HStack(spacing: 12) {
                           if canAdd {
                               SmallAction(title: "Add MCP server…") { model.addingMcpServer = true }
                                   .fixedSize()
                           }
                           PaneModeToggle(mode: $mode)
                       }))
            if mode == .map {
                map
            } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let info {
                        content(info)
                    } else if let problem {
                        Notice(text: problem)
                    } else {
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
        .task(id: model.paneReadKey(.mcpServers)) { await load() }
        .task(id: model.generation) { await model.loadLocalProxy() }
        // «Add MCP server…» needs the account's proxy (`canAdd`); Klav
        // Cloud Sentinel's row itself is in Setup. The enclave
        // limits attestations: read only while nothing was.
        .task(id: model.generation) { await model.loadCredentialProxy(ifMissing: true) }
        .sheet(isPresented: $model.turningOnMcpGateway) {
            TurnOnGatewaySheet { await reload() }
                .environmentObject(model)
                .frame(width: 500, height: 370)
        }
        .sheet(isPresented: $model.addingMcpServer) {
            AddMcpServerSheet { await reload() }
                .environmentObject(model)
                .frame(width: 580, height: 700)
        }
    }

    /// «Add MCP server…» shows once the server knows the gateway and the
    /// account has a proxy that can take a credential (read with Klav
    /// Cloud's row; until then, the list's word that there is a proxy).
    private var canAdd: Bool {
        info.map { McpServersWords.canAdd($0, proxy: model.credentialProxy) } ?? false
    }

    /// The map: the vault, the gateway on this Mac, the remote servers with
    /// their rules, and the local clients wired to each. The gateway's
    /// switch and any problem stay above it, as in the list.
    private var map: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let info {
                if info.gatewayOn == false {
                    GatewayOff(alone: !info.needsUpdateWarning) {
                        if info.needsUpdateWarning {
                            model.turningOnMcpGateway = true
                        } else {
                            Task { await turnOnAlone() }
                        }
                    }
                }
                ForEach(info.problems, id: \.self) { line in Notice(text: AgentText.line(line, max: 300)) }
                if let problem { Notice(text: problem) }
                TopologyMapView(graph: TopologyBuilder.graph(.mcpServers, model.topologyInput(mcp: info)),
                                open: { node in
                                    if node.opens == .mcpServers { mode = .list } else { model.openTopologyNode(node) }
                                })
            } else if let problem {
                Notice(text: problem)
            } else {
                ProgressView().controlSize(.small).padding(.top, 40).frame(maxWidth: .infinity)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 18)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func load() async {
        await model.loadMcpServers()
        actionProblem.clear(after: model.mcpServersCache)
    }

    /// After a change here: a read that starts now.
    private func reload() async {
        await model.loadMcpServers(force: true)
    }

    /// Nothing on the account is older than the gateway: Touch ID (or the
    /// master password) alone. `klavd` checks that again and refuses
    /// without «update every device first» if it changed meanwhile.
    private func turnOnAlone() async {
        actionProblem.set(nil)
        do {
            try await model.withPresenceResult(String(localized: "Turn on the MCP gateway for your account")) { engine, password in
                try engine.turnMcpGatewayOnWithPassword(everyDeviceUpdated: false, password: password)
            } done: { _ in
                model.show(Toast(text: String(localized: "The MCP gateway is on.")))
                Task { await reload() }
            }
        } catch {
            await reload()
            actionProblem.set(describe(error))
        }
    }

    @ViewBuilder
    private func content(_ info: McpServersInfo) -> some View {
        // Local clients reach these servers only through the proxy on this
        // Mac (ADR 0049 §3.1): whether it runs, and Start or Stop. Not with
        // Klav Cloud Sentinel and no proxy here: Setup has that.
        if info.proxy != nil, !model.localProxyBoard.cloudWithoutLocal {
            LocalProxyRow().padding(.bottom, 20)
        }
        switch info.gatewayOn {
        case nil:
            Notice(text: String(localized: "This Klav server is older than the MCP gateway. Update the server to use MCP servers through your proxy."))
                .padding(.bottom, 20)
        case false?:
            GatewayOff(alone: !info.needsUpdateWarning) {
                if info.needsUpdateWarning {
                    model.turningOnMcpGateway = true
                } else {
                    Task { await turnOnAlone() }
                }
            }
            .padding(.bottom, 24)
        case true?:
            EmptyView()
        }
        ForEach(info.problems, id: \.self) { line in
            Notice(text: AgentText.line(line, max: 300)).padding(.bottom, 12)
        }
        if let problem { Notice(text: problem).padding(.bottom, 12) }
        if info.servers.isEmpty {
            // Older servers already show the update notice above.
            if info.gatewayOn != nil { empty }
        } else {
            FieldBlock {
                ForEach(Array(info.servers.enumerated()), id: \.element.profile) { index, server in
                    if index > 0 { Rule() }
                    ServerRow(server: server, expanded: expanded.contains(server.profile)) {
                        expanded.formSymmetricDifference([server.profile])
                    }
                }
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("Every other tool is denied and hidden from the list.")
                Text("To change a server’s rules, run klav proxy grant again; to add a client, klav client connect.")
            }
            .font(.ui(12)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 14)
        }
    }

    private var empty: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("No MCP servers yet")
                .font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
            if canAdd {
                Text("Add a remote MCP server that takes an API key, with the tools it may call:")
                    .font(.ui(13)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Add MCP server…") { model.addingMcpServer = true }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .padding(.vertical, 6)
                Text("Or from the terminal:")
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                CommandLine(text: "klav proxy grant ITEM --profile NAME --mcp-url https://HOST/mcp --tools-allow 'get_*' --tools-ask 'delete_*'")
            } else {
                Text("Before you add a server, check Sentinel in Setup. You can use Klav Cloud Sentinel or your own proxy.")
                    .font(.ui(13)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                Button("Open setup") { model.section = .proxies }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .padding(.vertical, 6)
            }
        }
    }
}

/// The words of the pane, apart for the tests.
enum McpServersWords {
    static func headerDetail(_ info: McpServersInfo) -> String? {
        switch info.gatewayOn {
        case true?:
            return info.servers.count == 1 ? String(localized: "1 server")
                                           : String(localized: "\(Int64(info.servers.count)) servers")
        case false?: return String(localized: "Gateway off")
        case nil: return nil
        }
    }

    /// «Claude Code» for a known client, its own name otherwise.
    static func client(_ name: String) -> String {
        ActivityWords.knownClientNames[name] ?? AgentText.line(name, max: 32)
    }

    static func clients(_ server: McpServerInfo) -> String? {
        guard !server.clients.isEmpty else { return nil }
        return ListFormatter.localizedString(byJoining: server.clients.map(client))
    }

    /// One effect of a server's tool rules, with its patterns as signed.
    struct Lane: Equatable {
        enum Effect: Hashable { case allowed, ask, denied }
        let effect: Effect
        let patterns: [String]

        var name: String {
            switch effect {
            case .allowed: return String(localized: "mcp.lane.allowed")
            case .ask: return String(localized: "mcp.lane.ask")
            case .denied: return String(localized: "mcp.lane.denied")
            }
        }
    }

    /// The lanes that have patterns, allowed first: an empty one says
    /// nothing (every tool no pattern names is denied and hidden anyway).
    static func lanes(_ server: McpServerInfo) -> [Lane] {
        [Lane(effect: .allowed, patterns: server.toolsAllow), Lane(effect: .ask, patterns: server.toolsAsk),
         Lane(effect: .denied, patterns: server.toolsDeny)].filter { !$0.patterns.isEmpty }
    }

    /// A lane's patterns on a pill: the first `shown`, then «+N».
    static func pill(_ patterns: [String], shown: Int = 3) -> String {
        let head = patterns.prefix(shown).map { AgentText.line($0, max: 40) }.joined(separator: ", ")
        return patterns.count > shown ? "\(head) +\(patterns.count - shown)" : head
    }

    /// «api.maple.dev/mcp»: where the server lives, without the scheme.
    static func endpoint(_ server: McpServerInfo) -> String {
        AgentText.line((server.upstream + server.endpoint).replacingOccurrences(of: "https://", with: ""), max: 80)
    }

    /// Whether «Add MCP server…» shows: the account's proxy, once read, can
    /// take a credential; before that, the list names a proxy.
    static func canAdd(_ info: McpServersInfo, proxy: CredentialProxyInfo?) -> Bool {
        guard info.gatewayOn != nil else { return false }
        if let proxy { return proxy.canShare }
        return info.proxy != nil
    }
}

/// The switch is off: what turning it on does, and the button. `alone`:
/// nothing on the account is older than the gateway, so the button asks
/// for Touch ID instead of opening the sheet.
private struct GatewayOff: View {
    let alone: Bool
    let turnOn: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 18) {
            DitherView(kind: .band, palette: .blue, pixel: 3)
                .frame(width: 40, height: 96)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 6) {
                Text("The MCP gateway is off for this account")
                    .font(.ui(15, .medium)).foregroundStyle(Palette.tinta)
                Text("Turning it on lets your proxy say which tool each call uses, so your rules can allow, ask about or deny each tool, and Activity shows who called it. It stays on.")
                    .font(.ui(13)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                if alone {
                    Text("Nothing on your account is older than the gateway: this Mac is its only device, and it has no klav-proxy of its own.")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button(alone ? String(localized: "Turn on") : String(localized: "Turn on…"), action: turnOn)
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .fixedSize()
                    .padding(.top, 6)
            }
        }
    }
}

/// One MCP server, in two lines until opened: its name, its item and its
/// endpoint, with «Copy URL» while the proxy on this Mac runs; then a pill
/// per lane of rules that has patterns, and the sandbox issuers that may
/// use it (or «Allow in sandboxes…»). Opened: the URL on this Mac, each
/// lane whole, the clients on this Mac and the issuers' row.
private struct ServerRow: View {
    @EnvironmentObject private var model: MacModel
    let server: McpServerInfo
    let expanded: Bool
    let toggle: () -> Void

    private var localUrl: String { model.localProxyBoard.localUrl(server.localUrl, profile: server.profile) }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            header
            if expanded {
                details.padding(.top, 4)
            } else {
                let lanes = McpServersWords.lanes(server)
                if !lanes.isEmpty {
                    Flow(spacing: 6) {
                        ForEach(lanes, id: \.effect) { lane in pill(lane) }
                    }
                    .padding(.leading, 18)
                }
                SandboxIssuersLine(profile: server.profile)
                    .padding(.leading, 18)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 10)
        .accessibilityElement(children: .contain)
    }

    /// Its name, its item and its endpoint; the whole line opens it.
    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Button(action: toggle) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    IconView(icon: .back, size: 10)
                        .rotationEffect(.degrees(expanded ? -90 : 180))
                        .foregroundStyle(Palette.gris)
                    Text(verbatim: server.profile)
                        .font(.mono(13)).fontWeight(.semibold).foregroundStyle(Palette.tinta)
                        .lineLimit(1)
                    if !server.title.isEmpty, server.title != server.profile {
                        Text(verbatim: AgentText.line(server.title, max: 60))
                            .font(.ui(12.5)).foregroundStyle(Palette.gris)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    Text(verbatim: McpServersWords.endpoint(server))
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                        .lineLimit(1).truncationMode(.middle)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(expanded ? Text("Shown") : Text("Hidden"))
            if model.localProxyBoard.info != nil {
                SmallAction(title: "Copy URL", label: String(localized: "Copy the URL of \(server.profile)")) {
                    Clipboard.copy(localUrl)
                }
                .fixedSize()
            }
        }
    }

    /// A lane on one pill, in its color: its name and its first patterns.
    private func pill(_ lane: McpServersWords.Lane) -> some View {
        let color = Self.color(lane.effect)
        return HStack(alignment: .firstTextBaseline, spacing: 5) {
            Text(verbatim: lane.name).font(.ui(11, .medium)).foregroundStyle(color)
            Text(verbatim: McpServersWords.pill(lane.patterns))
                .font(.mono(11)).foregroundStyle(Palette.tinta)
                .lineLimit(1).truncationMode(.tail)
        }
        .padding(.horizontal, 6).frame(height: 20)
        .overlay(Rectangle().strokeBorder(lane.effect == .allowed ? Palette.linea : color.opacity(0.5), lineWidth: 1))
        .help(Text(verbatim: lane.patterns.joined(separator: ", ")))
        .accessibilityElement(children: .combine)
    }

    private static func color(_ effect: McpServersWords.Lane.Effect) -> Color {
        switch effect {
        case .allowed: return Palette.tinta
        case .ask: return Palette.cobalto
        case .denied: return Palette.rojo
        }
    }

    @ViewBuilder
    private var details: some View {
        FieldBlock {
            urlRow
            ForEach(McpServersWords.lanes(server), id: \.effect) { lane in
                Rule()
                laneRow(lane)
            }
            Rule()
            clientsRow
            if SandboxIssuerWords.row(profile: server.profile, in: model.credentialProxy) != nil {
                Rule()
                SandboxIssuersLine(profile: server.profile, inBlock: true)
                    .padding(.horizontal, 12).padding(.vertical, 9)
            }
        }
    }

    private var urlRow: some View {
        HStack(spacing: 10) {
            Text("On this Mac")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .frame(width: 92, alignment: .leading)
            Text(verbatim: localUrl)
                .font(.mono(12.5)).foregroundStyle(Palette.tinta)
                .textSelection(.enabled)
                .lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 8)
            SmallAction(title: "Copy", label: String(localized: "Copy the URL of \(server.profile)")) {
                Clipboard.copy(localUrl)
            }
            .fixedSize()
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
    }

    /// One effect's patterns, in the grant's order, as signed.
    private func laneRow(_ lane: McpServersWords.Lane) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(verbatim: lane.name)
                .font(.ui(12, .medium)).foregroundStyle(Self.color(lane.effect))
                .frame(width: 92, alignment: .leading)
            Flow(spacing: 12) {
                ForEach(lane.patterns, id: \.self) { pattern in
                    Text(verbatim: pattern)
                        .font(.mono(12.5)).foregroundStyle(Palette.tinta)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var clientsRow: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text("Clients")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .frame(width: 92, alignment: .leading)
            if let clients = McpServersWords.clients(server) {
                Text(verbatim: clients).font(.ui(12.5)).foregroundStyle(Palette.tinta)
            } else {
                Text(verbatim: String(localized: "None yet. Connect one with klav client connect claude-code --mcp \(server.profile)"))
                    .font(.ui(12.5)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
    }
}

/// A command to copy, as the terminal shows it.
private struct CommandLine: View {
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Text(verbatim: text)
                .font(.mono(12)).foregroundStyle(Palette.tinta)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            SmallAction(title: "Copy") { Clipboard.copy(text) }.fixedSize()
        }
        .padding(12)
        .background(Palette.niebla)
    }
}

/// «Turn on the MCP gateway?»: what older devices lose, the person's word
/// that every device is updated, then Touch ID (or the master password).
struct TurnOnGatewaySheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    let done: () async -> Void
    @State private var updated = false
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Title(String(localized: "Turn on the MCP gateway?"), size: 22)
                    Text("Once it’s on, approvals and Activity name the MCP tool of each call. Klav apps, CLIs and klav-proxy older than the gateway can’t read that: their requests list fails and log verification reports tampering, and an older proxy stops serving until it’s updated.")
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 10)
                    Text("Devices don’t report their Klav version, so Klav can’t check this for you. The gateway can’t be turned off.")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 10)
                    CheckRow(state: updated ? .on : .off,
                             label: String(localized: "Klav is updated on every device, and klav-proxy too"),
                             action: { updated.toggle() }) {
                        Text("Klav is updated on every device, and klav-proxy too")
                            .font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.top, 18)
                    if let problem { Notice(text: problem).padding(.top, 14) }
                }
                .padding(28)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack(spacing: 10) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Button(busy ? model.waitingForPresence : String(localized: "Turn on")) {
                    Task { await turnOn() }
                }
                .buttonStyle(PrimaryButtonStyle(compact: true))
                .disabled(busy || !updated)
                .fixedSize()
            }
            .padding(.horizontal, 20)
            .frame(height: 64)
            .overlay(alignment: .top) { Rule() }
        }
        .background(Palette.papel)
        // On a Mac without Touch ID, the master password over this sheet:
        // macOS shows no second sheet from the window under it.
        .sheet(item: model.passwordPromptHere(.mcpGatewaySheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .mcpGatewaySheet) }
    }

    private func turnOn() async {
        busy = true
        problem = nil
        do {
            try await model.withPresenceResult(String(localized: "Turn on the MCP gateway for your account"),
                                               host: .mcpGatewaySheet) { engine, password in
                try engine.turnMcpGatewayOnWithPassword(everyDeviceUpdated: true, password: password)
            } done: { _ in
                model.show(Toast(text: String(localized: "The MCP gateway is on.")))
                dismiss()
                Task { await done() }
            }
        } catch {
            problem = describe(error)
        }
        busy = false
    }
}
