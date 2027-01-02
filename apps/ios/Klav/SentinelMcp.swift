import SwiftUI

/// Sentinel › MCP servers on the iPhone (ADR 0049, ADR 0068 §9): the
/// account's gateway switch, the remote servers Sentinel serves with their
/// tool rules, «Add an MCP server» and «Remove…». No client runs on an
/// iPhone, so there is no local URL here.
struct SentinelMcpView: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @State private var adding = false
    @State private var turningOn = false
    @State private var removing: ProxyCredentialRowInfo?
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Title("MCP servers")
                Text("Remote MCP servers your agents and sandboxes reach through Sentinel, which adds the key and applies your tool rules.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
                if let problem = problem ?? sentinel.mcpProblem { Notice(text: problem).padding(.top, 16) }
                if let info = sentinel.mcp {
                    content(info)
                } else if sentinel.mcpProblem == nil {
                    ProgressView().frame(maxWidth: .infinity).padding(.top, 40)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 40)
        }
        .refreshable { await sentinel.loadMcp() }
        .task {
            await sentinel.loadProxy(maxAge: SentinelModel.proxyAge)
            await sentinel.loadMcp()
        }
        .sheet(isPresented: $adding) { AddMcpServerSheet().environmentObject(sentinel) }
        .sheet(isPresented: $turningOn) { GatewaySheet().environmentObject(sentinel) }
        .sheet(item: $removing) { row in
            RevokeCredentialSheet(row: row, mcp: true).environmentObject(sentinel)
        }
    }

    @ViewBuilder
    private func content(_ info: McpServersInfo) -> some View {
        if info.gatewayOn == nil {
            Notice(text: String(localized: "This Klav server is older than the MCP gateway. Update the server to use MCP servers through your proxy."))
                .padding(.top, 16)
        } else if info.gatewayOn == false {
            gatewayOff(info).padding(.top, 20)
        }
        ForEach(info.problems, id: \.self) { Notice(text: AgentText.line($0, max: 300)).padding(.top, 12) }
        if info.gatewayOn != nil, info.servers.isEmpty {
            Text("No MCP servers yet").font(.ui(15)).foregroundStyle(Palette.tinta).padding(.top, 20)
        }
        if McpServersWords.canAdd(info, proxy: sentinel.proxy) {
            Button("Add an MCP server") { adding = true }
                .buttonStyle(PrimaryButtonStyle())
                .padding(.top, 18)
                .accessibilityIdentifier("sentinel-add-mcp")
        }
        if !info.servers.isEmpty {
            FieldBlock {
                ForEach(Array(info.servers.enumerated()), id: \.element.profile) { index, server in
                    if index > 0 { Rule() }
                    McpRow(server: server, proxy: sentinel.proxy) { removing = credential(server) }
                }
            }
            .padding(.top, 24)
            Text("Every other tool is denied and hidden from the list.")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 12)
        }
    }

    /// The server as the credential it is: removing it takes its item out of
    /// the proxy's grant.
    private func credential(_ server: McpServerInfo) -> ProxyCredentialRowInfo {
        sentinel.proxy?.credentials.first { $0.itemId == server.itemId }
            ?? ProxyCredentialRowInfo(itemId: server.itemId, title: server.title, profile: server.profile, upstream: server.upstream)
    }

    /// Nothing older on the account: Face ID alone turns it on. Otherwise
    /// the sheet says what older devices lose first.
    private func gatewayOff(_ info: McpServersInfo) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("The MCP gateway is off for this account")
                .font(.ui(16, .semibold)).foregroundStyle(Palette.tinta)
                .accessibilityAddTraits(.isHeader)
            Text("Turning it on lets your proxy say which tool each call uses, so your rules can allow, ask about or deny each tool, and Activity shows who called it. It stays on.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
            Button(busy ? String(localized: "Waiting for \(Biometry.name)…") : String(localized: "Turn on")) {
                if info.needsUpdateWarning { turningOn = true } else { Task { await turnOn() } }
            }
            .buttonStyle(SecondaryButtonStyle(compact: true))
            .disabled(busy)
            .padding(.top, 4)
            .accessibilityIdentifier("sentinel-gateway")
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .crossCorners()
    }

    private func turnOn() async {
        busy = true
        problem = nil
        do { try await sentinel.turnGatewayOn(everyDeviceUpdated: false) } catch { problem = describeRequest(error) }
        busy = false
    }
}

private struct McpRow: View {
    let server: McpServerInfo
    let proxy: CredentialProxyInfo?
    let remove: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: server.profile).font(.mono(15, relativeTo: .body)).fontWeight(.semibold)
                .foregroundStyle(Palette.tinta)
            if !server.title.isEmpty, server.title != server.profile {
                Text(verbatim: AgentText.line(server.title, max: 60))
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
            }
            Text(verbatim: McpServersWords.endpoint(server)).font(.mono(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(McpServersWords.lanes(server), id: \.effect) { lane in
                // Every pattern, as signed: a short list would hide some.
                (Text(verbatim: lane.name + "  ").font(.ui(13, .medium, relativeTo: .footnote)).foregroundStyle(color(lane.effect))
                    + Text(verbatim: lane.patterns.joined(separator: ", ")).font(.mono(12)).foregroundStyle(Palette.tinta))
                    .fixedSize(horizontal: false, vertical: true)
            }
            IssuersOfProfile(profile: server.profile, proxy: proxy)
            Button("Remove…", action: remove)
                .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
                .fixedSize()
                .padding(.top, 4)
                .accessibilityLabel(Text("Remove \(server.profile)"))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 14)
    }

    private func color(_ effect: McpServersWords.Lane.Effect) -> Color {
        switch effect {
        case .allowed: return Palette.tinta
        case .ask: return Palette.cobalto
        case .denied: return Palette.rojo
        }
    }
}

/// «Turn on the MCP gateway?»: what older devices lose, the person's word
/// that every device is updated, then Face ID.
private struct GatewaySheet: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @Environment(\.dismiss) private var dismiss
    @State private var updated = false
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Title("Turn on the MCP gateway?", size: 22)
                Text("Once it’s on, approvals and Activity name the MCP tool of each call. Klav apps, CLIs and klav-proxy older than the gateway can’t read that: their requests list fails and log verification reports tampering, and an older proxy stops serving until it’s updated.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                Text("Devices don’t report their Klav version, so Klav can’t check this for you. The gateway can’t be turned off.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                ConfirmRow(text: String(localized: "Klav is updated on every device, and klav-proxy too"), on: $updated)
                    .padding(.vertical, 6)
                if let problem { Notice(text: problem) }
                Button(busy ? String(localized: "Waiting for \(Biometry.name)…") : String(localized: "Turn on")) { Task { await turnOn() } }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(!updated)
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle())
            }
            .disabled(busy)
            .padding(24)
        }
        .background(Palette.papel)
        .interactiveDismissDisabled(busy)
    }

    private func turnOn() async {
        busy = true
        problem = nil
        do {
            try await sentinel.turnGatewayOn(everyDeviceUpdated: true)
            dismiss()
        } catch {
            problem = describeRequest(error)
        }
        busy = false
    }
}

/// «Add an MCP server» (ADR 0049 §2.2): the URL, the key, how it goes and
/// which tools go through, then what Klav will sign, then Face ID. The
/// draft and its checks are the Mac's (`McpServerDraft`).
struct AddMcpServerSheet: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @Environment(\.dismiss) private var dismiss

    private enum Step: Equatable { case form, item, review }

    @State private var step = Step.form
    @State private var draft = McpServerDraft()
    @State private var chosen: ItemInfo?
    @State private var picks = SandboxIssuerPicks()
    @State private var preview: ProxyGrantPreviewInfo?
    @State private var shownSpec: ProxyGrantSpecInput?
    @State private var wordsMatch = false
    @State private var everyDeviceUpdated = false
    @State private var busy = false
    @State private var problem: String?

    private var proxy: CredentialProxyInfo? { sentinel.proxy }

    /// The profiles the proxy holds for other items: a new one can't take
    /// them. The chosen item's own is replaced, and the review says so.
    private var taken: Set<String> { ShareDraft.takenProfiles(by: draft.itemId ?? "", in: proxy) }
    private var replacing: String? { proxy?.credentials.first { $0.itemId == draft.itemId }?.profile }

    private var spec: ProxyGrantSpecInput? {
        guard var spec = draft.spec(kind: chosen?.kind, taken: taken) else { return nil }
        spec.grantToIssuers = picks.grantToIssuers(proxy?.issuers ?? [], profile: spec.profile, replacing: replacing)
        return spec
    }

    var body: some View {
        SheetScreen(title: title, close: "Cancel", back: step == .form ? nil : back, action: { dismiss() }) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    switch step {
                    case .form: form
                    case .item:
                        SentinelItemPicker(note: "Use an API key or personal access token the server takes in a header. Servers that only sign in with OAuth don’t work through Klav yet.",
                                           selection: draft.itemId, pick: choose)
                    case .review: review
                    }
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
                .disabled(busy)
            }
            .scrollDismissesKeyboard(.interactively)
        }
        .interactiveDismissDisabled(busy)
        .onChange(of: draft.url) { _, _ in draft.urlChanged(taken: taken) }
    }

    private var title: LocalizedStringKey {
        switch step {
        case .form: return "Add an MCP server"
        case .item: return "Choose an item"
        case .review: return "Review"
        }
    }

    private func back() {
        guard !busy else { return }
        problem = nil
        preview = nil
        shownSpec = nil
        step = .form
    }

    private func choose(_ item: ItemInfo) {
        if draft.itemId != item.id {
            draft.itemId = item.id
            chosen = item
            picks = .unchecked(proxy?.issuers ?? [], replacing: replacing)
        }
        problem = nil
        step = .form
    }

    // MARK: The server

    @ViewBuilder
    private var form: some View {
        SentinelField(label: "Server URL", text: $draft.url, prompt: "https://mcp.example.com/mcp", keyboard: .URL)
        SentinelField(label: "Profile", text: Binding(get: { draft.profile }, set: { name in
            draft.profile = name
            draft.profileTyped = true
        }), prompt: "linear")
        Button { step = .item } label: {
            HStack(spacing: 12) {
                if let chosen {
                    Tile(title: chosen.title, site: chosen.confirmedUrls.first)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: chosen.title).font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                        Text(verbatim: "\(chosen.vault) / \(chosen.project)")
                            .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    }
                } else {
                    IconView(icon: .braces).foregroundStyle(Palette.tinta)
                    Text("Choose the item with its key").font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                }
                Spacer(minLength: 8)
                IconView(icon: .back).rotationEffect(.degrees(180)).foregroundStyle(Palette.gris).accessibilityHidden(true)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 60)
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("mcp-item")
        if let chosen, !ShareDraft.hasMainSecret(chosen.kind) {
            SentinelField(label: "Field that holds the value", text: $draft.field, prompt: "token")
        }
        VStack(alignment: .leading, spacing: 10) {
            SectionLabel("Authentication")
            Flow(spacing: 8) {
                Chip(text: String(localized: "Bearer token"), on: draft.auth == .bearer) { draft.auth = .bearer }
                Chip(text: String(localized: "Another header"), on: draft.auth == .header) { draft.auth = .header }
            }
            if draft.auth == .header {
                SentinelField(label: "Header", text: $draft.header, prompt: "x-api-key")
                SentinelField(label: "Before the value", text: $draft.prefix, prompt: "Token ")
            }
        }
        tools
        if let profile = draft.spec(kind: chosen?.kind, taken: taken)?.profile {
            IssuerPicksSection(issuers: proxy?.issuers ?? [], profile: profile, replacing: replacing, picks: $picks)
        }
        ForEach(draft.warnings, id: \.self) { Notice(text: $0) }
        if draft.itemId != nil || draft.url != McpServerDraft().url, let why = draft.problem(kind: chosen?.kind, taken: taken) {
            Text(verbatim: why).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let problem { Notice(text: problem) }
        Button(busy ? String(localized: "Checking…") : String(localized: "Review")) { Task { await check() } }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(spec == nil || proxy?.canShare != true)
            .accessibilityIdentifier("mcp-review")
    }

    private var tools: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionLabel("Tool rules")
            Flow(spacing: 8) {
                Button("Ask for every tool") { draft.askForEveryTool() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                Button("Reads go through, writes ask") { draft.readsThroughWritesAsk() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
            }
            SentinelField(label: "mcp.lane.allowed", text: $draft.toolsAllow, prompt: "get_*, list_*")
            SentinelField(label: "mcp.lane.ask", text: $draft.toolsAsk, prompt: "*")
            SentinelField(label: "mcp.lane.denied", text: $draft.toolsDeny, prompt: "delete_project")
            Text("Write exact tool names, names ending in * (get_*), or * alone, separated by commas. When a tool matches more than one lane, the strictest wins. By default every tool asks you first.")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: Review

    @ViewBuilder
    private var review: some View {
        if let preview {
            Text("This is what Klav signs. Agents reach the server through your proxy, never the key.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            GrantReview(preview: preview, cloud: proxy?.mode == .klav, accountHasIssuers: !(proxy?.issuers.isEmpty ?? true),
                        wordsMatch: $wordsMatch, everyDeviceUpdated: $everyDeviceUpdated)
            if let problem { Notice(text: problem) }
            Button(busy ? String(localized: "Waiting for \(Biometry.name)…") : String(localized: "Add server")) { Task { await add() } }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(!GrantReview.ready(preview, wordsMatch: wordsMatch, everyDeviceUpdated: everyDeviceUpdated))
                .accessibilityIdentifier("mcp-add-confirm")
        }
    }

    private func check() async {
        guard let item = draft.itemId, let spec else { return }
        busy = true
        problem = nil
        do {
            let shown = try await sentinel.previewGrant(itemId: item, spec: spec)
            shownSpec = spec
            wordsMatch = false
            everyDeviceUpdated = false
            preview = shown
            step = .review
        } catch {
            problem = describe(error)
        }
        busy = false
    }

    private func add() async {
        guard let preview, let spec = shownSpec,
              GrantReview.ready(preview, wordsMatch: wordsMatch, everyDeviceUpdated: everyDeviceUpdated) else { return }
        busy = true
        problem = nil
        do {
            let report = try await sentinel.grant(preview, spec: spec, everyDeviceUpdated: everyDeviceUpdated)
            busy = false
            if report.complete {
                dismiss()
            } else {
                back()
                problem = ShareWords.unfinished(report)
            }
        } catch {
            busy = false
            if GrantRefusal.reviewsAgain(error) { back() }
            problem = describeRequest(error)
        }
    }
}
