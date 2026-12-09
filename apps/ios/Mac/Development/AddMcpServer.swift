import SwiftUI

// «Add MCP server…» in Development › MCP servers (ADR 0049 §2.2, §5.3):
// one vault item becomes an MCP profile of the account's credential proxy,
// its own or Klav Cloud's, with the server's URL, how the key goes, and
// which tools go through, ask first or are denied. It is a share with an
// MCP spec: klavd builds the grant from it as `klav proxy grant --mcp-url`
// does, shows it here before presence, builds it again for the grant and
// refuses if anything changed in between. A pending proxy of the person's
// own shows its six words; Klav Cloud's has its attestation checked again.
// The gateway presets are refused until each passes its hand test (ADR
// 0049 §2.3), so the sheet names the server and its tools itself. The
// draft and its checks live in `McpServerDraft.swift`.

extension MacModel {
    /// Grants the item the preview showed to the account's proxy as an MCP
    /// profile, with the same spec: as `shareCredential`, klavd builds the
    /// grant again, refuses if its version, the item or a pending proxy's
    /// words changed, asks for Touch ID (or the master password over the
    /// sheet) and checks Klav Cloud's attestation again. The issuers in
    /// `spec.grantToIssuers` get the profile in that same grant. Then the
    /// proxy is read now (`loadCloudProxy`), which makes the MCP servers,
    /// from the same status, stale too, and the sheet's `done` has
    /// Sentinel › MCP servers read them again.
    func addMcpServer(_ preview: ProxyGrantPreviewInfo, spec: ProxyGrantSpecInput, everyDeviceUpdated: Bool,
                      done: @escaping @MainActor (ProxyGrantReportInfo) -> Void) async throws {
        let item = preview.itemId, base = preview.baseVersion
        let words = preview.first ? preview.pairingWords : nil
        let server = AgentText.line(spec.profile, max: 32), proxy = AgentText.line(preview.agent, max: 64)
        let reason = preview.issuersAdding.isEmpty
            ? String(localized: "Add the MCP server \(server) to \(proxy)")
            : String(localized: "Add the MCP server \(server) to \(proxy) and allow it for \(SandboxIssuerWords.list(preview.issuersAdding))")
        try await withPresenceResult(reason, host: .addMcpServerSheet) { engine, password in
            try engine.proxyGrantWithPassword(itemId: item, spec: spec, baseVersion: base, shownWords: words,
                                              everyDeviceUpdated: everyDeviceUpdated, password: password)
        } done: { [weak self] report in
            done(report)
            guard let self else { return }
            // What the proxy holds, and the proxy on this Mac (its port and
            // the profiles it serves), read again now.
            Task {
                await self.loadCloudProxy()
                await self.loadLocalProxy()
            }
        }
    }
}

struct AddMcpServerSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    /// Development › MCP servers reads its list again.
    let added: () async -> Void

    @State private var items: [ItemInfo] = []
    @State private var search = ""
    @State private var draft = McpServerDraft()
    /// The preview and the exact spec it was made from: the grant sends it.
    @State private var preview: ProxyGrantPreviewInfo?
    @State private var shownSpec: ProxyGrantSpecInput?
    @State private var wordsMatch = false
    @State private var everyDeviceUpdated = false
    @State private var busy = false
    @State private var problem: String?
    /// «Sandboxes»: the issuers that get the profile in the same grant.
    @State private var issuerPicks = SandboxIssuerPicks()
    @FocusState private var focus: String?

    // Spelled out: the private state would make the memberwise one private.
    init(added: @escaping () async -> Void) {
        self.added = added
    }

    private var proxy: CredentialProxyInfo? { model.credentialProxy }
    private var chosen: ItemInfo? { items.first { $0.id == draft.itemId } }

    /// The profiles the proxy holds for other items: a new one can't take
    /// them. The chosen item's own is replaced, and the review says so.
    private var taken: Set<String> {
        Set((proxy?.credentials ?? []).filter { $0.itemId != draft.itemId }.compactMap(\.profile))
    }

    /// The profile the chosen item has with the proxy now, which this
    /// replaces.
    private var replacing: String? {
        proxy?.credentials.first { $0.itemId == draft.itemId }?.profile
    }

    /// The spec the review and the grant send: the draft's, with the
    /// issuers checked in «Sandboxes».
    private var spec: ProxyGrantSpecInput? {
        guard var spec = draft.spec(kind: chosen?.kind, taken: taken) else { return nil }
        spec.grantToIssuers = issuerPicks.grantToIssuers(proxy?.issuers ?? [], profile: spec.profile,
                                                         replacing: replacing)
        return spec
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if let preview {
                        review(preview)
                    } else {
                        compose
                    }
                    if let problem { Notice(text: problem).padding(.top, 16) }
                }
                .padding(28)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            footer
        }
        .background(Palette.papel)
        .task { await load() }
        .onChange(of: draft.url) { _, _ in draft.urlChanged(taken: taken) }
        // On a Mac without Touch ID, the master password over this sheet.
        .sheet(item: model.passwordPromptHere(.addMcpServerSheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .addMcpServerSheet) }
    }

    // MARK: Choosing

    @ViewBuilder
    private var compose: some View {
        Title("Add an MCP server", size: 22)
        Text(verbatim: intro)
            .font(.ui(13)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 6)
        if let proxy, !proxy.canShare {
            Notice(text: String(localized: "Your credential proxy can’t take a new credential right now. Check it in Sentinel › Setup, then try again."))
                .padding(.top, 14)
        } else if proxy == nil, problem == nil {
            Notice(text: String(localized: "MCP servers go through your credential proxy. Set one up first: use Klav Cloud Sentinel, or run klav proxy use own."), tone: .info)
                .padding(.top, 14)
        }

        SectionLabel("Server").padding(.top, 24).padding(.bottom, 8)
        labelled("Server URL") { input($draft.url, key: "url", prompt: "https://mcp.example.com/mcp") }
        serverLine.padding(.top, 8)
        Text("Klav doesn’t ship MCP server presets yet: each one comes once its hand test confirms the vendor’s endpoint, auth and tool names. Until then, name the server and its tools here.")
            .font(.ui(12)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 8)
        labelled("Profile") {
            TextField("", text: Binding(get: { draft.profile }, set: { name in
                draft.profile = name
                draft.profileTyped = true
            }), prompt: placeholder("zenith" as String, font: .mono(13)))
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                .focused($focus, equals: "profile")
                .inputBox(focused: focus == "profile", font: .mono(13))
        }
        .padding(.top, 14)
        if let url = draft.parsedUrl, McpProfileName.valid(draft.profile) {
            Text(verbatim: String(localized: "Agents on this Mac connect to \(url.localUrl(profile: draft.profile))"))
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 6)
        }

        SectionLabel("Credential").padding(.top, 24).padding(.bottom, 8)
        TextField("", text: $search, prompt: placeholder("Search by title, vault or project", font: .ui(14)))
            .textFieldStyle(.plain)
            .focused($focus, equals: "search")
            .inputBox(focused: focus == "search", font: .ui(14))
        itemList.padding(.top, 8)
        Text("Use an API key or personal access token the server takes in a header. Servers that only sign in with OAuth don’t work through Klav yet.")
            .font(.ui(12)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 8)
        if needsField {
            labelled("Field that holds the value") {
                input($draft.field, key: "field", prompt: "token")
            }
            .padding(.top, 14)
        }

        SectionLabel("Authentication").padding(.top, 24).padding(.bottom, 8)
        FieldBlock {
            authRow(.bearer, title: String(localized: "Bearer token"),
                    note: String(localized: "Authorization: Bearer and the key, what most MCP servers take."))
            Rule()
            authRow(.header, title: String(localized: "Another header"),
                    note: String(localized: "For a server that takes the key in a header of its own, such as x-api-key."))
        }
        if draft.auth == .header {
            HStack(alignment: .top, spacing: 12) {
                labelled("Header") { input($draft.header, key: "header", prompt: "x-api-key") }
                labelled("Before the value") { input($draft.prefix, key: "prefix", prompt: "Token ") }
            }
            .padding(.top, 12)
        }

        toolsSection.padding(.top, 24)
        // The sandbox issuers that may hand the server to their sandboxes,
        // in the same grant.
        if let profile = draft.spec(kind: chosen?.kind, taken: taken)?.profile,
           let issuers = proxy?.issuers, !issuers.isEmpty {
            SandboxIssuersSection(issuers: issuers, profile: profile, replacing: replacing, picks: $issuerPicks)
                .padding(.top, 24)
        }

        ForEach(draft.warnings, id: \.self) { warning in
            Notice(text: warning).padding(.top, 12)
        }
        if draft.itemId != nil || draft.url != McpServerDraft().url,
           let why = draft.problem(kind: chosen?.kind, taken: taken) {
            Text(verbatim: why).font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 12)
        }
    }

    private var intro: String {
        let name = AgentText.line(proxy?.agentName ?? "", max: 64)
        return proxy?.mode == .klav
            ? String(localized: "Through “\(name)”, Klav Cloud Sentinel. Agents on this Mac and in your sandboxes reach the server through it, and the key never enters them. Klav checks the enclave’s attestation again before anything is shared.")
            : String(localized: "Through “\(name)”, your credential proxy. Agents on this Mac and in your sandboxes reach the server through it, and the key never enters them.")
    }

    /// Under the URL: the host in full, each internationalized label in
    /// red (T235), and the endpoint; or why the URL can't be one yet.
    @ViewBuilder
    private var serverLine: some View {
        switch McpServerUrl.parse(draft.url) {
        case .success(let url):
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Calls go to").font(.ui(12)).foregroundStyle(Palette.gris)
                HostText(host: url.host, size: 12.5)
                Text(verbatim: (url.port.map { ":\($0)" } ?? "") + url.endpoint)
                    .font(.mono(12.5)).foregroundStyle(Palette.tinta)
                Spacer(minLength: 0)
            }
        case .failure(let why):
            if draft.url.trimmingCharacters(in: .whitespaces).count > "https://".count {
                Text(verbatim: McpServerWords.urlProblem(why))
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// Allowed, asks you and denied, each a line of patterns; and what
    /// every other tool does.
    @ViewBuilder
    private var toolsSection: some View {
        SectionLabel("Tool rules").padding(.bottom, 8)
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            SmallAction(title: "Ask for every tool") {
                draft.askForEveryTool()
                problem = nil
            }
            SmallAction(title: "Reads go through, writes ask") {
                draft.readsThroughWritesAsk()
                problem = nil
            }
            Spacer(minLength: 0)
        }
        .padding(.bottom, 10)
        FieldBlock {
            laneInput(String(localized: "mcp.lane.allowed"), text: $draft.toolsAllow, key: "allow",
                      prompt: "get_*, list_*", color: Palette.tinta)
            Rule()
            laneInput(String(localized: "mcp.lane.ask"), text: $draft.toolsAsk, key: "ask",
                      prompt: "*", color: Palette.cobalto)
            Rule()
            laneInput(String(localized: "mcp.lane.denied"), text: $draft.toolsDeny, key: "deny",
                      prompt: "delete_project", color: Palette.rojo)
            Rule()
            Text("Every other tool is denied and hidden from the list.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12).padding(.vertical, 9)
        }
        Text("Write exact tool names, names ending in * (get_*), or * alone, separated by commas. When a tool matches more than one lane, the strictest wins. By default every tool asks you first.")
            .font(.ui(12)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 8)
    }

    private func laneInput(_ name: String, text: Binding<String>, key: String, prompt: String, color: Color) -> some View {
        HStack(alignment: .center, spacing: 10) {
            Text(verbatim: name)
                .font(.ui(12, .medium)).foregroundStyle(color)
                .frame(width: 92, alignment: .leading)
            TextField("", text: text, prompt: placeholder(prompt, font: .mono(12.5)))
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                .font(.mono(12.5)).foregroundStyle(Palette.tinta)
                .focused($focus, equals: key)
                .accessibilityLabel(Text(verbatim: name))
        }
        .padding(.horizontal, 12).frame(minHeight: 38)
        .background(focus == key ? Palette.niebla : Palette.papel)
    }

    private var needsField: Bool { chosen.map { !ShareDraft.hasMainSecret($0.kind) } ?? false }

    private var shown: [ItemInfo] {
        let text = search.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return items }
        return items.filter { item in
            [item.title, item.vault, item.project, item.username ?? ""].contains {
                $0.localizedCaseInsensitiveContains(text)
            }
        }
    }

    @ViewBuilder
    private var itemList: some View {
        let list = shown
        if list.isEmpty {
            Text(items.isEmpty
                 ? String(localized: "Your vault has no item to use yet. Save the server’s API key as an item, then come back.")
                 : String(localized: "No item matches."))
                .font(.ui(13)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.vertical, 8)
        } else {
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(Array(list.enumerated()), id: \.element.id) { index, item in
                        if index > 0 { Rule() }
                        itemRow(item)
                    }
                }
            }
            .frame(height: min(CGFloat(list.count) * 49, 196))
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        }
    }

    private func itemRow(_ item: ItemInfo) -> some View {
        let selected = draft.itemId == item.id
        return Button {
            draft.itemId = item.id
            problem = nil
        } label: {
            HStack(spacing: 12) {
                Tile(title: item.title, site: item.urls.first, size: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: item.title).font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                    Text(verbatim: "\(item.vault) / \(item.project) · \(item.kind.shortName)")
                        .font(.ui(11.5)).foregroundStyle(Palette.gris).lineLimit(1)
                }
                Spacer(minLength: 8)
                Mark(on: selected)
            }
            .padding(.horizontal, 10).frame(height: 48)
            .background(selected ? Palette.niebla : Palette.papel)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(verbatim: "\(item.title), \(item.vault) / \(item.project)"))
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
    }

    private func authRow(_ auth: McpServerDraft.Auth, title: String, note: String) -> some View {
        let selected = draft.auth == auth
        return Button {
            draft.auth = auth
            problem = nil
            if auth == .header { focus = "header" }
        } label: {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: title).font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
                    Text(verbatim: note).font(.ui(12)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .multilineTextAlignment(.leading)
                }
                Spacer(minLength: 8)
                Mark(on: selected).padding(.top, 1)
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
    }

    private func input(_ text: Binding<String>, key: String, prompt: String) -> some View {
        TextField("", text: text, prompt: placeholder(prompt, font: .mono(13)))
            .textFieldStyle(.plain)
            .autocorrectionDisabled()
            .focused($focus, equals: key)
            .inputBox(focused: focus == key, font: .mono(13))
    }

    private func labelled<Content: View>(_ label: LocalizedStringKey, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(label)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: Review

    @ViewBuilder
    private func review(_ p: ProxyGrantPreviewInfo) -> some View {
        Title(String(localized: "Add the MCP server \(AgentText.line(p.profile, max: 32))?"), size: 22)
        Text("This is what Klav signs. Agents reach the server through your proxy, never the key.")
            .font(.ui(13)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 6)

        // The host first and large, every character of it: what the key
        // goes to (T235).
        VStack(alignment: .leading, spacing: 6) {
            SectionLabel("Server")
            ForEach(p.hosts, id: \.self) { host in
                HostText(host: host, size: 17)
                    .textSelection(.enabled)
            }
            if p.hosts.contains(where: { McpServerUrl.hostHasPunycode($0) }) {
                Notice(text: McpServerWords.punycode)
            }
        }
        .padding(.top, 20)

        FieldBlock {
            line("Endpoint", p.upstream + (p.mcpEndpoint ?? ""), mono: true)
            Rule()
            line("Item", p.place.isEmpty ? p.title : "\(p.title) · \(p.place)")
            Rule()
            line("Proxy", p.agent)
            Rule()
            line("Profile", p.profile, mono: true)
            Rule()
            line("Header", McpServerWords.auth(header: p.header, prefix: p.prefix), mono: true)
            if let field = p.field {
                Rule()
                line("Field", field, mono: true)
            }
            ForEach(p.mcpHeaders, id: \.name) { header in
                Rule()
                line("Fixed header", "\(header.name): \(header.value)", mono: true)
            }
            Rule()
            // The session's methods, on the endpoint alone; tools are
            // judged one by one below.
            line("Go through", ShareWords.methods(p.allowedMethods), mono: true)
            Rule()
            line("On this Mac", localUrl(p), mono: true)
        }
        .padding(.top, 16)

        SectionLabel("Tool rules").padding(.top, 20).padding(.bottom, 8)
        FieldBlock {
            lane(String(localized: "mcp.lane.allowed"), p.toolsAllow, color: Palette.tinta, red: "*")
            Rule()
            lane(String(localized: "mcp.lane.ask"), p.toolsAsk, color: Palette.cobalto)
            Rule()
            lane(String(localized: "mcp.lane.denied"), p.toolsDeny, color: Palette.rojo)
            Rule()
            Text("Every other tool is denied and hidden from the list.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12).padding(.vertical, 9)
        }
        if p.toolsAllow.contains("*") {
            Notice(text: McpServerWords.allowsEveryTool).padding(.top, 10)
        }

        if p.turnsMcpGatewayOn {
            Text("This also turns the MCP gateway on for your account. It can’t be turned off.")
                .font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 14)
        }
        if p.replaces {
            Text("Replaces how Sentinel currently uses this item.")
                .font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 14)
        }
        if p.first {
            words(p)
        } else if proxy?.mode == .klav {
            Text("Klav checks the enclave’s attestation again and shares only if it passes.")
                .font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 14)
        }
        if p.needsEveryDeviceUpdated {
            VStack(alignment: .leading, spacing: 8) {
                Text("Devices and klav-proxy with a Klav older than the MCP gateway then fail to load approvals and to check the log, and a klav-proxy that old stops serving until it’s updated. Devices don’t report their version, so Klav can’t check them for you.")
                    .font(.ui(13)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                CheckRow(state: everyDeviceUpdated ? .on : .off,
                         label: String(localized: "Klav is updated on every device, and klav-proxy too"),
                         action: { everyDeviceUpdated.toggle() }) {
                    Text("Klav is updated on every device, and klav-proxy too")
                        .font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.top, 18)
        }
        SandboxIssuersReview(preview: p, accountHasIssuers: !(proxy?.issuers.isEmpty ?? true))
        // klavd's own warnings. Its CLI words for the lanes (`--tools-allow
        // *`) never arrive: klav-ffi leaves them out, and the lanes above
        // say the same.
        ForEach(p.warnings, id: \.self) { warning in
            Notice(text: AgentText.line(warning, max: 1000), tone: .info).padding(.top, 8)
        }
    }

    /// The URL a client on this Mac will connect to: the default port, or
    /// the one the account's proxy listens on when it runs here.
    private func localUrl(_ p: ProxyGrantPreviewInfo) -> String {
        let url = McpServerUrl.localUrl(profile: p.profile, endpoint: p.mcpEndpoint ?? "")
        let board = model.localProxyBoard
        guard board.onThisMac, let port = board.info?.port, port != 8790 else { return url }
        return url.replacingOccurrences(of: "127.0.0.1:8790/", with: "127.0.0.1:\(port)/")
    }

    /// A pending proxy of the person's own: its six words, compared by
    /// eye with what `klav-proxy init` showed, as in «Allow credential…».
    private func words(_ p: ProxyGrantPreviewInfo) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Pairing words")
            Text("This proxy holds nothing yet. Compare these words with the ones klav-proxy init showed where it runs. If they differ, someone else registered it: don’t share.")
                .font(.ui(13)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            Text(verbatim: p.pairingWords)
                .font(.mono(15)).foregroundStyle(Palette.tinta)
                .textSelection(.enabled)
                .padding(.horizontal, 14).padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Palette.niebla)
                .crossCorners()
            CheckRow(state: wordsMatch ? .on : .off, label: String(localized: "They match"),
                     action: { wordsMatch.toggle() }) {
                Text("They match").font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
            }
        }
        .padding(.top, 20)
    }

    /// One lane as signed, every pattern in full; `red`: the pattern to
    /// mark (`*` allowed lets every tool through).
    private func lane(_ name: String, _ patterns: [String], color: Color, red: String? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(verbatim: name)
                .font(.ui(12, .medium)).foregroundStyle(color)
                .frame(width: 92, alignment: .leading)
            if patterns.isEmpty {
                Text("mcp.lane.none").font(.ui(12.5)).foregroundStyle(Palette.gris)
            } else {
                Flow(spacing: 12) {
                    ForEach(patterns, id: \.self) { pattern in
                        Text(verbatim: pattern)
                            .font(.mono(12.5)).foregroundStyle(pattern == red ? Palette.rojo : Palette.tinta)
                    }
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
        .accessibilityElement(children: .combine)
    }

    private func line(_ label: LocalizedStringKey, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).font(.ui(12.5)).foregroundStyle(Palette.gris).frame(width: 104, alignment: .leading)
            Text(verbatim: value)
                .font(mono ? .mono(12.5) : .ui(13.5))
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
    }

    // MARK: Footer

    private var canAdd: Bool {
        guard let preview else { return false }
        return !busy && (!preview.first || wordsMatch) && (!preview.needsEveryDeviceUpdated || everyDeviceUpdated)
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Spacer()
            if preview != nil {
                Button("Back") { back() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .disabled(busy)
                    .fixedSize()
                Button(busy ? model.waitingForPresence : String(localized: "Add server")) { Task { await add() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canAdd)
                    .fixedSize()
            } else {
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Button(busy ? String(localized: "Checking…") : String(localized: "Review")) { Task { await review() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || spec == nil || proxy?.canShare != true)
                    .fixedSize()
            }
        }
        .padding(.horizontal, 20)
        .frame(height: 64)
        .overlay(alignment: .top) { Rule() }
    }

    // MARK: Calls

    private func load() async {
        // The pane's list may not have read the account's proxy yet (the
        // map, or a first open): read it once, here.
        await model.loadCredentialProxy(ifMissing: true)
        do {
            let list = try await model.run { try $0.items(query: ItemQuery()) }
            // As «Allow credential…»: klavd refuses what can't be shared
            // in its own words.
            items = list.filter { $0.kind != .environment && !$0.trashed }
            #if DEBUG
            if Snapshot.addMcpServer, let first = items.first(where: { $0.kind == .apiKey }) ?? items.first(where: { ShareDraft.hasMainSecret($0.kind) }) {
                draft.itemId = first.id
                draft.url = "https://zenith.decodelabs.ai/mcp"
                draft.urlChanged(taken: taken)
                if Snapshot.mcpReadsThrough { draft.readsThroughWritesAsk() }
                if Snapshot.reviewMcpServer { await review() }
            }
            #endif
        } catch {
            problem = describe(error)
        }
    }

    private func back() {
        preview = nil
        shownSpec = nil
        wordsMatch = false
        everyDeviceUpdated = false
        problem = nil
    }

    private func review() async {
        guard let item = draft.itemId, let spec else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            let p = try await model.run { try $0.proxyGrantPreview(itemId: item, spec: spec) }
            shownSpec = spec
            wordsMatch = false
            everyDeviceUpdated = false
            preview = p
        } catch {
            problem = describe(error)
        }
    }

    private func add() async {
        guard let preview, let spec = shownSpec, canAdd else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            try await model.addMcpServer(preview, spec: spec, everyDeviceUpdated: everyDeviceUpdated) { report in
                if report.complete {
                    model.show(Toast(text: String(localized: "Added the MCP server \(AgentText.line(spec.profile, max: 32)).")))
                    dismiss()
                    Task { await added() }
                } else {
                    // The grant moved on (or didn't): review it again.
                    back()
                    problem = ShareWords.unfinished(report)
                    Task { await added() }
                }
            }
        } catch is CancellationError {
        } catch let error as KlavError {
            switch error {
            case .Security, .Invalid:
                // klavd refused before signing: the grant, the item, the
                // proxy's key or an issuer changed since the review.
                // Nothing was added.
                back()
            default:
                break
            }
            problem = describe(error)
        } catch {
            problem = describe(error)
        }
    }
}

/// A host in full, in mono, each internationalized label (`xn--…`) in red.
private struct HostText: View {
    let host: String
    let size: CGFloat

    var body: some View {
        styled
            .font(.mono(size))
            .accessibilityLabel(Text(verbatim: host))
    }

    private var styled: Text {
        var text = Text(verbatim: "")
        for (index, label) in host.split(separator: ".", omittingEmptySubsequences: false).enumerated() {
            if index > 0 { text = text + Text(verbatim: ".").foregroundStyle(Palette.tinta) }
            text = text + Text(verbatim: String(label))
                .foregroundStyle(label.hasPrefix("xn--") ? Palette.rojo : Palette.tinta)
        }
        return text
    }
}
