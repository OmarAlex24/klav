import SwiftUI

// «Allow credential…» (ADR 0036 §2, §7, §14; ADR 0051 §6.1; ADR 0055
// §3.2), from Sentinel › Credentials, the map, an agent or an item's «Use
// in Sentinel…»: one item of the vault goes to the account's credential
// proxy, with a preset's profile or the person's own. What is signed is
// what `klav proxy grant` signs: klavd builds the grant, shows it here
// before presence, builds it again for the share and refuses if anything
// changed in between. For a pending proxy of the person's own, the sheet
// shows its six words to compare; for Klav Cloud's, klavd checks a fresh
// attestation instead. No value is ever shown or sent from here.

/// How the item goes through the proxy: a preset (`northflank`, `maple`)
/// or the person's own.
enum ShareHow: Hashable {
    case preset(String)
    case custom
}

/// What one method may do in a custom profile.
enum MethodUse: Hashable, CaseIterable {
    case off, through, asks
}

/// The sheet's choices, from which the one spec both the preview and the
/// share send is made.
struct ShareDraft: Equatable {
    var itemId: String?
    var how: ShareHow = .preset("northflank")
    /// The field holding the value: needed for an item that is neither a
    /// login nor an API key, optional in a custom profile.
    var field = ""
    var profile = ""
    var upstream = "https://"
    var header = "authorization"
    var prefix = "Bearer "
    var methods: [String: MethodUse] = ["GET": .through]
    var paths = "/"
    /// WebSocket tunnels (ADR 0052 §2, §5): off, each handshake goes
    /// through, or each asks first; and the hosts, comma-separated.
    var tunnels: MethodUse = .off
    var tunnelHosts = ""

    /// The methods a custom profile offers, in this order.
    static let methodNames = ["GET", "POST", "PUT", "PATCH", "DELETE"]
    /// Most methods one credential carries, through and asked together
    /// (`MAX_GRANT_METHODS` in klav-client).
    static let maxMethods = 4
    /// Most path prefixes (`MAX_GRANT_PATHS`).
    static let maxPaths = 3
    /// Most tunnel hosts (`MAX_TUNNEL_HOSTS`).
    static let maxTunnelHosts = 4

    /// Only these two have a main secret the proxy knows.
    static func hasMainSecret(_ kind: Kind) -> Bool { kind == .login || kind == .apiKey }

    var pathList: [String] {
        paths.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// The tunnel hosts to sign: none while tunnels are off.
    var tunnelHostList: [String] {
        guard tunnels != .off else { return [] }
        return tunnelHosts.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
            .filter { !$0.isEmpty }
    }

    func methods(_ use: MethodUse) -> [String] {
        Self.methodNames.filter { methods[$0] == use }
    }

    /// The spec to send, or nil while something the person must fill is
    /// missing. klavd checks the rest, as for `klav proxy grant`.
    func spec(presets: [ProxyPresetInfo], kind: Kind?) -> ProxyGrantSpecInput? {
        guard problem(presets: presets, kind: kind) == nil, itemId != nil else { return nil }
        let field = self.field.trimmingCharacters(in: .whitespaces)
        switch how {
        case .preset(let name):
            guard var spec = presets.first(where: { $0.name == name })?.spec else { return nil }
            // Only where the sheet asks for it: a field typed for Custom and
            // left behind is never signed with a preset.
            if let kind, !Self.hasMainSecret(kind), !field.isEmpty { spec.field = field }
            spec.tunnelHosts = tunnelHostList
            spec.tunnelsAsk = tunnels == .asks
            return spec
        case .custom:
            return ProxyGrantSpecInput(
                profile: profile.trimmingCharacters(in: .whitespaces),
                upstream: upstream.trimmingCharacters(in: .whitespaces),
                header: header.trimmingCharacters(in: .whitespaces).lowercased(),
                prefix: prefix, field: field.isEmpty ? nil : field,
                methods: methods(.through), askMethods: methods(.asks), pathPrefixes: pathList,
                tunnelHosts: tunnelHostList, tunnelsAsk: tunnels == .asks)
        }
    }

    /// Why «Review» can't go on yet, in the person's words; nil when it can.
    func problem(presets: [ProxyPresetInfo], kind: Kind?) -> String? {
        if let kind, !Self.hasMainSecret(kind), field.trimmingCharacters(in: .whitespaces).isEmpty {
            return String(localized: "This item is neither a login nor an API key, so name the field that holds the value.")
        }
        if tunnels != .off {
            let hosts = tunnelHostList
            if hosts.isEmpty {
                return String(localized: "Name the host the provider sends WebSocket tunnels to.")
            }
            if hosts.count > Self.maxTunnelHosts {
                return String(localized: "A profile carries at most 4 tunnel hosts.")
            }
        }
        guard how == .custom else { return nil }
        let name = profile.trimmingCharacters(in: .whitespaces)
        if name.isEmpty || !Self.validProfile(name) {
            return String(localized: "Name the profile with lower-case letters, digits and hyphens, starting with a letter.")
        }
        let up = upstream.trimmingCharacters(in: .whitespaces)
        if !up.hasPrefix("https://") || up.count <= "https://".count || up.dropFirst(8).contains("/") {
            return String(localized: "Write where calls go as https://host, without a path.")
        }
        if header.trimmingCharacters(in: .whitespaces).isEmpty {
            return String(localized: "Name the header the value goes in.")
        }
        let used = methods(.through).count + methods(.asks).count
        if methods(.through).isEmpty {
            return String(localized: "Let at least one method go through.")
        }
        if used > Self.maxMethods {
            return String(localized: "A credential carries at most 4 methods. Turn one off.")
        }
        let list = pathList
        if list.isEmpty || list.count > Self.maxPaths || list.contains(where: { !$0.hasPrefix("/") }) {
            return String(localized: "Write one to three paths, each starting with /, separated by commas.")
        }
        return nil
    }

    static func validProfile(_ name: String) -> Bool {
        guard let first = name.unicodeScalars.first, ("a"..."z").contains(first) else { return false }
        return name.unicodeScalars.allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" }
    }

    /// The one-click starter for a self-hosted OpenAI/Anthropic gateway
    /// (cliproxy, LiteLLM): everything but the host.
    mutating func fillLlmGateway() {
        profile = "cliproxy"
        upstream = "https://"
        header = "authorization"
        prefix = "Bearer "
        methods = ["POST": .through]
        paths = "/v1"
    }
}

extension ShareDraft {
    /// «Allow credential…» opened from an item's «Use in Sentinel…»: that
    /// item chosen, when the sheet lists it (it leaves environments and
    /// the trash out).
    init(opening itemId: String?, in items: [ItemInfo]) {
        self.init()
        if let itemId, items.contains(where: { $0.id == itemId }) { self.itemId = itemId }
    }
}

/// The words of «Allow credential…» and of Sentinel › Credentials.
enum ShareWords {
    /// What each preset does, in the person's words.
    static func presetNote(_ name: String) -> String? {
        switch name {
        case "northflank":
            return String(localized: "Your API token as a bearer, to every path of api.northflank.com. GET, POST and PATCH go through, each DELETE asks you first, and nothing else is let through.")
        case "maple":
            return String(localized: "Your Maple API key as a bearer, to the paths under /mcp of api.maple.dev. Every MCP call is the same POST, so the key’s own permissions are the limit: use a restricted, read-only key.")
        case "anthropic":
            return String(localized: "Your Anthropic API key in the x-api-key header, to the paths under /v1 of api.anthropic.com. Only POST goes through. The model calls are billable, so set a spend cap on the key.")
        case "openai":
            return String(localized: "Your OpenAI API key as a bearer, to the paths under /v1 of api.openai.com. POST and GET go through. The model calls are billable POSTs, so set a spend cap on the key.")
        case "github":
            return String(localized: "Your GitHub token as a bearer, to every path of api.github.com. GET, POST and PATCH go through, and each DELETE asks you first. Use a fine-grained personal access token scoped to the repositories you want.")
        default:
            return nil
        }
    }

    static func presetName(_ name: String) -> String {
        switch name {
        case "northflank": return "Northflank"
        case "maple": return "Maple"
        case "anthropic": return "Anthropic"
        case "openai": return "OpenAI"
        case "github": return "GitHub"
        default: return name
        }
    }

    /// The line beside «Allow credential…», when there's one to say.
    static func status(_ proxy: CredentialProxyInfo) -> String? {
        if proxy.pending {
            switch proxy.mode {
            case .klav where proxy.hosted.state == .verified:
                return String(localized: "Attested — allow a credential to activate it.")
            case .own:
                return String(localized: "Waiting for its first credential. You’ll compare its 6 words when you allow one.")
            default:
                return nil
            }
        }
        if proxy.credentials.isEmpty, proxy.canShare {
            return String(localized: "It holds no credentials yet.")
        }
        return nil
    }

    /// A row of the proxy's credentials: the profile and the host.
    static func detail(_ row: ProxyCredentialRowInfo) -> String {
        let host = row.upstream.map { $0.replacingOccurrences(of: "https://", with: "") }
        return [row.profile, host].compactMap { $0 }.joined(separator: " · ")
    }

    /// Which Sentinel it is: its agent's name, and Klav Cloud Sentinel or
    /// the person's own.
    static func who(_ proxy: CredentialProxyInfo) -> String {
        let kind = proxy.mode == .klav ? String(localized: "Klav Cloud Sentinel") : String(localized: "your own klav-proxy")
        let name = AgentText.line(proxy.agentName ?? "", max: 64)
        return name.isEmpty ? kind : "\(name) · \(kind)"
    }

    /// The issuers whose sandboxes may use a credential: those whose grant
    /// names its profile (ADR 0036 §4).
    static func issuers(of row: ProxyCredentialRowInfo, in proxy: CredentialProxyInfo) -> [String] {
        guard let profile = row.profile else { return [] }
        return proxy.issuers.filter { $0.profiles.contains(profile) }.map { issuer in
            let name = AgentText.line(issuer.name, max: 40)
            return name.isEmpty ? AgentText.idPrefix(issuer.agentId) : name
        }
    }

    static func methods(_ list: [String]) -> String {
        list.isEmpty ? String(localized: "None") : list.joined(separator: ", ")
    }

    /// What a share that didn't finish left, and what finishes it.
    static func unfinished(_ report: ProxyGrantReportInfo) -> String {
        var parts: [String] = []
        if let failed = report.failed { parts.append(AgentText.line(failed, max: 300)) }
        parts.append(contentsOf: report.notRegranted.map { AgentText.line($0, max: 200) })
        let why = parts.joined(separator: " ")
        return report.granted
            ? String(localized: "Allowed, but not finished: \(why) Allow it again to finish.")
            : String(localized: "Not allowed: \(why) Nothing changed. Allow it again.")
    }
}

extension MacModel {
    /// Shares the item the preview showed with the account's proxy, with
    /// the same spec: klavd builds the grant again, refuses if its version,
    /// the item or a pending proxy's words changed, asks for Touch ID (or
    /// the master password over the sheet) and, for Klav Cloud's proxy,
    /// verifies a fresh attestation before it wraps anything.
    func shareCredential(_ preview: ProxyGrantPreviewInfo, spec: ProxyGrantSpecInput, everyDeviceUpdated: Bool,
                         done: @escaping @MainActor (ProxyGrantReportInfo) -> Void) async throws {
        let item = preview.itemId, base = preview.baseVersion
        let words = preview.first ? preview.pairingWords : nil
        try await withPresenceResult(String(localized: "Share “\(AgentText.line(preview.title, max: 64))” with \(AgentText.line(preview.agent, max: 64))"),
                                     host: .shareCredentialSheet) { engine, password in
            try engine.proxyGrantWithPassword(itemId: item, spec: spec, baseVersion: base, shownWords: words,
                                              everyDeviceUpdated: everyDeviceUpdated, password: password)
        } done: { [weak self] report in
            done(report)
            guard let self else { return }
            // The proxy, what it holds and the sandboxes, read again now.
            Task {
                await self.loadCloudProxy()
                await self.loadSandboxes(maxAge: 0)
            }
        }
    }
}

/// Sentinel › Credentials: which Sentinel it is with «Allow credential…»,
/// then what it holds, each with its profile and host, its WebSocket
/// tunnel hosts, the issuers whose sandboxes may use it, a temporary one's
/// countdown (ADR 0056), «Open» and «Revoke…».
struct AllowedCredentialsBlock: View {
    @EnvironmentObject private var model: MacModel
    let proxy: CredentialProxyInfo

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: ShareWords.who(proxy))
                        .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                        .lineLimit(1)
                    if let line = ShareWords.status(proxy) {
                        Text(verbatim: line)
                            .font(.ui(12.5, proxy.pending ? .medium : .regular))
                            .foregroundStyle(proxy.pending ? Palette.cobalto : Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    } else if !proxy.canShare {
                        Text("Sentinel can’t take a credential right now.")
                            .font(.ui(12.5)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 8)
                if !proxy.canShare {
                    SmallAction(title: "Open setup") { model.section = .proxies }.fixedSize()
                }
                Button("Allow credential…") { model.allowInSentinel() }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .fixedSize()
                    .disabled(!proxy.canShare || !model.canChangeItems)
            }
            if !proxy.credentials.isEmpty {
                SectionLabel("Allowed credentials").padding(.top, 24).padding(.bottom, 10)
                FieldBlock {
                    ForEach(Array(proxy.credentials.enumerated()), id: \.element.itemId) { index, row in
                        if index > 0 { Rule() }
                        credentialRow(row)
                    }
                }
            }
        }
    }

    private func credentialRow(_ row: ProxyCredentialRowInfo) -> some View {
        let issuers = ShareWords.issuers(of: row, in: proxy)
        return VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(verbatim: row.title.isEmpty ? String(localized: "An item this Mac no longer sees") : row.title)
                    .font(.ui(13, .medium)).foregroundStyle(row.title.isEmpty ? Palette.gris : Palette.tinta)
                    .lineLimit(1)
                // A temporary credential (ADR 0056): Sentinel's access ends
                // with it, on its own.
                if let expiresAt = model.itemExpiries[row.itemId] {
                    ExpiryTag(expiresAtMs: expiresAt)
                        .help(ExpiryFormatting.sentinelNote)
                }
                Spacer(minLength: 8)
                Text(verbatim: ShareWords.detail(row))
                    .font(.mono(11)).foregroundStyle(Palette.gris)
                    .lineLimit(1).truncationMode(.middle)
                if !row.title.isEmpty {
                    SmallAction(title: "Open", label: String(localized: "Open \(row.title)")) {
                        model.openItem(row.itemId)
                    }
                    .fixedSize()
                }
                // By ID too: klavd finds an item this Mac no longer sees
                // in the grant's own list.
                if model.canChangeItems {
                    SmallAction(title: "Revoke…",
                                label: String(localized: "Revoke “\(RevokeCredentialWords.name(row))” from Sentinel")) {
                        model.revokeFromSentinel(row)
                    }
                    .fixedSize()
                }
            }
            // Its WebSocket tunnel hosts (ADR 0052 §2), a wildcard in red
            // (T287).
            if !row.tunnelHosts.isEmpty { TunnelHostsLine(hosts: row.tunnelHosts) }
            if !issuers.isEmpty {
                HStack(spacing: 6) {
                    Text("Issuers").font(.ui(11.5)).foregroundStyle(Palette.gris)
                    Text(verbatim: issuers.joined(separator: ", "))
                        .font(.mono(11)).foregroundStyle(Palette.gris)
                        .lineLimit(1).truncationMode(.tail)
                    Spacer(minLength: 0)
                }
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
    }
}

/// A credential's WebSocket tunnel hosts on one line, a wildcard in red.
struct TunnelHostsLine: View {
    let hosts: [TunnelHostInfo]

    var body: some View {
        HStack(spacing: 6) {
            Text("Tunnels").font(.ui(11.5)).foregroundStyle(Palette.gris)
            ForEach(hosts, id: \.host) { t in
                Text(verbatim: t.host).font(.mono(11))
                    .foregroundStyle(t.wildcard ? Palette.rojo : Palette.gris)
            }
            Spacer(minLength: 0)
        }
        .lineLimit(1)
    }
}

/// Where an item stands with Sentinel, for the «Sentinel» row on its page.
enum SentinelItemState: Equatable {
    /// Sentinel holds it: its profile, its host and its tunnel hosts.
    case allowed(ProxyCredentialRowInfo)
    /// Sentinel can take it now: «Use in Sentinel…».
    case allowable
    /// The account has no Sentinel yet: «Set up Sentinel».
    case notSetUp
    /// A Sentinel that can't take a credential now (unverified, or
    /// something wrong with its setting).
    case unavailable

    /// The kinds whose page has the row before Sentinel holds them: the
    /// credentials a sandbox or a remote MCP server calls with.
    static func considers(_ kind: Kind) -> Bool { kind == .apiKey || kind == .database }

    /// nil: no row (the account's proxy isn't read yet, or the item is
    /// one Sentinel doesn't hold and isn't for).
    static func of(_ item: ItemInfo, proxy: CredentialProxyInfo?) -> SentinelItemState? {
        guard let proxy else { return nil }
        if let row = proxy.credentials.first(where: { $0.itemId == item.id }) { return .allowed(row) }
        guard considers(item.kind) else { return nil }
        if proxy.mode == .none { return .notSetUp }
        return proxy.canShare ? .allowable : .unavailable
    }
}

/// An item's «Sentinel» row (ADR 0055 §3.2): allowed, with its profile and
/// host and «View in Sentinel»; not yet, with «Use in Sentinel…», which
/// opens «Allow credential…» on it; or no Sentinel, with «Set up
/// Sentinel». The item's page reads the account's proxy for it
/// (`loadCredentialProxy`).
struct SentinelItemSection: View {
    @EnvironmentObject private var model: MacModel
    let item: ItemInfo

    var body: some View {
        if let state = SentinelItemState.of(item, proxy: model.credentialProxy) {
            SectionLabel("Sentinel").padding(.top, 28).padding(.bottom, 10)
            content(state)
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        }
    }

    @ViewBuilder
    private func content(_ state: SentinelItemState) -> some View {
        switch state {
        case .allowed(let row):
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Allowed in Sentinel").font(.ui(14, .medium)).foregroundStyle(Palette.tinta)
                    let detail = ShareWords.detail(row)
                    if !detail.isEmpty {
                        Text(verbatim: detail).font(.mono(12)).foregroundStyle(Palette.gris)
                            .textSelection(.enabled)
                    }
                    if !row.tunnelHosts.isEmpty { TunnelHostsLine(hosts: row.tunnelHosts) }
                }
                Spacer(minLength: 8)
                SmallAction(title: "View in Sentinel") { model.section = .sentinelCredentials }.fixedSize()
            }
        case .allowable:
            line("Not allowed in Sentinel yet",
                 note: "Sandboxes and remote MCP servers can call with it through Sentinel, never seeing the value.") {
                if model.canChangeItems {
                    SmallAction(title: "Use in Sentinel…") { model.allowInSentinel(itemId: item.id) }.fixedSize()
                }
            }
        case .notSetUp:
            line("Not set up", note: nil) {
                SmallAction(title: "Set up Sentinel") { model.section = .proxies }.fixedSize()
            }
        case .unavailable:
            line("Sentinel can’t take a credential right now.", note: nil) {
                SmallAction(title: "Open Sentinel") { model.section = .proxies }.fixedSize()
            }
        }
    }

    private func line<Actions: View>(_ title: LocalizedStringKey, note: LocalizedStringKey?,
                                     @ViewBuilder actions: () -> Actions) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.ui(14)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                if let note {
                    Text(note).font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 8)
            actions()
        }
    }
}

/// Whether an issuer row can take the profile a share creates, and its
/// default in «Allow in my sandboxes» (ADR 0036 §4).
enum ShareIssuerState: Equatable {
    case available
    case alreadyAllowed
    case atLimit
    case noAddress

    var canChoose: Bool { self == .available }
}

enum ShareIssuerPlan {
    static func state(_ row: ProxyIssuerRowInfo, profile: String) -> ShareIssuerState {
        if row.profiles.contains(profile) { return .alreadyAllowed }
        if row.profiles.count >= 6 { return .atLimit }
        if row.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return .noAddress }
        return .available
    }

    /// Checked by default exactly when it can take the profile.
    static func selectedByDefault(_ row: ProxyIssuerRowInfo, profile: String) -> Bool {
        state(row, profile: profile) == .available
    }

    /// The issuer spec that adds one profile while preserving everything
    /// the proxy's verified issuer row carries. `injectAsk` stays false:
    /// false never removes an existing ask policy, it only doesn't add one.
    static func specAdding(_ profile: String, to row: ProxyIssuerRowInfo) -> ProxyIssuerSpecInput {
        var profiles = row.profiles
        if !profiles.contains(profile) { profiles.append(profile) }
        return ProxyIssuerSpecInput(profiles: profiles, url: row.url, maxTtlSecs: row.maxTtlSecs,
                                    maxLive: row.maxLive, injectAsk: false)
    }
}

/// What one signed share did to the proxy and to the issuers selected in
/// the same flow. The issuer failures are text so a partial failure never
/// loses the proxy's report.
struct ShareWithIssuersOutcome: Sendable {
    let report: ProxyGrantReportInfo
    let issuerFailures: [String]
}

/// «Allow credential…»: the item and how Sentinel uses it, then what klavd
/// will sign, then Touch ID (or the master password).
struct ShareCredentialSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    /// The item an item's «Use in Sentinel…» opened it on.
    var initialItemId: String?

    @State private var items: [ItemInfo] = []
    @State private var search = ""
    @State private var draft = ShareDraft()
    @State private var presets: [ProxyPresetInfo] = proxyPresets()
    /// The preview and the exact spec it was made from: the share sends it.
    @State private var preview: ProxyGrantPreviewInfo?
    @State private var shownSpec: ProxyGrantSpecInput?
    @State private var wordsMatch = false
    @State private var everyDeviceUpdated = false
    @State private var busy = false
    @State private var problem: String?
    /// Overrides of «Allow in my sandboxes»; absent means its default.
    @State private var issuerSelections: [String: Bool] = [:]
    /// Issuer previews made for the review, by issuer agent ID.
    @State private var issuerPreviews: [String: ProxyIssuerPreviewInfo] = [:]
    @State private var issuerPreviewProblems: [String] = []
    @FocusState private var focus: String?

    private var proxy: CredentialProxyInfo? { model.credentialProxy }
    private var chosen: ItemInfo? { items.first { $0.id == draft.itemId } }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { scroller in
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
                // «Custom» brings its fields into view, under the choices.
                .onChange(of: draft.how) { _, how in
                    guard how == .custom else { return }
                    withAnimation(.easeOut(duration: 0.2)) { scroller.scrollTo("custom", anchor: .top) }
                }
            }
            footer
        }
        .background(Palette.papel)
        .task { await load() }
        // On a Mac without Touch ID, the master password over this sheet.
        .sheet(item: model.passwordPromptHere(.shareCredentialSheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .shareCredentialSheet) }
    }

    // MARK: Choosing

    @ViewBuilder
    private var compose: some View {
        Title("Allow a credential in Sentinel", size: 22)
        if let proxy {
            Text(verbatim: ShareWords.who(proxy))
                .font(.ui(12.5, .medium)).foregroundStyle(Palette.tinta)
                .padding(.top, 6)
        }
        Text(verbatim: intro)
            .font(.ui(13)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 4)

        SectionLabel("Credential").padding(.top, 24).padding(.bottom, 8)
        TextField("", text: $search, prompt: placeholder("Search by title, vault or project", font: .ui(14)))
            .textFieldStyle(.plain)
            .focused($focus, equals: "search")
            .inputBox(focused: focus == "search", font: .ui(14))
        itemList.padding(.top, 8)

        SectionLabel("How it’s used").padding(.top, 24).padding(.bottom, 8)
        FieldBlock {
            ForEach(Array(presets.enumerated()), id: \.element.name) { index, preset in
                if index > 0 { Rule() }
                howRow(.preset(preset.name), title: ShareWords.presetName(preset.name),
                       note: ShareWords.presetNote(preset.name))
            }
            Rule()
            howRow(.custom, title: String(localized: "Custom"),
                   note: String(localized: "Choose where calls go, the header the value goes in, and which methods and paths go through."))
        }
        if draft.how == .custom { custom.padding(.top, 16).id("custom") }
        if needsField || draft.how == .custom {
            labelled(needsField ? "Field that holds the value" : "Field (optional)") {
                TextField("", text: $draft.field, prompt: placeholder(needsField ? "token" : "The main secret", font: .ui(14)))
                    .textFieldStyle(.plain)
                    .focused($focus, equals: "field")
                    .inputBox(focused: focus == "field", font: .ui(14))
            }
            .padding(.top, 14)
        }
        tunnelsSection.padding(.top, 24)
        issuerSection.padding(.top, 24)
        if chosen != nil, let why = draft.problem(presets: presets, kind: chosen?.kind) {
            Text(verbatim: why).font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 12)
        }
    }

    /// WebSocket tunnels (ADR 0052 §2, §5): off by default; the hosts are
    /// the person's to type, exact by default, each wildcard in red (T287).
    @ViewBuilder
    private var tunnelsSection: some View {
        SectionLabel("WebSocket tunnels").padding(.bottom, 8)
        FieldBlock {
            HStack(alignment: .top, spacing: 10) {
                Text("Tunnels through the sandbox’s HTTPS proxy, such as northflank forward. Off unless you turn them on.")
                    .font(.ui(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                MethodChoice(use: $draft.tunnels)
            }
            .padding(.horizontal, 12).padding(.vertical, 9)
        }
        if draft.tunnels != .off {
            labelled("Tunnel hosts") {
                input($draft.tunnelHosts, key: "tunnelHosts", prompt: "tunnel.example.com")
            }
            .padding(.top, 12)
            Text("Exact hosts, separated by commas. The token goes only to these hosts, under /tunnel.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 6)
            tunnelHostsList(draft.tunnelHostList.map { ($0, TunnelWords.isWildcard($0)) })
        }
    }

    /// Each host on its own line, a wildcard in red with what it means.
    @ViewBuilder
    private func tunnelHostsList(_ hosts: [(String, Bool)]) -> some View {
        if !hosts.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(hosts, id: \.0) { host, wildcard in
                    HStack(spacing: 6) {
                        Text(verbatim: host).font(.mono(12.5))
                            .foregroundStyle(wildcard ? Palette.rojo : Palette.tinta)
                        if wildcard {
                            Text("Wildcard").font(.ui(11, .medium)).foregroundStyle(Palette.rojo)
                        }
                    }
                }
                if hosts.contains(where: { $0.1 }) {
                    Text(verbatim: TunnelWords.wildcardWarning)
                        .font(.ui(12)).foregroundStyle(Palette.rojo)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.top, 8)
        }
    }

    /// What happens, in one line: only this credential, encrypted to
    /// Sentinel, used on the wire.
    private var intro: String {
        proxy?.mode == .klav
            ? String(localized: "Sentinel receives only this credential (encrypted to its attested enclave) and injects it for the host and rules below. Sandboxes never see the value.")
            : String(localized: "Sentinel receives only this credential (encrypted to your klav-proxy’s key) and injects it for the host and rules below. Sandboxes never see the value.")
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
            Text(items.isEmpty ? "No item to share yet." : "No item matches.")
                .font(.ui(13)).foregroundStyle(Palette.gris)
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

    private func howRow(_ how: ShareHow, title: String, note: String?) -> some View {
        let selected = draft.how == how
        return Button {
            draft.how = how
            problem = nil
        } label: {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: title).font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
                    if let note {
                        Text(verbatim: note).font(.ui(12)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                            .multilineTextAlignment(.leading)
                    }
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

    @ViewBuilder
    private var custom: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            SmallAction(title: "LLM gateway (cliproxy)") {
                draft.fillLlmGateway()
                problem = nil
                focus = "upstream"
            }
            Text("Fills a bearer profile for your gateway; type its host next.")
                .font(.ui(11.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.bottom, 12)
        HStack(alignment: .top, spacing: 12) {
            labelled("Profile") { input($draft.profile, key: "profile", prompt: "cloudflare") }
            labelled("Where calls go") { input($draft.upstream, key: "upstream", prompt: "https://api.example.com") }
        }
        HStack(alignment: .top, spacing: 12) {
            labelled("Header") { input($draft.header, key: "header", prompt: "authorization") }
            labelled("Before the value") { input($draft.prefix, key: "prefix", prompt: "Bearer ") }
        }
        .padding(.top, 12)
        labelled("Methods") {
            FieldBlock {
                ForEach(Array(ShareDraft.methodNames.enumerated()), id: \.element) { index, method in
                    if index > 0 { Rule() }
                    HStack(spacing: 10) {
                        Text(verbatim: method).font(.mono(12.5)).foregroundStyle(Palette.tinta)
                        Spacer()
                        MethodChoice(use: Binding(get: { draft.methods[method] ?? .off },
                                                  set: { draft.methods[method] = $0 }))
                    }
                    .padding(.horizontal, 12).padding(.vertical, 7)
                }
            }
        }
        .padding(.top, 12)
        labelled("Paths") { input($draft.paths, key: "paths", prompt: "/v1, /graphql") }
            .padding(.top, 12)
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

    // MARK: Sandboxes

    /// The profile this draft creates, only once the draft is valid.
    private var draftProfile: String? {
        draft.spec(presets: presets, kind: chosen?.kind)?.profile
    }

    private func issuerSelected(_ row: ProxyIssuerRowInfo, profile: String) -> Bool {
        issuerSelections[row.agentId] ?? ShareIssuerPlan.selectedByDefault(row, profile: profile)
    }

    private func selectedIssuerRows(profile: String) -> [ProxyIssuerRowInfo] {
        (proxy?.issuers ?? []).filter {
            ShareIssuerPlan.state($0, profile: profile) == .available && issuerSelected($0, profile: profile)
        }
    }

    /// «Allow in my sandboxes»: each issuer already on the account's
    /// proxy, checked by default when it has room for this profile.
    @ViewBuilder
    private var issuerSection: some View {
        if let profile = draftProfile, !(proxy?.issuers.isEmpty ?? true) {
            SectionLabel("Allow in my sandboxes").padding(.bottom, 8)
            FieldBlock {
                ForEach(Array((proxy?.issuers ?? []).enumerated()), id: \.element.agentId) { index, row in
                    if index > 0 { Rule() }
                    issuerRow(row, profile: profile)
                }
            }
        }
    }

    private func issuerRow(_ row: ProxyIssuerRowInfo, profile: String) -> some View {
        let state = ShareIssuerPlan.state(row, profile: profile)
        let on = issuerSelected(row, profile: profile)
        return Button {
            if state.canChoose { issuerSelections[row.agentId] = !on }
        } label: {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(verbatim: row.name.isEmpty ? AgentText.idPrefix(row.agentId) : row.name)
                            .font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
                        Text(verbatim: String(localized: "\(Int64(row.profiles.count)) / 6 profiles"))
                            .font(.ui(11.5)).foregroundStyle(Palette.gris)
                    }
                    switch state {
                    case .alreadyAllowed:
                        Text("Already allowed").font(.ui(12)).foregroundStyle(Palette.gris)
                    case .atLimit:
                        Text("At the 6-profile limit").font(.ui(12)).foregroundStyle(Palette.gris)
                    case .noAddress:
                        Text("Its proxy address is unknown; manage it from the agent’s page first.")
                            .font(.ui(12)).foregroundStyle(Palette.gris)
                    case .available:
                        Text("This share also adds the profile to its issuer grant.")
                            .font(.ui(12)).foregroundStyle(Palette.gris)
                    }
                }
                Spacer(minLength: 8)
                Mark(on: state == .alreadyAllowed || (state.canChoose && on))
                    .opacity(state.canChoose || state == .alreadyAllowed ? 1 : 0.45)
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!state.canChoose)
    }

    /// In the review: exactly which issuer grants also change, and every
    /// warning their previews gave. Nothing here hides a security warning.
    @ViewBuilder
    private var issuerReview: some View {
        if let profile = draftProfile {
            let rows = selectedIssuerRows(profile: profile)
            if !rows.isEmpty || !issuerPreviewProblems.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    SectionLabel("Sandbox issuers")
                    if rows.isEmpty {
                        Text("No issuer will be updated.").font(.ui(12.5)).foregroundStyle(Palette.gris)
                    } else {
                        ForEach(rows, id: \.agentId) { row in
                            Text(verbatim: String(localized: "“\(row.name)” will also get the profile \(profile)."))
                                .font(.ui(13)).foregroundStyle(Palette.tinta)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    ForEach(Array(Set(issuerPreviews.values.flatMap(\.warnings))).sorted(), id: \.self) { warning in
                        Notice(text: AgentText.line(warning, max: 1000), tone: .info)
                    }
                    ForEach(issuerPreviewProblems, id: \.self) { Notice(text: $0, tone: .info) }
                }
                .padding(.top, 18)
            }
        }
    }

    // MARK: Review

    @ViewBuilder
    private func review(_ p: ProxyGrantPreviewInfo) -> some View {
        Title(String(localized: "Allow “\(AgentText.line(p.title, max: 64))” in Sentinel?"), size: 22)
        Text("This is what Klav signs. Sandboxes get calls through it, never the value.")
            .font(.ui(13)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 6)

        FieldBlock {
            line("Item", p.place.isEmpty ? p.title : "\(p.title) · \(p.place)")
            Rule()
            line("Proxy", p.agent)
            Rule()
            line("Profile", p.profile, mono: true)
            Rule()
            line("Calls go to", p.upstream, mono: true)
            Rule()
            line("Header", p.prefix.isEmpty ? p.header : "\(p.header): \(p.prefix)…", mono: true)
            if let field = p.field {
                Rule()
                line("Field", field, mono: true)
            }
            Rule()
            line("Go through", ShareWords.methods(p.allowedMethods), mono: true)
            if !p.askMethods.isEmpty {
                Rule()
                line("Ask you first", ShareWords.methods(p.askMethods), mono: true)
            }
            Rule()
            line("Paths", p.pathPrefixes.joined(separator: ", "), mono: true)
            if !p.tunnelHosts.isEmpty {
                Rule()
                line("Tunnels", TunnelWords.use(ask: p.tunnelsAsk))
                Rule()
                line("Tunnel path", p.tunnelPath ?? "", mono: true)
                Rule()
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text("Tunnel hosts").font(.ui(12.5)).foregroundStyle(Palette.gris).frame(width: 104, alignment: .leading)
                    tunnelHostsList(p.tunnelHosts.map { ($0.host, $0.wildcard) }).padding(.top, -8)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12).padding(.vertical, 9)
            }
        }
        .padding(.top, 20)
        if p.turnsProxyTunnelsOn {
            Text("This also turns WebSocket tunnels on for your account. They can’t be turned off.")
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
                if p.tunnelHosts.isEmpty {
                    Text("This is the first credential your account shares one by one. Devices with an older Klav then stop listing agents and loading requests, for good, and they don’t report their version, so Klav can’t check them for you.")
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("Devices and klav-proxy with a Klav older than tunnels then fail to load approvals and to check the log, and a klav-proxy that old stops serving until it’s updated. Devices don’t report their version, so Klav can’t check them for you.")
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
                CheckRow(state: everyDeviceUpdated ? .on : .off,
                         label: String(localized: "Klav is updated on every device: apps, CLI and klavd"),
                         action: { everyDeviceUpdated.toggle() }) {
                    Text("Klav is updated on every device: apps, CLI and klavd")
                        .font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.top, 18)
        }
        issuerReview
        ForEach(p.warnings, id: \.self) { warning in
            Notice(text: AgentText.line(warning, max: 1000), tone: .info).padding(.top, 8)
        }
    }

    /// A pending proxy of the person's own: its six words, compared by
    /// eye with what `klav-proxy init` showed. Without Touch ID the master
    /// password sheet doesn't show them, so this is where they're compared.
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

    private var canShare: Bool {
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
                Button(busy ? model.waitingForPresence : String(localized: "Allow in Sentinel")) { Task { await share() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canShare)
                    .fixedSize()
            } else {
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Button(busy ? String(localized: "Checking…") : String(localized: "Review")) { Task { await review() } }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || draft.spec(presets: presets, kind: chosen?.kind) == nil)
                    .fixedSize()
            }
        }
        .padding(.horizontal, 20)
        .frame(height: 64)
        .overlay(alignment: .top) { Rule() }
    }

    // MARK: Calls

    private func load() async {
        do {
            let list = try await model.run { try $0.items(query: ItemQuery()) }
            // Environments have their own screens; nothing else is left out
            // here, and klavd refuses what can't be shared (Klav's own
            // project) in its own words.
            var listed = list.filter { $0.kind != .environment && !$0.trashed }
            // Opened from an item: that one chosen, first in the list.
            if let id = initialItemId, let index = listed.firstIndex(where: { $0.id == id }) {
                let opened = listed.remove(at: index)
                listed.insert(opened, at: 0)
            }
            items = listed
            draft = ShareDraft(opening: initialItemId, in: listed)
            #if DEBUG
            if Snapshot.shareCredential, let first = items.first(where: { ShareDraft.hasMainSecret($0.kind) }) {
                draft.itemId = first.id
                if Snapshot.shareCustom {
                    draft.how = .custom
                    draft.profile = "cloudflare"
                    draft.upstream = "https://api.cloudflare.com"
                    draft.methods = ["GET": .through, "POST": .through, "DELETE": .asks]
                    draft.paths = "/client/v4"
                }
                if Snapshot.shareTunnels {
                    draft.tunnels = .through
                    draft.tunnelHosts = "tunnel.example.net, *.tunnels.example.org"
                }
                if Snapshot.reviewShare { await review() }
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
        issuerPreviews = [:]
        issuerPreviewProblems = []
        problem = nil
    }

    private func review() async {
        guard let item = draft.itemId, let spec = draft.spec(presets: presets, kind: chosen?.kind) else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            let p = try await model.run { try $0.proxyGrantPreview(itemId: item, spec: spec) }
            var previews: [String: ProxyIssuerPreviewInfo] = [:]
            var problems: [String] = []
            for row in selectedIssuerRows(profile: spec.profile) {
                do {
                    let issuerSpec = ShareIssuerPlan.specAdding(spec.profile, to: row)
                    previews[row.agentId] = try await model.run { try $0.proxyIssuerPreview(agent: row.agentId, spec: issuerSpec) }
                } catch {
                    problems.append(String(localized: "“\(row.name)” will not be updated automatically: \(describe(error))"))
                }
            }
            shownSpec = spec
            wordsMatch = false
            everyDeviceUpdated = false
            issuerPreviews = previews
            issuerPreviewProblems = problems
            preview = p
        } catch {
            problem = describe(error)
        }
    }

    private func share() async {
        guard let preview, let spec = shownSpec, canShare else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            let rows = selectedIssuerRows(profile: spec.profile)
            let everyDeviceUpdated = everyDeviceUpdated
            try await model.withPresenceResult(String(localized: "Allow “\(AgentText.line(preview.title, max: 64))” in Sentinel"),
                                               host: .shareCredentialSheet) { engine, password in
                let report = try engine.proxyGrantWithPassword(
                    itemId: preview.itemId, spec: spec, baseVersion: preview.baseVersion,
                    shownWords: preview.first ? preview.pairingWords : nil,
                    everyDeviceUpdated: everyDeviceUpdated, password: password)
                var failures: [String] = []
                if report.complete {
                    for row in rows {
                        do {
                            let issuerSpec = ShareIssuerPlan.specAdding(spec.profile, to: row)
                            let shown = try engine.proxyIssuerPreview(agent: row.agentId, spec: issuerSpec)
                            // Never approve a pending issuer from this flow:
                            // its words belong in «Manage sandbox profiles…».
                            guard !shown.pending else {
                                failures.append("\(row.name): finish its issuer setup from the agent’s page first")
                                continue
                            }
                            let issuerReport = try engine.proxyIssuerAddWithPassword(
                                agent: row.agentId, spec: issuerSpec,
                                proxyBaseVersion: shown.proxyBaseVersion,
                                issuerBaseVersion: shown.issuerBaseVersion,
                                shownIssuer: shown.issuerId, shownProxy: shown.proxyId,
                                everyDeviceUpdated: false, shownWords: nil, password: password)
                            if !issuerReport.complete {
                                failures.append("\(row.name): \(issuerReport.failed ?? "the issuer change is not finished")")
                            }
                        } catch {
                            failures.append("\(row.name): \(error.localizedDescription)")
                        }
                    }
                }
                return ShareWithIssuersOutcome(report: report, issuerFailures: failures)
            } done: { outcome in
                if outcome.report.complete {
                    Task {
                        await model.loadCloudProxy()
                        await model.loadSandboxes(maxAge: 0)
                    }
                    if outcome.issuerFailures.isEmpty {
                        model.show(Toast(text: String(localized: "Allowed “\(AgentText.line(preview.title, max: 64))” in Sentinel.")))
                        dismiss()
                    } else {
                        problem = String(localized: "The credential was shared with the proxy, but these sandbox issuers were not updated: \(outcome.issuerFailures.joined(separator: "; "))")
                    }
                } else {
                    // The grant moved on (or didn't): review it again.
                    back()
                    problem = ShareWords.unfinished(outcome.report)
                }
            }
        } catch is CancellationError {
        } catch let error as KlavError {
            switch error {
            case .Security, .Invalid:
                // klavd refused before signing: the grant, the item or the
                // proxy's key changed since the review. Nothing was shared.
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

/// The selected row's mark: a square in ink with a check. «Add MCP
/// server…» uses it too.
struct Mark: View {
    let on: Bool

    var body: some View {
        ZStack {
            Rectangle().fill(on ? Palette.boton : Palette.papel)
            Rectangle().strokeBorder(on ? Palette.tinta : Palette.linea, lineWidth: 1)
            if on { IconView(icon: .check, size: 14).foregroundStyle(Palette.botonTexto) }
        }
        .frame(width: 18, height: 18)
        .accessibilityHidden(true)
    }
}

/// Off, goes through or asks first: three squares side by side.
private struct MethodChoice: View {
    @Binding var use: MethodUse

    var body: some View {
        HStack(spacing: 0) {
            option(.off, String(localized: "method.off", defaultValue: "Off",
                                comment: "A method a custom proxy profile refuses, in a three-way choice"))
            option(.through, String(localized: "method.through", defaultValue: "Goes through",
                                    comment: "A method a custom proxy profile lets through"))
            option(.asks, String(localized: "method.asks", defaultValue: "Asks first",
                                 comment: "A method each call of which asks the person first"))
        }
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
    }

    private func option(_ value: MethodUse, _ title: String) -> some View {
        Button { use = value } label: {
            Text(verbatim: title)
                .font(.ui(11, .medium))
                .foregroundStyle(use == value ? Palette.botonTexto : Palette.tinta)
                .padding(.horizontal, 8).frame(height: 22)
                .background(use == value ? Palette.boton : Palette.papel)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(use == value ? [.isButton, .isSelected] : .isButton)
    }
}
