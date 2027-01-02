import SwiftUI

// Pieces Sentinel's screens share on the iPhone: rows, the item picker, the
// issuers that get a profile, and what is confirmed before Face ID.

extension SandboxTone {
    var color: Color {
        switch self {
        case .agent: return Palette.cobalto
        case .quiet: return Palette.gris
        case .alert: return Palette.rojo
        }
    }
}

/// A row that opens another screen: its icon, its name, a line about it and
/// the chevron.
struct LinkRow: View {
    let icon: Icon
    let title: Text
    var detail: Text?

    var body: some View {
        HStack(spacing: 12) {
            IconView(icon: icon).foregroundStyle(Palette.tinta)
            VStack(alignment: .leading, spacing: 2) {
                title.font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                if let detail {
                    detail.font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 8)
            IconView(icon: .back).rotationEffect(.degrees(180)).foregroundStyle(Palette.gris)
                .accessibilityHidden(true)
        }
        .frame(minHeight: 60)
        .contentShape(Rectangle())
    }
}

/// Something that can't wait, in red, with the way to it.
struct AlertRow: View {
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Rectangle().fill(Palette.rojo).frame(width: 7, height: 7)
            Text(verbatim: text).font(.ui(14, .medium, relativeTo: .subheadline)).foregroundStyle(Palette.rojo)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            IconView(icon: .back).rotationEffect(.degrees(180)).foregroundStyle(Palette.rojo)
                .accessibilityHidden(true)
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 48)
        .overlay(Rectangle().strokeBorder(Palette.rojo, lineWidth: 1))
        .contentShape(Rectangle())
    }
}

/// One line of a list of consequences, with a small square in ink.
struct PointRow: View {
    let text: Text

    init(_ key: LocalizedStringKey) { text = Text(key) }
    init(verbatim: String) { text = Text(verbatim: verbatim) }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Rectangle().fill(Palette.tinta).frame(width: 5, height: 5).alignmentGuide(.firstTextBaseline) { $0[.bottom] + 3 }
            text.font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A line of a review: what it is in grey, above its value.
struct ReviewLine: View {
    let label: LocalizedStringKey
    let value: String
    var mono = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.ui(12, relativeTo: .caption)).foregroundStyle(Palette.gris)
            Text(verbatim: value)
                .font(mono ? .mono(13, relativeTo: .footnote) : .ui(15))
                .foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .accessibilityElement(children: .combine)
    }
}

/// Something the person says is so, never checked for them.
struct ConfirmRow: View {
    let text: String
    @Binding var on: Bool

    var body: some View {
        CheckRow(state: on ? .on : .off, label: text, action: { on.toggle() }) {
            Text(verbatim: text).font(.ui(15, .medium)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A text field with its name above, for addresses and names: no capitals
/// and no corrections.
struct SentinelField: View {
    let label: LocalizedStringKey
    @Binding var text: String
    var prompt = ""
    var keyboard: UIKeyboardType = .asciiCapable
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel(label)
            TextField("", text: $text, prompt: placeholder(prompt, font: .mono(15, relativeTo: .body)))
                .keyboardType(keyboard)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($focused)
                .inputBox(focused: focused, font: .mono(15, relativeTo: .body))
                .accessibilityLabel(Text(label))
        }
    }
}

/// The vault's items, to choose the credential Sentinel will use. Names and
/// places only, never a value.
struct SentinelItemPicker: View {
    @EnvironmentObject private var sentinel: SentinelModel
    let note: LocalizedStringKey
    let selection: String?
    let pick: (ItemInfo) -> Void

    @State private var list = SentinelItems()
    @FocusState private var searching: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(note)
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            switch list.load {
            case .reading:
                ProgressView().frame(maxWidth: .infinity).padding(.vertical, 32)
            case .failed(let why):
                Notice(text: why).padding(.top, 16)
                Button("Check again") { Task { await load() } }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .padding(.top, 10)
            case .ready where list.items.isEmpty:
                Text("Your vault has no item to allow yet. Save an API key first.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                    .padding(.top, 16)
            case .ready:
                TextField("", text: $list.search, prompt: placeholder("Search by title, vault or project"))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($searching)
                    .inputBox(focused: searching)
                    .accessibilityLabel(Text("Search by title, vault or project"))
                    .padding(.top, 16)
                if list.shown.isEmpty {
                    Text("No item matches.")
                        .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                        .padding(.top, 16)
                }
                LazyVStack(spacing: 0) {
                    ForEach(list.shown, id: \.id) { item in
                        row(item)
                        Rule()
                    }
                }
                .padding(.top, 8)
            }
        }
        .task { await load() }
    }

    private func row(_ item: ItemInfo) -> some View {
        let held = sentinel.proxy?.credentials.first { $0.itemId == item.id }
        return Button { pick(item) } label: {
            HStack(spacing: 12) {
                Tile(title: item.title, site: item.confirmedUrls.first)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: item.title).font(.ui(16, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                    Text(verbatim: "\(item.vault) / \(item.project) · \(item.kind.shortName)")
                        .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris).lineLimit(1)
                    // Sharing it again replaces its profile.
                    if let held {
                        Text(verbatim: ShareWords.inSentinel(held))
                            .font(.ui(13, .medium, relativeTo: .footnote)).foregroundStyle(Palette.cobalto)
                    }
                }
                Spacer(minLength: 8)
                if selection == item.id { IconView(icon: .check).foregroundStyle(Palette.tinta) }
            }
            .frame(minHeight: 60)
            .padding(.vertical, 4)
            .contentShape(Rectangle())
        }
        .buttonStyle(RowButtonStyle())
        .accessibilityAddTraits(selection == item.id ? .isSelected : [])
    }

    private func load() async {
        list.load = .reading
        do { list.loaded(try await sentinel.items()) } catch { list.load = .failed(describe(error)) }
    }
}

/// The issuers whose sandboxes get the profile in the same grant, as the
/// Mac's «Allow for sandbox issuers». The iPhone starts with none checked,
/// unless the share renames a profile an issuer already has.
struct IssuerPicksSection: View {
    let issuers: [ProxyIssuerRowInfo]
    let profile: String
    let replacing: String?
    @Binding var picks: SandboxIssuerPicks

    var body: some View {
        if !issuers.isEmpty {
            VStack(alignment: .leading, spacing: 0) {
                SectionLabel("Sandboxes").padding(.bottom, 8)
                Text("Each issuer you check can give this profile to the sandboxes it starts.")
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, 8)
                FieldBlock {
                    ForEach(Array(issuers.enumerated()), id: \.element.agentId) { index, row in
                        if index > 0 { Rule() }
                        issuer(row)
                    }
                }
            }
        }
    }

    private func issuer(_ row: ProxyIssuerRowInfo) -> some View {
        let choice = SandboxIssuerChoice.of(row, profile: profile, replacing: replacing)
        let on = picks.isOn(row, in: issuers, profile: profile, replacing: replacing)
        let canToggle = picks.canToggle(row, in: issuers, profile: profile, replacing: replacing)
        let note = SandboxIssuerWords.note(choice) ?? (choice.canChoose && !canToggle ? SandboxIssuerWords.atShareLimit : nil)
        let name = SandboxIssuerWords.name(row), id = AgentText.idPrefix(row.agentId)
        return CheckRow(state: on ? .on : .off, enabled: canToggle, label: String(localized: "\(name), ID \(id)"),
                        action: { picks.toggle(row, in: issuers, profile: profile, replacing: replacing) }) {
            VStack(alignment: .leading, spacing: 2) {
                NameAndID(name: name, id: row.agentId, color: canToggle || on ? Palette.tinta : Palette.gris)
                if let note {
                    Text(verbatim: note).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 11)
    }
}

extension SandboxIssuerPicks {
    /// Every issuer that could gain the profile starts unchecked: on a
    /// phone, reaching every sandbox an issuer starts takes a tap of its
    /// own. One that keeps a renamed profile stays checked.
    static func unchecked(_ issuers: [ProxyIssuerRowInfo], replacing: String?) -> SandboxIssuerPicks {
        guard replacing == nil else { return SandboxIssuerPicks() }
        return SandboxIssuerPicks(overrides: Dictionary(issuers.map { ($0.agentId, false) }, uniquingKeysWith: { a, _ in a }))
    }
}

/// An agent's name with the start of its ID, which the name alone can't
/// stand for (T136, T399).
struct NameAndID: View {
    let name: String
    let id: String
    var color = Palette.tinta

    var body: some View {
        (Text(verbatim: name).font(.ui(16, .medium)).foregroundStyle(color)
            + Text(verbatim: "  " + AgentText.idPrefix(id)).font(.mono(12)).foregroundStyle(Palette.gris))
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// What a share will sign, from `klav-client`'s preview and never from what
/// the form sent, with what the person confirms first.
struct GrantReview: View {
    let preview: ProxyGrantPreviewInfo
    let cloud: Bool
    let accountHasIssuers: Bool
    @Binding var wordsMatch: Bool
    @Binding var everyDeviceUpdated: Bool

    /// Everything the person has to say is said.
    static func ready(_ p: ProxyGrantPreviewInfo, wordsMatch: Bool, everyDeviceUpdated: Bool) -> Bool {
        (!p.first || wordsMatch) && (!p.needsEveryDeviceUpdated || everyDeviceUpdated)
    }

    private var isMcp: Bool { preview.mcpEndpoint != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            facts
            if isMcp { tools }
            if preview.turnsMcpGatewayOn { quiet("This also turns the MCP gateway on for your account. It can’t be turned off.") }
            if preview.turnsProxyTunnelsOn { quiet("This also turns WebSocket tunnels on for your account. They can’t be turned off.") }
            if preview.replaces { quiet("Replaces how Sentinel currently uses this item.") }
            if preview.first {
                words
            } else if cloud {
                quiet("Klav checks the enclave’s attestation again and shares only if it passes.")
            }
            if preview.needsEveryDeviceUpdated { updated }
            issuers
            ForEach(preview.warnings, id: \.self) { Notice(text: AgentText.line($0, max: 1000), tone: .info) }
        }
    }

    private var facts: some View {
        FieldBlock {
            // Where the value goes first, every character of it (T235).
            ReviewLine(label: isMcp ? "Endpoint" : "Calls go to", value: preview.upstream + (preview.mcpEndpoint ?? ""), mono: true)
            Rule()
            ReviewLine(label: "Item", value: preview.place.isEmpty ? preview.title : "\(preview.title) · \(preview.place)")
            Rule()
            ReviewLine(label: "Profile", value: preview.profile, mono: true)
            Rule()
            ReviewLine(label: "Header", value: McpServerWords.auth(header: preview.header, prefix: preview.prefix), mono: true)
            if let field = preview.field {
                Rule()
                ReviewLine(label: "Field", value: field, mono: true)
            }
            Rule()
            ReviewLine(label: "Go through", value: ShareWords.methods(preview.allowedMethods), mono: true)
            if !preview.askMethods.isEmpty {
                Rule()
                ReviewLine(label: "Ask you first", value: ShareWords.methods(preview.askMethods), mono: true)
            }
            if !isMcp {
                Rule()
                ReviewLine(label: "Paths", value: ProxyAccess.paths(preview.pathPrefixes), mono: true)
            }
            if !preview.tunnelHosts.isEmpty {
                Rule()
                TunnelHostsReview(hosts: preview.tunnelHosts.map { ($0.host, $0.wildcard) },
                                  use: TunnelWords.use(ask: preview.tunnelsAsk))
            }
        }
    }

    private var tools: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Tool rules")
            FieldBlock {
                lane(String(localized: "mcp.lane.allowed"), preview.toolsAllow, color: Palette.tinta, red: "*")
                Rule()
                lane(String(localized: "mcp.lane.ask"), preview.toolsAsk, color: Palette.cobalto)
                Rule()
                lane(String(localized: "mcp.lane.denied"), preview.toolsDeny, color: Palette.rojo)
            }
            quiet("Every other tool is denied and hidden from the list.")
            if preview.toolsAllow.contains("*") { Notice(text: McpServerWords.allowsEveryTool) }
            if preview.hosts.contains(where: { McpServerUrl.hostHasPunycode($0) }) { Notice(text: McpServerWords.punycode) }
        }
    }

    private func lane(_ name: String, _ patterns: [String], color: Color, red: String? = nil) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: name).font(.ui(12, .medium, relativeTo: .caption)).foregroundStyle(color)
            if patterns.isEmpty {
                Text("mcp.lane.none").font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
            } else {
                Flow(spacing: 12) {
                    ForEach(patterns, id: \.self) { pattern in
                        Text(verbatim: pattern).font(.mono(13, relativeTo: .footnote))
                            .foregroundStyle(pattern == red ? Palette.rojo : Palette.tinta)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .accessibilityElement(children: .combine)
    }

    /// A pending proxy of the person's own: its six words, compared by eye.
    private var words: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionLabel("Pairing words")
            Text("This proxy holds nothing yet. Compare these words with the ones klav-proxy init showed where it runs. If they differ, someone else registered it: don’t share.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            WordsCard(words: preview.pairingWords)
            ConfirmRow(text: String(localized: "They match"), on: $wordsMatch)
        }
    }

    private var updated: some View {
        VStack(alignment: .leading, spacing: 10) {
            Group {
                if isMcp {
                    Text("Devices and klav-proxy with a Klav older than the MCP gateway then fail to load approvals and to check the log, and a klav-proxy that old stops serving until it’s updated. Devices don’t report their version, so Klav can’t check them for you.")
                } else if preview.tunnelHosts.isEmpty {
                    Text("This is the first credential your account shares one by one. Devices with an older Klav then stop listing agents and loading requests, for good, and they don’t report their version, so Klav can’t check them for you.")
                } else {
                    Text("Devices and klav-proxy with a Klav older than tunnels then fail to load approvals and to check the log, and a klav-proxy that old stops serving until it’s updated. Devices don’t report their version, so Klav can’t check them for you.")
                }
            }
            .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
            .fixedSize(horizontal: false, vertical: true)
            ConfirmRow(text: String(localized: "Klav is updated on every device, and klav-proxy too"), on: $everyDeviceUpdated)
        }
    }

    @ViewBuilder
    private var issuers: some View {
        let lines = SandboxIssuerWords.review(preview)
        if !lines.isEmpty || accountHasIssuers {
            VStack(alignment: .leading, spacing: 8) {
                SectionLabel("Sandboxes")
                if lines.isEmpty {
                    quiet("No sandbox issuer can use it yet. You can allow it later from its row in Sentinel.")
                } else {
                    FieldBlock {
                        ForEach(Array(lines.enumerated()), id: \.offset) { index, line in
                            if index > 0 { Rule() }
                            HStack(alignment: .firstTextBaseline, spacing: 12) {
                                Text(verbatim: line.name).font(.ui(15, .medium)).foregroundStyle(Palette.tinta)
                                Spacer(minLength: 8)
                                Text(line.gains ? "Gets it now" : "Already has it")
                                    .font(.ui(13, relativeTo: .footnote))
                                    .foregroundStyle(line.gains ? Palette.cobalto : Palette.gris)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                        }
                    }
                }
            }
        }
    }

    private func quiet(_ text: LocalizedStringKey) -> some View {
        Text(text).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A credential's WebSocket tunnel hosts, each wildcard in red with what it
/// means (T287).
struct TunnelHostsReview: View {
    let hosts: [(host: String, wildcard: Bool)]
    var use: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Tunnels").font(.ui(12, relativeTo: .caption)).foregroundStyle(Palette.gris)
            if let use { Text(verbatim: use).font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta) }
            ForEach(hosts, id: \.host) { host in
                Text(verbatim: host.host).font(.mono(13, relativeTo: .footnote))
                    .foregroundStyle(host.wildcard ? Palette.rojo : Palette.tinta)
            }
            if hosts.contains(where: \.wildcard) {
                Text(verbatim: TunnelWords.wildcardWarning)
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.rojo)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }
}
