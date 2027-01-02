import SwiftUI

/// Sentinel › Credentials on the iPhone: what Sentinel may use, one
/// credential at a time, each with its profile and host, the issuers whose
/// sandboxes may use it, and «Revoke…». Names and hosts only, never a value.
struct SentinelCredentialsView: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @State private var allowing = false
    @State private var revoking: ProxyCredentialRowInfo?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Title("Credentials")
                Text("Sentinel only sees the credentials you allow here. It adds each one to the calls it lets through, and never hands it over.")
                    .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
                if let problem = sentinel.proxyProblem { Notice(text: problem).padding(.top, 16) }
                if let proxy = sentinel.proxy {
                    content(proxy)
                } else if sentinel.proxyProblem == nil {
                    ProgressView().frame(maxWidth: .infinity).padding(.top, 40)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 40)
        }
        .refreshable { await sentinel.loadProxy() }
        .task { await sentinel.loadProxy(maxAge: SentinelModel.proxyAge) }
        .sheet(isPresented: $allowing) {
            AllowCredentialSheet().environmentObject(sentinel)
        }
        .sheet(item: $revoking) { row in
            RevokeCredentialSheet(row: row).environmentObject(sentinel)
        }
    }

    @ViewBuilder
    private func content(_ proxy: CredentialProxyInfo) -> some View {
        if let line = ShareWords.status(proxy) {
            Text(verbatim: line)
                .font(.ui(14, proxy.pending ? .medium : .regular, relativeTo: .subheadline))
                .foregroundStyle(proxy.pending ? Palette.cobalto : Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 14)
        } else if !proxy.canShare {
            Notice(text: String(localized: "Sentinel can’t take a credential right now."), tone: .info).padding(.top, 14)
        }
        Button("Allow a credential") { allowing = true }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(!proxy.canShare)
            .padding(.top, 18)
            .accessibilityIdentifier("sentinel-allow")
        if !proxy.credentials.isEmpty {
            SectionLabel("Allowed credentials").padding(.top, 28).padding(.bottom, 10)
            FieldBlock {
                ForEach(Array(proxy.credentials.enumerated()), id: \.element.itemId) { index, row in
                    if index > 0 { Rule() }
                    CredentialRow(row: row, proxy: proxy) { revoking = row }
                }
            }
        }
    }
}

private struct CredentialRow: View {
    let row: ProxyCredentialRowInfo
    let proxy: CredentialProxyInfo
    let revoke: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: row.title.isEmpty ? String(localized: "An item this iPhone no longer sees") : AgentText.line(row.title, max: 64))
                .font(.ui(16, .medium)).foregroundStyle(row.title.isEmpty ? Palette.gris : Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            let detail = ShareWords.detail(row)
            if !detail.isEmpty {
                Text(verbatim: detail).font(.mono(12)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(row.tunnelHosts, id: \.host) { tunnel in
                Text(verbatim: tunnel.host).font(.mono(12))
                    .foregroundStyle(tunnel.wildcard ? Palette.rojo : Palette.gris)
                    .accessibilityLabel(Text("Tunnel to \(tunnel.host)"))
            }
            IssuersOfProfile(profile: row.profile, proxy: proxy)
            Button("Revoke…", action: revoke)
                .buttonStyle(SecondaryButtonStyle(compact: true, danger: true))
                .fixedSize()
                .padding(.top, 4)
                .accessibilityLabel(Text("Revoke “\(RevokeCredentialWords.name(row))” from Sentinel"))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 14)
    }
}

/// Whose sandboxes may use a profile, on a credential's or an MCP server's
/// row.
struct IssuersOfProfile: View {
    let profile: String?
    let proxy: CredentialProxyInfo?

    var body: some View {
        switch SandboxIssuerWords.row(profile: profile, in: proxy) {
        case .usedBy(let names)?:
            Text("Sandboxes of \(names.joined(separator: ", "))")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
        case .notEnabled?, .needsIssuer?:
            Text("Not enabled for sandboxes")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
        case nil:
            EmptyView()
        }
    }
}

/// «Revoke…» on a credential or an MCP server: what it does, then Face ID.
struct RevokeCredentialSheet: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @Environment(\.dismiss) private var dismiss
    let row: ProxyCredentialRowInfo
    var mcp = false

    @State private var busy = false
    @State private var problem: String?

    private var name: String { RevokeCredentialWords.name(row) }
    private var issuers: [String] { sentinel.proxy.map { ShareWords.issuers(of: row, in: $0) } ?? [] }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Title("Revoke “\(name)” from Sentinel?", size: 22)
                let detail = ShareWords.detail(row)
                if !detail.isEmpty {
                    Text(verbatim: detail).font(.mono(12)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 6)
                }
                SectionLabel("What revoking does").padding(.top, 22).padding(.bottom, 10)
                VStack(alignment: .leading, spacing: 8) {
                    PointRow("Sentinel loses access to it right away.")
                    PointRow("Klav rotates its encryption key, so the key Sentinel held no longer opens it.")
                    PointRow("Agents that still hold it get their grants re-issued with the new key.")
                    if let profile = row.profile, !issuers.isEmpty {
                        PointRow(verbatim: String(localized: "Sandboxes from \(issuers.joined(separator: ", ")) can’t use \(profile) until you allow a credential for it again."))
                    }
                }
                Text("The value itself doesn’t change at the provider. Rotate it there too if it may have leaked.")
                    .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 14)
                if let problem { Notice(text: problem).padding(.top, 16) }
                VStack(spacing: 10) {
                    Button(busy ? String(localized: "Waiting for \(Biometry.name)…") : String(localized: "Revoke")) {
                        Task { await revoke() }
                    }
                    .buttonStyle(SecondaryButtonStyle(danger: true))
                    .accessibilityIdentifier("sentinel-revoke-confirm")
                    Button("Cancel") { dismiss() }
                        .buttonStyle(SecondaryButtonStyle())
                }
                .disabled(busy)
                .padding(.top, 24)
            }
            .padding(24)
        }
        .background(Palette.papel)
        .interactiveDismissDisabled(busy)
    }

    private func revoke() async {
        busy = true
        problem = nil
        do {
            let report = try await sentinel.revoke(row, mcp: mcp)
            if report.complete { dismiss() } else { problem = RevokeCredentialWords.unfinished(report) }
        } catch {
            problem = describeRequest(error)
        }
        busy = false
    }
}

/// «Allow a credential»: the item, how Sentinel uses it, then what Klav
/// will sign, then Face ID. The draft is the Mac's (`ShareDraft`).
struct AllowCredentialSheet: View {
    @EnvironmentObject private var sentinel: SentinelModel
    @Environment(\.dismiss) private var dismiss

    private enum Step: Equatable { case item, use, review }

    @State private var step = Step.item
    @State private var chosen: ItemInfo?
    @State private var draft = ShareDraft()
    @State private var picks = SandboxIssuerPicks()
    /// The preview and the exact spec it was made from: the share sends it.
    @State private var preview: ProxyGrantPreviewInfo?
    @State private var shownSpec: ProxyGrantSpecInput?
    @State private var wordsMatch = false
    @State private var everyDeviceUpdated = false
    @State private var busy = false
    @State private var problem: String?

    private let presets = proxyPresets()

    private var proxy: CredentialProxyInfo? { sentinel.proxy }
    private var held: ProxyCredentialRowInfo? { proxy?.credentials.first { $0.itemId == draft.itemId } }

    var body: some View {
        SheetScreen(title: title, close: "Cancel", back: step == .item ? nil : back, action: { dismiss() }) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    switch step {
                    case .item:
                        SentinelItemPicker(note: "Choose the item whose value Sentinel will use. Sandboxes never see it.",
                                           selection: draft.itemId, pick: choose)
                    case .use: use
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
    }

    private var title: LocalizedStringKey {
        switch step {
        case .item: return "Choose an item"
        case .use: return "How it’s used"
        case .review: return "Review"
        }
    }

    private func back() {
        guard !busy else { return }
        problem = nil
        step = step == .review ? .use : .item
        preview = nil
        shownSpec = nil
    }

    private func choose(_ item: ItemInfo) {
        if draft.itemId != item.id {
            draft.choose(item, presets: presets, proxy: proxy)
            chosen = item
            picks = .unchecked(proxy?.issuers ?? [], replacing: held?.profile)
        }
        problem = nil
        step = .use
    }

    // MARK: How it's used

    @ViewBuilder
    private var use: some View {
        if let chosen {
            HStack(spacing: 12) {
                Tile(title: chosen.title, site: chosen.confirmedUrls.first)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: chosen.title).font(.ui(16, .medium)).foregroundStyle(Palette.tinta)
                    Text(verbatim: "\(chosen.vault) / \(chosen.project)")
                        .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                }
            }
            .accessibilityElement(children: .combine)
        }
        if let held, let proxy {
            Notice(text: ShareWords.replacing(held, with: draftProfile, issuers: ShareWords.issuers(of: held, in: proxy),
                                              rulesUnset: draft.rulesUnset), tone: .info)
        }
        Flow(spacing: 8) {
            ForEach(ShareDraft.ordered(presets), id: \.name) { preset in
                Chip(text: ShareWords.presetName(preset.name), on: draft.how == .preset(preset.name)) { how(.preset(preset.name)) }
            }
            Chip(text: String(localized: "Custom"), on: draft.how == .custom) { how(.custom) }
        }
        summary
        if draft.how == .custom { custom }
        if needsField || draft.how == .custom {
            SentinelField(label: needsField ? "Field that holds the value" : "Field (optional)", text: $draft.field,
                          prompt: needsField ? "token" : String(localized: "The main secret"))
        }
        // Tunnels are set up on the Mac or in the terminal; the ones an
        // item has stay in view, since sharing it again signs them.
        if draft.tunnels != .off {
            FieldBlock {
                TunnelHostsReview(hosts: draft.tunnelHostList.map { ($0, TunnelWords.isWildcard($0)) },
                                  use: TunnelWords.use(ask: draft.tunnels == .asks))
            }
            Button("Share it without tunnels") { draft.tunnels = .off }
                .buttonStyle(SecondaryButtonStyle(compact: true))
        }
        if let profile = draft.spec(presets: presets, kind: chosen?.kind)?.profile {
            IssuerPicksSection(issuers: proxy?.issuers ?? [], profile: profile, replacing: held?.profile, picks: $picks)
        }
        if let taken = takenNotice {
            Notice(text: taken)
        } else if let why = draft.problem(presets: presets, kind: chosen?.kind) {
            Text(verbatim: why).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let problem { Notice(text: problem) }
        Button(busy ? String(localized: "Checking…") : String(localized: "Review")) { Task { await check() } }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(spec == nil || takenNotice != nil)
            .accessibilityIdentifier("sentinel-review")
    }

    private func how(_ next: ShareHow) {
        guard draft.how != next else { return }
        draft.how = next
        problem = nil
    }

    /// The chosen preset in a line or two: where calls go, what goes
    /// through, and what to know about the key.
    @ViewBuilder
    private var summary: some View {
        if case .preset(let name)? = draft.how, let spec = presets.first(where: { $0.name == name })?.spec {
            VStack(alignment: .leading, spacing: 6) {
                Text(verbatim: ShareWords.presetSummary(spec))
                    .font(.mono(13, relativeTo: .footnote)).foregroundStyle(Palette.tinta)
                if let hint = ShareWords.presetHint(name) {
                    Text(verbatim: hint).font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
        } else if draft.how == .custom {
            Text("Choose where calls go, the header the value goes in, and which methods and paths go through.")
                .font(.ui(13, relativeTo: .footnote)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var custom: some View {
        SentinelField(label: "Where calls go", text: $draft.upstream, prompt: "https://api.example.com", keyboard: .URL)
        SentinelField(label: "Profile", text: $draft.profile, prompt: "cloudflare")
        SentinelField(label: "Header", text: $draft.header, prompt: "authorization")
        SentinelField(label: "Before the value", text: $draft.prefix, prompt: "Bearer ")
        VStack(alignment: .leading, spacing: 6) {
            FieldLabel("Methods")
            FieldBlock {
                ForEach(Array(ShareDraft.methodNames.enumerated()), id: \.element) { index, method in
                    if index > 0 { Rule() }
                    MethodRow(method: method, use: Binding(get: { draft.methods[method] ?? .off },
                                                           set: { draft.methods[method] = $0 }))
                }
            }
        }
        SentinelField(label: "Paths", text: $draft.paths, prompt: "/v1, /graphql", keyboard: .URL)
    }

    private var needsField: Bool { chosen.map { !ShareDraft.hasMainSecret($0.kind) } ?? false }

    private var draftProfile: String? {
        switch draft.how {
        case .preset(let name)?: return presets.first { $0.name == name }?.spec.profile
        case .custom?: return draft.profile.trimmingCharacters(in: .whitespaces)
        case nil: return nil
        }
    }

    private var takenNotice: String? {
        guard let profile = draftProfile, !profile.isEmpty else { return nil }
        return ShareWords.taken(profile, by: draft.itemId, in: proxy)
    }

    /// The draft's spec, with the issuers checked. Nil while it isn't valid.
    private var spec: ProxyGrantSpecInput? {
        guard var spec = draft.spec(presets: presets, kind: chosen?.kind) else { return nil }
        spec.grantToIssuers = picks.grantToIssuers(proxy?.issuers ?? [], profile: spec.profile, replacing: held?.profile)
        return spec
    }

    // MARK: Review

    @ViewBuilder
    private var review: some View {
        if let preview {
            Text("This is what Klav signs. Sandboxes get calls through it, never the value.")
                .font(.ui(14, relativeTo: .subheadline)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            GrantReview(preview: preview, cloud: proxy?.mode == .klav, accountHasIssuers: !(proxy?.issuers.isEmpty ?? true),
                        wordsMatch: $wordsMatch, everyDeviceUpdated: $everyDeviceUpdated)
            if let problem { Notice(text: problem) }
            Button(busy ? String(localized: "Waiting for \(Biometry.name)…") : String(localized: "Allow in Sentinel")) {
                Task { await share() }
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(!GrantReview.ready(preview, wordsMatch: wordsMatch, everyDeviceUpdated: everyDeviceUpdated))
            .accessibilityIdentifier("sentinel-allow-confirm")
        }
    }

    private func check() async {
        guard let item = draft.itemId, let spec, takenNotice == nil else { return }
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

    private func share() async {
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
                // The grant moved on (or didn't): review it again.
                back()
                problem = ShareWords.unfinished(report)
            }
        } catch {
            busy = false
            // Refused before signing: something changed since the review.
            if GrantRefusal.reviewsAgain(error) { back() }
            problem = describeRequest(error)
        }
    }
}

/// Whether a refused change has to be reviewed again: `klav-client` refused
/// it because what was shown is no longer so. A cancelled Face ID or a lost
/// connection leaves the review as it is.
enum GrantRefusal {
    static func reviewsAgain(_ error: Error) -> Bool {
        switch error {
        case KlavError.Security, KlavError.Invalid, KlavError.NotFound: return true
        default: return false
        }
    }
}

/// What one method of a custom profile does: off, goes through or asks.
private struct MethodRow: View {
    let method: String
    @Binding var use: MethodUse

    var body: some View {
        HStack(spacing: 10) {
            Text(verbatim: method).font(.mono(14, relativeTo: .subheadline)).foregroundStyle(Palette.tinta)
            Spacer(minLength: 8)
            FilterMenu(title: label(use), chosen: []) {
                ForEach(MethodUse.allCases, id: \.self) { option in
                    Button(label(option)) { use = option }
                }
            }
            .accessibilityLabel(Text(verbatim: "\(method), \(label(use))"))
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 52)
    }

    private func label(_ use: MethodUse) -> String {
        switch use {
        case .off: return String(localized: "method.off", defaultValue: "Off",
                                 comment: "A method a custom proxy profile refuses, in a three-way choice")
        case .through: return String(localized: "method.through", defaultValue: "Goes through",
                                     comment: "A method a custom proxy profile lets through")
        case .asks: return String(localized: "method.asks", defaultValue: "Asks first",
                                  comment: "A method each call of which asks the person first")
        }
    }
}
