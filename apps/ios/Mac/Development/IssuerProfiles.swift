import SwiftUI

/// Which issuer «Manage sandbox profiles…» edits (ADR 0036 §4). A sheet
/// request, so locking the vault closes it like the other sheets.
struct IssuerProfilesRequest: Identifiable, Equatable {
    let agentId: String
    var id: String { agentId }
}

/// Where the issuer sheet stands for one agent and the account's proxy
/// (ADR 0036 §4). An agent that is not an issuer of the proxy yet — a
/// standard agent, or an issuer of a proxy the account no longer uses —
/// gets the same review and Touch ID to become one, never a dead end.
enum IssuerSheetPlan: Equatable {
    /// The account names no credential proxy: set one up in Sandboxes.
    case noProxy
    /// The proxy holds no profiles yet: nothing for a sandbox to use.
    case noProfiles(proxy: String)
    /// Klav Cloud's proxy isn't verified now, so its address can't be signed.
    case cloudUnverified
    /// Already an issuer of the proxy: edit its profiles and limits, or remove it.
    case manage(ProxyIssuerRowInfo, IssuerTarget)
    /// Not an issuer of it yet. `moving`: it starts sandboxes through
    /// another proxy (named `from` when known), which this replaces.
    case add(IssuerTarget, moving: Bool, from: String?)

    /// `wasIssuer`/`formerProxy` come from the agent's verified role and
    /// the proxy its own signed grant names.
    init(proxy: CredentialProxyInfo?, agentId: String, wasIssuer: Bool, formerProxy: String?) {
        guard let proxy, proxy.mode != .none else {
            self = .noProxy
            return
        }
        let target = IssuerTarget(proxy)
        if let row = proxy.issuers.first(where: { $0.agentId == agentId }) {
            self = .manage(row, target)
        } else if !proxy.credentials.contains(where: { $0.profile?.isEmpty == false }) {
            self = .noProfiles(proxy: target.proxy)
        } else if proxy.mode == .klav && target.hostedURL == nil {
            self = .cloudUnverified
        } else {
            let from = formerProxy?.trimmingCharacters(in: .whitespacesAndNewlines)
            self = .add(target, moving: wasIssuer,
                        from: from?.isEmpty == false && from != proxy.agentName ? from : nil)
        }
    }

    /// Only the editor needs the full sheet; the notices stay compact.
    var isCompact: Bool {
        switch self {
        case .manage, .add: return false
        case .noProxy, .noProfiles, .cloudUnverified: return true
        }
    }

    /// What the agent's page calls the button that opens the sheet.
    static func buttonTitle(proxy: CredentialProxyInfo?, agentId: String, wasIssuer: Bool) -> String? {
        let plan = IssuerSheetPlan(proxy: proxy, agentId: agentId, wasIssuer: wasIssuer, formerProxy: nil)
        switch plan {
        case .manage: return String(localized: "Manage sandbox profiles…")
        case .add(let target, _, _):
            return wasIssuer ? String(localized: "Move to \(target.proxy)…") : String(localized: "Allow starting sandboxes…")
        case .noProxy, .noProfiles, .cloudUnverified:
            // An issuer always finds out why; a standard agent only gets
            // the button once there is something to allow.
            return wasIssuer ? String(localized: "Manage sandbox profiles…") : nil
        }
    }
}

/// The proxy an issuer change signs for, as the sheet shows it.
struct IssuerTarget: Equatable {
    /// «Klav Cloud», or the own proxy's name.
    let proxy: String
    /// Klav Cloud's verified channel (`tls://a<agent>.<endpoint>:443`): its
    /// issuers' address, so nothing is typed. Nil for an own proxy.
    let hostedURL: String?
    /// An own proxy's address as another of its issuers signs it, to start
    /// the field with; empty when none does.
    let suggestedURL: String

    init(proxy: String, hostedURL: String?, suggestedURL: String) {
        self.proxy = proxy
        self.hostedURL = hostedURL
        self.suggestedURL = suggestedURL
    }

    init(_ info: CredentialProxyInfo) {
        if info.mode == .klav {
            proxy = String(localized: "Klav Cloud Sentinel")
            hostedURL = info.hosted.channel.flatMap { $0.isEmpty ? nil : $0 }
            suggestedURL = ""
        } else {
            let name = info.agentName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            proxy = name.isEmpty ? String(localized: "your credential proxy") : name
            hostedURL = nil
            suggestedURL = info.issuers.map(\.url).first { !$0.isEmpty } ?? ""
        }
    }

    /// An own proxy needs the address where a sandbox reaches it.
    var asksForURL: Bool { hostedURL == nil }

    /// What the draft starts with: the row's signed address, else Klav
    /// Cloud's channel, else another issuer's.
    func startURL(_ row: ProxyIssuerRowInfo?) -> String {
        if let url = row?.url, !url.isEmpty { return url }
        return hostedURL ?? suggestedURL
    }
}

/// The editable part of an issuer change. `klavd` checks every bound
/// again, the address with `klav-core`'s own check.
struct IssuerDraft: Equatable {
    static let profileLimit = 6
    static let ttlRange: ClosedRange<UInt64> = 300...86_400
    static let liveRange: ClosedRange<UInt32> = 1...50

    var profiles: Set<String>
    var maxTtlSecs: UInt64
    var maxLive: UInt32
    /// Where a sandbox reaches the proxy: `tls://host:port`.
    var url: String

    init(row: ProxyIssuerRowInfo, url: String? = nil) {
        profiles = Set(row.profiles)
        maxTtlSecs = row.maxTtlSecs
        maxLive = row.maxLive
        self.url = url ?? row.url
    }

    init(profiles: Set<String>, maxTtlSecs: UInt64, maxLive: UInt32, url: String = "") {
        self.profiles = profiles
        self.maxTtlSecs = maxTtlSecs
        self.maxLive = maxLive
        self.url = url
    }

    /// A new issuer: no profiles yet, `klav-client`'s default limits.
    /// «Up to 3 at once, each for at most 8 h»: an issuer's two limits, in
    /// its review and in Sentinel › Setup.
    static func limits(maxLive: UInt32, maxTtlSecs: UInt64) -> String {
        let hours = maxTtlSecs / 3_600
        let ttl = maxTtlSecs % 3_600 == 0 ? "\(hours) h" : "\((maxTtlSecs + 59) / 60) min"
        return String(localized: "Up to \(Int64(maxLive)) at once, each for at most \(ttl)")
    }

    static func new(url: String) -> IssuerDraft {
        IssuerDraft(profiles: [], maxTtlSecs: 8 * 3_600, maxLive: 3, url: url)
    }

    /// The address as `klav proxy issuer add --url` takes it: trimmed, and
    /// `tls://` in front of a bare `host:port`.
    static func normalized(_ url: String) -> String {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("://") else { return trimmed }
        return "tls://" + trimmed
    }

    /// Why the address can't be signed, or nil. The shape only:
    /// `klav-core` checks the host.
    static func addressProblem(_ url: String) -> String? {
        let url = normalized(url)
        if url.isEmpty {
            return String(localized: "Give the address where a sandbox reaches the proxy: tls://host:port.")
        }
        guard url.hasPrefix("tls://"),
              let colon = url.dropFirst(6).lastIndex(of: ":"),
              !url[url.index(url.startIndex, offsetBy: 6)..<colon].isEmpty,
              let port = Int(url[url.index(after: colon)...]), (1...65_535).contains(port)
        else {
            return String(localized: "The address must read tls://host:port, such as tls://100.104.57.126:9443.")
        }
        return nil
    }

    /// The first problem with the draft, or nil. Bounds mirror ADR 0036.
    var validationProblem: String? {
        if profiles.isEmpty { return String(localized: "Choose at least one profile.") }
        if profiles.count > Self.profileLimit {
            return String(localized: "An issuer carries at most 6 profiles.")
        }
        if !Self.ttlRange.contains(maxTtlSecs) {
            return String(localized: "Sandbox lifetime must be between 5 minutes and 24 hours.")
        }
        if !Self.liveRange.contains(maxLive) {
            return String(localized: "Live sandboxes must be between 1 and 50.")
        }
        return Self.addressProblem(url)
    }

    /// Toggling enforces the 6-profile cap before `klavd` sees the change.
    mutating func toggle(_ profile: String) {
        if profiles.contains(profile) {
            profiles.remove(profile)
        } else if profiles.count < Self.profileLimit {
            profiles.insert(profile)
        }
    }

    var spec: ProxyIssuerSpecInput? {
        guard validationProblem == nil else { return nil }
        return ProxyIssuerSpecInput(profiles: profiles.sorted(), url: Self.normalized(url), maxTtlSecs: maxTtlSecs,
                                    maxLive: maxLive, injectAsk: false)
    }

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.profiles == rhs.profiles && lhs.maxTtlSecs == rhs.maxTtlSecs && lhs.maxLive == rhs.maxLive
            && normalized(lhs.url) == normalized(rhs.url)
    }
}

/// «Manage sandbox profiles…»: the profiles this issuer's sandboxes may
/// use, its two limits, the exact change before signing, and «Remove as
/// issuer». For an agent that is not an issuer of the account's proxy yet,
/// the same editor adds it (or moves it from an older proxy), with the
/// proxy's address when it is the person's own. `klavd` prepares and
/// signs; Touch ID or the master password is the same presence gate as in
/// the terminal.
struct IssuerProfilesSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss

    let agentId: String
    let plan: IssuerSheetPlan
    /// Called once a change is complete, before the sheet closes.
    var changed: () -> Void = {}

    @State private var draft: IssuerDraft
    @State private var preview: ProxyIssuerPreviewInfo?
    @State private var reviewing = false
    @State private var everyDeviceUpdated = false
    @State private var removing = false
    @State private var busy = false
    @State private var problem: String?

    init(agentId: String, plan: IssuerSheetPlan, changed: @escaping () -> Void = {}) {
        self.agentId = agentId
        self.plan = plan
        self.changed = changed
        let start: IssuerDraft
        switch plan {
        case .manage(let row, let target): start = IssuerDraft(row: row, url: target.startURL(row))
        case .add(let target, _, _): start = .new(url: target.startURL(nil))
        case .noProxy, .noProfiles, .cloudUnverified: start = .new(url: "")
        }
        _draft = State(initialValue: start)
    }

    private var row: ProxyIssuerRowInfo? {
        if case .manage(let row, _) = plan { return row }
        return nil
    }

    private var target: IssuerTarget? {
        switch plan {
        case .manage(_, let target), .add(let target, _, _): return target
        case .noProxy, .noProfiles, .cloudUnverified: return nil
        }
    }

    /// The address field shows for an own proxy when no signed address is
    /// known: always when adding, and for a row whose grant names none.
    private var asksForURL: Bool {
        guard let target, target.asksForURL else { return false }
        return row.map { $0.url.isEmpty } ?? true
    }

    private var availableProfiles: [String] {
        Array(Set((model.credentialProxy?.credentials ?? []).compactMap(\.profile))).sorted()
    }

    private var sameAsNow: Bool {
        guard let row, let target else { return false }
        return draft == IssuerDraft(row: row, url: target.startURL(row))
    }

    private var title: String {
        switch plan {
        case .add(let target, let moving, _):
            return moving ? String(localized: "Move to \(target.proxy)") : String(localized: "Allow starting sandboxes")
        default:
            return String(localized: "Manage sandbox profiles")
        }
    }

    var body: some View {
        Group {
            if plan.isCompact {
                notice
                    .frame(width: 480)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                editor.frame(width: 560, height: 640)
            }
        }
        .background(Palette.papel)
        .sheet(item: model.passwordPromptHere(.issuerSheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .issuerSheet) }
    }

    private var editor: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Title(title, size: 22)
                if let intro {
                    Text(verbatim: intro)
                        .font(.ui(13)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let problem { Notice(text: problem) }
                if let preview { reviewBlock(preview) } else { editBlock }
                if let row { removeBlock(row) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(24)
        }
        .disabled(busy)
        .overlay { if busy { ProgressView().controlSize(.small) } }
    }

    /// What adding does, said before the editor: moving it from an older
    /// proxy, or letting it start sandboxes for the first time.
    private var intro: String? {
        guard case .add(let target, let moving, let from) = plan else { return nil }
        if moving, let from {
            return String(localized: "This agent starts sandboxes through \(from), which the account no longer uses. Choose the profiles it may use with \(target.proxy) to move it there.")
        }
        if moving {
            return String(localized: "This agent starts sandboxes through an older proxy. Choose the profiles it may use with \(target.proxy) to move it there.")
        }
        return String(localized: "Allow this agent to start sandboxes through \(target.proxy). Choose the profiles its sandboxes may use.")
    }

    /// No proxy, no profiles or an unverified Klav Cloud: what is missing
    /// and where to fix it, in a small sheet.
    private var notice: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title("Sandbox profiles", size: 20)
            Text(verbatim: noticeText)
                .font(.ui(13)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                SmallAction(title: "Open Sentinel", filled: true) {
                    dismiss()
                    model.openAgent = nil
                    // A proxy with no profiles needs a credential; the rest, its setup.
                    if case .noProfiles = plan { model.section = .sentinelCredentials } else { model.section = .proxies }
                }
                SmallAction(title: "Close") { dismiss() }
            }
            .padding(.top, 4)
        }
        .padding(24)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var noticeText: String {
        switch plan {
        case .noProfiles(let proxy):
            return String(localized: "\(proxy) holds no profiles yet. Allow a credential in Sentinel › Credentials, then choose which ones this agent’s sandboxes may use.")
        case .cloudUnverified:
            return String(localized: "Klav Cloud Sentinel isn’t verified right now, so Klav can’t sign its address for this agent. Check it in Sentinel › Setup.")
        default:
            if model.credentialProxy == nil, let why = model.cloudProxyProblem {
                return String(localized: "Klav couldn’t read the account’s credential proxy: \(why)")
            }
            return String(localized: "This account has no credential proxy yet. Set up Klav Cloud Sentinel or your own klav-proxy in Sentinel › Setup, then choose which profiles this agent’s sandboxes may use.")
        }
    }

    @ViewBuilder
    private var editBlock: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let row {
                Text(verbatim: row.name.isEmpty ? row.agentId : row.name)
                    .font(.ui(16, .semibold)).foregroundStyle(Palette.tinta)
                if !row.url.isEmpty {
                    Text(verbatim: row.url).font(.ui(12)).foregroundStyle(Palette.gris)
                }
            }
            if asksForURL {
                addressField
            } else if row == nil, let url = target?.hostedURL {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Address").font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                    Text(verbatim: url).font(.mono(12)).foregroundStyle(Palette.gris).textSelection(.enabled)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Profiles").font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                Text(verbatim: String(localized: "\(Int64(draft.profiles.count)) / 6 profiles"))
                    .font(.ui(11)).foregroundStyle(Palette.gris)
                ForEach(availableProfiles, id: \.self) { profile in
                    let chosen = draft.profiles.contains(profile)
                    let full = !chosen && draft.profiles.count >= IssuerDraft.profileLimit
                    Button {
                        draft.toggle(profile)
                        preview = nil
                    } label: {
                        HStack(spacing: 9) {
                            Image(systemName: chosen ? "checkmark.square.fill" : "square")
                                .foregroundStyle(chosen ? Palette.cobalto : Palette.gris)
                            Text(verbatim: profile).font(.ui(13)).foregroundStyle(full ? Palette.gris : Palette.tinta)
                            Spacer()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(full)
                }
                if availableProfiles.isEmpty {
                    Text("The account’s credential proxy holds no profiles yet.")
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("Limits").font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                HStack(spacing: 8) {
                    Text("Sandbox lifetime").font(.ui(12)).foregroundStyle(Palette.gris)
                    ForEach([(3_600, "1 h"), (14_400, "4 h"), (28_800, "8 h"), (86_400, "24 h")], id: \.0) { secs, label in
                        SmallAction(title: LocalizedStringKey(label), filled: draft.maxTtlSecs == secs) {
                            draft.maxTtlSecs = UInt64(secs)
                            preview = nil
                        }
                    }
                }
                Stepper(value: Binding(get: { Int(draft.maxLive) }, set: {
                    draft.maxLive = UInt32(clamping: $0)
                    preview = nil
                }), in: 1...50) {
                    Text(verbatim: String(localized: "Up to \(Int64(draft.maxLive)) live sandboxes"))
                        .font(.ui(12)).foregroundStyle(Palette.tinta)
                }
                .frame(maxWidth: 280)
            }

            if let validation = draft.validationProblem {
                Notice(text: validation)
            } else if sameAsNow {
                Text("Nothing changes.").font(.ui(12)).foregroundStyle(Palette.gris)
            } else {
                SmallAction(title: "Review the change…", filled: true) { Task { await review() } }
            }
        }
    }

    /// An own proxy's address, as `klav proxy issuer add --url` takes it.
    private var addressField: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Proxy address").font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
            TextField("", text: Binding(get: { draft.url }, set: {
                draft.url = $0
                preview = nil
            }), prompt: placeholder("tls://host:port" as String, font: .mono(12.5)))
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                .font(.mono(12.5)).foregroundStyle(Palette.tinta)
                .padding(.horizontal, 10).frame(height: 32)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
                .accessibilityLabel(Text("Proxy address"))
            Text("Where this agent’s sandboxes reach \(target?.proxy ?? ""), the same address as klav proxy issuer add --url.")
                .font(.ui(11.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private func reviewBlock(_ shown: ProxyIssuerPreviewInfo) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Review the change").font(.ui(14, .semibold)).foregroundStyle(Palette.tinta)
            Text(verbatim: shown.url).font(.ui(12)).foregroundStyle(Palette.gris)
            Text(verbatim: shown.profiles.joined(separator: ", ")).font(.ui(13)).foregroundStyle(Palette.tinta)
            Text(verbatim: ttlAndLive(shown)).font(.ui(12)).foregroundStyle(Palette.gris)
            if shown.pending {
                VStack(alignment: .leading, spacing: 8) {
                    Text("It is pending: this approves it, with no projects. Check its words with the agent:")
                        .font(.ui(12, .medium)).foregroundStyle(Palette.tinta)
                    Text(verbatim: shown.pairingWords).font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(Palette.cobalto)
                }
                .padding(10)
                .background(Palette.niebla)
            }
            ForEach(shown.warnings, id: \.self) { Notice(text: $0, tone: .info) }
            if shown.firstOnAccount {
                CheckRow(state: everyDeviceUpdated ? .on : .off,
                         label: String(localized: "Every device and klav-proxy runs a Klav with sandbox issuers"),
                         action: { everyDeviceUpdated.toggle() }) {
                    Text("Every device and klav-proxy runs a Klav with sandbox issuers")
                        .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                }
            }
            HStack(spacing: 10) {
                SmallAction(title: "Back") { preview = nil }
                SmallAction(title: "Apply", filled: true, disabled: busy || (shown.firstOnAccount && !everyDeviceUpdated)) {
                    Task { await apply(shown) }
                }
            }
        }
    }

    @ViewBuilder
    private func removeBlock(_ row: ProxyIssuerRowInfo) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Divider()
            if removing {
                Text("Remove it as an issuer? Its live sandboxes end and it can no longer start new ones.")
                    .font(.ui(12)).foregroundStyle(Palette.tinta)
                HStack(spacing: 10) {
                    SmallAction(title: "issuer.keep") { removing = false }
                    SmallAction(title: "Remove as issuer", destructive: true) { Task { await removeIssuer(row) } }
                }
            } else {
                SmallAction(title: "Remove as issuer…", destructive: true) { removing = true }
            }
        }
    }

    private func ttlAndLive(_ shown: ProxyIssuerPreviewInfo) -> String {
        IssuerDraft.limits(maxLive: shown.maxLive, maxTtlSecs: shown.maxTtlSecs)
    }

    private func review() async {
        guard let spec = draft.spec else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            preview = try await model.run { try $0.proxyIssuerPreview(agent: agentId, spec: spec) }
        } catch {
            problem = describe(error)
        }
    }

    private func apply(_ shown: ProxyIssuerPreviewInfo) async {
        guard let spec = draft.spec else { return }
        busy = true
        problem = nil
        defer { busy = false }
        let everyDeviceUpdated = everyDeviceUpdated
        do {
            try await model.withPresenceResult("Confirm the sandbox issuer change", host: .issuerSheet) { engine, password in
                try engine.proxyIssuerAddWithPassword(
                    agent: agentId, spec: spec,
                    proxyBaseVersion: shown.proxyBaseVersion,
                    issuerBaseVersion: shown.issuerBaseVersion,
                    shownIssuer: shown.issuerId, shownProxy: shown.proxyId,
                    everyDeviceUpdated: everyDeviceUpdated,
                    shownWords: shown.pending ? shown.pairingWords : nil,
                    password: password)
            } done: { [weak model] report in
                guard let model else { return }
                if report.complete {
                    Task {
                        await model.loadCloudProxy()
                        await model.loadSandboxes(maxAge: 0)
                    }
                    changed()
                    dismiss()
                } else {
                    problem = report.failed ?? String(localized: "The change is not finished. Apply it again to finish it.")
                }
            }
        } catch is CancellationError {
        } catch {
            problem = describe(error)
        }
    }

    private func removeIssuer(_ row: ProxyIssuerRowInfo) async {
        busy = true
        problem = nil
        defer { busy = false }
        do {
            try await model.withPresenceResult("Confirm removing the sandbox issuer", host: .issuerSheet) { engine, password in
                try engine.proxyIssuerRemoveWithPassword(agent: row.agentId, password: password)
            } done: { [weak model] report in
                guard let model else { return }
                if report.complete {
                    Task {
                        await model.loadCloudProxy()
                        await model.loadSandboxes(maxAge: 0)
                    }
                    changed()
                    dismiss()
                } else {
                    problem = report.failed ?? String(localized: "The removal is not finished. Run it again to finish it.")
                }
            }
        } catch is CancellationError {
        } catch {
            problem = describe(error)
        }
    }
}
