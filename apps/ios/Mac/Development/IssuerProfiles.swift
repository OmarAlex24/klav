import SwiftUI

extension CredentialProxyInfo {
    /// Only a named credential profile can be granted to a sandbox issuer.
    var sandboxProfiles: Set<String> {
        Set(credentials.compactMap(\.profile).filter { !$0.isEmpty })
    }
}

/// Which issuer «Manage sandbox profiles…» edits (ADR 0036 §4). A sheet
/// request, so locking the vault closes it like the other sheets.
/// `adding`: the profile «Allow in sandboxes…» opened it for, checked in
/// the draft when the issuer has room.
struct IssuerProfilesRequest: Identifiable, Equatable {
    let agentId: String
    let adding: String?
    private let wasIssuer: Bool
    private let formerProxy: String?
    var id: String { agentId }

    /// An issuer listed by the account's proxy.
    init(agentId: String, adding: String? = nil) {
        self.agentId = agentId
        self.adding = adding
        wasIssuer = true
        formerProxy = nil
    }

    /// Setup and Agents start from the agent's own verified grant.
    init(agent item: DevAgentInfo) {
        agentId = item.agent.id
        adding = nil
        wasIssuer = item.role == .sandboxIssuer
        formerProxy = wasIssuer ? item.targetProxyName : nil
    }

    func plan(proxy: CredentialProxyInfo?) -> IssuerSheetPlan {
        IssuerSheetPlan(proxy: proxy, agentId: agentId, wasIssuer: wasIssuer, formerProxy: formerProxy)
    }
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
    /// Not an issuer of it yet. `moving`: already an issuer, possibly
    /// detached after reset. `from` names its previous proxy when known.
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
        } else if proxy.sandboxProfiles.isEmpty {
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
    static let liveRange: ClosedRange<UInt32> = 1...100
    /// The most that versions up to 0.17.6 take: they refuse the whole
    /// grant of a proxy with an issuer above it.
    static let olderLiveLimit: UInt32 = 50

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

    /// Whether a change takes an issuer past what older versions accept.
    static func raisesPastOlder(from current: UInt32?, to next: UInt32) -> Bool {
        next > olderLiveLimit && (current ?? 0) <= olderLiveLimit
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
            return String(localized: "Live sandboxes must be between 1 and 100.")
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

    func spec(injectAsk: Bool = false) -> ProxyIssuerSpecInput? {
        guard validationProblem == nil else { return nil }
        return ProxyIssuerSpecInput(profiles: profiles.sorted(), url: Self.normalized(url), maxTtlSecs: maxTtlSecs,
                                    maxLive: maxLive, injectAsk: injectAsk)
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
    @State private var everyDeviceUpdated = false
    @State private var wordsMatch = false
    @State private var removing = false
    @State private var busy = false
    @State private var problem: String?

    init(agentId: String, plan: IssuerSheetPlan, adding: String? = nil, changed: @escaping () -> Void = {}) {
        self.agentId = agentId
        self.plan = plan
        self.changed = changed
        var start: IssuerDraft
        switch plan {
        case .manage(let row, let target):
            start = IssuerDraft(row: row, url: target.startURL(row))
            // «Allow in sandboxes…» on a credential or an MCP server: its
            // profile checked, when the issuer has room for it.
            if let adding, !start.profiles.contains(adding) { start.toggle(adding) }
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
        model.credentialProxy?.sandboxProfiles.sorted() ?? []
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
                HStack {
                    Title(title, size: 22)
                    Spacer()
                    SmallAction(title: "Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                // Keep the same identity visible when the draft becomes a preview.
                let name = preview?.issuer ?? row?.name ?? model.agentsCache.value?.agents.first { $0.agent.id == agentId }?.agent.name
                HStack {
                    if let name, !name.isEmpty {
                        Text(verbatim: "“\(AgentText.line(name, max: 64))”").lineLimit(1)
                            .font(.ui(14, .semibold)).foregroundStyle(Palette.tinta)
                    }
                    Text(verbatim: AgentText.idPrefix(agentId)).font(.mono(12)).foregroundStyle(Palette.gris)
                        .fixedSize()
                }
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
            return String(localized: "This agent is already a sandbox issuer. Choose which profiles it can use with \(target.proxy).")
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
            if let row, !row.url.isEmpty {
                Text(verbatim: row.url).font(.ui(12)).foregroundStyle(Palette.gris)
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
                Text(verbatim: SandboxIssuerWords.count(draft.profiles.count))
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
                            Text(verbatim: profileDetail(profile)).font(.ui(13)).foregroundStyle(full ? Palette.gris : Palette.tinta)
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
                notListed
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
                }), in: Int(IssuerDraft.liveRange.lowerBound)...Int(IssuerDraft.liveRange.upperBound)) {
                    Text(verbatim: String(localized: "Up to \(Int64(draft.maxLive)) live sandboxes"))
                        .font(.ui(12)).foregroundStyle(Palette.tinta)
                }
                .frame(maxWidth: 280)
            }

            if draft.profiles.isEmpty {
                Text("Choose at least one profile.").font(.ui(12)).foregroundStyle(Palette.gris)
            } else if let validation = draft.validationProblem {
                Notice(text: validation)
            } else if sameAsNow {
                Text("Nothing changes.").font(.ui(12)).foregroundStyle(Palette.gris)
            } else {
                SmallAction(title: "Review the change…", filled: true) { Task { await review() } }
            }
        }
    }

    /// A credential or MCP server the account's proxy doesn't hold yet is
    /// one sheet away: this one closes and «Allow credential…» or «Add MCP
    /// server…» opens, so the list is never a dead end.
    @ViewBuilder
    private var notListed: some View {
        if model.credentialProxy?.canShare == true, model.canChangeItems {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text("Not listed?").font(.ui(12)).foregroundStyle(Palette.gris)
                SmallAction(title: "Allow a credential…") {
                    leave { $0.allowInSentinel() }
                }
                .fixedSize()
                SmallAction(title: "Add MCP server…") {
                    leave { model in
                        model.openAgent = nil
                        model.section = .mcpServers
                        model.addingMcpServer = true
                    }
                }
                .fixedSize()
                Spacer(minLength: 0)
            }
            .padding(.top, 4)
        }
    }

    /// Closes this sheet, then does `next` with the model: macOS opens no
    /// sheet while another is still going away.
    private func leave(then next: @escaping @MainActor (MacModel) -> Void) {
        let model = model
        dismiss()
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(400))
            next(model)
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

    private func profileDetail(_ profile: String) -> String {
        guard let row = model.credentialProxy?.credentials.first(where: { $0.profile == profile }) else { return profile }
        return ShareWords.detail(row)
    }

    private func canApply(_ shown: ProxyIssuerPreviewInfo) -> Bool {
        !busy && ((!shown.firstOnAccount && !raisesPastOlder(shown)) || everyDeviceUpdated)
            && (!shown.pending || (shown.pairingWords.split(separator: " ").count == 6 && wordsMatch))
            && selectionMatches(shown)
    }

    /// Older versions refuse this limit, so `klavd` asks for the person's
    /// word that everything is updated. The preview's warning says why.
    private func raisesPastOlder(_ shown: ProxyIssuerPreviewInfo) -> Bool {
        IssuerDraft.raisesPastOlder(from: row?.maxLive, to: shown.maxLive)
    }

    private func selectionMatches(_ shown: ProxyIssuerPreviewInfo) -> Bool {
        guard shown.issuerId == agentId, shown.proxyId == model.credentialProxy?.agentId else { return false }
        return model.section != .proxies || model.firstIssuerCandidates.contains { $0.agent.id == agentId }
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
                    Toggle("I checked all six words on the machine that starts my sandboxes.", isOn: $wordsMatch)
                        .font(.ui(12.5))
                }
                .padding(10)
                .background(Palette.niebla)
            }
            ForEach(shown.warnings, id: \.self) { Notice(text: $0, tone: .info) }
            if shown.injectAsk {
                Text("This change makes the agent ask before injecting credentials. Check this permission again if you approve the agent again.")
                    .font(.ui(12.5)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
            } else if shown.injectAllowed {
                SmallAction(title: "Require approval before injecting credentials…") {
                    Task { await review(injectAsk: true) }
                }
            }
            if shown.firstOnAccount {
                CheckRow(state: everyDeviceUpdated ? .on : .off,
                         label: String(localized: "Every device and klav-proxy runs a Klav with sandbox issuers"),
                         action: { everyDeviceUpdated.toggle() }) {
                    Text("Every device and klav-proxy runs a Klav with sandbox issuers")
                        .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                }
            } else if raisesPastOlder(shown) {
                CheckRow(state: everyDeviceUpdated ? .on : .off,
                         label: String(localized: "Every device and proxy is updated"),
                         action: { everyDeviceUpdated.toggle() }) {
                    Text("Every device and proxy is updated")
                        .font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                }
            }
            if !selectionMatches(shown) {
                Notice(text: String(localized: "This selection has changed. Close this window and choose the agent again."))
            }
            HStack(spacing: 10) {
                SmallAction(title: "Back") { preview = nil }
                SmallAction(title: "Apply", filled: true, disabled: !canApply(shown)) {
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

    private func review(injectAsk: Bool = false) async {
        guard let request = draft.spec(injectAsk: injectAsk) else { return }
        preview = nil
        wordsMatch = false
        everyDeviceUpdated = false
        busy = true
        problem = nil
        defer { busy = false }
        do {
            preview = try await model.run { try $0.proxyIssuerPreview(agent: agentId, spec: request) }
        } catch {
            problem = describe(error)
        }
    }

    private func apply(_ shown: ProxyIssuerPreviewInfo) async {
        guard canApply(shown), let spec = draft.spec(injectAsk: shown.injectAsk) else { return }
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

// MARK: - «Allow for sandbox issuers» (ADR 0036 §4)

/// Where an issuer of the account's proxy stands for the profile that
/// «Allow credential…» or «Add MCP server…» writes. The share gives the
/// profile to the checked ones in the same signed grant (`grantToIssuers`,
/// one Touch ID); klavd refuses any that isn't an active issuer of the
/// proxy, so this only says which the sheet offers.
enum SandboxIssuerChoice: Equatable {
    /// It can get the profile with this share.
    case available
    /// Paused (ADR 0033 §7): it can get the profile, but its sandboxes
    /// can't use it until it's resumed, so it starts unchecked.
    case paused
    /// It already has the profile, and keeps it.
    case alreadyAllowed
    /// It carries 6 profiles, the most an issuer may.
    case atLimit
    /// Its own grant names no address for this proxy (`klav proxy use`
    /// clears it), so its sandboxes couldn't reach the proxy.
    case noAddress
    /// Pending, or no longer listed by the server: its own sheet first.
    case unavailable

    var canChoose: Bool { self == .available || self == .paused }

    /// `replacing`: the profile the chosen item has with the proxy now,
    /// which the share replaces (nil for an item it doesn't hold). Under
    /// the same name an issuer keeps it; under another it loses that one,
    /// which then no longer counts toward its 6.
    static func of(_ row: ProxyIssuerRowInfo, profile: String, replacing: String?) -> SandboxIssuerChoice {
        if row.profiles.contains(profile) { return .alreadyAllowed }
        return forNewProfile(row, replacing: replacing)
    }

    static func forNewProfile(_ row: ProxyIssuerRowInfo, replacing: String? = nil) -> SandboxIssuerChoice {
        guard row.active else { return .unavailable }
        if row.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return .noAddress }
        if row.profiles.filter({ $0 != replacing }).count >= IssuerDraft.profileLimit { return .atLimit }
        return row.paused ? .paused : .available
    }

    /// Checked before the person touches it: for a new profile, every
    /// issuer that can take it and isn't paused; replacing one, every
    /// choosable issuer (paused included, e.g. under account-wide pause)
    /// that already has the one it replaces, so a rename doesn't strip it.
    /// `SandboxIssuerPicks` checks the first `limit` of them.
    static func checkedByDefault(_ row: ProxyIssuerRowInfo, profile: String, replacing: String?) -> Bool {
        let choice = of(row, profile: profile, replacing: replacing)
        if let replacing { return choice.canChoose && row.profiles.contains(replacing) }
        return choice == .available
    }
}

/// Which issuers a sheet has checked: the person's choices over the
/// defaults of `SandboxIssuerChoice`, never more than `limit`.
struct SandboxIssuerPicks: Equatable {
    /// Most issuers one share gives the profile to: klavd's Touch ID dialog
    /// names each one (`MAX_GRANT_TO_ISSUERS` in klav-client).
    static let limit = 4

    /// By agent ID; absent: its default.
    var overrides: [String: Bool] = [:]

    /// The checked issuers that gain the profile, in the rows' order: of
    /// those checked by default, only the first `limit` start checked.
    private func chosen(_ rows: [ProxyIssuerRowInfo], profile: String, replacing: String?) -> [String] {
        var defaults = 0
        var out: [String] = []
        for row in rows where SandboxIssuerChoice.of(row, profile: profile, replacing: replacing).canChoose {
            var byDefault = SandboxIssuerChoice.checkedByDefault(row, profile: profile, replacing: replacing)
            if byDefault {
                defaults += 1
                byDefault = defaults <= Self.limit
            }
            if overrides[row.agentId] ?? byDefault { out.append(row.agentId) }
        }
        return Array(out.prefix(Self.limit))
    }

    func isOn(_ row: ProxyIssuerRowInfo, in rows: [ProxyIssuerRowInfo], profile: String, replacing: String?) -> Bool {
        switch SandboxIssuerChoice.of(row, profile: profile, replacing: replacing) {
        case .alreadyAllowed: return true
        case .available, .paused: return chosen(rows, profile: profile, replacing: replacing).contains(row.agentId)
        case .atLimit, .noAddress, .unavailable: return false
        }
    }

    /// Whether the person can check or uncheck it now: one that can get the
    /// profile, unless `limit` others are checked already.
    func canToggle(_ row: ProxyIssuerRowInfo, in rows: [ProxyIssuerRowInfo], profile: String, replacing: String?) -> Bool {
        guard SandboxIssuerChoice.of(row, profile: profile, replacing: replacing).canChoose else { return false }
        let picked = chosen(rows, profile: profile, replacing: replacing)
        return picked.contains(row.agentId) || picked.count < Self.limit
    }

    mutating func toggle(_ row: ProxyIssuerRowInfo, in rows: [ProxyIssuerRowInfo], profile: String, replacing: String?) {
        guard canToggle(row, in: rows, profile: profile, replacing: replacing) else { return }
        overrides[row.agentId] = !isOn(row, in: rows, profile: profile, replacing: replacing)
    }

    /// What the share sends in `grantToIssuers`: the checked issuers that
    /// gain the profile with it, `limit` at most.
    func grantToIssuers(_ rows: [ProxyIssuerRowInfo], profile: String, replacing: String?) -> [String] {
        chosen(rows, profile: profile, replacing: replacing)
    }
}

/// One issuer in a share's review: it gains the profile with this grant,
/// or already has it and keeps it.
struct SandboxIssuerReviewLine: Equatable {
    let name: String
    let gains: Bool
}

/// The words of «Allow for sandbox issuers», apart for the tests.
enum SandboxIssuerWords {
    /// What a credential's or an MCP server's row in Sentinel says.
    enum RowState: Equatable {
        /// The issuers whose sandboxes may use its profile, by name.
        case usedBy([String])
        /// The account has issuers, and none has its profile yet.
        case notEnabled
        /// A named profile is available but no issuer has been set up.
        case needsIssuer
    }

    /// An issuer's name, or the start of its ID when the server no longer
    /// names it.
    static func name(_ row: ProxyIssuerRowInfo) -> String {
        let name = AgentText.line(row.name, max: 40)
        return name.isEmpty ? AgentText.idPrefix(row.agentId) : name
    }

    /// Without a profile or a proxy there is no sandbox action.
    static func row(profile: String?, in proxy: CredentialProxyInfo?) -> RowState? {
        guard let profile, !profile.isEmpty, let proxy else { return nil }
        if proxy.issuers.isEmpty {
            return proxy.sandboxProfiles.contains(profile) ? .needsIssuer : nil
        }
        let using = proxy.issuers.filter { $0.profiles.contains(profile) }.map(name)
        return using.isEmpty ? .notEnabled : .usedBy(using)
    }

    /// Under an issuer the sheet can't check, or doesn't check by default,
    /// why.
    static func note(_ choice: SandboxIssuerChoice) -> String? {
        switch choice {
        case .available: return nil
        case .paused: return String(localized: "Paused. Its sandboxes can use it once you resume it.")
        case .alreadyAllowed: return String(localized: "Already allowed")
        case .atLimit: return String(localized: "At the 6-profile limit")
        case .noAddress:
            return String(localized: "Its sandboxes can’t reach this proxy yet: set its proxy address from the agent’s page first.")
        case .unavailable: return String(localized: "Finish its setup from the agent’s page first.")
        }
    }

    /// «5 of 6 max»: how many profiles an issuer carries (or the draft
    /// checks) against the most it may (`IssuerDraft.profileLimit`).
    static func count(_ n: Int) -> String {
        String(localized: "\(Int64(n)) of 6 max")
    }

    /// Under an issuer the person can't check because `limit` others are.
    static let atShareLimit = String(localized: "Up to 4 issuers get it at once. Uncheck one to choose this one.")

    /// In the review, from klavd's preview and not from what the sheet
    /// sent: the issuers that gain the profile, then those that keep it.
    static func review(_ p: ProxyGrantPreviewInfo) -> [SandboxIssuerReviewLine] {
        p.issuersAdding.map { SandboxIssuerReviewLine(name: AgentText.line($0, max: 40), gains: true) }
            + p.issuersKeeping.map { SandboxIssuerReviewLine(name: AgentText.line($0, max: 40), gains: false) }
    }

    /// «t3code and ci», for the master password's reason.
    static func list(_ names: [String]) -> String {
        ListFormatter.localizedString(byJoining: names.map { AgentText.line($0, max: 40) })
    }
}

/// «Sandboxes» in «Allow credential…» and «Add MCP server…»: each issuer of
/// the account's proxy, checked when it gets the profile in this same
/// grant. The sheets show it only when the proxy has issuers.
struct SandboxIssuersSection: View {
    let issuers: [ProxyIssuerRowInfo]
    let profile: String
    let replacing: String?
    @Binding var picks: SandboxIssuerPicks

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionLabel("Sandboxes").padding(.bottom, 8)
            Text("Allow for sandbox issuers: each one you check can give this profile to the sandboxes it starts. It’s signed with the rest, in one confirmation.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.bottom, 8)
            FieldBlock {
                ForEach(Array(issuers.enumerated()), id: \.element.agentId) { index, row in
                    if index > 0 { Rule() }
                    issuerRow(row)
                }
            }
        }
    }

    private func issuerRow(_ row: ProxyIssuerRowInfo) -> some View {
        let choice = SandboxIssuerChoice.of(row, profile: profile, replacing: replacing)
        let on = picks.isOn(row, in: issuers, profile: profile, replacing: replacing)
        let canToggle = picks.canToggle(row, in: issuers, profile: profile, replacing: replacing)
        let note = SandboxIssuerWords.note(choice)
            ?? (choice.canChoose && !canToggle ? SandboxIssuerWords.atShareLimit : nil)
        return Button {
            picks.toggle(row, in: issuers, profile: profile, replacing: replacing)
        } label: {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(verbatim: SandboxIssuerWords.name(row))
                            .font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta)
                        Text(verbatim: SandboxIssuerWords.count(row.profiles.count))
                            .font(.ui(11.5)).foregroundStyle(Palette.gris)
                    }
                    if let note {
                        Text(verbatim: note).font(.ui(12)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 8)
                Mark(on: on).opacity(canToggle || choice == .alreadyAllowed ? 1 : 0.45)
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!canToggle)
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
    }
}

/// In a share's review: whose sandboxes may use the profile once this is
/// signed, as klavd's preview says. With issuers on the account and none
/// for it, a calm line that says so.
struct SandboxIssuersReview: View {
    let preview: ProxyGrantPreviewInfo
    let accountHasIssuers: Bool

    var body: some View {
        let lines = SandboxIssuerWords.review(preview)
        if !lines.isEmpty || accountHasIssuers {
            VStack(alignment: .leading, spacing: 8) {
                SectionLabel("Sandboxes")
                if lines.isEmpty {
                    Text("No sandbox issuer can use it yet. You can allow it later from its row in Sentinel.")
                        .font(.ui(12.5)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    FieldBlock {
                        ForEach(Array(lines.enumerated()), id: \.offset) { index, line in
                            if index > 0 { Rule() }
                            HStack(alignment: .firstTextBaseline, spacing: 12) {
                                Text(verbatim: line.name).font(.mono(12.5)).foregroundStyle(Palette.tinta)
                                Spacer(minLength: 8)
                                Text(line.gains ? "Gets it now" : "Already has it")
                                    .font(.ui(12)).foregroundStyle(line.gains ? Palette.cobalto : Palette.gris)
                            }
                            .padding(.horizontal, 12).padding(.vertical, 9)
                        }
                    }
                }
            }
            .padding(.top, 18)
        }
    }
}

/// On a credential's or an MCP server's row in Sentinel: the issuers whose
/// sandboxes may use its profile; or, when the account has issuers and
/// none has it, «Not enabled for sandboxes» with «Allow in sandboxes…»,
/// which opens the issuer's own «Manage sandbox profiles» with the profile
/// checked. Without issuers it opens Setup.
struct SandboxIssuersLine: View {
    @EnvironmentObject private var model: MacModel
    let profile: String?
    /// Inside an MCP server's block: its label column and type sizes.
    var inBlock = false
    @State private var managing: IssuerProfilesRequest?

    var body: some View {
        if let state = SandboxIssuerWords.row(profile: profile, in: model.credentialProxy),
           let issuers = model.credentialProxy?.issuers {
            HStack(alignment: .firstTextBaseline, spacing: inBlock ? 10 : 6) {
                Text("Sandboxes")
                    .font(.ui(inBlock ? 12 : 11.5)).foregroundStyle(Palette.gris)
                    .frame(width: inBlock ? 92 : nil, alignment: .leading)
                switch state {
                case .needsIssuer:
                    Text(verbatim: StartWords.noIssuers)
                        .font(.ui(inBlock ? 12.5 : 11.5)).foregroundStyle(Palette.gris)
                case .usedBy(let names):
                    Text(verbatim: names.joined(separator: ", "))
                        .font(.mono(inBlock ? 12.5 : 11)).foregroundStyle(Palette.tinta)
                        .lineLimit(1).truncationMode(.tail)
                case .notEnabled:
                    Text("Not enabled for sandboxes")
                        .font(.ui(inBlock ? 12.5 : 11.5)).foregroundStyle(Palette.gris)
                }
                Spacer(minLength: 8)
                if state == .needsIssuer {
                    SmallAction(title: "Open setup") { model.section = .proxies }.fixedSize()
                } else {
                    manage(state, issuers: issuers)
                }
            }
            .proxyIssuerSheet($managing)
        }
    }

    /// «Allow in sandboxes…» opens one issuer's sheet with the profile
    /// checked; «Manage issuers…» opens it as it is. With more than one
    /// issuer, a menu names each.
    @ViewBuilder
    private func manage(_ state: SandboxIssuerWords.RowState, issuers: [ProxyIssuerRowInfo]) -> some View {
        let title: LocalizedStringKey = state == .notEnabled ? "Allow in sandboxes…" : "Manage issuers…"
        let adding = state == .notEnabled ? profile : nil
        if issuers.count == 1, let only = issuers.first {
            SmallAction(title: title) { managing = IssuerProfilesRequest(agentId: only.agentId, adding: adding) }
                .fixedSize()
        } else {
            SmallMenu(title: title) {
                ForEach(issuers, id: \.agentId) { row in
                    let name = SandboxIssuerWords.name(row)
                    let id = AgentText.idPrefix(row.agentId)
                    Button(name == id ? id : "\(name) · \(id)") {
                        managing = IssuerProfilesRequest(agentId: row.agentId, adding: adding)
                    }
                }
            }
        }
    }
}

/// A menu that looks like `SmallAction`: «Allow in sandboxes…» and «Manage
/// issuers…» on a credential's row, and «Allow…» in the GitHub check.
struct SmallMenu<Content: View>: View {
    let title: LocalizedStringKey
    var label: String?
    @ViewBuilder let content: () -> Content

    var body: some View {
        Menu(content: content) {
            Text(title).font(.ui(11, .medium)).foregroundStyle(Palette.tinta)
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .padding(.horizontal, 7)
        .frame(height: 22)
        .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        .fixedSize()
        .accessibilityLabel(label.map { Text(verbatim: $0) } ?? Text(title))
    }
}

extension View {
    /// Setup's first issuer or «Allow in sandboxes…» for an existing
    /// issuer. Only the latter starts with a profile to add.
    func proxyIssuerSheet(_ request: Binding<IssuerProfilesRequest?>) -> some View {
        modifier(ProxyIssuerSheet(request: request))
    }
}

private struct ProxyIssuerSheet: ViewModifier {
    @EnvironmentObject private var model: MacModel
    @Binding var request: IssuerProfilesRequest?

    init(request: Binding<IssuerProfilesRequest?>) {
        _request = request
    }

    func body(content: Content) -> some View {
        content.sheet(item: $request) { request in
            IssuerProfilesSheet(agentId: request.agentId,
                                plan: request.plan(proxy: model.credentialProxy),
                                adding: request.adding)
                .environmentObject(model)
        }
    }
}
