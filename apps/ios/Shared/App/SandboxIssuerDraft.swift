import Foundation

// A sandbox issuer of the account's credential proxy (ADR 0036 §4), apart
// from the screens: where its change stands, the draft with its bounds, and
// which issuers a share gives a profile to. The Mac's Sentinel and the
// iPhone's use the same ones, so both refuse the same things.

extension CredentialProxyInfo {
    /// Only a named credential profile can be granted to a sandbox issuer.
    var sandboxProfiles: Set<String> {
        Set(credentials.compactMap(\.profile).filter { !$0.isEmpty })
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
            return String(localized: "The address must read tls://host:port, such as tls://sentinel.example.com:9443.")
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
