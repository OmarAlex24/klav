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
/// or the person's own. The sheet suggests one from the chosen item
/// (`ShareDraft.suggested`), never before.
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
    /// Nil until an item is chosen: then what Sentinel does with it now,
    /// or what its metadata suggests (`choose`).
    var how: ShareHow?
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

    /// A custom profile with no method or no path chosen yet: what
    /// re-sharing one Sentinel holds starts with.
    var rulesUnset: Bool {
        how == .custom && (methods(.through).isEmpty || pathList.isEmpty)
    }

    /// The spec to send, or nil while something the person must fill is
    /// missing. klavd checks the rest, as for `klav proxy grant`.
    func spec(presets: [ProxyPresetInfo], kind: Kind?) -> ProxyGrantSpecInput? {
        guard problem(presets: presets, kind: kind) == nil, itemId != nil, let how = self.how else { return nil }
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
        if how == nil {
            return String(localized: "Choose how Sentinel uses it.")
        }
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
    /// item chosen, as `choose` fills it, when the sheet lists it (it
    /// leaves environments and the trash out). From Sentinel, none.
    init(opening itemId: String?, in items: [ItemInfo], presets: [ProxyPresetInfo],
         proxy: CredentialProxyInfo? = nil) {
        self.init()
        guard let itemId, let item = items.first(where: { $0.id == itemId }) else { return }
        choose(item, presets: presets, proxy: proxy)
    }

    /// Choosing an item: for one Sentinel holds, its preset, or its profile
    /// name and host with no methods or paths (Sentinel's row doesn't say
    /// them); else what `suggested` reads in its metadata, with a custom
    /// profile named after its title and calls going to its first site.
    /// What was typed for another item starts over. Never reads a value.
    mutating func choose(_ item: ItemInfo, presets: [ProxyPresetInfo], proxy: CredentialProxyInfo?) {
        let existing = proxy?.credentials.first { $0.itemId == item.id }
        let taken = Self.takenProfiles(by: item.id, in: proxy)
        var next = ShareDraft()
        next.itemId = item.id
        let how = Self.suggested(for: item, presets: presets, existing: existing, taken: taken)
        next.how = how
        if how == .custom {
            next.profile = existing?.profile ?? Self.unique(Self.slug(item.title), taken: taken)
            next.upstream = existing?.upstream ?? Self.upstream(from: item.urls)
            // Sentinel's row names its profile and host, never its methods
            // nor its paths: none is guessed, so «Review» waits for the
            // person to choose them again.
            if existing != nil {
                next.methods = [:]
                next.paths = ""
            }
        }
        // Its tunnel hosts as signed now, asking first: whether each
        // handshake asked isn't known here, so never less than asking.
        if let hosts = existing?.tunnelHosts, !hosts.isEmpty {
            next.tunnels = .asks
            next.tunnelHosts = hosts.map(\.host).joined(separator: ", ")
        }
        self = next
    }

    /// The presets as the sheet offers them, in this order; one the list
    /// has and this doesn't name comes after them.
    static let presetOrder = ["northflank", "github", "github-git", "openai", "anthropic", "maple"]

    static func ordered(_ presets: [ProxyPresetInfo]) -> [ProxyPresetInfo] {
        presets.sorted { a, b in
            let ia = presetOrder.firstIndex(of: a.name) ?? presetOrder.count
            let ib = presetOrder.firstIndex(of: b.name) ?? presetOrder.count
            return ia < ib
        }
    }

    /// What gives a preset away in an item's metadata: the hosts of its
    /// sites (or any host under them), then whole words of its title. A
    /// common word only counts in a phrase («Maple MCP», not «Maple Street
    /// Bank»).
    static let presetHints: [(preset: String, domains: [String], phrases: [[String]])] = [
        ("northflank", ["northflank.com"], [["northflank"]]),
        // Keep GitHub API as the suggestion. Git over HTTPS is an explicit choice.
        ("github", ["github.com"], [["github"]]),
        ("anthropic", ["anthropic.com"], [["anthropic"], ["claude"]]),
        ("openai", ["openai.com"], [["openai"], ["chatgpt"]]),
        ("maple", ["maple.dev"], [["maple", "mcp"], ["maple", "dev"]]),
    ]

    /// A title's words: lower case, without accents, split at anything
    /// that isn't a letter or a digit.
    static func words(_ title: String) -> [String] {
        title.folding(options: [.diacriticInsensitive, .caseInsensitive], locale: Locale(identifier: "en_US_POSIX"))
            .lowercased()
            .split { !($0.isLetter || $0.isNumber) }
            .map(String.init)
    }

    /// `phrase`, word after word, somewhere in `words`.
    static func has(_ phrase: [String], in words: [String]) -> Bool {
        guard !phrase.isEmpty, words.count >= phrase.count else { return false }
        return (0...(words.count - phrase.count)).contains { Array(words[$0..<($0 + phrase.count)]) == phrase }
    }

    /// How to share `item`, from its metadata only (its title, sites and
    /// kind; never a value). An item Sentinel holds keeps its way: its
    /// preset when the profile and host are the preset's, else its own
    /// profile. Otherwise the one preset its sites' hosts name or, with
    /// none, the one its title's whole words name, whose profile no other
    /// item holds (`taken`); two named are none («OpenAI key for Claude
    /// Code»). A database never gets a web API's preset. Else Custom.
    static func suggested(for item: ItemInfo, presets: [ProxyPresetInfo], existing: ProxyCredentialRowInfo?,
                          taken: Set<String> = []) -> ShareHow {
        if let existing {
            let now = existing.upstream.flatMap(host(of:))
            let same = presets.first { preset in
                preset.spec.profile == existing.profile && (now == nil || now == host(of: preset.spec.upstream))
            }
            return same.map { .preset($0.name) } ?? .custom
        }
        guard item.kind != .database else { return .custom }
        let offered = presets.filter { !taken.contains($0.spec.profile) }.map(\.name)
        let hints = presetHints.filter { offered.contains($0.preset) }
        let hosts = item.urls.compactMap(host(of:))
        let byHost = hints.filter { hint in hosts.contains { h in hint.domains.contains { h == $0 || h.hasSuffix("." + $0) } } }
        if !byHost.isEmpty { return byHost.count == 1 ? .preset(byHost[0].preset) : .custom }
        let titleWords = words(item.title)
        let byTitle = hints.filter { hint in hint.phrases.contains { has($0, in: titleWords) } }
        return byTitle.count == 1 ? .preset(byTitle[0].preset) : .custom
    }

    /// The profiles Sentinel holds for other items: a grant names each
    /// once, so a new one can't take them.
    static func takenProfiles(by itemId: String, in proxy: CredentialProxyInfo?) -> Set<String> {
        Set((proxy?.credentials ?? []).filter { $0.itemId != itemId }.compactMap(\.profile))
    }

    /// «api.github.com» from a site or an upstream, with or without its
    /// scheme, in lower case; nil without a host.
    static func host(of url: String) -> String? {
        let trimmed = url.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }
        let full = trimmed.contains("://") ? trimmed : "https://" + trimmed
        guard let host = URLComponents(string: full)?.host?.lowercased(), !host.isEmpty else { return nil }
        return host
    }

    /// Where a custom profile's calls go, from the item's first site: its
    /// host (and port) after `https://`, never its path. `https://` alone
    /// when it has none, for the person to finish.
    static func upstream(from urls: [String]) -> String {
        guard let first = urls.first?.trimmingCharacters(in: .whitespaces), !first.isEmpty,
              let parts = URLComponents(string: first.contains("://") ? first : "https://" + first),
              let host = parts.host?.lowercased(), !host.isEmpty else { return "https://" }
        return "https://" + host + (parts.port.map { ":\($0)" } ?? "")
    }

    /// Most characters in a profile's name (`MAX_PROFILE_NAME`).
    static let maxProfile = 32

    /// A profile name from a title: lower-case letters and digits, one
    /// hyphen between words, starting with a letter, `maxProfile` at
    /// most. Empty when the title has no letter a profile can take.
    static func slug(_ title: String) -> String {
        let folded = title.folding(options: [.diacriticInsensitive, .caseInsensitive], locale: Locale(identifier: "en_US_POSIX"))
            .lowercased()
        var out = ""
        var gap = false
        for scalar in folded.unicodeScalars {
            let letter = ("a"..."z").contains(scalar)
            let digit = ("0"..."9").contains(scalar)
            guard letter || digit else {
                gap = true
                continue
            }
            // A name starts with a letter.
            if out.isEmpty, !letter { continue }
            if gap, !out.isEmpty { out.append("-") }
            out.unicodeScalars.append(scalar)
            gap = false
        }
        if out.count > maxProfile {
            out = String(out.prefix(maxProfile))
            while out.hasSuffix("-") { out.removeLast() }
        }
        return out
    }

    /// `name`, or `name-2`, `name-3`… when another item holds it.
    static func unique(_ name: String, taken: Set<String>) -> String {
        guard !name.isEmpty, taken.contains(name) else { return name }
        for n in 2...99 {
            let suffix = "-\(n)"
            var base = String(name.prefix(maxProfile - suffix.count))
            while base.hasSuffix("-") { base.removeLast() }
            let candidate = base + suffix
            if !taken.contains(candidate) { return candidate }
        }
        return name
    }
}

/// The words of «Allow credential…» and of Sentinel › Credentials.
enum ShareWords {
    /// What each preset does, in the person's words: its chip's help.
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
        case "github-git":
            return String(localized: "For Git over HTTPS, Sentinel sends your bearer token to every path on github.com. Only GET and POST go through for clone, fetch and push. Use a fine-grained personal access token limited to the repositories you need.")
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
        case "github": return String(localized: "GitHub API")
        case "github-git": return String(localized: "GitHub Git")
        default: return name
        }
    }

    /// The chosen preset in one line, from its own spec: where calls go,
    /// how the value goes, what goes through and what asks first.
    static func presetSummary(_ spec: ProxyGrantSpecInput) -> String {
        let host = spec.upstream.replacingOccurrences(of: "https://", with: "")
        let paths = spec.pathPrefixes.filter { $0 != "/" }
        var parts = [paths.isEmpty ? host : paths.map { host + $0 }.joined(separator: ", ")]
        let bearer = spec.prefix.trimmingCharacters(in: .whitespaces).caseInsensitiveCompare("Bearer") == .orderedSame
        parts.append(bearer ? String(localized: "Bearer token") : String(localized: "\(spec.header) header"))
        if !spec.methods.isEmpty { parts.append(String(localized: "Allows \(methods(spec.methods))")) }
        if !spec.askMethods.isEmpty { parts.append(String(localized: "Asks before \(methods(spec.askMethods))")) }
        return parts.joined(separator: " · ")
    }

    /// What to know before choosing a preset, in a few words; nil when
    /// there is nothing.
    static func presetHint(_ name: String) -> String? {
        switch name {
        case "maple": return String(localized: "Every MCP call is the same POST: use a restricted, read-only key.")
        case "anthropic", "openai": return String(localized: "Model calls are billable: set a spend cap on the key.")
        case "github": return String(localized: "Use a fine-grained token for the repositories you need. For Git over HTTPS on github.com, choose GitHub Git.")
        case "github-git": return String(localized: "Use a fine-grained token for Git over HTTPS. Limit Git’s insteadOf rule to your private repositories.")
        default: return nil
        }
    }

    /// «In Sentinel · github», on an item of the picker Sentinel holds.
    static func inSentinel(_ row: ProxyCredentialRowInfo) -> String {
        guard let profile = row.profile.map({ AgentText.line($0, max: 32) }), !profile.isEmpty else {
            return String(localized: "In Sentinel")
        }
        return String(localized: "In Sentinel · \(profile)")
    }

    /// What choosing an item Sentinel holds replaces, said before the
    /// review: the rules below, under the same name (Klav keeps its profile
    /// name and host, nothing else it can't read); under a new name,
    /// whatever calls the old one stops working, and the issuers that use
    /// it now keep access only if they're checked in «Sandboxes».
    /// `rulesUnset`: a custom profile whose methods and paths this Mac
    /// can't read and the person hasn't chosen yet.
    static func replacing(_ row: ProxyCredentialRowInfo, with profile: String?, issuers: [String],
                          rulesUnset: Bool = false) -> String {
        let old = AgentText.line(row.profile ?? "", max: 32)
        guard !old.isEmpty, let profile, !profile.isEmpty else {
            return String(localized: "Replaces how Sentinel currently uses this item.")
        }
        let choose = rulesUnset
            ? " " + String(localized: "This Mac can’t read its methods and paths, so choose them again.") : ""
        guard profile != row.profile else {
            return String(localized: "Replaces profile “\(old)” on Sentinel with the rules below, keeping its name and host.")
                + choose
        }
        let new = AgentText.line(profile, max: 32)
        let renamed = String(localized: "Replaces profile “\(old)” on Sentinel with “\(new)”: whatever calls “\(old)” stops working.")
        guard !issuers.isEmpty else { return renamed + choose }
        return renamed + " "
            + String(localized: "Issuers that use “\(old)” now: \(SandboxIssuerWords.list(issuers)). Those checked under Sandboxes get “\(new)” instead.")
            + choose
    }

    /// A profile another item holds on Sentinel: a grant names each once,
    /// so this one needs another name. Nil when it's free.
    static func taken(_ profile: String, by itemId: String?, in proxy: CredentialProxyInfo?) -> String? {
        guard let other = proxy?.credentials.first(where: { $0.itemId != itemId && $0.profile == profile }) else {
            return nil
        }
        let name = AgentText.line(profile, max: 32)
        let title = AgentText.line(other.title, max: 64)
        return title.isEmpty
            ? String(localized: "Sentinel already uses profile “\(name)” for another item: give this one its own name under Custom.")
            : String(localized: "Sentinel already uses profile “\(name)” for “\(title)”: give this one its own name under Custom.")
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
        return proxy.issuers.filter { $0.profiles.contains(profile) }.map(SandboxIssuerWords.name)
    }

    /// The master password's reason for a share: the item, and the issuers
    /// that get its profile in the same grant.
    static func presenceReason(_ p: ProxyGrantPreviewInfo) -> String {
        let title = AgentText.line(p.title, max: 64)
        guard !p.issuersAdding.isEmpty else { return String(localized: "Allow “\(title)” in Sentinel") }
        return String(localized: "Allow “\(title)” in Sentinel and for \(SandboxIssuerWords.list(p.issuersAdding))")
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
    /// verifies a fresh attestation before it wraps anything. The issuers
    /// in `spec.grantToIssuers` get the profile in that same grant.
    func shareCredential(_ preview: ProxyGrantPreviewInfo, spec: ProxyGrantSpecInput, everyDeviceUpdated: Bool,
                         done: @escaping @MainActor (ProxyGrantReportInfo) -> Void) async throws {
        let item = preview.itemId, base = preview.baseVersion
        let words = preview.first ? preview.pairingWords : nil
        try await withPresenceResult(ShareWords.presenceReason(preview), host: .shareCredentialSheet) { engine, password in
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
/// tunnel hosts, the issuers whose sandboxes may use it (or «Allow in
/// sandboxes…» when none does), a temporary one's countdown (ADR 0056),
/// «Open» and «Revoke…».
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
        VStack(alignment: .leading, spacing: 4) {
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
            // Which issuers' sandboxes may use it, or «Allow in sandboxes…».
            SandboxIssuersLine(profile: row.profile)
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

/// The credential and MCP forms use the same vault picker. The editor
/// returns only item metadata, never the value typed into it.
struct SentinelItems {
    var items: [ItemInfo] = []
    var search = ""
    var creatingKey = false
    enum Load: Equatable { case reading, failed(String), ready }
    var load: Load = .reading

    mutating func loaded(_ list: [ItemInfo], opening id: String? = nil) {
        items = list.filter { $0.kind != .environment && !$0.trashed }
        if let id, let index = items.firstIndex(where: { $0.id == id }) {
            let opened = items.remove(at: index)
            items.insert(opened, at: 0)
        }
        load = .ready
    }

    mutating func finish(_ item: ItemInfo?) {
        creatingKey = false
        guard let item else { return }
        search = ""
        items.insert(item, at: 0)
    }

    var shown: [ItemInfo] {
        let text = search.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return items }
        return items.filter { item in
            [item.title, item.vault, item.project, item.username ?? ""].contains {
                $0.localizedCaseInsensitiveContains(text)
            }
        }
    }

}

/// Swap content inside the same sheet so the connection draft stays
/// alive and its load task does not restart when the editor closes.
struct SentinelCredentialForm<Content: View>: View {
    @Binding var picker: SentinelItems
    let pick: (ItemInfo) -> Void
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(spacing: 0) {
            if picker.creatingKey {
                ItemEditorSheet(request: .create(.apiKey), finishKey: { item in
                    picker.finish(item)
                    if let item { pick(item) }
                })
            } else {
                content()
            }
        }
        .background(Palette.papel)
    }
}

struct SentinelCredentialPicker: View {
    @EnvironmentObject private var model: MacModel
    @Binding var picker: SentinelItems
    let selection: String?
    let retry: () -> Void
    let pick: (ItemInfo) -> Void
    @FocusState private var searching: Bool

    var body: some View {
        HStack(spacing: 10) {
            SectionLabel("Credential")
            if picker.load == .ready, !picker.items.isEmpty {
                SmallAction(title: "New API key…") { picker.creatingKey = true }
                    .fixedSize()
            }
        }
        .padding(.top, 24).padding(.bottom, 8)
        switch picker.load {
        case .reading:
            ProgressView().controlSize(.small)
        case .failed(let problem):
            Notice(text: problem)
            SmallAction(title: "Check again", action: retry).padding(.top, 8)
        case .ready where picker.items.isEmpty:
            VStack(alignment: .leading, spacing: 12) {
                Text("Save an API key in your vault first. You’ll choose what Sentinel can use it for next.")
                    .font(.ui(13)).foregroundStyle(Palette.tinta)
                    .fixedSize(horizontal: false, vertical: true)
                SmallAction(title: "New API key…", filled: true) { picker.creatingKey = true }
            }
            .padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
        case .ready:
            TextField("", text: $picker.search, prompt: placeholder("Search by title, vault or project", font: .ui(14)))
                .textFieldStyle(.plain)
                .focused($searching)
                .inputBox(focused: searching, font: .ui(14))
            itemList.padding(.top, 8)
        }
    }

    @ViewBuilder
    private var itemList: some View {
        let list = picker.shown
        if list.isEmpty {
            Text("No item matches.").font(.ui(13)).foregroundStyle(Palette.gris).padding(.vertical, 8)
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
        let selected = selection == item.id
        let held = model.credentialProxy?.credentials.first { $0.itemId == item.id }
        return Button {
            pick(item)
        } label: {
            HStack(spacing: 12) {
                Tile(title: item.title, site: item.urls.first, size: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: item.title).font(.ui(13.5, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                    Text(verbatim: "\(item.vault) / \(item.project) · \(item.kind.shortName)")
                        .font(.ui(11.5)).foregroundStyle(Palette.gris).lineLimit(1)
                }
                Spacer(minLength: 8)
                // Sentinel holds it: sharing it again replaces its profile.
                if let held {
                    Tag(text: ShareWords.inSentinel(held), color: Palette.cobalto).fixedSize()
                }
                Mark(on: selected)
            }
            .padding(.horizontal, 10).frame(height: 48)
            .background(selected ? Palette.niebla : Palette.papel)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(verbatim: [item.title, "\(item.vault) / \(item.project)", held.map(ShareWords.inSentinel)]
            .compactMap { $0 }.joined(separator: ", ")))
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
    }

}

/// «Allow credential…»: the item and how Sentinel uses it, then what klavd
/// will sign, then Touch ID (or the master password).
struct ShareCredentialSheet: View {
    @EnvironmentObject private var model: MacModel
    @Environment(\.dismiss) private var dismiss
    /// The item an item's «Use in Sentinel…» opened it on.
    var initialItemId: String?

    @State private var picker = SentinelItems()
    @State private var draft = ShareDraft()
    @State private var presets: [ProxyPresetInfo] = proxyPresets()
    /// The preview and the exact spec it was made from: the share sends it.
    @State private var preview: ProxyGrantPreviewInfo?
    @State private var shownSpec: ProxyGrantSpecInput?
    @State private var wordsMatch = false
    @State private var everyDeviceUpdated = false
    @State private var busy = false
    @State private var problem: String?
    /// «Sandboxes»: the issuers that get the profile in the same grant.
    @State private var issuerPicks = SandboxIssuerPicks()
    /// «Advanced» (WebSocket tunnels) opened by the person; it stays open
    /// while tunnels are on.
    @State private var showAdvanced = false
    /// The person chose «Custom»: its fields come into view.
    @State private var customAsked = 0
    @FocusState private var focus: String?

    private var proxy: CredentialProxyInfo? { model.credentialProxy }
    private var chosen: ItemInfo? { picker.items.first { $0.id == draft.itemId } }

    var body: some View {
        SentinelCredentialForm(picker: $picker, pick: pick) { form }
        .task { await load() }
        // On a Mac without Touch ID, the master password over this sheet.
        .sheet(item: model.passwordPromptHere(.shareCredentialSheet)) { prompt in
            PasswordSheet(prompt: prompt).environmentObject(model)
        }
        .onDisappear { model.withdrawPrompt(over: .shareCredentialSheet) }
    }

    private var form: some View {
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
                // «Custom» brings its fields into view, under the choices,
                // when the person picks it (not when an item suggests it).
                .onChange(of: customAsked) { _, _ in
                    withAnimation(.easeOut(duration: 0.2)) { scroller.scrollTo("custom", anchor: .top) }
                }
            }
            footer
        }
    }

    // MARK: Choosing

    /// The item first; how Sentinel uses it, «Advanced» and «Sandboxes»
    /// only once there is one, filled in from it.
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

        SentinelCredentialPicker(picker: $picker, selection: draft.itemId,
                                 retry: { Task { await load() } }, pick: pick)
            .disabled(busy || !model.canChangeItems)
        if let replacing = replacingNotice {
            Text(verbatim: replacing)
                .font(.ui(12.5)).foregroundStyle(Palette.tinta)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 10)
        }

        if chosen != nil {
            SectionLabel("How it’s used").padding(.top, 24).padding(.bottom, 8)
            howChips
            howSummary.padding(.top, 10)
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
            advancedSection.padding(.top, 20)
            issuerSection.padding(.top, 24)
            if let why = takenNotice ?? draft.problem(presets: presets, kind: chosen?.kind) {
                Text(verbatim: why).font(.ui(12.5)).foregroundStyle(takenNotice == nil ? Palette.gris : Palette.rojo)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 12)
            }
        }
    }

    /// The presets and «Custom» as one row of square chips, the chosen one
    /// in ink. Each preset's help says it whole.
    private var howChips: some View {
        Flow(spacing: 6) {
            ForEach(ShareDraft.ordered(presets), id: \.name) { preset in
                chip(.preset(preset.name), title: ShareWords.presetName(preset.name),
                     help: ShareWords.presetNote(preset.name))
            }
            chip(.custom, title: String(localized: "Custom"),
                 help: String(localized: "Choose where calls go, the header the value goes in, and which methods and paths go through."))
        }
    }

    private func chip(_ how: ShareHow, title: String, help: String?) -> some View {
        let selected = draft.how == how
        return Button {
            guard draft.how != how else { return }
            draft.how = how
            problem = nil
            if how == .custom { customAsked += 1 }
        } label: {
            Text(verbatim: title)
                .font(.ui(12.5, .medium))
                .foregroundStyle(selected ? Palette.botonTexto : Palette.tinta)
                .padding(.horizontal, 10).frame(height: 28)
                .background(selected ? Palette.boton : Palette.papel)
                .overlay(Rectangle().strokeBorder(selected ? Palette.tinta : Palette.linea, lineWidth: 1))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(help.map { Text(verbatim: $0) } ?? Text(verbatim: title))
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
    }

    /// Only the chosen preset, in a line or two: where calls go and what
    /// goes through, then what to know about it. Custom says what it asks.
    @ViewBuilder
    private var howSummary: some View {
        if case .preset(let name)? = draft.how, let spec = presets.first(where: { $0.name == name })?.spec {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: ShareWords.presetSummary(spec))
                    .font(.mono(12)).foregroundStyle(Palette.tinta)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                if let hint = ShareWords.presetHint(name) {
                    Text(verbatim: hint).font(.ui(12)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        } else if draft.how == .custom {
            Text("Choose where calls go, the header the value goes in, and which methods and paths go through.")
                .font(.ui(12)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// «Advanced»: WebSocket tunnels (ADR 0052 §2, §5), folded and off by
    /// default; open while they're on, so a wildcard host is always in
    /// view, in red (T287).
    @ViewBuilder
    private var advancedSection: some View {
        let open = showAdvanced || draft.tunnels != .off
        Button {
            showAdvanced.toggle()
        } label: {
            HStack(spacing: 8) {
                IconView(icon: .back, size: 12)
                    .rotationEffect(.degrees(open ? -90 : 180))
                    .foregroundStyle(Palette.gris)
                SectionLabel("Advanced")
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(draft.tunnels != .off)
        .accessibilityValue(open ? Text("Shown") : Text("Hidden"))
        if open { tunnelsSection.padding(.top, 10) }
    }

    /// WebSocket tunnels (ADR 0052 §2, §5): off by default; the hosts are
    /// the person's to type, exact by default, each wildcard in red (T287).
    @ViewBuilder
    private var tunnelsSection: some View {
        FieldBlock {
            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("WebSocket tunnels").font(.ui(13, .medium)).foregroundStyle(Palette.tinta)
                    Text("Tunnels through the sandbox’s HTTPS proxy, such as northflank forward. Off unless you turn them on.")
                        .font(.ui(12)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                }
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

    /// An item chosen: the form starts over from it (`ShareDraft.choose`),
    /// and so do «Sandboxes» and «Advanced» (open when it has tunnels).
    /// Choosing it again keeps what the person typed.
    private func pick(_ item: ItemInfo) {
        guard draft.itemId != item.id else { return }
        draft.choose(item, presets: presets, proxy: proxy)
        issuerPicks = SandboxIssuerPicks()
        // Open with the tunnels it has: turning them off then doesn't fold
        // «Advanced» away under the pointer.
        showAdvanced = draft.tunnels != .off
        problem = nil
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

    /// The profile the chosen item has with the proxy now, which this
    /// share replaces.
    private var replacing: String? {
        proxy?.credentials.first { $0.itemId == draft.itemId }?.profile
    }

    /// The profile the draft would sign, finished or not.
    private var draftProfile: String? {
        switch draft.how {
        case .preset(let name)?: return presets.first { $0.name == name }?.spec.profile
        case .custom?: return draft.profile.trimmingCharacters(in: .whitespaces)
        case nil: return nil
        }
    }

    /// An item Sentinel holds: what sharing it again replaces, and which
    /// issuers that touches.
    private var replacingNotice: String? {
        guard let proxy, let row = proxy.credentials.first(where: { $0.itemId == draft.itemId }) else { return nil }
        return ShareWords.replacing(row, with: draftProfile, issuers: ShareWords.issuers(of: row, in: proxy),
                                    rulesUnset: draft.rulesUnset)
    }

    /// A profile another item holds: «Review» waits for another name.
    private var takenNotice: String? {
        guard let profile = draftProfile, !profile.isEmpty else { return nil }
        return ShareWords.taken(profile, by: draft.itemId, in: proxy)
    }

    /// The spec the review and the share send: the draft's, with the
    /// issuers checked in «Sandboxes». Nil while the draft isn't valid.
    private var draftSpec: ProxyGrantSpecInput? {
        guard var spec = draft.spec(presets: presets, kind: chosen?.kind) else { return nil }
        spec.grantToIssuers = issuerPicks.grantToIssuers(proxy?.issuers ?? [], profile: spec.profile,
                                                         replacing: replacing)
        return spec
    }

    /// «Sandboxes»: each issuer already on the account's proxy, checked
    /// when it gets the profile in the same grant.
    @ViewBuilder
    private var issuerSection: some View {
        if let profile = draft.spec(presets: presets, kind: chosen?.kind)?.profile,
           let issuers = proxy?.issuers, !issuers.isEmpty {
            SandboxIssuersSection(issuers: issuers, profile: profile, replacing: replacing, picks: $issuerPicks)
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
        SandboxIssuersReview(preview: p, accountHasIssuers: !(proxy?.issuers.isEmpty ?? true))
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
                    .disabled(busy || draftSpec == nil || takenNotice != nil)
                    .fixedSize()
            }
        }
        .padding(.horizontal, 20)
        .frame(height: 64)
        .overlay(alignment: .top) { Rule() }
    }

    // MARK: Calls

    private func load() async {
        picker.load = .reading
        do {
            let list = try await model.run { try $0.items(query: ItemQuery()) }
            picker.loaded(list, opening: initialItemId)
            draft = ShareDraft(opening: initialItemId, in: picker.items, presets: presets, proxy: proxy)
            #if DEBUG
            if Snapshot.shareCredential, let first = picker.items.first(where: { ShareDraft.hasMainSecret($0.kind) }) {
                pick(first)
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
            picker.load = .failed(describe(error))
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
        guard let item = draft.itemId, let spec = draftSpec, takenNotice == nil else { return }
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

    /// The credential and the issuers checked in «Sandboxes», in one grant
    /// and one Touch ID.
    private func share() async {
        guard let preview, let spec = shownSpec, canShare else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            try await model.shareCredential(preview, spec: spec, everyDeviceUpdated: everyDeviceUpdated) { report in
                if report.complete {
                    model.show(Toast(text: String(localized: "Allowed “\(AgentText.line(preview.title, max: 64))” in Sentinel.")))
                    dismiss()
                } else {
                    // The grant moved on (or didn't): review it again.
                    back()
                    problem = ShareWords.unfinished(report)
                }
            }
        } catch is CancellationError {
        } catch let error as KlavError {
            switch error {
            case .Security, .Invalid:
                // klavd refused before signing: the grant, the item, the
                // proxy's key or an issuer changed since the review.
                // Nothing was shared.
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
