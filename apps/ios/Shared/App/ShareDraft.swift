import Foundation

// «Allow credential…» (ADR 0036 §2, §7; ADR 0055 §3.2), apart from the
// sheet: the draft that makes the one spec both the preview and the share
// send, what it suggests for an item, and its words. The Mac and the iPhone
// fill the same draft; `klav-client` checks all of it again.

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
    /// `rulesUnset`: a custom profile whose methods and paths this device
    /// can't read and the person hasn't chosen yet.
    static func replacing(_ row: ProxyCredentialRowInfo, with profile: String?, issuers: [String],
                          rulesUnset: Bool = false) -> String {
        let old = AgentText.line(row.profile ?? "", max: 32)
        guard !old.isEmpty, let profile, !profile.isEmpty else {
            return String(localized: "Replaces how Sentinel currently uses this item.")
        }
        #if os(iOS)
        let unread = String(localized: "This iPhone can’t read its methods and paths, so choose them again.")
        #else
        let unread = String(localized: "This Mac can’t read its methods and paths, so choose them again.")
        #endif
        let choose = rulesUnset ? " " + unread : ""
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
