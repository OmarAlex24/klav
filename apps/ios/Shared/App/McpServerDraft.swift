import Foundation

// «Add MCP server…» (ADR 0049 §2.2), without the sheet: the URL, the
// profile's name, the auth header and the tool rules, and the one spec
// both the preview and the grant send. It is what `klav proxy grant ITEM
// --profile NAME --mcp-url URL --tools-allow … --tools-ask … --tools-deny …`
// makes: the same split of the URL, the same methods, the same spec. klavd
// checks all of it again (`klav-client`'s `credential_profile`); this only
// says early, in the person's words, what it would refuse. Kept apart from
// the view so an agent's proposal of an MCP server (ADR 0053, Q12) can
// fill the same draft and show the same review.

/// A remote MCP server's URL, split as `--mcp-url` splits it:
/// `https://host[:port]/path` → `https://host[:port]` and `/path`.
struct McpServerUrl: Equatable {
    /// `https://host[:port]`: where calls go, the profile's upstream.
    let upstream: String
    /// The endpoint's path (`/mcp`): the one path the profile forwards.
    let endpoint: String
    /// The host alone, lower-case ASCII.
    let host: String
    let port: Int?

    /// Why a URL can't be one, in the order they are checked.
    enum Problem: Error, Equatable {
        case notHttps, notAscii, noPath, credentials, query, noHost, badHost, badPort, badEndpoint
    }

    /// Longest endpoint (`MAX_MCP_ENDPOINT` in klav-proto).
    static let maxEndpoint = 64
    /// Longest host (a DNS name).
    static let maxHost = 253

    /// The labels of the host in their ASCII form (`xn--…`): an
    /// internationalized name, where a look-alike can hide (T235).
    var punycodeLabels: [String] {
        host.split(separator: ".").map(String.init).filter { $0.hasPrefix("xn--") }
    }

    var hasPunycode: Bool { !punycodeLabels.isEmpty }

    /// For a host klavd gave back (the review's), the same cue.
    static func hostHasPunycode(_ host: String) -> Bool {
        host.split(separator: ".").contains { $0.lowercased().hasPrefix("xn--") }
    }

    /// What a client on this Mac connects to, at the proxy's default port
    /// (`McpServerInfo.localUrl` says the same once it's signed).
    func localUrl(profile: String) -> String { Self.localUrl(profile: profile, endpoint: endpoint) }

    static func localUrl(profile: String, endpoint: String) -> String {
        "http://127.0.0.1:8790/\(profile)\(endpoint)"
    }

    static func parse(_ text: String) -> Result<McpServerUrl, Problem> {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.lowercased().hasPrefix("https://") else { return .failure(.notHttps) }
        let rest = String(text.dropFirst("https://".count))
        // The ASCII form only: klavd signs host names in it, and an
        // internationalized one is shown as `xn--…` so it can be checked.
        guard rest.unicodeScalars.allSatisfy(\.isASCII) else { return .failure(.notAscii) }
        guard let slash = rest.firstIndex(of: "/") else { return .failure(.noPath) }
        let authority = String(rest[..<slash])
        let path = String(rest[slash...])
        if authority.contains("@") { return .failure(.credentials) }
        if path.contains("?") || path.contains("#") || authority.contains("?") || authority.contains("#") {
            return .failure(.query)
        }
        guard !authority.isEmpty else { return .failure(.noHost) }
        var host = authority.lowercased()
        var port: Int?
        if let colon = host.lastIndex(of: ":") {
            let digits = host[host.index(after: colon)...]
            guard !digits.isEmpty, digits.count <= 5, digits.allSatisfy(\.isASCIIDigit),
                  let number = Int(digits), (1...65_535).contains(number) else {
                return .failure(.badPort)
            }
            port = number
            host = String(host[..<colon])
        }
        guard hostOk(host) else { return .failure(.badHost) }
        guard path.count >= 2 else { return .failure(.noPath) }
        guard endpointOk(path) else { return .failure(.badEndpoint) }
        let upstream = "https://" + host + (port.map { ":\($0)" } ?? "")
        return .success(McpServerUrl(upstream: upstream, endpoint: path, host: host, port: port))
    }

    /// A public DNS name: two labels or more, each 1–63 of `a-z 0-9 -`
    /// not starting or ending with `-`, and never an IP address (the
    /// proxy reaches host names only).
    static func hostOk(_ host: String) -> Bool {
        guard !host.isEmpty, host.count <= maxHost else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        let labelsOk = labels.allSatisfy { label in
            (1...63).contains(label.count)
                && label.allSatisfy { $0.isASCIILetterOrDigit || $0 == "-" }
                && label.first != "-" && label.last != "-"
        }
        // All digits and dots: an IPv4 address.
        let ipv4 = host.allSatisfy { $0.isASCIIDigit || $0 == "." }
        return labelsOk && !ipv4
    }

    /// The endpoint klav-client takes: at most 64 bytes of letters,
    /// digits and `/ . _ - ~`, canonical (no `.` or `..` segment, no empty
    /// one but the last).
    static func endpointOk(_ path: String) -> Bool {
        guard path.hasPrefix("/"), path.utf8.count <= maxEndpoint else { return false }
        guard path.allSatisfy({ $0.isASCIILetterOrDigit || "/._-~".contains($0) }) else { return false }
        let segments = path.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
        return segments.enumerated().allSatisfy { index, segment in
            segment != "." && segment != ".." && (!segment.isEmpty || index == segments.count - 1)
        }
    }
}

/// A profile's name: what comes first in the local URL (`/zenith/mcp`).
enum McpProfileName {
    /// `MAX_PROFILE_NAME` in klav-proto.
    static let maxLength = 32
    /// Labels that say nothing about whose server it is.
    static let generic: Set<String> = ["mcp", "api", "www", "app", "apps", "server", "servers", "gateway", "edge", "remote"]

    /// What klav-proto takes: 1–32 of `a-z 0-9 -`, starting with a letter.
    static func valid(_ name: String) -> Bool {
        name.count <= maxLength && ShareDraft.validProfile(name)
    }

    /// The text made into a name: lower-case, every other character a
    /// hyphen, no leading digit or hyphen, at most 32. Empty when nothing
    /// is left.
    static func sanitize(_ text: String) -> String {
        var name = ""
        for character in text.lowercased() {
            let keep = character.isASCIILetterOrDigit ? character : "-"
            if keep == "-", name.isEmpty || name.hasSuffix("-") { continue }
            if name.isEmpty, keep.isASCIIDigit { continue }
            name.append(keep)
        }
        name = String(name.prefix(maxLength))
        while name.hasSuffix("-") { name.removeLast() }
        return name
    }

    /// A name from the host: its first telling label, skipping the TLD
    /// and generic ones (`mcp.linear.app` → `linear`, `zenith.decodelabs.ai`
    /// → `zenith`), then `-2`, `-3`… past the names already `taken`.
    static func suggest(host: String, taken: Set<String>) -> String {
        let labels = host.split(separator: ".").map(String.init)
        let candidates = labels.dropLast().filter { !generic.contains($0) && !$0.hasPrefix("xn--") }
        let base = candidates.lazy.map(sanitize).first { !$0.isEmpty } ?? "mcp"
        return unique(base, taken: taken)
    }

    static func unique(_ base: String, taken: Set<String>) -> String {
        guard taken.contains(base) else { return base }
        for n in 2... {
            let suffix = "-\(n)"
            var stem = String(base.prefix(maxLength - suffix.count))
            while stem.hasSuffix("-") { stem.removeLast() }
            let name = stem + suffix
            if !taken.contains(name) { return name }
        }
        return base
    }
}

/// MCP tool patterns (ADR 0049 §5.3), as `ToolPattern` in klav-core takes
/// them: an exact name, a name with one trailing `*`, or `*` alone.
enum McpToolPattern {
    /// `MAX_TOOL_PATTERN_LEN`, `MAX_TOOL_PATTERNS_PER_RULE` and
    /// `MAX_TOOL_PATTERNS_PER_PROFILE`: the review shows every one.
    static let maxLength = 64
    static let maxPerLane = 24
    static let maxPerProfile = 48

    /// The patterns of one lane as typed: separated by commas, spaces or
    /// lines, each once, in order.
    static func list(_ text: String) -> [String] {
        var seen: [String] = []
        for part in text.split(whereSeparator: { $0 == "," || $0.isWhitespace }) {
            let pattern = String(part)
            if !seen.contains(pattern) { seen.append(pattern) }
        }
        return seen
    }

    static func valid(_ pattern: String) -> Bool {
        if pattern == "*" { return true }
        let name = pattern.hasSuffix("*") ? String(pattern.dropLast()) : pattern
        return !name.isEmpty && name.utf8.count <= 128
            && name.allSatisfy { $0.isASCIILetterOrDigit || $0 == "_" || $0 == "-" || $0 == "." }
    }
}

/// The sheet's choices, from which the one spec both the preview and the
/// grant send is made.
struct McpServerDraft: Equatable {
    /// How the key goes to the server: `Authorization: Bearer <key>`, or
    /// a header of the person's choice.
    enum Auth: Hashable { case bearer, header }

    var itemId: String? {
        // The field belongs to this vault item. It is hidden for an API
        // key or login and must never follow a change of credential.
        didSet { if itemId != oldValue { field = "" } }
    }
    var url = "https://"
    var profile = ""
    /// The person typed the profile: a new URL no longer renames it.
    var profileTyped = false
    var auth: Auth = .bearer
    var header = ""
    var prefix = ""
    /// The field holding the key: needed only for an item that is neither
    /// a login nor an API key.
    var field = ""
    /// Each lane's patterns, as typed. Every tool asks by default: nothing
    /// goes through until the person says which may.
    var toolsAllow = ""
    var toolsAsk = "*"
    var toolsDeny = ""

    /// What `--mcp-url` lets through by method: messages, the server's
    /// stream and the end of a session, on the endpoint alone.
    static let methods = ["POST", "GET", "DELETE"]
    static let bearerHeader = "authorization"
    static let bearerPrefix = "Bearer "
    /// Headers a profile may not put the key in (`RESERVED_HEADERS` in
    /// klav-proto), beside `klav-…` and `proxy-…`.
    static let reservedHeaders: Set<String> = [
        "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "trailer",
        "upgrade", "expect", "forwarded", "proxy-authorization", "proxy-connection",
    ]

    /// Reads through, writes ask: a starting point to edit, like the one
    /// ADR 0049 §2.3 sketches for Maple. Anything else is denied and hidden.
    static let readsAllow = ["get_*", "list_*", "search_*", "find_*", "query_*", "read_*", "describe_*"]
    static let writesAsk = ["create_*", "update_*", "delete_*", "set_*"]

    var parsedUrl: McpServerUrl? { try? McpServerUrl.parse(url).get() }
    var allow: [String] { McpToolPattern.list(toolsAllow) }
    var ask: [String] { McpToolPattern.list(toolsAsk) }
    var deny: [String] { McpToolPattern.list(toolsDeny) }

    /// The URL changed: the profile follows its host until the person
    /// types one.
    mutating func urlChanged(taken: Set<String>) {
        guard !profileTyped, let url = parsedUrl else { return }
        profile = McpProfileName.suggest(host: url.host, taken: taken)
    }

    /// Every tool asks: the default.
    mutating func askForEveryTool() {
        toolsAllow = ""
        toolsAsk = "*"
        toolsDeny = ""
    }

    mutating func readsThroughWritesAsk() {
        toolsAllow = Self.readsAllow.joined(separator: ", ")
        toolsAsk = Self.writesAsk.joined(separator: ", ")
        toolsDeny = ""
    }

    /// The header and the text before the key, as signed.
    var headerName: String {
        auth == .bearer ? Self.bearerHeader : header.trimmingCharacters(in: .whitespaces).lowercased()
    }

    var headerPrefix: String { auth == .bearer ? Self.bearerPrefix : prefix }

    /// The spec to send, or nil while something the person must fill is
    /// missing or wrong. `taken`: the profiles the proxy holds for other
    /// items.
    func spec(kind: Kind?, taken: Set<String>) -> ProxyGrantSpecInput? {
        guard problem(kind: kind, taken: taken) == nil, itemId != nil, let url = parsedUrl else { return nil }
        let field = self.field.trimmingCharacters(in: .whitespaces)
        return ProxyGrantSpecInput(
            profile: profile.trimmingCharacters(in: .whitespaces),
            upstream: url.upstream, header: headerName, prefix: headerPrefix,
            field: field.isEmpty ? nil : field,
            methods: Self.methods, askMethods: [], pathPrefixes: [url.endpoint],
            tunnelHosts: [], tunnelsAsk: false,
            mcp: McpSpecInput(endpoint: url.endpoint, headers: [],
                              toolsAllow: allow, toolsAsk: ask, toolsDeny: deny))
    }

    /// Why «Review» can't go on yet, in the person's words; nil when it can.
    func problem(kind: Kind?, taken: Set<String>) -> String? {
        if itemId == nil {
            return String(localized: "Choose the item that holds the server’s API key.")
        }
        if let kind, !ShareDraft.hasMainSecret(kind), field.trimmingCharacters(in: .whitespaces).isEmpty {
            return String(localized: "This item is neither a login nor an API key, so name the field that holds the value.")
        }
        switch McpServerUrl.parse(url) {
        case .failure(let why): return McpServerWords.urlProblem(why)
        case .success: break
        }
        let name = profile.trimmingCharacters(in: .whitespaces)
        if !McpProfileName.valid(name) {
            return String(localized: "Name it with up to 32 lower-case letters, digits and hyphens, starting with a letter.")
        }
        if taken.contains(name) {
            return String(localized: "Your proxy already uses the profile \(name) for another item. Choose another name.")
        }
        if auth == .header {
            let header = headerName
            let charsOk = !header.isEmpty && header.count <= 64
                && header.allSatisfy { ($0.isASCIILetterOrDigit && !$0.isUppercase) || $0 == "-" }
            if !charsOk || Self.reservedHeaders.contains(header) || header.hasPrefix("klav-") || header.hasPrefix("proxy-") {
                return String(localized: "Name a header the key can go in: lower-case letters, digits and hyphens, not one HTTP itself uses.")
            }
        }
        let lanes = [allow, ask, deny]
        for pattern in lanes.joined() {
            if pattern.utf8.count > McpToolPattern.maxLength {
                return String(localized: "A tool pattern takes at most 64 characters, so the review can show it in full: \(pattern)")
            }
            if !McpToolPattern.valid(pattern) {
                return String(localized: "“\(pattern)” isn’t a tool pattern. Write an exact tool name, a name ending in one * (get_*), or * alone.")
            }
        }
        if lanes.contains(where: { $0.count > McpToolPattern.maxPerLane }) {
            return String(localized: "A lane takes at most 24 patterns. Use broader prefixes, such as get_*.")
        }
        if lanes.map(\.count).reduce(0, +) > McpToolPattern.maxPerProfile {
            return String(localized: "A server takes at most 48 tool patterns. Use broader prefixes, such as get_*.")
        }
        if allow.isEmpty && ask.isEmpty {
            return String(localized: "Allow some tools or have them ask you. With none, agents can connect but every call is refused.")
        }
        // The strictest rule that matches wins (ADR 0006): `*` asking
        // would make every allowed tool ask too.
        if ask.contains("*") && !allow.isEmpty {
            return String(localized: "* under «Asks you» also catches the tools you allow, so they would ask too: the strictest rule wins. Name the tools that ask instead, or leave «Allowed» empty.")
        }
        return nil
    }

    /// What the person should see before going on, without stopping them.
    var warnings: [String] {
        var list: [String] = []
        if parsedUrl?.hasPunycode == true { list.append(McpServerWords.punycode) }
        if allow.contains("*") { list.append(McpServerWords.allowsEveryTool) }
        return list
    }
}

/// The words of «Add MCP server…», apart for the tests.
enum McpServerWords {
    static let punycode = String(localized: "This domain uses internationalized labels (punycode). Check every character carefully.")
    static let allowsEveryTool = String(localized: "* allows every tool, including ones the server adds later, unless «Denied» or «Asks you» catches it.")

    static func urlProblem(_ problem: McpServerUrl.Problem) -> String {
        switch problem {
        case .notHttps:
            return String(localized: "Write the server’s URL with https://, such as https://mcp.example.com/mcp.")
        case .notAscii:
            return String(localized: "Write the host in its ASCII form (xn--…), so every character can be checked.")
        case .noPath:
            return String(localized: "Add the endpoint’s path after the host, such as /mcp.")
        case .credentials:
            return String(localized: "Leave the user name and password out of the URL: the key comes from the item you choose.")
        case .query:
            return String(localized: "Leave the query (?…) and fragment (#…) out of the URL.")
        case .noHost, .badHost:
            return String(localized: "Write the server’s host name, such as mcp.example.com. An IP address or a name without a dot doesn’t work.")
        case .badPort:
            return String(localized: "The port after the host must be a number from 1 to 65535.")
        case .badEndpoint:
            return String(localized: "The endpoint’s path takes at most 64 letters, digits and / . _ - ~, without . or .. segments or //.")
        }
    }

    /// The auth line of the review: `authorization: Bearer …`.
    static func auth(header: String, prefix: String) -> String {
        prefix.isEmpty ? "\(header): …" : "\(header): \(prefix)…"
    }
}

extension Character {
    /// `a-z A-Z 0-9` only: `isLetter` and `isNumber` take every script.
    var isASCIILetterOrDigit: Bool { isASCII && (isLetter || isNumber) }
    var isASCIIDigit: Bool { isASCII && isNumber }
}
