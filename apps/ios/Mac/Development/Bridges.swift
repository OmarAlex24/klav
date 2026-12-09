import SwiftUI

// Private bridges (ADR 0058 §5.1, layer 7), step 3 of Sentinel › Setup.
//
// This Mac's own bridge: «Share local services with my sandboxes» makes it
// (`klav-bridge init`, from the bundle's `klav` started as `klav-bridge`),
// pairs it with the account's proxy (Touch ID in klavd), saves its
// descriptor (`klav-bridge pair`, a 0600 file) and registers the
// `dev.klav.bridge` LaunchAgent. Each service it shares is a target of its
// `targets.json`, which klavd signs into `targets.json.mac` with the key it
// keeps in the login keychain: adding or turning one on asks for Touch ID,
// naming the service and its address; turning one off or removing it never
// asks (klavd reads the file on disk itself, verifies it and checks the new
// one only takes away from it). The proxy's grant is checked before
// anything is signed, then follows: a model's endpoint gets a profile
// without a credential, a database is exposed for a credential shared
// later. On a Mac this is defense in depth: the login keychain doesn't stop
// another program of the same user (ADR 0058 §3.2, residual risk 161).
//
// Every bridge of the account, this Mac's and those on other machines
// (`klav-bridge` under systemd), with its state, its proxy and what it
// serves, and «Pause» and «Revoke…», which ask nothing; «Resume» asks for
// Touch ID, as resuming any agent does.

// MARK: - This Mac's targets file

/// One service of `targets.json` (`klav-bridge`'s format, ADR 0058 §3.2):
/// the name the proxy's grant knows it by, what it speaks and where it is.
/// The address never leaves this Mac.
struct BridgeTarget: Codable, Equatable, Identifiable, Sendable {
    var name: String
    /// `http` (HTTP, SSE, MCP, WebSockets) or `pg` (Postgres).
    var kind: String
    /// `IPv4:port`, `[IPv6]:port`, or `host:port` with `requireTls`.
    var addr: String
    var enabled: Bool
    var maxStreams: Int
    var requireTls: Bool

    var id: String { name }

    /// `klav-bridge`'s default.
    static let defaultMaxStreams = 32

    enum CodingKeys: String, CodingKey {
        case name, kind, addr, enabled
        case maxStreams = "max_streams"
        case requireTls = "require_tls"
    }

    init(name: String, kind: String, addr: String, enabled: Bool = true,
         maxStreams: Int = BridgeTarget.defaultMaxStreams, requireTls: Bool = false) {
        self.name = name
        self.kind = kind
        self.addr = addr
        self.enabled = enabled
        self.maxStreams = maxStreams
        self.requireTls = requireTls
    }

    /// As `klav-bridge` reads it: `enabled`, `max_streams` and
    /// `require_tls` may be left out.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        kind = try c.decode(String.self, forKey: .kind)
        addr = try c.decode(String.self, forKey: .addr)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        maxStreams = try c.decodeIfPresent(Int.self, forKey: .maxStreams) ?? Self.defaultMaxStreams
        requireTls = try c.decodeIfPresent(Bool.self, forKey: .requireTls) ?? false
    }
}

/// `targets.json`, version 1.
struct BridgeTargetsFile: Codable, Equatable, Sendable {
    var v = 1
    var targets: [BridgeTarget] = []

    /// The exact bytes written and signed: JSON, sorted by name, every
    /// field. `klavd` signs these bytes and `klav-bridge` checks them.
    func bytes() throws -> Data {
        var sorted = self
        sorted.targets.sort { $0.name < $1.name }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(sorted)
        data.append(0x0A)
        return data
    }

    /// Adds `target`, or replaces the one of its name.
    mutating func upsert(_ target: BridgeTarget) {
        targets.removeAll { $0.name == target.name }
        targets.append(target)
        targets.sort { $0.name < $1.name }
    }

    mutating func remove(_ name: String) { targets.removeAll { $0.name == name } }

    var enabled: [BridgeTarget] { targets.filter(\.enabled) }
}

// MARK: - What klav-bridge says

/// What `klav-bridge init --json` prints: no secret (the key stays in its
/// `0600` file).
struct BridgeIdentity: Decodable, Equatable, Sendable {
    let bridgeAgentId: String
    let name: String
    let publicIdentity: String
    let words: [String]

    enum CodingKeys: String, CodingKey {
        case bridgeAgentId = "bridge_agent_id"
        case name
        case publicIdentity = "public_identity"
        case words
    }
}

/// What `klav-bridge status --json` prints of this Mac's bridge.
struct BridgeStatusReport: Decodable, Equatable, Sendable {
    struct Descriptor: Decodable, Equatable, Sendable {
        let proxyAgentId: String
        let proxyUrl: String

        enum CodingKeys: String, CodingKey {
            case proxyAgentId = "proxy_agent_id"
            case proxyUrl = "proxy_url"
        }
    }

    /// What `serve` last recorded (`status.json`).
    struct Serve: Decodable, Equatable, Sendable {
        /// `connecting`, `attached`, `waiting`, `revoked`, `conflict`,
        /// `stopped` or `refused` (its files are missing or refused; then
        /// `lastError` says why).
        let state: String
        let sinceMs: UInt64
        let lastError: String?

        enum CodingKeys: String, CodingKey {
            case state
            case sinceMs = "since_ms"
            case lastError = "last_error"
        }
    }

    /// What `status` read of `targets.json` (its format, not its MAC).
    struct Targets: Decodable, Equatable, Sendable {
        /// Why the bridge can't read it, in `klav-bridge`'s words.
        let error: String?
    }

    let bridgeAgentId: String
    let name: String
    let publicIdentity: String
    let words: [String]
    let paired: Bool
    let descriptor: Descriptor?
    let serve: Serve?
    var targets: Targets? = nil

    enum CodingKeys: String, CodingKey {
        case bridgeAgentId = "bridge_agent_id"
        case name
        case publicIdentity = "public_identity"
        case words, paired, descriptor, serve, targets
    }
}

/// This Mac's bridge, as Setup shows it.
struct LocalBridgeState: Equatable, Sendable {
    /// `klav-bridge status`; nil before `init`.
    var status: BridgeStatusReport?
    /// `targets.json`, what changes start from; empty before the first
    /// service, and empty when the file on disk can't be trusted
    /// (`targetsIssue`): never merged into what the person signs next.
    var targets = BridgeTargetsFile()
    /// Why the file on disk isn't what changes start from: unreadable, with
    /// no `targets.json.mac` (the bridge serves none of it either), or one
    /// klavd couldn't verify (`bridge_targets_check`).
    var targetsIssue: String?
    /// The file's text on disk while `targets` comes from it, for klavd to
    /// verify (`MacModel.verifyOnDisk`); never sent as anything to sign.
    var diskJson: String?

    var bridgeId: String? { status?.bridgeAgentId }
    var paired: Bool { status?.paired ?? false }
}

// MARK: - Running klav-bridge

/// This Mac's bridge through the bundle's `klav` started as `klav-bridge`
/// (ADR 0058 §5.1), on `~/Library/Application Support/Klav/bridge`: where
/// its LaunchAgent looks. `init`, `pair` and `status` are the helper's;
/// `targets.json` and `targets.json.mac` are written here, with the bytes
/// klavd signed.
struct BridgeTools: Sendable {
    let paths: InstallPaths
    let system: MacSystem

    static let argv0 = "klav-bridge"

    @MainActor
    init(_ installer: Installer) {
        paths = installer.paths
        system = installer.system
    }

    init(paths: InstallPaths, system: MacSystem) {
        self.paths = paths
        self.system = system
    }

    var stateDir: URL { paths.bridgeState }
    var targetsFile: URL { stateDir.appendingPathComponent("targets.json") }
    var macFile: URL { stateDir.appendingPathComponent("targets.json.mac") }

    /// The bundle's `klav` is there and can run.
    var available: Bool { FileManager.default.isExecutableFile(atPath: paths.cli.path) }

    /// `klav-bridge <arguments> --json` on this Mac's state, decoded. A
    /// failure says what `klav-bridge` said.
    func run<T: Decodable>(_ arguments: [String], as type: T.Type = T.self) throws -> T {
        let result = try system.run(paths.cli, argv0: Self.argv0,
                                    arguments + ["--json", "--state-dir", stateDir.path,
                                                 "--targets", targetsFile.path],
                                    environment: ["HOME": paths.userHome.path, "KLAV_HOME": paths.klavHome.path])
        guard result.status == 0 else {
            throw SetupError.failed(Self.message(result.errors, status: result.status))
        }
        do {
            return try JSONDecoder().decode(T.self, from: result.output)
        } catch {
            throw SetupError.failed(String(localized: "klav-bridge answered something this app doesn’t understand. Update Klav."))
        }
    }

    /// `klav-bridge`'s last line, without its `klav-bridge: ` prefix.
    static func message(_ errors: String, status: Int32) -> String {
        var text = errors.split(separator: "\n").last.map(String.init) ?? ""
        if text.hasPrefix("klav-bridge: ") { text = String(text.dropFirst("klav-bridge: ".count)) }
        return text.isEmpty ? String(localized: "klav-bridge ended with code \(status).") : text
    }

    /// A new identity for this Mac's bridge (`init`, with `force` after the
    /// account revoked the old one).
    func initialize(name: String, force: Bool = false) throws -> BridgeIdentity {
        try run(["init", "--name", name] + (force ? ["--force"] : []))
    }

    /// Saves the descriptor pairing answered: `klav-bridge` checks it names
    /// this bridge and writes it `0600`. No secret in it.
    func pair(descriptor: String) throws {
        struct Paired: Decodable {}
        let _: Paired = try run(["pair", "--descriptor", descriptor])
    }

    /// Everything Setup shows of this Mac's bridge. A `targets.json` the
    /// app can't read, or one with no `targets.json.mac`, is never what a
    /// change starts from: the bridge serves none of it, and nothing here
    /// vouches for it, so the next change starts a new file with only what
    /// the person confirms. One with a MAC is read, and klavd verifies it
    /// before the app starts any change from it (`MacModel.verifyOnDisk`).
    func read() throws -> LocalBridgeState {
        var state = LocalBridgeState()
        let fm = FileManager.default
        guard fm.fileExists(atPath: stateDir.appendingPathComponent("bridge.json").path) else { return state }
        state.status = try run(["status"], as: BridgeStatusReport.self)
        if let data = fm.contents(atPath: targetsFile.path) {
            if let file = try? JSONDecoder().decode(BridgeTargetsFile.self, from: data) {
                if (try? fm.attributesOfItem(atPath: macFile.path)) != nil {
                    state.targets = file
                    state.diskJson = String(decoding: data, as: UTF8.self)
                } else {
                    state.targetsIssue = BridgeWords.unsigned
                }
            } else {
                state.targetsIssue = BridgeWords.unreadable
            }
        }
        return state
    }

    /// Writes the file klavd signed, then its MAC, each through a new
    /// `0600` file renamed over the old one. The bridge reads them when it
    /// starts again.
    func write(targets: Data, mac: Data) throws {
        try Self.writePrivate(targets, to: targetsFile)
        try Self.writePrivate(mac, to: macFile)
    }

    static func writePrivate(_ data: Data, to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        let temporary = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: temporary.path, contents: data,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw SetupError.failed(String(localized: "Couldn’t write \(url.lastPathComponent) in \(dir.path)."))
        }
        guard rename(temporary.path, url.path) == 0 else {
            let why = String(cString: strerror(errno))
            try? FileManager.default.removeItem(at: temporary)
            throw SetupError.failed(String(localized: "Couldn’t write \(url.lastPathComponent) in \(dir.path): \(why)"))
        }
    }
}

// MARK: - Services to share

/// «Add a service…»: the presets, then anything else.
enum LocalServicePreset: String, CaseIterable, Identifiable, Sendable {
    case ollama, llm, postgres, custom

    var id: String { rawValue }

    var key: LocalizedStringKey {
        switch self {
        case .ollama: return "Ollama"
        case .llm: return "Local LLM"
        case .postgres: return "Local Postgres"
        case .custom: return "Custom"
        }
    }

    var title: String {
        switch self {
        case .ollama: return String(localized: "Ollama")
        case .llm: return String(localized: "Local LLM")
        case .postgres: return String(localized: "Local Postgres")
        case .custom: return String(localized: "Custom")
        }
    }

    var note: String {
        switch self {
        case .ollama: return String(localized: "127.0.0.1:11434, no credential.")
        case .llm: return String(localized: "An OpenAI- or Anthropic-compatible server on this Mac, no credential.")
        case .postgres: return String(localized: "127.0.0.1:5432, with a database credential you share afterwards.")
        case .custom: return String(localized: "Any HTTP or Postgres service on this Mac or your network.")
        }
    }
}

/// How Sentinel reaches a service through the bridge.
enum BridgeTlsChoice: String, CaseIterable, Identifiable, Sendable {
    /// Plain on the last hop: only without a credential.
    case none
    /// The service's certificate, checked against the system's roots.
    case verify
    /// Only the certificate whose SPKI hashes to the pin.
    case pinned

    var id: String { rawValue }

    var title: String {
        switch self {
        case .none: return String(localized: "None")
        case .verify: return String(localized: "Verify")
        case .pinned: return String(localized: "Pinned key")
        }
    }
}

/// What «Add a service…» builds: the target this Mac's `targets.json`
/// lists and the change to the proxy's grant.
struct LocalServiceDraft: Equatable, Sendable {
    var preset: LocalServicePreset
    var name: String
    /// `http` or `pg`.
    var kind: String
    /// `host:port`.
    var address: String
    /// A credential from the vault goes through it (shared afterwards in
    /// Sentinel › Credentials); otherwise a profile with none.
    var credential: Bool
    var tls: BridgeTlsChoice = .none
    var sni = ""
    var pin = ""
    var methods: [String]
    /// Comma-separated path prefixes.
    var paths: String
    /// Seconds Sentinel waits for the first byte of an answer: a model's
    /// prefill takes longer than a REST call.
    var timeoutSecs: UInt64?

    /// The methods a profile without a credential may offer.
    static let methodNames = ["GET", "POST", "PUT", "PATCH", "DELETE"]
    static let maxMethods = 4
    static let maxPaths = 3
    /// How long a model may take before it answers (ADR 0058 §4).
    static let modelTimeout: UInt64 = 300

    init(_ preset: LocalServicePreset) {
        self.preset = preset
        switch preset {
        case .ollama:
            name = "ollama"; kind = "http"; address = "127.0.0.1:11434"; credential = false
            methods = ["GET", "POST"]; paths = "/api, /v1"; timeoutSecs = Self.modelTimeout
        case .llm:
            name = "local-llm"; kind = "http"; address = "127.0.0.1:8080"; credential = false
            methods = ["GET", "POST"]; paths = "/v1"; timeoutSecs = Self.modelTimeout
        case .postgres:
            name = "postgres"; kind = "pg"; address = "127.0.0.1:5432"; credential = true
            methods = []; paths = ""; timeoutSecs = nil
        case .custom:
            name = ""; kind = "http"; address = ""; credential = false
            methods = ["GET"]; paths = "/"; timeoutSecs = nil
        }
    }

    var pathList: [String] {
        paths.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    var trimmedName: String { name.trimmingCharacters(in: .whitespaces) }
    var trimmedAddress: String { address.trimmingCharacters(in: .whitespaces) }

    /// The host of `address`, without brackets, and its port, read as
    /// `klav-bridge` reads them: a port of 1–5 decimal digits, no sign and
    /// no leading zero, 1–65535; brackets only around an IPv6 address.
    var hostAndPort: (host: String, port: Int)? {
        let text = trimmedAddress
        guard let colon = text.lastIndex(of: ":") else { return nil }
        let digits = text[text.index(after: colon)...]
        guard (1...5).contains(digits.count), digits.allSatisfy({ $0.isASCII && $0.isNumber }),
              digits.first != "0", let port = Int(digits), (1...65_535).contains(port) else { return nil }
        var host = String(text[..<colon])
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
            var v6 = in6_addr()
            guard inet_pton(AF_INET6, host, &v6) == 1 else { return nil }
        } else if host.contains(":") || host.contains("[") || host.contains("]") {
            return nil
        }
        return host.isEmpty ? nil : (host: host, port: port)
    }

    /// An IP literal: the bridge dials it as is. A host name only when
    /// Sentinel checks the service's certificate (ADR 0058 §3.2).
    static func isIPLiteral(_ host: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1
    }

    /// Why `klav-bridge` never dials `host`, an IP literal, whatever
    /// `targets.json` says (`addr.rs`'s deny-list, ADR 0058 §3.2): nil for
    /// one a target may name. IPv4 inside IPv6 (mapped, NAT64, 6to4) is
    /// judged as IPv4; what the bridge can't unwrap is refused.
    static func refusal(_ host: String) -> String? {
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            let b = withUnsafeBytes(of: &v4) { Array($0) }
            return refusalV4(b[0], b[1], b[2], b[3])
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, host, &v6) == 1 else { return nil }
        let b = withUnsafeBytes(of: &v6) { Array($0) }
        let s: [UInt16] = (0..<8).map { (i: Int) -> UInt16 in (UInt16(b[2 * i]) << 8) | UInt16(b[2 * i + 1]) }
        func embedded(_ hi: UInt16, _ lo: UInt16) -> String? {
            refusalV4(UInt8(hi >> 8), UInt8(hi & 0xff), UInt8(lo >> 8), UInt8(lo & 0xff))
        }
        if s[0..<4].allSatisfy({ $0 == 0 }) {
            if s[4] == 0 && s[5] == 0xffff { return embedded(s[6], s[7]) }
            if s[4..<7].allSatisfy({ $0 == 0 }) && s[7] == 1 { return nil }
            if s.allSatisfy({ $0 == 0 }) { return String(localized: ":: (unspecified)") }
            return String(localized: "::/64 but ::1 (IPv4-compatible or translated)")
        }
        if Array(s[0..<6]) == [0x64, 0xff9b, 0, 0, 0, 0] { return embedded(s[6], s[7]) }
        if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 { return String(localized: "64:ff9b:1::/48 (local-use NAT64)") }
        if s[0] == 0x2001 && s[1] < 0x0200 { return String(localized: "2001::/23 (Teredo and other IETF protocol assignments)") }
        if s[0] == 0x2002 { return embedded(s[1], s[2]) }
        if s[0] & 0xffc0 == 0xfe80 { return String(localized: "fe80::/10 (link-local)") }
        if s[0] & 0xff00 == 0xff00 { return String(localized: "ff00::/8 (multicast)") }
        if s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] { return String(localized: "fd00:ec2::254 (AWS’s IPv6 metadata service)") }
        return nil
    }

    private static func refusalV4(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) -> String? {
        if a == 0 { return String(localized: "0.0.0.0/8 (this network)") }
        if a == 169 && b == 254 { return String(localized: "169.254.0.0/16 (link-local: the cloud metadata service)") }
        if (a, b, c, d) == (100, 100, 100, 200) { return String(localized: "100.100.100.200 (Alibaba Cloud’s metadata service)") }
        if (224..<240).contains(a) { return String(localized: "224.0.0.0/4 (multicast)") }
        if a >= 240 { return String(localized: "240.0.0.0/4 (reserved and broadcast)") }
        return nil
    }

    /// An IP literal's one spelling, as `klav-bridge` writes it back
    /// (`inet_ntop`: lower case, the longest run of zeros compressed).
    static func canonicalIP(_ host: String) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            return inet_ntop(AF_INET, &v4, &buffer, socklen_t(buffer.count)).map { String(cString: $0) }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 {
            return inet_ntop(AF_INET6, &v6, &buffer, socklen_t(buffer.count)).map { String(cString: $0) }
        }
        return nil
    }

    /// A host name `klav-bridge` takes (`host_name_ok`): lower-case labels
    /// of `a-z`, `0-9` and `-`, 1–63 bytes each, not starting or ending
    /// with `-`, at most 253 bytes, and a last label that isn't a number
    /// (`2130706433` and `0x7f000001` are `127.0.0.1` to the resolver).
    static func hostNameOK(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= 253 else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789-")
        guard labels.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 63 && !$0.hasPrefix("-") && !$0.hasSuffix("-")
            && $0.allSatisfy(allowed.contains) }) else { return false }
        let last = labels.last ?? ""
        let digits = !last.isEmpty && last.allSatisfy(\.isASCII) && last.allSatisfy(\.isNumber)
        let hex = last.hasPrefix("0x") && last.dropFirst(2).allSatisfy(\.isHexDigit)
        return !digits && !hex
    }

    /// Picks what the service speaks. Postgres always goes with a database
    /// credential (shared afterwards): never a profile without one.
    mutating func setKind(_ kind: String) {
        self.kind = kind
        if kind == "pg" { credential = true }
    }

    /// The target `targets.json` gets.
    var target: BridgeTarget {
        let host = hostAndPort?.host ?? ""
        return BridgeTarget(name: trimmedName, kind: kind, addr: trimmedAddress,
                            requireTls: tls != .none && !Self.isIPLiteral(host))
    }

    /// Without a credential: a profile of its own. With one (or for
    /// Postgres): the target only, for a credential shared afterwards.
    var authNone: Bool { kind == "http" && !credential }

    var tlsInput: BridgeTlsInput {
        switch tls {
        case .none: return .none
        case .verify: return .verifyFull(sni: sni.trimmingCharacters(in: .whitespaces))
        case .pinned: return .pinnedSpki(sni: sni.trimmingCharacters(in: .whitespaces),
                                         spkiSha256Hex: pin.trimmingCharacters(in: .whitespaces).lowercased())
        }
    }

    /// The host the proxy's rules match and the `Host` it writes: never
    /// dialed (the bridge decides where the bytes go). The certificate's
    /// name when Sentinel checks one; otherwise a name under `.localhost`,
    /// which local servers such as Ollama accept.
    var nominalHost: String {
        let sni = sni.trimmingCharacters(in: .whitespaces).lowercased()
        return tls != .none && !sni.isEmpty ? sni : "\(trimmedName).localhost"
    }

    /// The change to the proxy's grant for this service on `bridgeId`.
    func change(bridgeId: String) -> BridgeChangeInput {
        guard authNone else {
            return .expose(bridgeId: bridgeId, targets: [trimmedName], label: nil)
        }
        return .authNone(profile: AuthNoneProfileInput(
            profile: trimmedName, bridgeId: bridgeId, target: trimmedName, tls: tlsInput,
            upstream: "https://\(nominalHost)", methods: methods, pathPrefixes: pathList,
            ratePerMinute: nil, requestTimeoutSecs: timeoutSecs))
    }

    /// Why «Add» can't go on yet, in the person's words; nil when it can.
    /// `listed`: the names this Mac already shares. klavd and klav-bridge
    /// check the rest.
    func problem(listed: [String]) -> String? {
        let name = trimmedName
        if name.isEmpty || name.count > 32 || !ShareDraft.validProfile(name) {
            return String(localized: "Name the service with lower-case letters, digits and hyphens, starting with a letter (up to 32).")
        }
        if listed.contains(name) {
            return String(localized: "This Mac already shares a service named \(name).")
        }
        guard let host = hostAndPort?.host else {
            return String(localized: "Write the address as IP:port, [IPv6]:port or host:port.")
        }
        if Self.isIPLiteral(host) {
            if let why = Self.refusal(host) {
                return String(localized: "The bridge never reaches \(host): \(why).")
            }
            if let canonical = Self.canonicalIP(host), canonical != host {
                return String(localized: "Write the address as \(canonical), its one spelling.")
            }
        } else {
            if !Self.hostNameOK(host) {
                return String(localized: "Write a lower-case host name or an IP address.")
            }
            if tls == .none {
                return String(localized: "Name the service by its IP address, or have Sentinel check its certificate.")
            }
        }
        if kind == "pg" && !credential {
            return String(localized: "Postgres always goes with a database credential.")
        }
        if tls != .none && sni.trimmingCharacters(in: .whitespaces).isEmpty {
            return String(localized: "Name the host the service’s certificate is for.")
        }
        if tls == .pinned {
            let pin = pin.trimmingCharacters(in: .whitespaces)
            if pin.count != 64 || !pin.allSatisfy(\.isHexDigit) {
                return String(localized: "A pinned key is the SHA-256 of the certificate’s public key: 64 hex digits.")
            }
        }
        if credential && kind == "http" && tls == .none {
            return String(localized: "A credential never crosses the last hop in clear: have Sentinel check the service’s certificate.")
        }
        guard authNone else { return nil }
        if methods.isEmpty || methods.count > Self.maxMethods {
            return String(localized: "Let one to four methods through.")
        }
        let list = pathList
        if list.isEmpty || list.count > Self.maxPaths || list.contains(where: { !$0.hasPrefix("/") }) {
            return String(localized: "Write one to three paths, each starting with /, separated by commas.")
        }
        return nil
    }
}

/// What the proxy's grant says of «Add» before anything is signed
/// (`bridge_change_preview`).
enum LocalServiceCheck: Equatable, Sendable {
    case checking
    /// The grant changes as the preview shows: Touch ID twice.
    case ready(BridgeChangePreviewInfo)
    /// A service with a credential whose grant doesn't change
    /// (`bridge_expose_check`): it already lists the target, or Sentinel
    /// has no profile yet and the first credential shared through the
    /// bridge lists it. Only this Mac's file is signed.
    case localOnly(BridgeExposeStateInfo)
    case refused(String)
}

/// The pairing of this Mac's bridge as its sheet shows it, before Touch ID.
struct LocalBridgePairing: Identifiable, Equatable, Sendable {
    let input: BridgePairInput
    let preview: BridgePairPreviewInfo
    /// The app made the bridge itself, with helpers signed by Klav's team,
    /// and its words are the key's (ADR 0033 §3.1): nothing to compare by
    /// eye.
    let wordsChecked: Bool

    var id: String { input.agentId }
}

// MARK: - Words

/// The words of private bridges, apart for the tests.
enum BridgeWords {
    /// Step 3's note.
    static let note = String(localized: "A private bridge lets your sandboxes reach services on your network, like a local model or a database, through Sentinel, with no open port and no credential on the machine it runs on. Pausing or revoking one asks nothing.")

    /// The toggle.
    static let share = String(localized: "Share local services with my sandboxes")

    /// What the bridge on this Mac is doing, from `status.json`, what
    /// `status` read of `targets.json`, and its LaunchAgent. A failure says
    /// what failed, never «Starting…».
    static func serving(_ local: LocalBridgeState?, agent: AgentState) -> String {
        let serve = local?.status?.serve
        switch agent {
        case .requiresApproval:
            return String(localized: "Allow Klav in System Settings › General › Login Items & Extensions to start the bridge.")
        case .notFound:
            return String(localized: "This copy of Klav has no bridge. Download Klav again from klav.dev.")
        case .notRegistered:
            // Klav takes the LaunchAgent off when the bridge stopped for good.
            switch serve?.state {
            case "revoked"?: return revoked
            case "conflict"?: return conflict
            default: return String(localized: "Not shared: sandboxes reach nothing on this Mac.")
            }
        case .enabled:
            break
        }
        guard let local, local.paired else { return String(localized: "Pairing this Mac’s bridge…") }
        if let error = local.status?.targets?.error {
            return String(localized: "Not serving: \(error)")
        }
        if local.targets.enabled.isEmpty { return String(localized: "Ready. Add a service for your sandboxes.") }
        switch serve?.state {
        case "attached"?: return String(localized: "Connected to Sentinel.")
        case "connecting"?: return String(localized: "Connecting to Sentinel…")
        case "waiting"?:
            if let why = serve?.lastError { return String(localized: "Waiting to connect to Sentinel again: \(why)") }
            return String(localized: "Waiting to connect to Sentinel again.")
        case "revoked"?: return revoked
        case "conflict"?: return conflict
        case "refused"?:
            return String(localized: "Not serving: \(serve?.lastError ?? String(localized: "its files were refused."))")
        default: return String(localized: "Starting…")
        }
    }

    static let revoked = String(localized: "Revoked: this bridge stopped for good.")
    static let conflict = String(localized: "Stopped: another copy of this bridge is connected.")

    /// A `targets.json` with no `targets.json.mac`.
    static let unsigned = String(localized: "This Mac’s targets.json isn’t signed, so the bridge serves none of it. The next service you add starts a new file with only what you confirm.")

    /// A `targets.json` this app can't read.
    static let unreadable = String(localized: "This Mac’s targets.json isn’t one Klav can read, so the bridge serves none of it. The next service you add starts a new file with only what you confirm.")

    /// klavd couldn't verify the file it replaced (`why`, in its words):
    /// the prompt, Touch ID or the password sheet, named every service.
    static func unverified(_ why: String) -> String {
        String(localized: "Klav couldn’t verify this Mac’s previous targets file (\(why)), so it named every service in the new one before signing.")
    }

    /// klavd couldn't verify the file on disk: nothing starts from it.
    static func unverifiedOnDisk(_ why: String) -> String {
        String(localized: "Klav couldn’t verify this Mac’s targets.json (\(why)), so the bridge serves none of it. The next service you add starts a new file with only what you confirm.")
    }

    /// klavd couldn't be asked to verify it.
    static func uncheckable(_ why: String) -> String {
        String(localized: "Klav couldn’t check this Mac’s targets.json (\(why)), so no change starts from it.")
    }

    /// klavd's prompt (a predicate after «klavd is trying to») as the
    /// password sheet's line: the same words, starting with a capital.
    static func sentence(_ prompt: String) -> String {
        prompt.prefix(1).uppercased() + prompt.dropFirst()
    }

    /// A service with a credential the proxy's grant already lists: the
    /// exact command that shares its credential, if none goes through it
    /// yet.
    static func alreadyListed(_ draft: LocalServiceDraft, bridge: String) -> String {
        String(localized: "Sentinel’s grant already lists \(draft.trimmedName), so only this Mac’s list changed. \(credentialNext(draft, bridge: bridge))")
    }

    /// Sentinel itself isn't approved yet (no grant): its words come first.
    static let notApproved = String(localized: "Sentinel hasn’t been approved yet. Approve it in Requests, then add the service.")

    /// A service with a credential under the name of one Sentinel already
    /// reaches without a credential (a model's endpoint).
    static func listedWithoutCredential(_ name: String) -> String {
        String(localized: "Sentinel already reaches \(name) through this bridge with no credential. A service goes with a credential or without one: name this one differently, or remove \(name) first.")
    }

    /// A service with a credential while Sentinel holds no profile.
    static func noProfileYet(_ draft: LocalServiceDraft, bridge: String) -> String {
        String(localized: "Sentinel holds no profile yet, so its grant can’t list \(draft.trimmedName) until a credential goes through it. \(credentialNext(draft, bridge: bridge))")
    }

    /// What Touch ID on a Mac does and doesn't stop (ADR 0058 §3.2,
    /// residual risk 161).
    static let sameUser = String(localized: "On a Mac, Touch ID or your password confirms every service the bridge may reach, but another program running as you could still change its files. For a bridge walled off from your user, run klav-bridge as a service on Linux.")

    /// One local service, in a line: what it speaks and where.
    static func target(_ target: BridgeTarget) -> String {
        let kind = target.kind == "pg" ? String(localized: "Postgres") : String(localized: "HTTP")
        return "\(kind) · \(target.addr)"
    }

    /// klavd's Touch ID reason, as the password sheet says it.
    static func pairReason(_ name: String) -> String {
        String(localized: "Pair the bridge “\(AgentText.line(name, max: 40))”")
    }

    static func signReason(_ target: BridgeTarget) -> String {
        String(localized: "Let this Mac’s bridge reach \(target.name) (\(target.addr))")
    }

    static func profileReason(_ name: String) -> String {
        String(localized: "Let your sandboxes use \(name)")
    }

    /// After a service that needs a credential: the command that shares
    /// one through it (`bridge`: the bridge's ID).
    static func credentialNext(_ draft: LocalServiceDraft, bridge: String) -> String {
        let target = "\(bridge)/\(draft.trimmedName)"
        if draft.kind == "pg" {
            return String(localized: "Sandboxes can reach \(draft.trimmedName) once you share its database credential: klav proxy grant ITEM --preset postgres --bridge \(target) --pg-database DATABASE")
        }
        let tls = draft.tls == .pinned
            ? "pinned-spki:\(draft.pin.trimmingCharacters(in: .whitespaces).lowercased()):\(draft.sni.trimmingCharacters(in: .whitespaces))"
            : "verify:\(draft.sni.trimmingCharacters(in: .whitespaces))"
        return String(localized: "Sandboxes can reach \(draft.trimmedName) once you share its credential: klav proxy grant ITEM --bridge \(target) --bridge-tls \(tls)")
    }
}

// MARK: - The model

extension MacModel {
    /// The account's bridges, read again.
    func loadBridges() async {
        guard phase == .unlocked else { return }
        do {
            bridgeList = try await run { try $0.bridges() }
            bridgeProblem = nil
        } catch {
            bridgeProblem = describe(error)
        }
    }

    /// This Mac's bridge, from its files and `klav-bridge status` (never
    /// klavd). Not with helpers that aren't Klav's, nor on the sample
    /// vault's real home.
    func loadLocalBridge(_ installer: Installer) async {
        let tools = BridgeTools(installer)
        guard tools.available, installer.helpersUntrusted == nil,
              installer.system.refusal(for: installer.paths) == nil else {
            localBridge = nil
            return
        }
        do {
            let read = try await Task.detached(priority: .userInitiated) { try tools.read() }.value
            let local = await verifyOnDisk(read)
            localBridge = local
            await stopIfStoppedForGood(local, installer)
        } catch {
            localBridgeProblem = describe(error)
        }
    }

    /// `local` with klavd's word on its `targets.json` (`bridge_targets_check`,
    /// which asks and signs nothing): a file klavd can't verify, or can't be
    /// asked about, is never what a change starts from, nor shown as this
    /// Mac's services. Only while unlocked: nothing changes while locked.
    func verifyOnDisk(_ local: LocalBridgeState) async -> LocalBridgeState {
        guard phase == .unlocked, let json = local.diskJson else { return local }
        var checked = local
        do {
            let answer = try await run { try $0.checkBridgeTargets(targetsJson: json) }
            // Kept only when klavd verified the very file: not when it
            // found none where it looks, nor one it couldn't verify.
            if answer.before == .verified { return local }
            checked.targetsIssue = BridgeWords.unverifiedOnDisk(
                answer.unverified ?? String(localized: "klavd found no targets.json where it looks"))
        } catch {
            checked.targetsIssue = BridgeWords.uncheckable(describe(error))
        }
        checked.targets = BridgeTargetsFile()
        checked.diskJson = nil
        return checked
    }

    /// Takes the LaunchAgent off once this Mac's bridge stopped for good:
    /// the account revoked it (or denied it), or `serve` recorded
    /// `revoked` or `conflict` since the app last started it (an older
    /// `status.json` says nothing about the run that followed). Turning
    /// «Share…» on again makes a new bridge or starts it.
    func stopIfStoppedForGood(_ local: LocalBridgeState, _ installer: Installer) async {
        guard installer.bridgeAgent == .enabled, let id = local.bridgeId else { return }
        let account = bridgeList?.bridges.first { $0.id == id }.map { $0.state == .revoked || $0.state == .denied } ?? false
        var recorded = false
        if let serve = local.status?.serve, serve.state == "revoked" || serve.state == "conflict" {
            let since = Date(timeIntervalSince1970: TimeInterval(serve.sinceMs) / 1000)
            recorded = installer.bridgeStartedAt.map { since > $0 } ?? true
        }
        if account || recorded { await installer.stopBridge() }
    }

    /// Whether `bridge` is this Mac's own.
    func isLocal(_ bridge: BridgeInfo) -> Bool { localBridge?.bridgeId == bridge.id }

    /// «Pause»: at once, nothing asked (ADR 0058 §3.3): the proxy cuts it
    /// within 35 seconds.
    func pauseBridge(_ bridge: BridgeInfo) async throws {
        try await pauseAgents(agentId: bridge.id, minutes: nil)
    }

    /// «Resume»: Touch ID, as resuming any agent.
    func resumeBridge(_ bridge: BridgeInfo) async throws {
        try await resumeAgents(agentId: bridge.id)
    }

    /// «Revoke…»: at once, nothing asked; the proxy's grant loses it too.
    /// This Mac's own bridge also loses its LaunchAgent: it would only be
    /// refused.
    func revokeBridge(_ bridge: BridgeInfo, _ installer: Installer? = nil) async throws {
        let id = bridge.id, name = bridge.name
        let local = isLocal(bridge)
        let report = try await run { try $0.revokeBridge(bridgeId: id) }
        if local, let installer { await installer.stopBridge() }
        show(Toast(text: BridgeListWords.revoked(report, name: name), seconds: 6))
        changed()
    }

    // MARK: Sharing this Mac's services

    /// «Share local services with my sandboxes», turned on: the bridge
    /// made when there is none (or a new one after the account revoked
    /// it), then its pairing sheet; an already paired bridge only starts.
    func shareLocalServices(_ installer: Installer) async {
        localBridgeBusy = true
        localBridgeProblem = nil
        defer { localBridgeBusy = false }
        let tools = BridgeTools(installer)
        let helpers = ClientTools(installer)
        do {
            let verdict = try await Task.detached { try helpers.checkSignature() }.value
            let list = try await run { try $0.bridges() }
            bridgeList = list
            guard list.privateBridges != nil else {
                throw SetupError.failed(String(localized: "Your Klav server is older than private bridges. Update it first."))
            }
            guard list.proxyId != nil else {
                throw SetupError.failed(String(localized: "Set up Sentinel first (step 1): the bridge attaches to it."))
            }
            var local = try await Task.detached { try tools.read() }.value
            let mine = list.bridges.first { $0.id == local.bridgeId }
            let gone = mine.map { $0.state == .revoked || $0.state == .denied } ?? false
            if local.status == nil || gone {
                let mac = await Task.detached { Host.current().localizedName ?? "Mac" }.value
                let name = Self.bridgeName(mac)
                _ = try await Task.detached { try tools.initialize(name: name, force: gone) }.value
                local = try await Task.detached { try tools.read() }.value
            }
            localBridge = local
            guard let status = local.status else { return }
            if status.paired {
                await installer.startBridge()
                changed()
                return
            }
            let words = status.words.joined(separator: " ")
            let input = BridgePairInput(agentId: status.bridgeAgentId, name: status.name,
                                        publicIdentity: status.publicIdentity, words: words)
            let preview = try await run { try $0.bridgePairPreview(input: input) }
            pairingLocalBridge = LocalBridgePairing(input: input, preview: preview,
                                                    wordsChecked: verdict == .trusted && preview.pairingWords == words)
        } catch {
            localBridgeProblem = describe(error)
        }
    }

    /// A bridge's name from this Mac's: 1–64 characters, no control
    /// character, nothing around it (`klav-bridge init`).
    nonisolated static func bridgeName(_ mac: String) -> String {
        let clean = String(String.UnicodeScalarView(mac.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let short = String(clean.prefix(64)).trimmingCharacters(in: .whitespaces)
        return short.isEmpty ? "Mac" : short
    }

    /// The sheet's «Pair»: Touch ID in klavd (or the master password over
    /// the window), then the descriptor saved (`0600`) and the LaunchAgent
    /// started.
    func pairLocalBridge(_ pairing: LocalBridgePairing, everyDeviceUpdated: Bool, _ installer: Installer) async {
        pairingLocalBridge = nil
        localBridgeBusy = true
        localBridgeProblem = nil
        let tools = BridgeTools(installer)
        let input = pairing.input
        do {
            let result = try await presenceResult(BridgeWords.pairReason(input.name)) { engine, password in
                try engine.pairBridgeWithPassword(input: input, everyDeviceUpdated: everyDeviceUpdated, password: password)
            }
            let descriptor = result.descriptor.descriptor
            try await Task.detached { try tools.pair(descriptor: descriptor) }.value
            await installer.startBridge()
            show(Toast(text: String(localized: "This Mac’s bridge is paired. Add a service for your sandboxes.")))
        } catch is CancellationError {
            // The password sheet closed: nothing was signed.
        } catch {
            localBridgeProblem = describe(error)
        }
        await loadLocalBridge(installer)
        localBridgeBusy = false
        changed()
    }

    /// «Share local services…», turned off: the LaunchAgent goes, so the
    /// bridge stops. Nothing is revoked and nothing asks.
    func stopSharingLocalServices(_ installer: Installer) async {
        localBridgeProblem = nil
        await installer.stopBridge()
        changed()
    }

    /// «Add»'s check, while its sheet is open and again before anything is
    /// signed: what adding `draft` would sign in the proxy's grant. Refused
    /// while Sentinel has no grant yet; the preview says whether every
    /// device and proxy must be updated first.
    func checkLocalService(_ draft: LocalServiceDraft) async -> LocalServiceCheck {
        guard let bridgeId = localBridge?.bridgeId else {
            return .refused(String(localized: "Pair this Mac’s bridge first."))
        }
        let change = draft.change(bridgeId: bridgeId)
        do {
            // A service with a credential: whether the grant changes at
            // all, as a state (never an error's words).
            if !draft.authNone {
                let name = draft.trimmedName
                let state = try await run { try $0.bridgeExposeCheck(bridgeId: bridgeId, targets: [name]) }
                switch state {
                case .widens:
                    break
                case .alreadyListed, .noProfileYet:
                    return .localOnly(state)
                case .noGrantYet:
                    return .refused(BridgeWords.notApproved)
                case .listedWithoutCredential:
                    return .refused(BridgeWords.listedWithoutCredential(name))
                }
            }
            let preview = try await run { try $0.bridgeChangePreview(change: change) }
            if preview.first {
                return .refused(BridgeWords.notApproved)
            }
            return .ready(preview)
        } catch {
            return .refused(describe(error))
        }
    }

    /// «Add»: the proxy's grant checked first (nothing is signed or written
    /// if it would refuse, or while every device must be updated and the
    /// person hasn't said so), then the service in this Mac's
    /// `targets.json` (klavd asks for Touch ID naming it and its address,
    /// and signs the file), then in the proxy's grant (Touch ID again: a
    /// profile without a credential, or the target alone for a credential
    /// shared afterwards), then the bridge started again so it serves it.
    func addLocalService(_ draft: LocalServiceDraft, everyDeviceUpdated: Bool, _ installer: Installer) async {
        addingLocalService = nil
        localBridgeNote = nil
        localBridgeProblem = nil
        guard let local = localBridge, local.paired, let bridgeId = local.bridgeId else { return }
        localBridgeBusy = true
        let checked = await checkLocalService(draft)
        localBridgeBusy = false
        let preview: BridgeChangePreviewInfo
        switch checked {
        case .ready(let shown):
            preview = shown
        case .localOnly(let state):
            // Only this Mac's file: signed (Touch ID once), written, and
            // the bridge started again; the grant is left as it is.
            var file = local.targets
            let target = draft.target
            file.upsert(target)
            guard await changeTargets(file, reason: BridgeWords.signReason(target), installer) else { return }
            let note = state == .alreadyListed
                ? BridgeWords.alreadyListed(draft, bridge: bridgeId)
                : BridgeWords.noProfileYet(draft, bridge: bridgeId)
            localBridgeNote = [localBridgeNote, note].compactMap { $0 }.joined(separator: "\n\n")
            await loadBridges()
            changed()
            return
        case .refused(let why):
            localBridgeProblem = why
            return
        case .checking:
            return
        }
        if preview.needsEveryDeviceUpdated && !everyDeviceUpdated {
            localBridgeProblem = String(localized: "Confirm that every device and proxy is updated, then add the service.")
            return
        }
        var file = local.targets
        let target = draft.target
        file.upsert(target)
        guard await changeTargets(file, reason: BridgeWords.signReason(target), installer) else { return }
        localBridgeBusy = true
        defer { localBridgeBusy = false }
        do {
            let change = draft.change(bridgeId: bridgeId)
            let base = preview.baseVersion
            let result = try await presenceResult(BridgeWords.profileReason(draft.trimmedName)) { engine, password in
                try engine.applyBridgeChangeWithPassword(change: change, baseVersion: base,
                                                         everyDeviceUpdated: everyDeviceUpdated,
                                                         shownWords: nil, password: password)
            }
            if let failed = result.failed { throw SetupError.failed(failed) }
            if draft.authNone {
                show(Toast(text: String(localized: "Sandboxes can use \(draft.trimmedName) through this Mac’s bridge.")))
            } else {
                let next = BridgeWords.credentialNext(draft, bridge: bridgeId)
                localBridgeNote = [localBridgeNote, next].compactMap { $0 }.joined(separator: "\n\n")
            }
        } catch is CancellationError {
            localBridgeProblem = String(localized: "This Mac lists \(draft.trimmedName), but sandboxes can’t use it until you add it to Sentinel: remove it and add it again.")
        } catch {
            localBridgeProblem = String(localized: "This Mac lists \(draft.trimmedName), but sandboxes can’t use it yet: \(describe(error))")
        }
        await loadBridges()
        changed()
    }

    /// Turns a service on (asks for Touch ID) or off (asks nothing: klavd
    /// sees the file only takes away from the one it signed). Only this
    /// Mac's file: the proxy's grant keeps it, and the bridge simply
    /// doesn't serve it while it is off.
    func setLocalService(_ target: BridgeTarget, enabled: Bool, _ installer: Installer) async {
        guard let local = localBridge else { return }
        var file = local.targets
        var turned = target
        turned.enabled = enabled
        file.upsert(turned)
        await changeTargets(file, reason: BridgeWords.signReason(target), installer)
        changed()
    }

    /// «Remove»: out of this Mac's file and out of the proxy's grant with
    /// the profiles through it. Nothing asks.
    func removeLocalService(_ target: BridgeTarget, _ installer: Installer) async {
        guard let local = localBridge, let bridgeId = local.bridgeId else { return }
        var file = local.targets
        file.remove(target.name)
        guard await changeTargets(file, reason: BridgeWords.signReason(target), installer) else { return }
        let granted = bridgeList?.bridges.first { $0.id == bridgeId }?.targets.contains(target.name) ?? false
        if granted {
            do {
                let change = BridgeChangeInput.unexpose(bridgeId: bridgeId, targets: [target.name])
                let preview = try await run { try $0.bridgeChangePreview(change: change) }
                let base = preview.baseVersion
                _ = try await run {
                    try $0.applyBridgeChangeWithPassword(change: change, baseVersion: base, everyDeviceUpdated: false,
                                                         shownWords: nil, password: nil)
                }
            } catch {
                localBridgeProblem = String(localized: "Removed from this Mac, but the proxy’s grant still lists it: \(describe(error))")
            }
        }
        await loadBridges()
        changed()
    }

    /// Signs `file` (klavd decides whether it asks: it reads the file on
    /// disk it replaces and verifies it itself, and never asks when `file`
    /// only takes away from it), writes it and its MAC, and starts the
    /// bridge again. Whether it was written.
    @discardableResult
    func changeTargets(_ file: BridgeTargetsFile, reason: String, _ installer: Installer) async -> Bool {
        localBridgeBusy = true
        localBridgeProblem = nil
        defer { localBridgeBusy = false }
        let tools = BridgeTools(installer)
        var written = false
        do {
            let data = try file.bytes()
            let json = String(decoding: data, as: UTF8.self)
            // What klavd will ask, in its words: the password sheet (a Mac
            // without Touch ID) names exactly the services Touch ID would.
            let check = try await run { try $0.checkBridgeTargets(targetsJson: json) }
            let shown = check.prompt.map(BridgeWords.sentence) ?? reason
            let signed = try await presenceResult(shown) { engine, password in
                try engine.signBridgeTargetsWithPassword(targetsJson: json, password: password)
            }
            try await Task.detached { try tools.write(targets: data, mac: signed.mac) }.value
            written = true
            if let why = signed.unverified { localBridgeNote = BridgeWords.unverified(why) }
            await installer.startBridge()
        } catch is CancellationError {
            // The password sheet closed: nothing was signed or written.
        } catch {
            localBridgeProblem = describe(error)
        }
        await loadLocalBridge(installer)
        return written
    }
}

// MARK: - Step 3 of Setup

/// Sentinel › Setup, step 3: this Mac's services, then every bridge of the
/// account. Names, targets and states only; an address shows only for
/// this Mac's own services, never from the account.
struct BridgesBlock: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel("3. Private bridges")
            Text(verbatim: BridgeWords.note)
                .font(.ui(12.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            LocalServicesCard().padding(.top, 4)
            if let problem = model.bridgeProblem {
                Notice(text: problem).padding(.top, 4)
            }
            let bridges = model.bridgeList?.bridges ?? []
            if !bridges.isEmpty {
                FieldBlock {
                    ForEach(Array(bridges.enumerated()), id: \.element.id) { index, bridge in
                        if index > 0 { Rule() }
                        BridgeRow(bridge: bridge)
                    }
                }
                .padding(.top, 12)
            }
            if let warnings = model.bridgeList?.warnings, !warnings.isEmpty {
                ForEach(warnings, id: \.self) { Notice(text: $0, tone: .info) }
            }
        }
        .padding(.top, 28)
        .task(id: model.generation) {
            await model.loadBridges()
            await model.loadLocalBridge(installer)
        }
        .sheet(item: $model.pairingLocalBridge) { pairing in
            PairLocalBridgeSheet(pairing: pairing)
                .environmentObject(model)
                .environmentObject(installer)
        }
        .sheet(item: $model.addingLocalService) { preset in
            AddLocalServiceSheet(preset: preset)
                .environmentObject(model)
                .environmentObject(installer)
        }
    }
}

/// «Share local services with my sandboxes»: the toggle, what the bridge
/// is doing, this Mac's services with «Turn off»/«Turn on» and «Remove»,
/// and the presets that add one.
private struct LocalServicesCard: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer

    private var sharing: Bool { installer.bridgeAgent == .enabled || installer.bridgeAgent == .requiresApproval }
    private var busy: Bool { model.localBridgeBusy || installer.busy == .bridge }

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            IconView(icon: .plug, size: 16)
                .foregroundStyle(Palette.tinta)
                .frame(width: 28, height: 28)
                .overlay(Rectangle().strokeBorder(Palette.linea, lineWidth: 1))
            VStack(alignment: .leading, spacing: 8) {
                Toggle(isOn: Binding(get: { sharing }, set: { on in Task { await flip(on) } })) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(verbatim: BridgeWords.share)
                            .font(.ui(15, .semibold)).foregroundStyle(Palette.tinta)
                        Text(verbatim: BridgeWords.serving(model.localBridge, agent: installer.bridgeAgent))
                            .font(.ui(12.5)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .toggleStyle(SquareToggleStyle())
                .disabled(busy || installer.helpersMissing || installer.helpersUntrusted != nil)
                .accessibilityIdentifier("bridge-share")
                if busy {
                    ProgressView().controlSize(.small)
                }
                if let problem = model.localBridgeProblem ?? installer.problems[.bridge] {
                    Notice(text: problem)
                }
                if let note = model.localBridgeNote {
                    Notice(text: note, tone: .info).textSelection(.enabled)
                }
                if sharing, let local = model.localBridge, local.paired {
                    if let issue = local.targetsIssue {
                        Notice(text: issue)
                    }
                    services(local)
                    presets
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(16)
        .overlay(Rectangle().strokeBorder(sharing ? Palette.cobalto : Palette.linea, lineWidth: 1))
        // While it is shared, what the bridge is doing (`status.json`), read
        // again now and then: a local process, no klavd.
        .task(id: sharing) {
            while sharing && !Task.isCancelled {
                try? await Task.sleep(for: .seconds(10))
                if !model.localBridgeBusy { await model.loadLocalBridge(installer) }
            }
        }
    }

    @ViewBuilder
    private func services(_ local: LocalBridgeState) -> some View {
        if !local.targets.targets.isEmpty {
            FieldBlock {
                ForEach(Array(local.targets.targets.enumerated()), id: \.element.id) { index, target in
                    if index > 0 { Rule() }
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: target.name).font(.mono(12.5)).foregroundStyle(Palette.tinta)
                            Text(verbatim: BridgeWords.target(target))
                                .font(.ui(12)).foregroundStyle(Palette.gris)
                        }
                        Spacer(minLength: 8)
                        if !target.enabled { Tag(text: String(localized: "Off"), color: Palette.gris) }
                        SmallAction(title: target.enabled ? "Turn off" : "Turn on",
                                    label: target.enabled ? String(localized: "Turn off \(target.name)")
                                                          : String(localized: "Turn on \(target.name)"),
                                    disabled: busy) {
                            Task { await model.setLocalService(target, enabled: !target.enabled, installer) }
                        }
                        .fixedSize()
                        SmallAction(title: "Remove", label: String(localized: "Remove \(target.name)"),
                                    destructive: true, disabled: busy) {
                            Task { await model.removeLocalService(target, installer) }
                        }
                        .fixedSize()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                }
            }
            .padding(.top, 4)
        }
    }

    private var presets: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Add a service").font(.ui(12)).foregroundStyle(Palette.gris)
            HStack(spacing: 8) {
                ForEach(LocalServicePreset.allCases) { preset in
                    SmallAction(title: preset.key,
                                label: String(localized: "Add \(preset.title)"), disabled: busy) {
                        model.addingLocalService = preset
                    }
                    .fixedSize()
                }
            }
            Text("Adding a service asks for Touch ID, or your master password on a Mac without it, twice: once for this Mac’s list, naming every service it changes and its address, then once for Sentinel’s grant. Turning one on asks once; turning one off or removing it asks nothing.")
                .font(.ui(11.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
            Text(verbatim: BridgeWords.sameUser)
                .font(.ui(11.5)).foregroundStyle(Palette.gris)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, 6)
    }

    private func flip(_ on: Bool) async {
        if on {
            await model.shareLocalServices(installer)
        } else {
            await model.stopSharingLocalServices(installer)
        }
    }
}

/// One bridge of the account: its name (and «This Mac»), its state, its
/// proxy and the services its grant lists; «Pause» or «Resume» and
/// «Revoke…».
private struct BridgeRow: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer
    let bridge: BridgeInfo
    @State private var confirmingRevoke = false
    @State private var busy = false
    @State private var problem: String?

    private var stateColor: Color {
        switch bridge.state {
        case .active: return Palette.cobalto
        case .paused: return Palette.cobalto
        case .revoked, .denied: return Palette.rojo
        case .pending: return Palette.gris
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(verbatim: AgentText.line(bridge.name, max: 40))
                    .font(.ui(13, .medium)).foregroundStyle(Palette.tinta).lineLimit(1)
                Text(verbatim: AgentText.idPrefix(bridge.id))
                    .font(.mono(11)).foregroundStyle(Palette.gris)
                if model.isLocal(bridge) {
                    Tag(text: LocalProxyWords.onThisMac, color: Palette.tinta)
                }
                Tag(text: BridgeListWords.state(bridge.state), color: stateColor)
                Spacer(minLength: 8)
                actions
            }
            Text(verbatim: BridgeListWords.proxy(bridge))
                .font(.ui(12)).foregroundStyle(Palette.gris)
            Text(verbatim: BridgeListWords.targets(bridge))
                .font(.mono(11)).foregroundStyle(bridge.targets.isEmpty ? Palette.gris : Palette.tinta)
                .lineLimit(2)
            if let problem { Notice(text: problem) }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .confirmationDialog(BridgeListWords.revokeTitle(bridge.name), isPresented: $confirmingRevoke,
                            titleVisibility: .visible) {
            Button("Revoke", role: .destructive) { Task { await act { try await model.revokeBridge(bridge, installer) } } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: BridgeListWords.revokeMessage)
        }
    }

    @ViewBuilder
    private var actions: some View {
        switch bridge.state {
        case .active:
            SmallAction(title: "Pause", label: String(localized: "Pause \(AgentText.line(bridge.name, max: 40))"),
                        disabled: busy) {
                Task { await act { try await model.pauseBridge(bridge) } }
            }
            .fixedSize()
        case .paused:
            SmallAction(title: "Resume", label: String(localized: "Resume \(AgentText.line(bridge.name, max: 40))"),
                        disabled: busy) {
                Task { await act { try await model.resumeBridge(bridge) } }
            }
            .fixedSize()
        case .pending, .revoked, .denied:
            EmptyView()
        }
        if bridge.state != .revoked && bridge.state != .denied {
            SmallAction(title: "Revoke…", label: String(localized: "Revoke \(AgentText.line(bridge.name, max: 40))"),
                        destructive: true, disabled: busy) {
                confirmingRevoke = true
            }
            .fixedSize()
        }
    }

    private func act(_ body: () async throws -> Void) async {
        busy = true
        problem = nil
        do { try await body() } catch { problem = describe(error) }
        busy = false
    }
}

// MARK: - Sheets

/// Pairing this Mac's bridge: its name and words, the proxy it attaches
/// to, and what pairing turns on. «Pair» closes it and asks for Touch ID.
struct PairLocalBridgeSheet: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer
    @Environment(\.dismiss) private var dismiss
    let pairing: LocalBridgePairing
    @State private var wordsMatch = false
    @State private var everyDeviceUpdated = false

    private var preview: BridgePairPreviewInfo { pairing.preview }

    private var canPair: Bool {
        (pairing.wordsChecked || wordsMatch) && (!preview.needsEveryDeviceUpdated || everyDeviceUpdated)
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Title("Pair this Mac’s bridge", size: 22)
                    Text("Sentinel lets it attach and your sandboxes reach the services you add here. It holds no credential and no key of your vault.")
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 4)
                    SectionLabel("Bridge").padding(.top, 20).padding(.bottom, 8)
                    FieldBlock {
                        row(String(localized: "Name"), AgentText.line(preview.name, max: 64))
                        Rule()
                        row(String(localized: "Sentinel"), AgentText.line(preview.proxy, max: 64))
                        Rule()
                        row(String(localized: "Address"), preview.proxyUrl)
                    }
                    SectionLabel("Its words").padding(.top, 20).padding(.bottom, 8)
                    Text(verbatim: preview.pairingWords)
                        .font(.mono(14)).foregroundStyle(Palette.tinta)
                        .textSelection(.enabled)
                        .padding(.horizontal, 14).padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Palette.niebla)
                        .crossCorners()
                    if pairing.wordsChecked {
                        Text("Klav made this bridge on this Mac a moment ago and checked these words against its key.")
                            .font(.ui(12)).foregroundStyle(Palette.gris)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.top, 8)
                    } else {
                        Toggle(isOn: $wordsMatch) {
                            Text(verbatim: String(localized: "They’re the words klav-bridge init showed: \(pairing.input.words)"))
                                .font(.ui(13)).foregroundStyle(Palette.tinta)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .toggleStyle(SquareToggleStyle())
                        .padding(.top, 10)
                    }
                    if preview.turnsPrivateBridgesOn {
                        Text("Pairing turns private bridges on for your account. They can’t be turned off.")
                            .font(.ui(12.5)).foregroundStyle(Palette.tinta)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.top, 16)
                    }
                    if preview.needsEveryDeviceUpdated {
                        Toggle(isOn: $everyDeviceUpdated) {
                            Text("Every device and klav-proxy of my account runs an updated Klav")
                                .font(.ui(13)).foregroundStyle(Palette.tinta)
                        }
                        .toggleStyle(SquareToggleStyle())
                        .padding(.top, 10)
                    }
                    ForEach(preview.warnings, id: \.self) { warning in
                        Notice(text: warning, tone: .info).padding(.top, 10)
                    }
                }
                .padding(28)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack(spacing: 10) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Button("Pair") {
                    let updated = everyDeviceUpdated
                    dismiss()
                    Task { await model.pairLocalBridge(pairing, everyDeviceUpdated: updated, installer) }
                }
                .buttonStyle(PrimaryButtonStyle(compact: true))
                .keyboardShortcut(.defaultAction)
                .disabled(!canPair)
                .fixedSize()
            }
            .padding(.horizontal, 20)
            .frame(height: 64)
            .overlay(alignment: .top) { Rule() }
        }
        .frame(width: 520, height: 560)
        .background(Palette.papel)
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(verbatim: label).font(.ui(12)).foregroundStyle(Palette.gris).frame(width: 90, alignment: .leading)
            Text(verbatim: value).font(.ui(13)).foregroundStyle(Palette.tinta)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }
}

/// «Add a service…»: a preset's fields, filled, or Custom's, and what the
/// proxy's grant says of it (checked as the fields change): refused while
/// Sentinel has no grant, and «Every device and proxy is updated» to tick
/// when the change needs it. «Add» closes it, then Touch ID names the
/// service and its address.
struct AddLocalServiceSheet: View {
    @EnvironmentObject private var model: MacModel
    @EnvironmentObject private var installer: Installer
    @Environment(\.dismiss) private var dismiss
    @State private var draft: LocalServiceDraft
    @State private var check = LocalServiceCheck.checking
    @State private var everyDeviceUpdated = false
    @FocusState private var focus: String?

    init(preset: LocalServicePreset) {
        _draft = State(initialValue: LocalServiceDraft(preset))
    }

    private var listed: [String] { model.localBridge?.targets.targets.map(\.name) ?? [] }

    /// The profile's segment of the local URL, while it has no name yet.
    private var urlName: String { draft.trimmedName.isEmpty ? "name" : draft.trimmedName }

    private var problem: String? { draft.problem(listed: listed) }

    /// «Add» once the fields are right, the grant takes the change, and the
    /// person said every device is updated when it must be.
    private var canAdd: Bool {
        guard problem == nil else { return false }
        switch check {
        case .ready(let preview): return !preview.needsEveryDeviceUpdated || everyDeviceUpdated
        case .localOnly: return true
        case .checking, .refused: return false
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Title(String(localized: "Share \(draft.preset.title)"), size: 22)
                    Text(verbatim: draft.preset.note)
                        .font(.ui(13)).foregroundStyle(Palette.gris)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 4)
                    labelled("Name") { input($draft.name, key: "name", prompt: "ollama") }
                        .padding(.top, 20)
                    if draft.authNone {
                        Text("Sandboxes call it at http://127.0.0.1:8790/\(urlName)/…")
                            .font(.ui(11.5)).foregroundStyle(Palette.gris)
                            .padding(.top, 4)
                    }
                    if draft.preset == .custom {
                        labelled("Speaks") {
                            Picker("", selection: Binding(get: { draft.kind }, set: { draft.setKind($0) })) {
                                Text("HTTP").tag("http")
                                Text("Postgres").tag("pg")
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                        }
                        .padding(.top, 14)
                    }
                    labelled("Address on this Mac or your network") {
                        input($draft.address, key: "address", prompt: "127.0.0.1:8080")
                    }
                    .padding(.top, 14)
                    if draft.preset == .custom && draft.kind == "http" {
                        Toggle(isOn: $draft.credential) {
                            Text("It needs a credential from my vault")
                                .font(.ui(13)).foregroundStyle(Palette.tinta)
                        }
                        .toggleStyle(SquareToggleStyle())
                        .padding(.top, 14)
                    }
                    if draft.preset == .custom {
                        labelled("Sentinel checks its TLS") {
                            Picker("", selection: $draft.tls) {
                                ForEach(BridgeTlsChoice.allCases) { Text($0.title).tag($0) }
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                        }
                        .padding(.top, 14)
                        if draft.tls != .none {
                            labelled("Certificate’s host") { input($draft.sni, key: "sni", prompt: "api.home.lan") }
                                .padding(.top, 10)
                        }
                        if draft.tls == .pinned {
                            labelled("SHA-256 of its public key") { input($draft.pin, key: "pin", prompt: String(localized: "64 hex digits")) }
                                .padding(.top, 10)
                        }
                    }
                    if draft.authNone {
                        SectionLabel("What sandboxes may do").padding(.top, 20).padding(.bottom, 8)
                        Flow(spacing: 8) {
                            ForEach(LocalServiceDraft.methodNames, id: \.self) { method in
                                Chip(text: method, on: draft.methods.contains(method)) { toggle(method) }
                            }
                        }
                        labelled("Paths") { input($draft.paths, key: "paths", prompt: "/v1") }
                            .padding(.top, 10)
                    }
                    if let problem, !draft.trimmedName.isEmpty || draft.preset != .custom {
                        Notice(text: problem, tone: .info).padding(.top, 16)
                    } else if problem == nil {
                        grant.padding(.top, 16)
                    }
                }
                .padding(28)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack(spacing: 10) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(SecondaryButtonStyle(compact: true))
                    .keyboardShortcut(.cancelAction)
                    .fixedSize()
                Button("Add") {
                    let draft = draft, updated = everyDeviceUpdated
                    dismiss()
                    Task { await model.addLocalService(draft, everyDeviceUpdated: updated, installer) }
                }
                .buttonStyle(PrimaryButtonStyle(compact: true))
                .keyboardShortcut(.defaultAction)
                .disabled(!canAdd)
                .fixedSize()
            }
            .padding(.horizontal, 20)
            .frame(height: 64)
            .overlay(alignment: .top) { Rule() }
        }
        .frame(width: 500, height: 600)
        .background(Palette.papel)
        // The grant's answer for these fields, a moment after they settle.
        .task(id: draft) {
            check = .checking
            guard draft.problem(listed: listed) == nil else { return }
            try? await Task.sleep(for: .milliseconds(300))
            guard !Task.isCancelled else { return }
            let answer = await model.checkLocalService(draft)
            if !Task.isCancelled { check = answer }
        }
    }

    /// What the proxy's grant says of the change: checking, refused (why),
    /// or the confirmation it needs before «Add».
    @ViewBuilder
    private var grant: some View {
        switch check {
        case .checking:
            ProgressView().controlSize(.small)
        case .refused(let why):
            Notice(text: why)
        case .localOnly(let state):
            Notice(text: state == .alreadyListed
                   ? String(localized: "Sentinel’s grant already lists this service: adding it asks for Touch ID or your master password once, for this Mac’s list.")
                   : String(localized: "Sentinel holds no profile yet: adding it asks for Touch ID or your master password once, for this Mac’s list, then shows the command that shares its first credential."),
                   tone: .info)
        case .ready(let preview):
            if preview.needsEveryDeviceUpdated {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Sentinel’s grant changes to a format older Klav apps and proxies can’t read.")
                        .font(.ui(12.5)).foregroundStyle(Palette.tinta)
                        .fixedSize(horizontal: false, vertical: true)
                    Toggle(isOn: $everyDeviceUpdated) {
                        Text("Every device and proxy is updated")
                            .font(.ui(13)).foregroundStyle(Palette.tinta)
                    }
                    .toggleStyle(SquareToggleStyle())
                    .accessibilityIdentifier("bridge-every-device-updated")
                }
            }
            ForEach(preview.warnings, id: \.self) { Notice(text: $0, tone: .info) }
        }
    }

    private func toggle(_ method: String) {
        if let index = draft.methods.firstIndex(of: method) {
            draft.methods.remove(at: index)
        } else {
            draft.methods.append(method)
        }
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
    }
}
