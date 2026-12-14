import XCTest
@testable import Klav

/// «Add MCP server…» without the sheet (ADR 0049 §2.2): the URL split as
/// `--mcp-url` splits it, the profile's name from the host, the tool rules
/// and the spec. klavd checks the spec again; these pin what the draft says
/// before it asks.
final class McpServerDraftTests: XCTestCase {
    private func url(_ text: String) -> McpServerUrl? { try? McpServerUrl.parse(text).get() }

    private func problem(_ text: String) -> McpServerUrl.Problem? {
        if case .failure(let why) = McpServerUrl.parse(text) { return why }
        return nil
    }

    /// A draft with an API key chosen and Zenith's URL.
    private func zenith() -> McpServerDraft {
        var draft = McpServerDraft()
        draft.itemId = "i-zenith"
        draft.url = "https://zenith.decodelabs.ai/mcp"
        draft.urlChanged(taken: [])
        return draft
    }

    // MARK: The URL

    func testTheUrlSplitsAsTheCLIDoes() throws {
        let zenith = try XCTUnwrap(url("https://zenith.decodelabs.ai/mcp"))
        XCTAssertEqual(zenith.upstream, "https://zenith.decodelabs.ai")
        XCTAssertEqual(zenith.endpoint, "/mcp")
        XCTAssertEqual(zenith.host, "zenith.decodelabs.ai")
        XCTAssertNil(zenith.port)
        XCTAssertEqual(zenith.localUrl(profile: "zenith"), "http://127.0.0.1:8790/zenith/mcp")
        // Spaces around it, an upper-case host or scheme, a port, a deeper path.
        let other = try XCTUnwrap(url("  HTTPS://MCP.Example.com:8443/v1/mcp/ "))
        XCTAssertEqual(other.upstream, "https://mcp.example.com:8443")
        XCTAssertEqual(other.endpoint, "/v1/mcp/")
        XCTAssertEqual(other.port, 8443)
    }

    func testOnlyHttpsWithAHostAndAnEndpoint() {
        XCTAssertEqual(problem("http://zenith.decodelabs.ai/mcp"), .notHttps)
        XCTAssertEqual(problem("zenith.decodelabs.ai/mcp"), .notHttps)
        XCTAssertEqual(problem("https://zenith.decodelabs.ai"), .noPath)
        XCTAssertEqual(problem("https://zenith.decodelabs.ai/"), .noPath)
        XCTAssertEqual(problem("https:///mcp"), .noHost)
        XCTAssertEqual(problem("https://user:pw@zenith.decodelabs.ai/mcp"), .credentials)
        XCTAssertEqual(problem("https://zenith.decodelabs.ai/mcp?key=1"), .query)
        XCTAssertEqual(problem("https://zenith.decodelabs.ai/mcp#tools"), .query)
        XCTAssertEqual(problem("https://zénith.decodelabs.ai/mcp"), .notAscii)
        XCTAssertEqual(problem("https://10.0.0.1/mcp"), .badHost)
        XCTAssertEqual(problem("https://localhost/mcp"), .badHost)
        XCTAssertEqual(problem("https://-bad.example.com/mcp"), .badHost)
        XCTAssertEqual(problem("https://under_score.example.com/mcp"), .badHost)
        XCTAssertEqual(problem("https://[::1]:443/mcp"), .badHost)
        XCTAssertEqual(problem("https://mcp.example.com:0/mcp"), .badPort)
        XCTAssertEqual(problem("https://mcp.example.com:99999/mcp"), .badPort)
        XCTAssertEqual(problem("https://mcp.example.com:/mcp"), .badPort)
        XCTAssertEqual(problem("https://mcp.example.com/a/../mcp"), .badEndpoint)
        XCTAssertEqual(problem("https://mcp.example.com/a//mcp"), .badEndpoint)
        XCTAssertEqual(problem("https://mcp.example.com/m%20cp"), .badEndpoint)
        XCTAssertEqual(problem("https://mcp.example.com/" + String(repeating: "a", count: 64)), .badEndpoint)
        XCTAssertNil(problem("https://mcp.example.com/" + String(repeating: "a", count: 63)))
    }

    /// T235: an internationalized host is written and shown in its ASCII
    /// form, and the draft says to check it.
    func testAPunycodeHostIsFlagged() throws {
        let idn = try XCTUnwrap(url("https://mcp.xn--zenth-6qa.ai/mcp"))
        XCTAssertTrue(idn.hasPunycode)
        XCTAssertEqual(idn.punycodeLabels, ["xn--zenth-6qa"])
        XCTAssertFalse(try XCTUnwrap(url("https://zenith.decodelabs.ai/mcp")).hasPunycode)
        var draft = zenith()
        draft.url = "https://mcp.xn--zenth-6qa.ai/mcp"
        XCTAssertEqual(draft.warnings, [McpServerWords.punycode])
        // A look-alike label is never the profile's name.
        draft.urlChanged(taken: [])
        XCTAssertEqual(draft.profile, "mcp")
    }

    // MARK: The profile

    func testTheProfileComesFromTheHost() {
        XCTAssertEqual(McpProfileName.suggest(host: "zenith.decodelabs.ai", taken: []), "zenith")
        XCTAssertEqual(McpProfileName.suggest(host: "mcp.linear.app", taken: []), "linear")
        XCTAssertEqual(McpProfileName.suggest(host: "api.githubcopilot.com", taken: []), "githubcopilot")
        XCTAssertEqual(McpProfileName.suggest(host: "mcp.ai", taken: []), "mcp")
        XCTAssertEqual(McpProfileName.suggest(host: "1password.example.com", taken: []), "password")
        // Past the ones the proxy already holds.
        XCTAssertEqual(McpProfileName.suggest(host: "mcp.maple.dev", taken: ["maple"]), "maple-2")
        XCTAssertEqual(McpProfileName.suggest(host: "mcp.maple.dev", taken: ["maple", "maple-2"]), "maple-3")
    }

    func testANameIsSanitizedToWhatKlavProtoTakes() {
        XCTAssertEqual(McpProfileName.sanitize("My_Server!"), "my-server")
        XCTAssertEqual(McpProfileName.sanitize("--42go--"), "go")
        XCTAssertEqual(McpProfileName.sanitize("¡!"), "")
        let long = McpProfileName.sanitize(String(repeating: "abc-", count: 20))
        XCTAssertLessThanOrEqual(long.count, McpProfileName.maxLength)
        XCTAssertFalse(long.hasSuffix("-"))
        XCTAssertTrue(McpProfileName.valid(long))
        XCTAssertFalse(McpProfileName.valid(String(repeating: "a", count: 33)))
        XCTAssertEqual(McpProfileName.unique(String(repeating: "a", count: 32), taken: [String(repeating: "a", count: 32)]),
                       String(repeating: "a", count: 30) + "-2")
    }

    func testATypedProfileStaysWhenTheUrlChanges() {
        var draft = zenith()
        XCTAssertEqual(draft.profile, "zenith")
        draft.url = "https://mcp.linear.app/mcp"
        draft.urlChanged(taken: [])
        XCTAssertEqual(draft.profile, "linear")
        draft.profile = "work-tracker"
        draft.profileTyped = true
        draft.url = "https://zenith.decodelabs.ai/mcp"
        draft.urlChanged(taken: [])
        XCTAssertEqual(draft.profile, "work-tracker")
    }

    // MARK: The spec

    /// By default every tool asks, the key goes as a bearer, and the spec
    /// is what `--mcp-url` makes: POST, GET and DELETE on the endpoint only.
    func testTheDefaultsAskForEveryToolWithABearer() throws {
        let draft = zenith()
        XCTAssertEqual(draft.allow, [])
        XCTAssertEqual(draft.ask, ["*"])
        XCTAssertEqual(draft.deny, [])
        XCTAssertNil(draft.problem(kind: .apiKey, taken: []))
        XCTAssertTrue(draft.warnings.isEmpty)
        let spec = try XCTUnwrap(draft.spec(kind: .apiKey, taken: []))
        XCTAssertEqual(spec.profile, "zenith")
        XCTAssertEqual(spec.upstream, "https://zenith.decodelabs.ai")
        XCTAssertEqual(spec.header, "authorization")
        XCTAssertEqual(spec.prefix, "Bearer ")
        XCTAssertNil(spec.field)
        XCTAssertEqual(spec.methods, ["POST", "GET", "DELETE"])
        XCTAssertEqual(spec.askMethods, [])
        XCTAssertEqual(spec.pathPrefixes, ["/mcp"])
        XCTAssertEqual(spec.tunnelHosts, [])
        let mcp = try XCTUnwrap(spec.mcp)
        XCTAssertEqual(mcp.endpoint, "/mcp")
        XCTAssertEqual(mcp.headers, [])
        XCTAssertEqual(mcp.toolsAllow, [])
        XCTAssertEqual(mcp.toolsAsk, ["*"])
        XCTAssertEqual(mcp.toolsDeny, [])
    }

    func testTheStarterLetsReadsThroughAndWritesAsk() throws {
        var draft = zenith()
        draft.readsThroughWritesAsk()
        XCTAssertEqual(draft.allow, McpServerDraft.readsAllow)
        XCTAssertEqual(draft.ask, McpServerDraft.writesAsk)
        XCTAssertNil(draft.problem(kind: .apiKey, taken: []))
        draft.askForEveryTool()
        XCTAssertEqual(draft.ask, ["*"])
        XCTAssertEqual(draft.allow, [])
        // Lanes take commas, spaces and lines, each pattern once.
        draft.toolsDeny = "delete_project,\n  delete_project drop_*"
        XCTAssertEqual(draft.deny, ["delete_project", "drop_*"])
        XCTAssertEqual(try XCTUnwrap(draft.spec(kind: .apiKey, taken: [])).mcp?.toolsDeny, ["delete_project", "drop_*"])
    }

    func testAnotherHeaderCarriesItsOwnPrefix() throws {
        var draft = zenith()
        draft.auth = .header
        draft.header = " X-API-Key "
        draft.prefix = ""
        let spec = try XCTUnwrap(draft.spec(kind: .apiKey, taken: []))
        XCTAssertEqual(spec.header, "x-api-key")
        XCTAssertEqual(spec.prefix, "")
        XCTAssertEqual(McpServerWords.auth(header: spec.header, prefix: spec.prefix), "x-api-key: …")
        XCTAssertEqual(McpServerWords.auth(header: "authorization", prefix: "Bearer "), "authorization: Bearer …")
        for bad in ["", "host", "proxy-authorization", "klav-token", "x api key", "x_api"] {
            draft.header = bad
            XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []), bad)
            XCTAssertNil(draft.spec(kind: .apiKey, taken: []), bad)
        }
    }

    /// What klavd would refuse, said before the review.
    func testADraftNeedsWhatKlavdWouldRefuse() {
        var draft = zenith()
        draft.itemId = nil
        XCTAssertNotNil(draft.problem(kind: nil, taken: []))
        draft = zenith()
        // A secure note has no main secret: the field is needed.
        XCTAssertNotNil(draft.problem(kind: .note, taken: []))
        draft.field = "token"
        XCTAssertNil(draft.problem(kind: .note, taken: []))
        XCTAssertEqual(draft.spec(kind: .note, taken: [])?.field, "token")
        draft.itemId = "new-key"
        XCTAssertNil(draft.spec(kind: .apiKey, taken: [])?.field, "never reuse the field hidden for a new API key")
        draft = zenith()
        draft.url = "http://zenith.decodelabs.ai/mcp"
        XCTAssertEqual(draft.problem(kind: .apiKey, taken: []), McpServerWords.urlProblem(.notHttps))
        draft = zenith()
        draft.profile = "Zenith"
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []))
        // Another item's profile is taken; the same item's is replaced.
        draft = zenith()
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: ["zenith"]))
        draft.toolsAsk = "get_*!"
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []))
        draft.toolsAsk = "*_api_key"
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []))
        draft.toolsAsk = String(repeating: "a", count: 65)
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []))
        draft.toolsAsk = (1...25).map { "tool_\($0)" }.joined(separator: ",")
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []))
        draft.toolsAsk = (1...24).map { "a_\($0)" }.joined(separator: ",")
        draft.toolsDeny = (1...24).map { "d_\($0)" }.joined(separator: ",")
        XCTAssertNil(draft.problem(kind: .apiKey, taken: []))
        draft.toolsAllow = "get_x"
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []), "49 patterns")
        // Nothing allowed or asked: every call would be refused.
        draft.toolsAllow = ""
        draft.toolsAsk = ""
        draft.toolsDeny = "delete_*"
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []))
    }

    /// The strictest rule wins (ADR 0006): `*` asking would make every
    /// allowed tool ask too, so the draft says so; denying beside it is fine.
    func testAskingForEveryToolLeavesNothingToAllow() {
        var draft = zenith()
        draft.toolsAllow = "get_*"
        XCTAssertNotNil(draft.problem(kind: .apiKey, taken: []))
        XCTAssertNil(draft.spec(kind: .apiKey, taken: []))
        draft.toolsAllow = ""
        draft.toolsDeny = "delete_*"
        XCTAssertNil(draft.problem(kind: .apiKey, taken: []))
        // Allowing every tool is possible, and warned about.
        draft.toolsAllow = "*"
        draft.toolsAsk = "delete_*"
        draft.toolsDeny = ""
        XCTAssertNil(draft.problem(kind: .apiKey, taken: []))
        XCTAssertEqual(draft.warnings, [McpServerWords.allowsEveryTool])
    }
}
