import XCTest
@testable import Klav

/// Private bridges on the Mac (ADR 0058 §5.1, layer 7): the LaunchAgent the
/// bundle carries and how the app manages it, `klav` started as
/// `klav-bridge`, this Mac's `targets.json` and its presets, signing only
/// what widens with presence, and pausing and revoking with nothing asked.
/// Over the sample engine and `SampleSystem`: no klavd, no LaunchAgent, no
/// keychain; the bundle's real `klav` only where the test says so.
@MainActor
final class BridgeTests: XCTestCase {
    private var root: URL!

    override func setUpWithError() throws {
        let base = ProcessInfo.processInfo.environment["KLAV_TEST_TMPDIR"].map(URL.init(fileURLWithPath:))
            ?? FileManager.default.temporaryDirectory
        root = base.appendingPathComponent("kbr-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        root = root.resolvingSymlinksInPath()
    }

    override func tearDownWithError() throws {
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    private func settle(until done: @escaping @MainActor () -> Bool) async throws {
        for _ in 0..<150 where !done() {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertTrue(done(), "timed out")
    }

    private var paths: InstallPaths {
        InstallPaths(helpers: Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers"),
                     linkDirectory: root.appendingPathComponent("bin"),
                     userHome: root.appendingPathComponent("user"),
                     klavHome: root.appendingPathComponent("home"),
                     pathDirectories: [])
    }

    private func installer(_ system: SampleSystem) -> Installer {
        Installer(paths: paths, system: system, placement: .applications,
                  defaults: MemoryPreferences(), development: true)
    }

    // MARK: The LaunchAgent

    /// The bundle carries the bridge's LaunchAgent, run by the bundle's
    /// `klav` as `klav-bridge serve --if-configured --targets-mac-keychain`.
    func testTheBundleCarriesTheBridgesLaunchAgent() throws {
        let plist = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/LaunchAgents/dev.klav.bridge.plist")
        guard FileManager.default.fileExists(atPath: plist.path) else {
            throw XCTSkip("this Klav.app was built without its helpers")
        }
        let dict = try XCTUnwrap(NSDictionary(contentsOf: plist) as? [String: Any])
        XCTAssertEqual(dict["Label"] as? String, "dev.klav.bridge")
        XCTAssertEqual(dict["BundleProgram"] as? String, "Contents/Helpers/klav")
        XCTAssertEqual(dict["ProgramArguments"] as? [String],
                       ["klav-bridge", "serve", "--if-configured", "--targets-mac-keychain"])
        XCTAssertEqual(dict["AssociatedBundleIdentifiers"] as? [String], ["dev.klav.mac"])
        XCTAssertEqual((dict["KeepAlive"] as? [String: Any])?["SuccessfulExit"] as? Bool, false)
        XCTAssertEqual(dict["ThrottleInterval"] as? Int, 30)
    }

    /// Started, started again (a restart, so it reads its targets), stopped,
    /// and taken off with Klav.
    func testTheBridgesLaunchAgentStartsRestartsStopsAndGoesWithKlav() async throws {
        let system = SampleSystem()
        let installer = installer(system)
        await installer.startBridge()
        XCTAssertEqual(installer.bridgeAgent, .enabled)
        XCTAssertNil(installer.problems[.bridge])
        await installer.startBridge()
        XCTAssertEqual(system.bridgeRestarts, 1, "registered: a restart, not a second agent")
        await installer.stopBridge()
        XCTAssertEqual(installer.bridgeAgent, .notRegistered)

        await installer.startBridge()
        _ = await installer.uninstall(engine: SampleEngine(locked: false, touchID: true), deleteHome: false)
        XCTAssertEqual(system.bridgeAgentState(), .notRegistered, "uninstalling takes the bridge off too")

        // A build without its plist: said, not hidden.
        let without = SampleSystem()
        without.bridgeRegistersAs = .notFound
        let other = self.installer(without)
        await other.startBridge()
        XCTAssertNotNil(other.problems[.bridge])
    }

    /// The bundle's `klav`, started as `klav-bridge` through `posix_spawn`
    /// (Foundation's `Process` can't set `argv[0]`), is the bridge: it makes
    /// an identity in a test folder, and `status` reads it back unpaired.
    func testTheBundlesKlavStartedAsKlavBridgeIsTheBridge() throws {
        guard FileManager.default.isExecutableFile(atPath: paths.cli.path) else {
            throw XCTSkip("this Klav.app was built without its helpers")
        }
        let system = SampleSystem()
        let version = try system.run(paths.cli, argv0: BridgeTools.argv0, ["--version"],
                                     environment: ["HOME": paths.userHome.path, "KLAV_HOME": paths.klavHome.path])
        XCTAssertEqual(version.status, 0, version.errors)
        XCTAssertTrue(String(decoding: version.output, as: UTF8.self).hasPrefix("klav-bridge "))

        let tools = BridgeTools(paths: paths, system: system)
        XCTAssertNil(try tools.read().status, "nothing made yet")
        let made = try tools.initialize(name: MacModel.bridgeName("Ana’s\u{7} MacBook Pro  "))
        XCTAssertEqual(made.name, "Ana’s MacBook Pro")
        XCTAssertEqual(made.words.count, 6)
        let state = try tools.read()
        XCTAssertEqual(state.bridgeId, made.bridgeAgentId)
        XCTAssertFalse(state.paired)
        XCTAssertTrue(state.targets.targets.isEmpty)
        let mode = try FileManager.default.attributesOfItem(atPath: tools.stateDir.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o700)
        XCTAssertTrue(system.argv0Runs.contains { $0.hasPrefix("klav-bridge init --name") })
    }

    // MARK: This Mac's targets.json

    func testTheTargetsFileIsWhatTheBridgeReads() throws {
        var file = BridgeTargetsFile()
        file.upsert(BridgeTarget(name: "postgres", kind: "pg", addr: "127.0.0.1:5432"))
        file.upsert(BridgeTarget(name: "ollama", kind: "http", addr: "127.0.0.1:11434", maxStreams: 16))
        let bytes = try file.bytes()
        XCTAssertEqual(bytes.last, 0x0A)
        let text = String(decoding: bytes, as: UTF8.self)
        XCTAssertTrue(text.contains("\"max_streams\""))
        XCTAssertTrue(text.contains("\"require_tls\""))
        let back = try JSONDecoder().decode(BridgeTargetsFile.self, from: bytes)
        XCTAssertEqual(back.targets.map(\.name), ["ollama", "postgres"], "sorted by name")
        XCTAssertEqual(try back.bytes(), bytes, "the same bytes again: what klavd signed")

        // As klav-bridge writes it, optional fields may be left out.
        let written = #"{"v":1,"targets":[{"name":"qwen4","kind":"http","addr":"192.168.1.211:8012"}]}"#
        let read = try JSONDecoder().decode(BridgeTargetsFile.self, from: Data(written.utf8))
        XCTAssertEqual(read.targets.first?.enabled, true)
        XCTAssertEqual(read.targets.first?.maxStreams, BridgeTarget.defaultMaxStreams)
    }

    func testThePresetsBuildTheTargetAndTheGrantChange() throws {
        let ollama = LocalServiceDraft(.ollama)
        XCTAssertNil(ollama.problem(listed: []))
        XCTAssertEqual(ollama.target, BridgeTarget(name: "ollama", kind: "http", addr: "127.0.0.1:11434"))
        guard case .authNone(let profile) = ollama.change(bridgeId: "b1") else {
            return XCTFail("a model's endpoint gets a profile without a credential")
        }
        XCTAssertEqual(profile.upstream, "https://ollama.localhost")
        XCTAssertEqual(profile.methods, ["GET", "POST"])
        XCTAssertEqual(profile.pathPrefixes, ["/api", "/v1"])
        XCTAssertEqual(profile.requestTimeoutSecs, 300)
        XCTAssertEqual(profile.tls, .none)
        XCTAssertNotNil(ollama.problem(listed: ["ollama"]), "not twice")

        let postgres = LocalServiceDraft(.postgres)
        XCTAssertNil(postgres.problem(listed: []))
        XCTAssertEqual(postgres.change(bridgeId: "b1"), .expose(bridgeId: "b1", targets: ["postgres"], label: nil))
        XCTAssertTrue(BridgeWords.credentialNext(postgres, bridge: "b1").contains("--bridge b1/postgres"))

        var custom = LocalServiceDraft(.custom)
        XCTAssertNotNil(custom.problem(listed: []), "no name yet")
        custom.name = "api"
        custom.address = "api.home.lan:443"
        XCTAssertNotNil(custom.problem(listed: []), "a host name only with TLS checked")
        custom.tls = .pinned
        custom.sni = "api.home.lan"
        custom.pin = "abc"
        XCTAssertNotNil(custom.problem(listed: []), "a pin is 64 hex digits")
        custom.pin = String(repeating: "0f", count: 32)
        XCTAssertNil(custom.problem(listed: []))
        XCTAssertTrue(custom.target.requireTls)
        custom.credential = true
        custom.tls = .none
        custom.address = "192.168.1.20:8443"
        XCTAssertNotNil(custom.problem(listed: []), "never a credential in clear")
        custom.kind = "pg"
        custom.credential = false
        XCTAssertNotNil(custom.problem(listed: []), "Postgres goes with a credential")
    }

    func testAddressesAreReadAsTheBridgeReadsThem() {
        func parsed(_ text: String) -> String? {
            var draft = LocalServiceDraft(.custom)
            draft.address = text
            return draft.hostAndPort.map { "\($0.host)|\($0.port)" }
        }
        XCTAssertEqual(parsed("127.0.0.1:11434"), "127.0.0.1|11434")
        XCTAssertEqual(parsed("[::1]:8080"), "::1|8080")
        XCTAssertNil(parsed("::1:8080"), "IPv6 needs brackets")
        XCTAssertNil(parsed("127.0.0.1"))
        XCTAssertNil(parsed("127.0.0.1:70000"))
        XCTAssertTrue(LocalServiceDraft.isIPLiteral("10.0.0.5"))
        XCTAssertTrue(LocalServiceDraft.isIPLiteral("fd00::1"))
        XCTAssertFalse(LocalServiceDraft.isIPLiteral("nas.lan"))
        XCTAssertEqual(MacModel.bridgeName("\n "), "Mac")
        XCTAssertEqual(MacModel.bridgeName(String(repeating: "a", count: 80)).count, 64)
    }

    // MARK: Signing, pausing and revoking

    /// Adding a service asks twice (this Mac's file, then the proxy's
    /// grant); removing it asks nothing: klavd sees the new file only takes
    /// away from the one it signed. The files are `0600`, the bridge is
    /// started again.
    func testAddingAskAndRemovingAsksNothing() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        await model.loadBridges()
        let system = SampleSystem()
        let installer = installer(system)
        let tools = BridgeTools(paths: paths, system: system)
        try FileManager.default.createDirectory(at: tools.stateDir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let status = BridgeStatusReport(bridgeAgentId: BridgeSamples.mac, name: "Ana’s MacBook Pro",
                                        publicIdentity: "AQ", words: ["a", "b", "c", "d", "e", "f"], paired: true,
                                        descriptor: nil, serve: nil)
        model.localBridge = LocalBridgeState(status: status)

        let adding = Task { await model.addLocalService(LocalServiceDraft(.ollama), installer) }
        try await settle { model.passwordPrompt != nil }
        try await XCTUnwrap(model.passwordPrompt).retry("sample")
        try await settle { model.passwordPrompt != nil }
        try await XCTUnwrap(model.passwordPrompt).retry("sample")
        await adding.value
        XCTAssertNil(model.localBridgeProblem)
        XCTAssertEqual(engine.bridgeCalls, ["sign asked", "change auth-none"])
        XCTAssertEqual(system.bridgeAgentState(), .enabled, "started so it reads the new file")
        for file in [tools.targetsFile, tools.macFile] {
            let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int
            XCTAssertEqual(mode, 0o600, file.lastPathComponent)
        }
        let json = try String(contentsOf: tools.targetsFile, encoding: .utf8)
        XCTAssertTrue(json.contains("127.0.0.1:11434"))

        let mac = try Data(contentsOf: tools.macFile)
        let file = try JSONDecoder().decode(BridgeTargetsFile.self, from: Data(json.utf8))
        model.localBridge = LocalBridgeState(status: status, targets: file, signedJson: json, signedMac: mac)
        await model.removeLocalService(try XCTUnwrap(file.targets.first), installer)
        XCTAssertNil(model.passwordPrompt, "removing asks nothing")
        XCTAssertNil(model.localBridgeProblem)
        XCTAssertEqual(engine.bridgeCalls, ["sign asked", "change auth-none", "sign narrowed", "change unexpose"])
        XCTAssertFalse(try String(contentsOf: tools.targetsFile, encoding: .utf8).contains("ollama"))
    }

    /// Pausing and revoking a bridge ask nothing (no Touch ID here, so any
    /// question would fail); resuming asks, as resuming any agent.
    func testPausingAndRevokingAskNothing() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        await model.loadBridges()
        let list = try XCTUnwrap(model.bridgeList)
        XCTAssertEqual(list.bridges.map(\.state), [.active, .paused, .revoked])
        let mac = list.bridges[0], lan = list.bridges[1]

        try await model.pauseBridge(mac)
        XCTAssertNil(model.passwordPrompt, "pausing asks nothing")
        await model.loadBridges()
        XCTAssertEqual(model.bridgeList?.bridges.first?.state, .paused)

        try await model.resumeBridge(lan)
        XCTAssertNotNil(model.passwordPrompt, "resuming asks, as for any agent")
        model.passwordPrompt = nil

        try await model.revokeBridge(lan)
        XCTAssertNil(model.passwordPrompt, "revoking asks nothing")
        XCTAssertTrue(engine.bridgeCalls.contains("revoke \(BridgeSamples.homeLan)"))
        await model.loadBridges()
        let revoked = try XCTUnwrap(model.bridgeList?.bridges.first { $0.id == BridgeSamples.homeLan })
        XCTAssertEqual(revoked.state, .revoked)
        XCTAssertTrue(revoked.targets.isEmpty, "out of the proxy's grant")
    }

    /// klavd's rule, as the sample keeps it: only taking away narrows.
    func testOnlyTakingAwayNarrows() throws {
        var before = BridgeTargetsFile()
        before.upsert(BridgeTarget(name: "ollama", kind: "http", addr: "127.0.0.1:11434"))
        before.upsert(BridgeTarget(name: "postgres", kind: "pg", addr: "127.0.0.1:5432"))
        let old = String(decoding: try before.bytes(), as: UTF8.self)
        var off = before
        off.upsert(BridgeTarget(name: "postgres", kind: "pg", addr: "127.0.0.1:5432", enabled: false))
        XCTAssertTrue(SampleEngine.narrows(from: old, to: String(decoding: try off.bytes(), as: UTF8.self)))
        var moved = before
        moved.upsert(BridgeTarget(name: "postgres", kind: "pg", addr: "127.0.0.1:5433"))
        XCTAssertFalse(SampleEngine.narrows(from: old, to: String(decoding: try moved.bytes(), as: UTF8.self)))
    }

    // MARK: Words

    func testTheWordsSayWhatEachActionDoes() throws {
        XCTAssertEqual(BridgeListWords.state(.paused), "Paused")
        XCTAssertTrue(BridgeListWords.revokeMessage.contains("35 seconds"))
        XCTAssertTrue(BridgeListWords.revokeMessage.contains("keep their keys"))
        XCTAssertEqual(BridgeWords.serving(nil, agent: .notRegistered),
                       "Not shared: sandboxes reach nothing on this Mac.")
        let es = try XCTUnwrap(Bundle(for: MacModel.self).path(forResource: "es", ofType: "lproj").flatMap(Bundle.init(path:)))
        XCTAssertEqual(es.localizedString(forKey: "Share local services with my sandboxes", value: "∅", table: nil),
                       "Compartir servicios locales con mis sandboxes")
        XCTAssertEqual(es.localizedString(forKey: "3. Private bridges", value: "∅", table: nil), "3. Puentes privados")
    }
}
