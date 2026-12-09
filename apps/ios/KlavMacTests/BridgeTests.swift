import XCTest
@testable import Klav

/// Private bridges on the Mac (ADR 0058 §5.1, layer 7): the LaunchAgent the
/// bundle carries and how the app manages it, `klav` started as
/// `klav-bridge`, this Mac's `targets.json` and its presets, the deny-list
/// the bridge applies, the proxy's grant checked before anything is signed
/// (and «every device is updated» for the first service), signing only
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
        XCTAssertNil(state.targetsIssue)
        let mode = try FileManager.default.attributesOfItem(atPath: tools.stateDir.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o700)
        XCTAssertTrue(system.argv0Runs.contains { $0.hasPrefix("klav-bridge init --name") })

        // A file with no MAC, or one the app can't read, is never what the
        // next change starts from: the bridge serves none of it.
        var file = BridgeTargetsFile()
        file.upsert(BridgeTarget(name: "ssh", kind: "http", addr: "192.168.1.1:22"))
        try BridgeTools.writePrivate(try file.bytes(), to: tools.targetsFile)
        let unsigned = try tools.read()
        XCTAssertEqual(unsigned.targetsIssue, BridgeWords.unsigned)
        XCTAssertTrue(unsigned.targets.targets.isEmpty, "not merged")
        try BridgeTools.writePrivate(Data("not json".utf8), to: tools.targetsFile)
        let unreadable = try tools.read()
        XCTAssertEqual(unreadable.targetsIssue, BridgeWords.unreadable)
        XCTAssertTrue(unreadable.targets.targets.isEmpty)
        XCTAssertTrue(unreadable.status?.targets?.error?.isEmpty == false, "status says why the bridge can't read it")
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

    /// Finding 1.7: Custom switched to Postgres takes a credential at once,
    /// so it can be added; its grant change exposes the target alone.
    func testCustomPostgresTakesACredential() {
        var custom = LocalServiceDraft(.custom)
        custom.name = "pg-lan"
        custom.address = "192.168.1.50:5432"
        XCTAssertFalse(custom.credential)
        custom.setKind("pg")
        XCTAssertEqual(custom.kind, "pg")
        XCTAssertTrue(custom.credential)
        XCTAssertFalse(custom.authNone)
        XCTAssertNil(custom.problem(listed: []))
        XCTAssertEqual(custom.change(bridgeId: "b1"), .expose(bridgeId: "b1", targets: ["pg-lan"], label: nil))
        custom.setKind("http")
        XCTAssertEqual(custom.kind, "http")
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
        // Finding 1.4: as klav-bridge reads a port and brackets.
        XCTAssertNil(parsed("127.0.0.1:080"), "a leading zero")
        XCTAssertNil(parsed("127.0.0.1:+80"), "a sign")
        XCTAssertNil(parsed("127.0.0.1:0"))
        XCTAssertNil(parsed("127.0.0.1:"))
        XCTAssertNil(parsed("127.0.0.1:123456"))
        XCTAssertNil(parsed("[127.0.0.1]:80"), "brackets hold IPv6 only")
        XCTAssertNil(parsed("[api.lan]:443"), "brackets hold IPv6 only")
        XCTAssertNil(parsed("api.lan]:443"))
        XCTAssertEqual(parsed("127.0.0.1:65535"), "127.0.0.1|65535")
        XCTAssertEqual(parsed("[fd12::7]:443"), "fd12::7|443")
        XCTAssertTrue(LocalServiceDraft.isIPLiteral("10.0.0.5"))
        XCTAssertTrue(LocalServiceDraft.isIPLiteral("fd00::1"))
        XCTAssertFalse(LocalServiceDraft.isIPLiteral("nas.lan"))
        XCTAssertEqual(MacModel.bridgeName("\n "), "Mac")
        XCTAssertEqual(MacModel.bridgeName(String(repeating: "a", count: 80)).count, 64)
    }

    /// Finding 1.6: the addresses `klav-bridge` never dials (`addr.rs`) are
    /// refused here too, before Touch ID, with IPv4 inside IPv6 unwrapped.
    func testTheBridgesDenyListIsRefusedBeforeSigning() {
        for refused in ["0.0.0.0", "0.1.2.3", "169.254.169.254", "169.254.0.1", "100.100.100.200",
                        "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
                        "::", "::2", "::0.0.0.2", "fe80::1", "febf::1", "ff00::1", "ff02::1", "fd00:ec2::254",
                        "2001::1", "2001:1ff:ffff::1", "64:ff9b:1::1",
                        "::ffff:169.254.169.254", "::ffff:0.0.0.0", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1"] {
            XCTAssertNotNil(LocalServiceDraft.refusal(refused), refused)
        }
        for allowed in ["127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.50", "100.64.0.1", "100.100.100.199",
                        "::1", "fd00::1", "fd00:ec2::253", "fc00::1", "2001:200::1", "2001:db8::1",
                        "::ffff:192.168.1.50", "64:ff9b::a00:5", "2002:c0a8:132::1"] {
            XCTAssertNil(LocalServiceDraft.refusal(allowed), allowed)
        }
        func problem(_ address: String) -> String? {
            var draft = LocalServiceDraft(.custom)
            draft.name = "svc"
            draft.address = address
            draft.methods = ["GET"]
            return draft.problem(listed: [])
        }
        for address in ["0.0.0.0:8080", "169.254.169.254:80", "100.100.100.200:80", "224.0.0.1:80",
                        "[::]:80", "[fe80::1]:80", "[ff00::1]:80", "[fd00:ec2::254]:80", "[2001::1]:80"] {
            let why = problem(address)
            XCTAssertNotNil(why, address)
            XCTAssertTrue(why?.contains("never reaches") == true, "\(address): \(why ?? "")")
        }
        XCTAssertNil(problem("192.168.1.20:8080"))
        XCTAssertNil(problem("[fd12::7]:443"))
        XCTAssertTrue(problem("[fd00:0:0::1]:80")?.contains("fd00::1") == true, "its one spelling")
        XCTAssertNotNil(problem("not an address"))
        XCTAssertNotNil(problem("10.0.0.5"), "no port")
        XCTAssertNotNil(problem("10.0.0.5:0"), "port 0")
    }

    /// `klav-bridge`'s rule for a host name (`host_name_ok`).
    func testHostNamesAreTheBridges() {
        for good in ["nas.lan", "api.home.lan", "a", "x-1.example.com"] {
            XCTAssertTrue(LocalServiceDraft.hostNameOK(good), good)
        }
        for bad in ["", "NAS.lan", "a..b", "-a.lan", "a-.lan", "a_b.lan", "2130706433", "0x7f000001",
                    "0x7f.1", "host.123", "fe80::1%en0", String(repeating: "a", count: 64) + ".lan",
                    Array(repeating: "abcdefgh", count: 32).joined(separator: ".")] {
            XCTAssertFalse(LocalServiceDraft.hostNameOK(bad), bad)
        }
        var draft = LocalServiceDraft(.custom)
        draft.name = "api"
        draft.address = "API.lan:443"
        draft.tls = .verify
        draft.sni = "api.lan"
        XCTAssertNotNil(draft.problem(listed: []), "upper case")
        draft.address = "api.lan:443"
        XCTAssertNil(draft.problem(listed: []))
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

        let adding = Task { await model.addLocalService(LocalServiceDraft(.ollama), everyDeviceUpdated: false, installer) }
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

        let file = try JSONDecoder().decode(BridgeTargetsFile.self, from: Data(json.utf8))
        model.localBridge = LocalBridgeState(status: status, targets: file)
        await model.removeLocalService(try XCTUnwrap(file.targets.first), installer)
        XCTAssertNil(model.passwordPrompt, "removing asks nothing")
        XCTAssertNil(model.localBridgeProblem)
        XCTAssertEqual(engine.bridgeCalls, ["sign asked", "change auth-none", "sign narrowed", "change unexpose"])
        XCTAssertFalse(try String(contentsOf: tools.targetsFile, encoding: .utf8).contains("ollama"))
    }

    /// Finding 1.4: the first service of an account whose proxy's grant
    /// lists no bridge yet makes it a grant older apps can't read. The
    /// sheet's check says so before anything is signed; «Add» without the
    /// person's word signs and writes nothing; with it, both prompts and
    /// the grant.
    func testTheFirstServiceNeedsEveryDeviceUpdatedBeforeAnythingIsSigned() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        engine.sampleBridges = engine.sampleBridges.map { bridge in
            var unlisted = bridge
            unlisted.listed = false
            unlisted.targets = []
            unlisted.profiles = []
            return unlisted
        }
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
        let draft = LocalServiceDraft(.ollama)

        guard case .ready(let preview) = await model.checkLocalService(draft) else {
            return XCTFail("the grant takes the change")
        }
        XCTAssertTrue(preview.needsEveryDeviceUpdated, "the first bridge service")

        await model.addLocalService(draft, everyDeviceUpdated: false, installer)
        XCTAssertNotNil(model.localBridgeProblem)
        XCTAssertNil(model.passwordPrompt, "nothing asked")
        XCTAssertEqual(engine.bridgeCalls, [], "nothing signed")
        XCTAssertFalse(FileManager.default.fileExists(atPath: tools.targetsFile.path), "nothing written")

        let adding = Task { await model.addLocalService(draft, everyDeviceUpdated: true, installer) }
        try await settle { model.passwordPrompt != nil }
        try await XCTUnwrap(model.passwordPrompt).retry("sample")
        try await settle { model.passwordPrompt != nil }
        try await XCTUnwrap(model.passwordPrompt).retry("sample")
        await adding.value
        XCTAssertNil(model.localBridgeProblem)
        XCTAssertEqual(engine.bridgeCalls, ["sign asked", "change auth-none"])
        model.localBridge = LocalBridgeState(status: status)
        guard case .ready(let after) = await model.checkLocalService(LocalServiceDraft(.llm)) else {
            return XCTFail("the grant takes the next change")
        }
        XCTAssertFalse(after.needsEveryDeviceUpdated, "only the first")
    }

    /// klavd reads the file it replaces from disk; when it doesn't verify,
    /// Touch ID names every service, and the app says why.
    func testAnUnverifiedFileOnDiskIsSaid() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        let system = SampleSystem()
        let installer = installer(system)
        let tools = BridgeTools(paths: paths, system: system)
        try FileManager.default.createDirectory(at: tools.stateDir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let status = BridgeStatusReport(bridgeAgentId: BridgeSamples.mac, name: "Mac", publicIdentity: "AQ",
                                        words: ["a", "b", "c", "d", "e", "f"], paired: true, descriptor: nil, serve: nil)
        var file = BridgeTargetsFile()
        file.upsert(BridgeTarget(name: "ollama", kind: "http", addr: "127.0.0.1:11434", enabled: false))
        file.upsert(BridgeTarget(name: "nas", kind: "http", addr: "192.168.1.9:8080"))
        model.localBridge = LocalBridgeState(status: status, targets: file)
        engine.targetsOnDiskUnverified = true
        let ollama = try XCTUnwrap(file.targets.first { $0.name == "ollama" })
        let turning = Task { await model.setLocalService(ollama, enabled: true, installer) }
        try await settle { model.passwordPrompt != nil }
        // Finding 1.2: without Touch ID, the password sheet names what
        // Touch ID would: every service of the new file, in klavd's words.
        let reason = try XCTUnwrap(model.passwordPrompt?.reason)
        XCTAssertTrue(reason.hasPrefix("Let the private bridge on this Mac reach"), reason)
        XCTAssertTrue(reason.contains("nas (192.168.1.9:8080)"), reason)
        XCTAssertTrue(reason.contains("ollama (127.0.0.1:11434)"), reason)
        XCTAssertTrue(reason.contains("couldn’t be verified"), reason)
        try await XCTUnwrap(model.passwordPrompt).retry("sample")
        await turning.value
        XCTAssertEqual(engine.bridgeCalls, ["sign asked unverified"])
        let note = model.localBridgeNote ?? ""
        XCTAssertTrue(note.contains("couldn’t verify"), note)
        XCTAssertFalse(note.contains("Touch ID"), "the password was used: no claim about Touch ID")
    }

    /// Finding 1.2: a `targets.json` with a MAC that klavd can't verify is
    /// never shown as this Mac's services nor merged into a change.
    func testAFileKlavdCantVerifyIsNeverWhatAChangeStartsFrom() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        var file = BridgeTargetsFile()
        file.upsert(BridgeTarget(name: "ssh", kind: "http", addr: "192.168.1.1:22"))
        let json = String(decoding: try file.bytes(), as: UTF8.self)
        let read = LocalBridgeState(status: nil, targets: file, diskJson: json)
        // klavd finds no file where it looks: nothing vouches for this one.
        let none = await model.verifyOnDisk(read)
        XCTAssertTrue(none.targets.targets.isEmpty, "only a verified file is kept")
        XCTAssertTrue(none.targetsIssue?.contains("found no targets.json") == true, none.targetsIssue ?? "")
        // klavd verifies the very file: kept.
        _ = try engine.signBridgeTargetsWithPassword(targetsJson: json, password: "sample")
        let kept = await model.verifyOnDisk(read)
        XCTAssertEqual(kept.targets, file, "klavd verifies it: kept")
        XCTAssertNil(kept.targetsIssue)
        engine.targetsOnDiskUnverified = true
        let refused = await model.verifyOnDisk(read)
        XCTAssertTrue(refused.targets.targets.isEmpty, "not merged")
        XCTAssertTrue(refused.targetsIssue?.contains("couldn’t verify") == true, refused.targetsIssue ?? "")
    }

    /// Finding 1.1: Local Postgres (a service with a credential) is added
    /// whether or not Sentinel's grant already lists it, and on a fresh
    /// Sentinel with no profile yet: only this Mac's file is signed (Touch
    /// ID once), the bridge starts again, and the note says what's next.
    func testLocalPostgresIsAddedWhenTheGrantNeedsNoChange() async throws {
        for noProfile in [false, true] {
            let engine = SampleEngine(locked: false, touchID: false)
            engine.proxyHoldsNoProfile = noProfile
            let model = MacModel.sample(engine)
            model.refresh()
            try await settle { model.phase == .unlocked }
            await model.loadBridges()
            let system = SampleSystem()
            let installer = installer(system)
            let tools = BridgeTools(paths: paths, system: system)
            try? FileManager.default.removeItem(at: tools.stateDir)
            try FileManager.default.createDirectory(at: tools.stateDir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let status = BridgeStatusReport(bridgeAgentId: BridgeSamples.mac, name: "Mac", publicIdentity: "AQ",
                                            words: ["a", "b", "c", "d", "e", "f"], paired: true, descriptor: nil,
                                            serve: nil)
            model.localBridge = LocalBridgeState(status: status)
            let draft = LocalServiceDraft(.postgres)
            let expected: BridgeExposeStateInfo = noProfile ? .noProfileYet : .alreadyListed
            let checked = await model.checkLocalService(draft)
            XCTAssertEqual(checked, .localOnly(expected), "\(noProfile)")

            let adding = Task { await model.addLocalService(draft, everyDeviceUpdated: false, installer) }
            try await settle { model.passwordPrompt != nil }
            try await XCTUnwrap(model.passwordPrompt).retry("sample")
            await adding.value
            XCTAssertNil(model.passwordPrompt, "no second prompt: the grant doesn't change")
            XCTAssertNil(model.localBridgeProblem)
            XCTAssertEqual(engine.bridgeCalls, ["sign asked"], "no grant change")
            XCTAssertEqual(system.bridgeAgentState(), .enabled, "started so it reads the new file")
            XCTAssertTrue(try String(contentsOf: tools.targetsFile, encoding: .utf8).contains("127.0.0.1:5432"))
            let note = model.localBridgeNote ?? ""
            XCTAssertTrue(note.contains(noProfile ? "no profile yet" : "already lists"), note)
            // The exact command that shares its credential, whole.
            XCTAssertTrue(note.contains("klav proxy grant ITEM --preset postgres --bridge \(BridgeSamples.mac)/postgres --pg-database DATABASE"), note)
        }
    }

    /// D1: Sentinel itself not approved yet (no grant at all) is refused
    /// with "Sentinel hasn't been approved yet", for a service with a
    /// credential too; nothing is signed or written.
    /// D2: a service with a credential under the name of one Sentinel
    /// reaches with no credential is refused, never "already listed".
    func testAnUnapprovedSentinelOrANameWithoutACredentialIsRefused() async throws {
        for (approved, name) in [(false, "postgres"), (true, "ollama")] {
            let engine = SampleEngine(locked: false, touchID: false)
            engine.proxyNotApproved = !approved
            let model = MacModel.sample(engine)
            model.refresh()
            try await settle { model.phase == .unlocked }
            await model.loadBridges()
            let system = SampleSystem()
            let installer = installer(system)
            let tools = BridgeTools(paths: paths, system: system)
            try? FileManager.default.removeItem(at: tools.stateDir)
            try FileManager.default.createDirectory(at: tools.stateDir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let status = BridgeStatusReport(bridgeAgentId: BridgeSamples.mac, name: "Mac", publicIdentity: "AQ",
                                            words: ["a", "b", "c", "d", "e", "f"], paired: true, descriptor: nil,
                                            serve: nil)
            model.localBridge = LocalBridgeState(status: status)
            var draft = LocalServiceDraft(.postgres)
            draft.name = name
            XCTAssertNil(draft.problem(listed: []))
            let checked = await model.checkLocalService(draft)
            let expected = approved ? BridgeWords.listedWithoutCredential(name) : BridgeWords.notApproved
            XCTAssertEqual(checked, .refused(expected), name)

            await model.addLocalService(draft, everyDeviceUpdated: false, installer)
            XCTAssertEqual(model.localBridgeProblem, expected)
            XCTAssertNil(model.passwordPrompt, "nothing asked")
            XCTAssertEqual(engine.bridgeCalls, [], "nothing signed")
            XCTAssertFalse(FileManager.default.fileExists(atPath: tools.targetsFile.path), "nothing written")
        }
    }

    /// Finding 1.5: revoking this Mac's own bridge, or seeing it stopped for
    /// good since the app started it, takes its LaunchAgent off; an older
    /// `status.json` doesn't.
    func testAStoppedForGoodBridgeLosesItsLaunchAgent() async throws {
        let engine = SampleEngine(locked: false, touchID: false)
        let model = MacModel.sample(engine)
        model.refresh()
        try await settle { model.phase == .unlocked }
        await model.loadBridges()
        let system = SampleSystem()
        let installer = installer(system)
        func status(_ state: String?, sinceMs: UInt64) -> BridgeStatusReport {
            BridgeStatusReport(bridgeAgentId: BridgeSamples.mac, name: "Mac", publicIdentity: "AQ",
                               words: ["a", "b", "c", "d", "e", "f"], paired: true, descriptor: nil,
                               serve: state.map { BridgeStatusReport.Serve(state: $0, sinceMs: sinceMs, lastError: nil) })
        }
        let now = UInt64(Date().timeIntervalSince1970 * 1000)

        await installer.startBridge()
        await model.stopIfStoppedForGood(LocalBridgeState(status: status("conflict", sinceMs: now - 60_000)), installer)
        XCTAssertEqual(installer.bridgeAgent, .enabled, "a conflict from before the app started it")
        await model.stopIfStoppedForGood(LocalBridgeState(status: status("attached", sinceMs: now + 5_000)), installer)
        XCTAssertEqual(installer.bridgeAgent, .enabled)
        await model.stopIfStoppedForGood(LocalBridgeState(status: status("conflict", sinceMs: now + 5_000)), installer)
        XCTAssertEqual(installer.bridgeAgent, .notRegistered, "another copy is connected: stopped")

        await installer.startBridge()
        model.localBridge = LocalBridgeState(status: status(nil, sinceMs: 0))
        let mine = try XCTUnwrap(model.bridgeList?.bridges.first { $0.id == BridgeSamples.mac })
        XCTAssertTrue(model.isLocal(mine))
        try await model.revokeBridge(mine, installer)
        XCTAssertNil(model.passwordPrompt, "revoking asks nothing")
        XCTAssertEqual(installer.bridgeAgent, .notRegistered, "this Mac's bridge stops with it")
        XCTAssertEqual(system.bridgeAgentState(), .notRegistered)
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
        func text(_ file: BridgeTargetsFile) throws -> String { String(decoding: try file.bytes(), as: UTF8.self) }
        var off = before
        off.upsert(BridgeTarget(name: "postgres", kind: "pg", addr: "127.0.0.1:5432", enabled: false))
        XCTAssertTrue(SampleEngine.narrows(from: old, to: try text(off)))
        var moved = before
        moved.upsert(BridgeTarget(name: "postgres", kind: "pg", addr: "127.0.0.1:5433"))
        XCTAssertFalse(SampleEngine.narrows(from: old, to: try text(moved)))
        var addedOff = before
        addedOff.upsert(BridgeTarget(name: "nas", kind: "http", addr: "192.168.1.9:80", enabled: false))
        XCTAssertFalse(SampleEngine.narrows(from: old, to: try text(addedOff)), "a disabled target added")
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
        XCTAssertEqual(es.localizedString(forKey: "Every device and proxy is updated", value: "∅", table: nil),
                       "Todos los dispositivos y proxies están actualizados")
    }

    /// Finding 1.5: what the bridge says when it can't serve is the
    /// failure, never «Starting…»; revoking says the grant's note.
    func testAFailureIsSaidNotStarting() {
        func local(serve: BridgeStatusReport.Serve?, targetsError: String? = nil) -> LocalBridgeState {
            var file = BridgeTargetsFile()
            file.upsert(BridgeTarget(name: "ollama", kind: "http", addr: "127.0.0.1:11434"))
            let status = BridgeStatusReport(bridgeAgentId: "b", name: "Mac", publicIdentity: "AQ", words: [],
                                            paired: true, descriptor: nil, serve: serve,
                                            targets: BridgeStatusReport.Targets(error: targetsError))
            return LocalBridgeState(status: status, targets: file)
        }
        let refused = BridgeStatusReport.Serve(state: "refused", sinceMs: 1,
                                               lastError: "targets.json has no targets.json.mac")
        XCTAssertEqual(BridgeWords.serving(local(serve: refused), agent: .enabled),
                       "Not serving: targets.json has no targets.json.mac")
        XCTAssertEqual(BridgeWords.serving(local(serve: nil, targetsError: "targets.json has mode 0644"), agent: .enabled),
                       "Not serving: targets.json has mode 0644")
        XCTAssertEqual(BridgeWords.serving(local(serve: nil), agent: .enabled), "Starting…")
        let revoked = BridgeStatusReport.Serve(state: "revoked", sinceMs: 1, lastError: nil)
        XCTAssertEqual(BridgeWords.serving(local(serve: revoked), agent: .notRegistered), BridgeWords.revoked)

        let note = BridgeRevokeInfo(bridgeId: "b", revoked: true, removedFromGrant: false, profilesRemoved: [],
                                    grantError: nil, grantNote: "the proxy's grant holds nothing but this bridge's profiles")
        XCTAssertTrue(BridgeListWords.revoked(note, name: "home-lan").contains("holds nothing but"))
    }
}
